import argparse
import asyncio
import hashlib
import html as html_lib
import json
import re
import shutil
import sys
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from time import monotonic
from urllib.parse import unquote, urljoin, urlparse

import aiohttp

from input_loader import load_map_paths, load_urls
from reporting import print_restore_only_summary, save_restore_only_report


DEFAULT_HEADERS = {
    'User-Agent': 'JSMapScanner/2.0',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
}

MAP_ACCEPT_HEADERS = {
    'Accept': 'application/json,text/plain,*/*;q=0.8',
}

COMMON_SECOND_LEVEL_DOMAINS = {
    'ac', 'co', 'com', 'edu', 'gov', 'net', 'org'
}

SOURCE_MAP_URL_RE = re.compile(
    r'sourceMappingURL\s*=\s*(?P<value>"[^"]+"|\'[^\']+\'|[^\s*]+)',
    re.IGNORECASE,
)
HTML_FALLBACK_RE = re.compile(r'^\s*(?:<!doctype html|<html\b)', re.IGNORECASE)
JS_ASSET_RE = re.compile(
    r'<(?:script|link)\b[^>]+(?:src|href)\s*=\s*["\']([^"\']+)["\']',
    re.IGNORECASE,
)
JS_FILE_SUFFIXES = ('.js', '.mjs')
NON_JS_SCRIPT_TYPES = {
    'application/json',
    'application/ld+json',
    'importmap',
    'speculationrules',
}
WINDOWS_RESERVED_NAMES = {
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
}


class HTMLAssetParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.assets = []

    def handle_starttag(self, tag, attrs):
        attr_map = {
            (name or '').lower(): (value or '').strip()
            for name, value in attrs
        }
        tag = tag.lower()

        if tag == 'script':
            src = attr_map.get('src')
            if src:
                self.assets.append({
                    'url': src,
                    'kind': 'script',
                    'type': attr_map.get('type', '').lower(),
                    'rel': '',
                    'as': '',
                })
            return

        if tag == 'link':
            href = attr_map.get('href')
            if href:
                self.assets.append({
                    'url': href,
                    'kind': 'link',
                    'type': attr_map.get('type', '').lower(),
                    'rel': attr_map.get('rel', '').lower(),
                    'as': attr_map.get('as', '').lower(),
                })


class JSMapScanner:
    def __init__(
        self,
        concurrency=20,
        timeout=15,
        restore_timeout=0,
        delay=0.0,
        include_third_party=False,
        asset_concurrency=None,
        max_html_bytes=0,
        max_map_bytes=0,
        js_hint_bytes=16 * 1024,
        retries=1,
        per_host_concurrency=6,
        max_full_js_hint_bytes=0,
        restore_source_maps=True,
        restore_root='restored_sources',
        max_restore_map_bytes=0,
        overwrite_existing_restores=False,
    ):
        self.concurrency = max(1, concurrency)
        self.timeout = timeout
        self.restore_timeout = self.normalize_timeout_seconds(restore_timeout)
        self.delay = max(0.0, delay)
        self.include_third_party = include_third_party
        self.asset_concurrency = asset_concurrency or max(self.concurrency * 4, 40)
        self.max_html_bytes = self.normalize_byte_limit(max_html_bytes)
        self.max_map_bytes = self.normalize_byte_limit(max_map_bytes)
        self.js_hint_bytes = js_hint_bytes
        self.retries = max(0, retries)
        self.per_host_concurrency = max(1, per_host_concurrency)
        self.max_full_js_hint_bytes = self.normalize_byte_limit(max_full_js_hint_bytes)
        self.restore_source_maps = restore_source_maps
        self.restore_root = Path(restore_root).expanduser().resolve()
        self.max_restore_map_bytes = self.normalize_byte_limit(max_restore_map_bytes)
        self.overwrite_existing_restores = overwrite_existing_restores
        self.session = None
        self.asset_semaphore = None
        self.results = []
        self.completed = 0
        self.total = 0
        self.leaked_count = 0
        self.suspicious_count = 0
        self.map_check_cache = {}
        self.map_download_cache = {}
        self.js_hint_cache = {}
        self.source_content_cache = {}
        self.host_semaphores = {}

    async def __aenter__(self):
        await self.init_session()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.close_session()
        return False

    async def init_session(self):
        if self.session and not getattr(self.session, 'closed', False):
            if self.asset_semaphore is None:
                self.asset_semaphore = asyncio.Semaphore(self.asset_concurrency)
            return

        timeout = aiohttp.ClientTimeout(
            total=self.timeout,
            connect=min(self.timeout, 10),
            sock_read=self.timeout,
        )
        connector_kwargs = {
            'limit': self.asset_concurrency,
            'limit_per_host': max(
                self.per_host_concurrency,
                min(20, max(4, self.asset_concurrency // 4)),
            ),
            'keepalive_timeout': 30,
            'ttl_dns_cache': 300,
        }
        if sys.version_info < (3, 13, 9):
            connector_kwargs['enable_cleanup_closed'] = True

        connector = aiohttp.TCPConnector(
            **connector_kwargs,
        )
        self.session = aiohttp.ClientSession(
            timeout=timeout,
            connector=connector,
            headers=DEFAULT_HEADERS,
        )
        self.asset_semaphore = asyncio.Semaphore(self.asset_concurrency)

    async def close_session(self):
        if self.session:
            await self.session.close()
            self.session = None
            self.asset_semaphore = None

    async def ensure_session(self):
        if not self.session or getattr(self.session, 'closed', False):
            await self.init_session()

    @property
    def session_is_open(self):
        return bool(self.session) and not getattr(self.session, 'closed', False)

    @staticmethod
    def decode_body(raw_bytes, charset=None):
        if raw_bytes is None:
            return None
        if not raw_bytes:
            return ''

        encodings = []
        if charset:
            encodings.append(charset)
        encodings.extend(['utf-8', 'utf-8-sig', 'latin-1'])

        for encoding in encodings:
            try:
                return raw_bytes.decode(encoding, errors='ignore')
            except LookupError:
                continue

        return raw_bytes.decode('utf-8', errors='ignore')

    @staticmethod
    def host_key(url):
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        port = parsed.port

        if port is None:
            if parsed.scheme == 'https':
                port = 443
            elif parsed.scheme == 'http':
                port = 80

        return f"{parsed.scheme}://{hostname}:{port}"

    def get_host_semaphore(self, url):
        host_key = self.host_key(url)
        semaphore = self.host_semaphores.get(host_key)
        if semaphore is None:
            semaphore = asyncio.Semaphore(self.per_host_concurrency)
            self.host_semaphores[host_key] = semaphore
        return semaphore

    @staticmethod
    def retry_delay(attempt):
        return min(1.5, 0.25 * (2 ** attempt))

    @staticmethod
    def normalize_timeout_seconds(value):
        if value is None:
            return None

        try:
            value = float(value)
        except (TypeError, ValueError):
            return None

        if value <= 0:
            return None

        return max(1.0, value)

    @staticmethod
    def normalize_byte_limit(value):
        if value is None:
            return None

        try:
            value = int(value)
        except (TypeError, ValueError):
            return None

        if value <= 0:
            return None

        return max(1024, value)

    @staticmethod
    def format_byte_limit(value):
        return 'unlimited' if value is None else str(value)

    @staticmethod
    def format_timeout_value(value):
        return 'auto' if value is None else str(value)

    def effective_restore_timeout(self):
        return self.restore_timeout or max(float(self.timeout), 30.0)

    @staticmethod
    def build_request_timeout(timeout_seconds):
        timeout_seconds = JSMapScanner.normalize_timeout_seconds(timeout_seconds)
        if timeout_seconds is None:
            return None

        connect_timeout = min(timeout_seconds, 10.0)
        return aiohttp.ClientTimeout(
            total=timeout_seconds,
            connect=connect_timeout,
            sock_read=timeout_seconds,
        )

    @staticmethod
    def safe_name(name, fallback='item', max_length=120):
        cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', '_', (name or '').strip())
        cleaned = re.sub(r'\s+', ' ', cleaned).rstrip('. ')
        if not cleaned:
            cleaned = fallback
        if cleaned.upper() in WINDOWS_RESERVED_NAMES:
            cleaned = f"_{cleaned}"
        return cleaned[:max_length] or fallback

    @staticmethod
    def path_length_limit():
        if not sys.platform.startswith('win'):
            return None
        return 240

    @classmethod
    def path_exceeds_limit(cls, path):
        limit = cls.path_length_limit()
        return limit is not None and len(str(path)) > limit

    @staticmethod
    def split_file_name(name, default_suffix='.txt'):
        pure_name = PurePosixPath(str(name).replace('\\', '/')).name or str(name)
        suffixes = ''.join(PurePosixPath(pure_name).suffixes)
        if not suffixes or len(suffixes) > 16:
            suffixes = default_suffix
        if suffixes and pure_name.endswith(suffixes):
            stem = pure_name[:-len(suffixes)]
        else:
            stem = pure_name
        return stem or 'file', suffixes

    @classmethod
    def build_hashed_file_name(
        cls,
        name,
        identity,
        *,
        fallback='file',
        default_suffix='.txt',
        max_length=80,
    ):
        stem, suffixes = cls.split_file_name(name, default_suffix=default_suffix)
        digest = hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]
        reserved = len(digest) + len(suffixes) + 1
        stem_limit = max(8, max_length - reserved)
        safe_stem = cls.safe_name(stem, fallback=fallback, max_length=stem_limit)
        return f"{safe_stem}_{digest}{suffixes}"

    def fit_artifact_file_name(
        self,
        artifact_dir,
        preferred_name,
        *,
        identity,
        fallback='file',
        default_suffix='.txt',
    ):
        name_limit = max(120, self.path_length_limit() or 255)
        safe_filename = self.safe_name(
            preferred_name,
            fallback=fallback,
            max_length=name_limit,
        )
        candidate = artifact_dir / safe_filename
        if not self.path_exceeds_limit(candidate):
            return safe_filename

        limit = self.path_length_limit()
        if limit is None:
            return safe_filename

        available = max(24, limit - len(str(artifact_dir)) - 1)
        for max_length in (
            available,
            min(48, available),
            min(32, available),
        ):
            shortened = self.build_hashed_file_name(
                safe_filename,
                identity,
                fallback=fallback,
                default_suffix=default_suffix,
                max_length=max_length,
            )
            if not self.path_exceeds_limit(artifact_dir / shortened):
                return shortened

        raise OSError(
            f"Path too long even after shortening: {artifact_dir}"
        )

    def fit_artifact_dir_name(
        self,
        parent_dir,
        preferred_name,
        *,
        identity,
        fallback='artifact',
        reserve_length=0,
    ):
        name_limit = max(120, self.path_length_limit() or 255)
        safe_dir_name = self.safe_name(
            preferred_name,
            fallback=fallback,
            max_length=name_limit,
        )
        candidate = parent_dir / safe_dir_name
        limit = self.path_length_limit()
        if limit is None:
            return safe_dir_name

        max_dir_length = max(32, limit - max(0, reserve_length))
        if len(str(candidate)) <= max_dir_length:
            return safe_dir_name

        digest = hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]
        reserved = len(digest) + 1
        stem_limit = max(8, max_dir_length - len(str(parent_dir)) - 1 - reserved)
        shortened = self.safe_name(
            preferred_name,
            fallback=fallback,
            max_length=stem_limit,
        )
        shortened = f"{shortened}_{digest}"
        if len(str(parent_dir / shortened)) <= max_dir_length:
            return shortened

        fallback_name = f"{self.safe_name(fallback, fallback=fallback, max_length=stem_limit)}_{digest}"
        if len(str(parent_dir / fallback_name)) <= max_dir_length:
            return fallback_name

        raise OSError(
            f"Path too long even after shortening directory name: {parent_dir}"
        )

    @staticmethod
    def restore_tail_reserve_length():
        return len(str(Path('sources') / '_long_paths' / 'src_0000_123456789abc.js')) + 1

    def artifact_dir_has_restore_budget(self, artifact_dir):
        limit = self.path_length_limit()
        if limit is None:
            return True
        probe_path = (
            Path(artifact_dir)
            / 'sources'
            / '_long_paths'
            / 'src_0000_123456789abc.js'
        )
        return len(str(probe_path)) <= limit

    @staticmethod
    def hostname_from_url(url):
        return urlparse(url).hostname or 'unknown-host'

    def build_restore_directory(self, url_result, map_file):
        domain_name = self.safe_name(
            self.hostname_from_url(url_result.get('final_url') or url_result.get('url')),
            fallback='unknown-host',
        )
        final_map_url = map_file.get('final_map_url', map_file['map_url'])
        map_name = Path(urlparse(final_map_url).path).name or 'source-map'
        map_hash = hashlib.sha256(final_map_url.encode('utf-8')).hexdigest()[:12]
        domain_dir = self.restore_root / domain_name
        preferred_name = f"{map_name}_{map_hash}"
        artifact_name = self.fit_artifact_dir_name(
            domain_dir,
            preferred_name,
            identity=final_map_url,
            fallback='source-map',
            reserve_length=self.restore_tail_reserve_length(),
        )
        return domain_dir / artifact_name

    @classmethod
    def build_source_output_path(cls, source_root, source_name, index):
        source_value = source_name if isinstance(source_name, str) else ''
        root_value = source_root if isinstance(source_root, str) else ''

        combined = source_value
        if (
            root_value
            and source_value
            and not source_value.startswith(('/', '\\'))
            and not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', source_value)
        ):
            combined = f"{root_value.rstrip('/\\')}/{source_value.lstrip('/\\')}"

        candidate = unquote(combined or source_value)
        candidate = candidate.replace('\\', '/')
        candidate = candidate.split('?', 1)[0].split('#', 1)[0]
        candidate = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*:(?://)?', '', candidate)
        candidate = candidate.lstrip('/')
        while candidate.startswith('./'):
            candidate = candidate[2:]

        parts = []
        for raw_part in candidate.split('/'):
            part = raw_part.strip()
            if not part or part == '.':
                continue
            if part == '..':
                continue
            cleaned = cls.safe_name(part, fallback='segment')
            if cleaned:
                parts.append(cleaned)

        if not parts:
            suffix = PurePosixPath(source_value).suffix
            if not suffix or len(suffix) > 16:
                suffix = '.txt'
            return Path('_unnamed') / f"source_{index:04d}{suffix}"

        return Path(*parts)

    @staticmethod
    def build_duplicate_restore_path(relative_path, duplicate_index):
        suffixes = ''.join(relative_path.suffixes)
        stem = relative_path.name[:-len(suffixes)] if suffixes else relative_path.name
        if not stem:
            stem = 'source'

        candidate_name = (
            f"{stem}__dup{duplicate_index}{suffixes}"
            if suffixes else
            f"{stem}__dup{duplicate_index}"
        )
        return relative_path.with_name(candidate_name)

    @classmethod
    def build_shortened_restore_path_variants(cls, relative_path, index, identity):
        stem, suffixes = cls.split_file_name(relative_path.name, default_suffix='.txt')
        digest = hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]
        stem_candidates = [
            cls.safe_name(stem, fallback=f"source_{index:04d}", max_length=40),
            cls.safe_name(stem, fallback=f"source_{index:04d}", max_length=24),
            cls.safe_name(stem, fallback=f"source_{index:04d}", max_length=16),
            cls.safe_name(f"source_{index:04d}", fallback='source', max_length=16),
        ]

        parent_parts = [
            cls.safe_name(part, fallback='segment', max_length=18)
            for part in relative_path.parts[:-1]
            if part
        ]
        parent_variants = []
        if len(parent_parts) >= 2:
            parent_variants.append(parent_parts[-2:])
        if parent_parts:
            parent_variants.append(parent_parts[-1:])
        parent_variants.append([])

        seen = set()
        for stem_candidate in stem_candidates:
            for parents in parent_variants:
                candidate = Path(
                    '_long_paths',
                    *parents,
                    f"{stem_candidate}_{digest}{suffixes}",
                )
                key = candidate.as_posix().lower()
                if key not in seen:
                    seen.add(key)
                    yield candidate

        final_candidate = Path('_long_paths', f"src_{index:04d}_{digest}{suffixes}")
        final_key = final_candidate.as_posix().lower()
        if final_key not in seen:
            yield final_candidate

    def claim_restore_path(self, relative_path, seen_paths, base_dir):
        for duplicate_index in range(0, 1000):
            candidate = (
                relative_path
                if duplicate_index == 0 else
                self.build_duplicate_restore_path(relative_path, duplicate_index)
            )
            if self.path_exceeds_limit(base_dir / candidate):
                if duplicate_index == 0:
                    return None
                break

            key = candidate.as_posix().lower()
            if key in seen_paths:
                continue

            seen_paths[key] = 1
            return candidate

        return None

    def allocate_restore_output_path(
        self,
        sources_root_dir,
        source_root,
        source_name,
        index,
        seen_paths,
    ):
        relative_path = self.build_source_output_path(source_root, source_name, index)
        candidate = self.claim_restore_path(relative_path, seen_paths, sources_root_dir)
        if candidate is not None:
            return candidate

        identity = (
            f"{source_root or ''}|{source_name or ''}|{index}|{relative_path.as_posix()}"
        )
        for shortened_path in self.build_shortened_restore_path_variants(
            relative_path,
            index,
            identity,
        ):
            candidate = self.claim_restore_path(
                shortened_path,
                seen_paths,
                sources_root_dir,
            )
            if candidate is not None:
                return candidate

        return None

    @staticmethod
    def summarize_restore_errors(write_errors):
        if not write_errors:
            return None

        fragments = []
        for item in write_errors[:3]:
            target = (
                item.get('output_path')
                or item.get('source')
                or f"source_{item.get('index', 0):04d}"
            )
            fragments.append(f"{target}: {item.get('error', 'unknown error')}")

        more = '' if len(write_errors) <= 3 else f" (+{len(write_errors) - 3} more)"
        return (
            f"{len(write_errors)} source file(s) failed to write: "
            f"{'; '.join(fragments)}{more}"
        )

    def build_failure_restore_metadata(
        self,
        url_result,
        map_file,
        artifact_dir,
        *,
        restore_error,
        map_path=None,
        final_map_url=None,
        content_type='',
        validated=False,
        map_sha256=None,
        etag='',
        last_modified='',
        content_length=0,
        source_count=None,
    ):
        map_url = map_file.get('map_url') or str(map_path or '')
        effective_final_map_url = final_map_url or map_file.get('final_map_url') or map_url
        domain = (
            url_result.get('restore_domain')
            or self.hostname_from_url(url_result.get('final_url') or url_result.get('url'))
        )
        return {
            'saved_at': datetime.now().isoformat(),
            'scan_url': url_result.get('url'),
            'scan_final_url': url_result.get('final_url'),
            'domain': self.safe_name(domain, fallback='unknown-host'),
            'js_url': map_file.get('js_url'),
            'map_url': map_url,
            'final_map_url': effective_final_map_url,
            'discovered_by': map_file.get('discovered_by'),
            'content_type': content_type,
            'source_map_validated': bool(validated),
            'source_map_version': None,
            'source_root': None,
            'source_count': int(source_count if source_count is not None else map_file.get('source_count', 0) or 0),
            'map_sha256': map_sha256,
            'etag': etag or '',
            'last_modified': last_modified or '',
            'content_length': content_length or 0,
            'restore_status': 'failed',
            'restore_error': restore_error,
            'saved_map_path': str(map_path) if map_path else None,
            'restored_source_root': None,
            'restored_source_count': 0,
            'missing_source_count': 0,
            'unresolved_section_count': 0,
            'restored_files': [],
            'missing_sources': [],
            'write_errors': [],
            'unresolved_sections': [],
        }

    def write_restore_metadata(self, artifact_dir, metadata):
        artifact_dir = Path(artifact_dir)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        metadata_path = artifact_dir / 'metadata.json'
        metadata_path.write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False),
            encoding='utf-8',
        )
        return metadata_path

    def persist_failure_restore_metadata(
        self,
        artifact_dir,
        url_result,
        map_file,
        *,
        restore_error,
        map_path=None,
        final_map_url=None,
        content_type='',
        validated=False,
        map_sha256=None,
        etag='',
        last_modified='',
        content_length=0,
        source_count=None,
    ):
        metadata = self.build_failure_restore_metadata(
            url_result,
            map_file,
            artifact_dir,
            restore_error=restore_error,
            map_path=map_path,
            final_map_url=final_map_url,
            content_type=content_type,
            validated=validated,
            map_sha256=map_sha256,
            etag=etag,
            last_modified=last_modified,
            content_length=content_length,
            source_count=source_count,
        )
        self.write_restore_metadata(artifact_dir, metadata)
        return metadata

    @staticmethod
    def render_html_restore_meta(map_file):
        fragments = []
        restore_status = map_file.get('restore_status')
        if restore_status:
            details = [
                f'restored={map_file.get("restored_source_count", 0)}',
                f'missing={map_file.get("missing_source_count", 0)}',
            ]
            if map_file.get('unresolved_section_count'):
                details.append(
                    f'sections={map_file.get("unresolved_section_count", 0)}'
                )
            if map_file.get('restore_reused'):
                details.append('reused=yes')
            fragments.append(
                ' <span class="mono">[restore='
                f'{html_lib.escape(str(restore_status))}; '
                f'{html_lib.escape("; ".join(details))}'
                ']</span>'
            )
        if map_file.get('restore_dir'):
            fragments.append(
                '<br><span class="mono">'
                f'{html_lib.escape(str(map_file["restore_dir"]))}'
                '</span>'
            )
        if map_file.get('restore_error'):
            error_preview = str(map_file['restore_error'])
            if len(error_preview) > 180:
                error_preview = error_preview[:177] + '...'
            fragments.append(
                '<br><span class="mono">error='
                f'{html_lib.escape(error_preview)}'
                '</span>'
            )
        return ''.join(fragments)

    @staticmethod
    def read_text_file(path):
        raw_bytes = Path(path).read_bytes()
        return JSMapScanner.decode_body(raw_bytes)

    @staticmethod
    def is_valid_section_offset(offset):
        return (
            isinstance(offset, dict)
            and isinstance(offset.get('line'), int)
            and isinstance(offset.get('column'), int)
            and offset['line'] >= 0
            and offset['column'] >= 0
        )

    @staticmethod
    def build_section_reference_key(reference):
        if reference.get('type') == 'local':
            return f"local:{Path(reference['path']).resolve()}"
        if reference.get('type') == 'web':
            return f"web:{reference['url']}"
        return f"raw:{reference.get('value', '')}"

    def resolve_section_reference(self, section_url, base_map_path=None, base_map_url=None):
        value = (section_url or '').strip()
        if not value:
            return {'type': 'raw', 'value': ''}

        if self.is_web_url(value):
            return {'type': 'web', 'url': self.without_fragment(value)}

        if base_map_url and self.is_web_url(base_map_url):
            candidate_url = self.without_fragment(urljoin(base_map_url, value))
            if self.is_web_url(candidate_url):
                return {'type': 'web', 'url': candidate_url}

        if base_map_path:
            candidate_path = (Path(base_map_path).resolve().parent / unquote(value)).resolve()
            return {'type': 'local', 'path': candidate_path}

        return {'type': 'raw', 'value': value}

    @staticmethod
    def combine_source_reference(source_root, source_name):
        source_value = source_name if isinstance(source_name, str) else ''
        root_value = source_root if isinstance(source_root, str) else ''

        if (
            root_value
            and source_value
            and not source_value.startswith(('/', '\\'))
            and not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', source_value)
        ):
            return f"{root_value.rstrip('/\\')}/{source_value.lstrip('/\\')}"

        return source_value or root_value

    def resolve_source_reference(
        self,
        source_root,
        source_name,
        *,
        base_map_path=None,
        base_map_url=None,
    ):
        value = self.combine_source_reference(source_root, source_name).strip()
        if not value:
            return {'type': 'raw', 'value': ''}

        if self.is_web_url(value):
            return {'type': 'web', 'url': self.without_fragment(value)}

        normalized = unquote(value).replace('\\', '/')
        normalized = normalized.split('?', 1)[0].split('#', 1)[0]

        parsed = urlparse(normalized)
        if parsed.scheme == 'file':
            local_path = Path(unquote(parsed.path))
            if re.match(r'^/[a-zA-Z]:', parsed.path):
                local_path = Path(parsed.path.lstrip('/'))
            return {'type': 'local', 'path': local_path.expanduser().resolve()}

        if parsed.scheme and parsed.scheme not in ('http', 'https'):
            normalized = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*:(?://)?', '', normalized)

        if base_map_url and self.is_web_url(base_map_url):
            candidate_url = self.without_fragment(urljoin(base_map_url, normalized))
            if self.is_web_url(candidate_url):
                return {'type': 'web', 'url': candidate_url}

        if re.match(r'^[a-zA-Z]:[\\/]', normalized):
            return {'type': 'local', 'path': Path(normalized).expanduser().resolve()}

        if base_map_path:
            candidate_path = Path(base_map_path).expanduser().resolve().parent / normalized
            return {'type': 'local', 'path': candidate_path.resolve()}

        return {'type': 'raw', 'value': value}

    async def load_missing_source_content(self, source_entry, *, base_map_path=None, base_map_url=None):
        reference = self.resolve_source_reference(
            source_entry.get('source_root'),
            source_entry.get('source'),
            base_map_path=base_map_path,
            base_map_url=base_map_url,
        )

        if reference.get('type') == 'local':
            cache_key = f"local:{reference['path']}"
        elif reference.get('type') == 'web':
            cache_key = f"web:{reference['url']}"
        else:
            return {'ok': False, 'error': 'unresolvable_source_reference'}

        cached = self.source_content_cache.get(cache_key)
        if cached is not None:
            return cached

        if reference.get('type') == 'local':
            try:
                raw_bytes = Path(reference['path']).read_bytes()
            except OSError as exc:
                result = {'ok': False, 'error': str(exc)}
            else:
                result = {
                    'ok': True,
                    'content': self.decode_body(raw_bytes),
                    'reference': str(reference['path']),
                }
            self.source_content_cache[cache_key] = result
            return result

        await self.ensure_session()
        response = await self.fetch(
            reference['url'],
            method='GET',
            read_body=True,
            max_bytes=None,
            request_timeout=self.build_request_timeout(self.effective_restore_timeout()),
        )
        status = response.get('status', 0)
        if not (200 <= status < 300):
            result = {
                'ok': False,
                'error': response.get('error') or f"HTTP {status}",
            }
            self.source_content_cache[cache_key] = result
            return result

        result = {
            'ok': True,
            'content': response.get('body') or '',
            'reference': response.get('final_url', reference['url']),
        }
        self.source_content_cache[cache_key] = result
        return result

    def save_section_source_map(self, artifact_dir, section_reference, body):
        section_root = artifact_dir / '_sections'
        section_root.mkdir(parents=True, exist_ok=True)

        if section_reference.get('type') == 'web':
            section_name = Path(urlparse(section_reference['url']).path).name
            identity = section_reference['url']
        elif section_reference.get('type') == 'local':
            section_name = Path(section_reference['path']).name
            identity = str(section_reference['path'])
        else:
            section_name = 'section.map'
            identity = section_reference.get('value', 'section')

        if not section_name:
            section_name = 'section.map'

        section_hash = hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]
        preferred_name = f"{section_name}_{section_hash}.map"
        safe_filename = self.fit_artifact_file_name(
            section_root,
            preferred_name,
            identity=identity,
            fallback='section.map',
            default_suffix='.map',
        )
        section_path = section_root / safe_filename
        section_path.write_text(body, encoding='utf-8')
        return section_path

    async def collect_source_entries(
        self,
        payload,
        *,
        base_map_path=None,
        base_map_url=None,
        artifact_dir=None,
        seen_section_refs=None,
    ):
        if not isinstance(payload, dict):
            return {'entries': [], 'unresolved_sections': []}

        seen_refs = seen_section_refs if seen_section_refs is not None else set()
        sections = payload.get('sections')
        if isinstance(sections, list):
            entries = []
            unresolved_sections = []

            for index, section in enumerate(sections):
                if not isinstance(section, dict):
                    unresolved_sections.append({
                        'index': index,
                        'reference': None,
                        'reason': 'invalid_section_entry',
                    })
                    continue

                offset = section.get('offset')
                if not self.is_valid_section_offset(offset):
                    unresolved_sections.append({
                        'index': index,
                        'reference': None,
                        'reason': 'invalid_section_offset',
                    })
                    continue

                nested_map = section.get('map')
                nested_url = section.get('url')
                has_nested_map = isinstance(nested_map, dict)
                has_nested_url = isinstance(nested_url, str) and bool(nested_url.strip())

                if has_nested_map == has_nested_url:
                    unresolved_sections.append({
                        'index': index,
                        'reference': nested_url if has_nested_url else None,
                        'reason': 'invalid_section_shape',
                    })
                    continue

                if has_nested_map:
                    nested_result = await self.collect_source_entries(
                        nested_map,
                        base_map_path=base_map_path,
                        base_map_url=base_map_url,
                        artifact_dir=artifact_dir,
                        seen_section_refs=seen_refs,
                    )
                    entries.extend(nested_result['entries'])
                    unresolved_sections.extend(nested_result['unresolved_sections'])
                    continue

                section_reference = self.resolve_section_reference(
                    nested_url,
                    base_map_path=base_map_path,
                    base_map_url=base_map_url,
                )
                section_key = self.build_section_reference_key(section_reference)
                if section_key in seen_refs:
                    unresolved_sections.append({
                        'index': index,
                        'reference': nested_url,
                        'reason': 'recursive_section_reference',
                    })
                    continue

                seen_refs.add(section_key)
                try:
                    if section_reference.get('type') == 'local':
                        loaded_map = self.load_saved_source_map(section_reference['path'])
                        if not loaded_map['ok']:
                            unresolved_sections.append({
                                'index': index,
                                'reference': str(section_reference['path']),
                                'reason': loaded_map['error'],
                            })
                            continue

                        section_map_path = (
                            self.save_section_source_map(
                                artifact_dir,
                                section_reference,
                                loaded_map['body'],
                            )
                            if artifact_dir else section_reference['path']
                        )
                        nested_result = await self.collect_source_entries(
                            loaded_map['payload'],
                            base_map_path=section_reference['path'],
                            base_map_url=None,
                            artifact_dir=artifact_dir,
                            seen_section_refs=seen_refs,
                        )
                        entries.extend(nested_result['entries'])
                        unresolved_sections.extend(nested_result['unresolved_sections'])
                        continue

                    if section_reference.get('type') == 'web':
                        await self.ensure_session()

                        downloaded_map = await self.download_source_map(section_reference['url'])
                        if not downloaded_map['ok']:
                            unresolved_sections.append({
                                'index': index,
                                'reference': section_reference['url'],
                                'reason': downloaded_map['error'],
                            })
                            continue

                        section_map_path = None
                        if artifact_dir:
                            section_map_path = self.save_section_source_map(
                                artifact_dir,
                                section_reference,
                                downloaded_map['body'],
                            )

                        nested_result = await self.collect_source_entries(
                            downloaded_map['payload'],
                            base_map_path=section_map_path,
                            base_map_url=downloaded_map.get('final_url', section_reference['url']),
                            artifact_dir=artifact_dir,
                            seen_section_refs=seen_refs,
                        )
                        entries.extend(nested_result['entries'])
                        unresolved_sections.extend(nested_result['unresolved_sections'])
                        continue

                    unresolved_sections.append({
                        'index': index,
                        'reference': nested_url,
                        'reason': 'unresolvable_section_reference',
                    })
                finally:
                    seen_refs.discard(section_key)

            return {
                'entries': entries,
                'unresolved_sections': unresolved_sections,
            }

        return {
            'entries': self.extract_source_entries(payload),
            'unresolved_sections': [],
        }

    @classmethod
    def extract_source_entries(cls, payload, inherited_source_root=''):
        if not isinstance(payload, dict):
            return []

        sections = payload.get('sections')
        if isinstance(sections, list):
            entries = []
            for section in sections:
                if not isinstance(section, dict):
                    continue
                section_map = section.get('map')
                if isinstance(section_map, dict):
                    entries.extend(
                        cls.extract_source_entries(section_map, inherited_source_root)
                    )
            return entries

        sources = payload.get('sources')
        sources = sources if isinstance(sources, list) else []
        sources_content = payload.get('sourcesContent')
        sources_content = sources_content if isinstance(sources_content, list) else []
        source_root = payload.get('sourceRoot')
        effective_source_root = (
            source_root if isinstance(source_root, str) else inherited_source_root
        )

        entries = []
        for index, source_name in enumerate(sources):
            entries.append({
                'index': index,
                'source': source_name,
                'content': sources_content[index] if index < len(sources_content) else None,
                'source_root': effective_source_root,
            })
        return entries

    def validate_source_map_payload(self, payload):
        if not isinstance(payload, dict):
            return {
                'validated': False,
                'potential': False,
                'reason': 'unexpected_json_shape',
                'source_count': 0,
            }

        version = payload.get('version')
        sources = payload.get('sources')
        sections = payload.get('sections')
        mappings = payload.get('mappings')

        has_valid_version = str(version) == '3'
        has_sources = isinstance(sources, list)
        has_sections = isinstance(sections, list)
        has_mappings = isinstance(mappings, str)
        source_count = len(self.extract_source_entries(payload))

        if has_valid_version and has_sections:
            if not sections:
                return {
                    'validated': False,
                    'potential': True,
                    'reason': 'incomplete_source_map_shape',
                    'source_count': 0,
                }

            valid_section_count = 0
            potential_section_count = 0
            section_source_count = 0

            for section in sections:
                if not isinstance(section, dict):
                    continue
                if not self.is_valid_section_offset(section.get('offset')):
                    continue

                nested_map = section.get('map')
                nested_url = section.get('url')
                has_nested_map = isinstance(nested_map, dict)
                has_nested_url = isinstance(nested_url, str) and bool(nested_url.strip())

                if has_nested_map == has_nested_url:
                    continue

                if has_nested_map:
                    nested_validation = self.validate_source_map_payload(nested_map)
                    if nested_validation['potential']:
                        potential_section_count += 1
                        section_source_count += nested_validation.get('source_count', 0)
                    if nested_validation['validated']:
                        valid_section_count += 1
                    continue

                valid_section_count += 1
                potential_section_count += 1
                if section_source_count == 0:
                    section_source_count = valid_section_count

            reported_source_count = section_source_count or valid_section_count

            if valid_section_count == len(sections):
                return {
                    'validated': True,
                    'potential': True,
                    'reason': 'valid_source_map',
                    'source_count': reported_source_count,
                }

            if potential_section_count > 0:
                return {
                    'validated': False,
                    'potential': True,
                    'reason': 'incomplete_source_map_shape',
                    'source_count': reported_source_count,
                }

            return {
                'validated': False,
                'potential': False,
                'reason': 'json_not_source_map',
                'source_count': 0,
            }

        if has_valid_version and ((has_sources and has_mappings) or has_sections):
            return {
                'validated': True,
                'potential': True,
                'reason': 'valid_source_map',
                'source_count': source_count,
            }

        if has_valid_version and (has_sources or has_sections):
            return {
                'validated': False,
                'potential': True,
                'reason': 'incomplete_source_map_shape',
                'source_count': source_count,
            }

        return {
            'validated': False,
            'potential': False,
            'reason': 'json_not_source_map',
            'source_count': 0,
        }

    @staticmethod
    def infer_restore_status(restored_source_count, missing_source_count, unresolved_section_count=0):
        total_missing = missing_source_count + unresolved_section_count
        if restored_source_count and not total_missing:
            return 'restored'
        if restored_source_count:
            return 'partial'
        return 'metadata_only'

    def load_existing_restore_metadata(self, artifact_dir):
        metadata_path = artifact_dir / 'metadata.json'
        if not metadata_path.exists():
            return None

        try:
            return json.loads(self.read_text_file(metadata_path) or '')
        except (OSError, json.JSONDecodeError):
            return None

    def build_restored_map_from_metadata(self, map_file, artifact_dir, metadata, reused=False):
        restored_map = dict(map_file)
        restored_source_count = int(metadata.get('restored_source_count', 0) or 0)
        missing_source_count = int(metadata.get('missing_source_count', 0) or 0)
        unresolved_section_count = int(metadata.get('unresolved_section_count', 0) or 0)
        restore_error = metadata.get('restore_error')
        restore_status = metadata.get('restore_status')
        if not restore_status:
            if restore_error and restored_source_count > 0:
                restore_status = 'partial'
            elif restore_error:
                restore_status = 'failed'
            else:
                restore_status = self.infer_restore_status(
                    restored_source_count,
                    missing_source_count,
                    unresolved_section_count,
                )

        restored_map.update({
            'final_map_url': metadata.get(
                'final_map_url',
                restored_map.get('final_map_url', restored_map['map_url']),
            ),
            'source_count': metadata.get(
                'source_count',
                restored_map.get('source_count', 0),
            ),
            'restore_status': restore_status,
            'restore_error': restore_error,
            'restore_dir': str(artifact_dir),
            'saved_map_path': str(
                self.resolve_saved_map_path(artifact_dir, metadata) or ''
            ) or None,
            'metadata_path': str(artifact_dir / 'metadata.json'),
            'restored_source_root': metadata.get('restored_source_root'),
            'restored_source_count': restored_source_count,
            'missing_source_count': missing_source_count,
            'unresolved_section_count': unresolved_section_count,
            'restore_reused': reused,
        })
        return restored_map

    def read_limited_file_bytes(self, path):
        path = Path(path)
        try:
            file_size = path.stat().st_size
        except OSError as exc:
            raise OSError(str(exc)) from exc

        if (
            self.max_restore_map_bytes is not None
            and file_size > self.max_restore_map_bytes
        ):
            raise ValueError(
                f"Source map larger than max restore size ({self.max_restore_map_bytes} bytes)"
            )

        return path.read_bytes()

    def compute_file_sha256(self, path):
        return hashlib.sha256(self.read_limited_file_bytes(path)).hexdigest()

    def resolve_saved_map_path(self, artifact_dir, metadata):
        saved_map_path = metadata.get('saved_map_path')
        if saved_map_path:
            candidate = Path(saved_map_path)
            if not candidate.is_absolute():
                candidate = artifact_dir / candidate
            return candidate

        map_candidates = sorted(artifact_dir.glob('*.map'))
        if map_candidates:
            return map_candidates[0]
        return None

    def restore_artifact_is_complete(self, artifact_dir, metadata):
        saved_map_path = self.resolve_saved_map_path(artifact_dir, metadata)
        if saved_map_path is None or not saved_map_path.exists():
            return False

        restored_source_count = int(metadata.get('restored_source_count', 0) or 0)
        if restored_source_count <= 0:
            return True

        restored_files = metadata.get('restored_files')
        if isinstance(restored_files, list) and restored_files:
            for relative_file in restored_files:
                if not (artifact_dir / Path(relative_file)).exists():
                    return False
            return True

        restored_source_root = metadata.get('restored_source_root')
        if not restored_source_root:
            return False
        return Path(restored_source_root).exists()

    def prepare_artifact_dir(self, artifact_dir, preserve_paths=None):
        artifact_dir = Path(artifact_dir)
        artifact_dir.mkdir(parents=True, exist_ok=True)

        preserve = {
            Path(path).resolve()
            for path in (preserve_paths or [])
            if path
        }

        sources_dir = artifact_dir / 'sources'
        if sources_dir.exists():
            shutil.rmtree(sources_dir)

        sections_dir = artifact_dir / '_sections'
        if sections_dir.exists():
            shutil.rmtree(sections_dir)

        metadata_path = artifact_dir / 'metadata.json'
        if metadata_path.exists():
            metadata_path.unlink()

        for map_candidate in artifact_dir.glob('*.map'):
            if map_candidate.resolve() in preserve:
                continue
            map_candidate.unlink()

    def load_saved_source_map(self, map_path):
        try:
            raw_bytes = self.read_limited_file_bytes(map_path)
        except (OSError, ValueError) as exc:
            return {'ok': False, 'error': str(exc)}

        body = self.decode_body(raw_bytes)
        if body is None:
            return {'ok': False, 'error': 'empty_body'}

        try:
            payload = json.loads((body or '').lstrip('\ufeff\r\n\t '))
        except json.JSONDecodeError as exc:
            return {'ok': False, 'error': f'invalid_json: {exc}'}

        validation = self.validate_source_map_payload(payload)
        if not validation['potential']:
            return {
                'ok': False,
                'error': validation['reason'],
                'validated': validation['validated'],
                'source_count': validation['source_count'],
            }

        return {
            'ok': True,
            'body': body or '',
            'payload': payload,
            'validated': validation['validated'],
            'source_count': validation['source_count'],
            'reason': validation['reason'],
            'map_sha256': hashlib.sha256(raw_bytes).hexdigest(),
            'content_length': len(raw_bytes),
        }

    def infer_restore_domain_for_map(self, map_path):
        map_path = Path(map_path).expanduser().resolve()

        metadata = self.load_existing_restore_metadata(map_path.parent)
        if metadata and metadata.get('domain'):
            return self.safe_name(metadata['domain'], fallback='unknown-host')

        try:
            relative_parts = map_path.relative_to(self.restore_root).parts
        except ValueError:
            relative_parts = ()

        if relative_parts:
            return self.safe_name(relative_parts[0], fallback='unknown-host')

        return 'local-files'

    def resolve_local_artifact_dir(self, map_path, domain_name):
        map_path = Path(map_path).expanduser().resolve()
        existing_metadata = None
        if (map_path.parent / 'metadata.json').exists():
            existing_metadata = self.load_existing_restore_metadata(map_path.parent)
            if self.artifact_dir_has_restore_budget(map_path.parent):
                return map_path.parent

        domain_dir = self.restore_root / self.safe_name(domain_name, fallback='unknown-host')
        identity = (
            existing_metadata.get('final_map_url')
            if existing_metadata and existing_metadata.get('final_map_url')
            else str(map_path)
        )
        preferred_base_name = (
            Path(urlparse(identity).path).name
            if self.is_web_url(identity)
            else map_path.name
        ) or map_path.name
        map_hash = hashlib.sha256(identity.encode('utf-8')).hexdigest()[:12]
        preferred_name = f"{preferred_base_name}_{map_hash}"
        artifact_name = self.fit_artifact_dir_name(
            domain_dir,
            preferred_name,
            identity=identity,
            fallback='source.map',
            reserve_length=self.restore_tail_reserve_length(),
        )
        return domain_dir / artifact_name

    async def fetch(
        self,
        url,
        method='GET',
        headers=None,
        read_body=False,
        max_bytes=None,
        allow_redirects=True,
        request_timeout=None,
    ):
        transient_http_statuses = {429, 500, 502, 503, 504}

        for attempt in range(self.retries + 1):
            try:
                should_retry = False
                async with self.get_host_semaphore(url):
                    async with self.session.request(
                        method,
                        url,
                        headers=headers,
                        allow_redirects=allow_redirects,
                        timeout=request_timeout,
                    ) as response:
                        response_headers = {k.lower(): v for k, v in response.headers.items()}
                        result = {
                            'url': url,
                            'final_url': str(response.url),
                            'status': response.status,
                            'headers': response_headers,
                            'content_type': response_headers.get('content-type', ''),
                            'body': None,
                            'body_bytes': 0,
                            'body_truncated': False,
                        }

                        if read_body:
                            if max_bytes is None:
                                raw_body = await response.read()
                            else:
                                raw_body = await response.content.read(max_bytes + 1)
                                if len(raw_body) > max_bytes:
                                    raw_body = raw_body[:max_bytes]
                                    result['body_truncated'] = True

                            result['body_bytes'] = len(raw_body)
                            result['body'] = self.decode_body(raw_body, response.charset)

                        if (
                            result['status'] in transient_http_statuses
                            and attempt < self.retries
                        ):
                            should_retry = True
                        else:
                            return result

                if should_retry:
                    await asyncio.sleep(self.retry_delay(attempt))
                    continue
            except asyncio.TimeoutError:
                error = 'timeout'
            except aiohttp.ClientError as exc:
                error = str(exc)
            except Exception as exc:
                error = str(exc)

            if attempt >= self.retries:
                return {'url': url, 'status': 0, 'error': error}

            await asyncio.sleep(self.retry_delay(attempt))

    @staticmethod
    def without_fragment(url):
        parsed = urlparse(url)
        return parsed._replace(fragment='').geturl()

    @staticmethod
    def strip_query_and_fragment(url):
        parsed = urlparse(url)
        return parsed._replace(query='', fragment='').geturl()

    @staticmethod
    def conventional_map_url(js_url):
        return f"{JSMapScanner.strip_query_and_fragment(js_url)}.map"

    @staticmethod
    def map_candidate_urls(js_url):
        candidates = [('convention', JSMapScanner.conventional_map_url(js_url))]
        parsed = urlparse(js_url)

        if parsed.query:
            query_variant = parsed._replace(
                path=f"{parsed.path}.map",
                fragment='',
            ).geturl()
            if query_variant != candidates[0][1]:
                candidates.append(('convention_with_query', query_variant))

        return candidates

    @staticmethod
    def is_web_url(url):
        return urlparse(url).scheme in ('http', 'https')

    @staticmethod
    def registrable_domain(hostname):
        if not hostname:
            return ''

        hostname = hostname.strip('.').lower()
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', hostname) or ':' in hostname:
            return hostname

        parts = hostname.split('.')
        if len(parts) <= 2:
            return hostname

        if (
            len(parts) >= 3
            and len(parts[-1]) == 2
            and parts[-2] in COMMON_SECOND_LEVEL_DOMAINS
        ):
            return '.'.join(parts[-3:])

        return '.'.join(parts[-2:])

    def is_same_party(self, base_url, target_url):
        base_host = urlparse(base_url).hostname or ''
        target_host = urlparse(target_url).hostname or ''

        if not base_host or not target_host:
            return False

        if base_host == target_host:
            return True

        return self.registrable_domain(base_host) == self.registrable_domain(target_host)

    @staticmethod
    def parse_html_assets(html_content):
        parser = HTMLAssetParser()
        parser.feed(html_content)
        parser.close()
        return parser.assets

    @staticmethod
    def path_looks_like_js(path):
        return path.lower().endswith(JS_FILE_SUFFIXES)

    def is_probable_js_asset(self, parsed_url, asset):
        if self.path_looks_like_js(parsed_url.path):
            return True

        asset_kind = asset.get('kind', '')
        asset_type = asset.get('type', '').strip().lower()

        if asset_kind == 'script':
            return asset_type not in NON_JS_SCRIPT_TYPES

        if asset_kind == 'link':
            rel_tokens = set(asset.get('rel', '').split())
            as_attr = asset.get('as', '').strip().lower()

            return (
                'modulepreload' in rel_tokens
                or ('preload' in rel_tokens and as_attr == 'script')
                or ('prefetch' in rel_tokens and as_attr == 'script')
                or asset_type in {'application/javascript', 'text/javascript'}
            )

        return False

    def extract_js_files(self, html_content, base_url):
        js_files = set()
        third_party_js_files = set()

        raw_assets = []
        try:
            raw_assets.extend(self.parse_html_assets(html_content))
        except Exception:
            pass

        raw_assets.extend({
            'url': match.group(1),
            'kind': 'unknown',
            'type': '',
            'rel': '',
            'as': '',
        } for match in JS_ASSET_RE.finditer(html_content))

        for asset in raw_assets:
            asset_url = html_lib.unescape(asset.get('url', '').strip())
            if not asset_url:
                continue

            full_url = self.without_fragment(urljoin(base_url, asset_url))
            parsed = urlparse(full_url)

            if parsed.scheme not in ('http', 'https'):
                continue

            if not self.is_probable_js_asset(parsed, asset):
                continue

            if self.include_third_party or self.is_same_party(base_url, full_url):
                js_files.add(full_url)
            else:
                third_party_js_files.add(full_url)

        return sorted(js_files), sorted(third_party_js_files)

    async def fetch_entry_page(self, raw_url):
        raw_url = raw_url.strip()
        if raw_url.startswith(('http://', 'https://')):
            normalized_url = raw_url
            response = await self.fetch(
                normalized_url,
                read_body=True,
                max_bytes=self.max_html_bytes,
            )
            return normalized_url, response

        https_url = 'https://' + raw_url
        https_response = await self.fetch(
            https_url,
            read_body=True,
            max_bytes=self.max_html_bytes,
        )
        if https_response['status'] != 0:
            return https_url, https_response

        http_url = 'http://' + raw_url
        http_response = await self.fetch(
            http_url,
            read_body=True,
            max_bytes=self.max_html_bytes,
        )
        return http_url, http_response

    @staticmethod
    def looks_like_html_document(response):
        content_type = (response.get('content_type') or '').lower()
        body = (response.get('body') or '').lower()
        preview = body[:2048]

        if 'text/html' in content_type or 'application/xhtml+xml' in content_type:
            return True

        return (
            '<html' in preview
            or '<!doctype html' in preview
            or '<script' in preview
            or '<link' in preview
        )

    @staticmethod
    def normalize_hint_value(hint_value):
        hint_value = hint_value.strip().strip('"\'').rstrip('*/').strip()
        if not hint_value or hint_value.startswith('data:'):
            return None
        return hint_value

    def extract_hint_from_js_response(self, response):
        headers = response.get('headers', {})
        hint_value = headers.get('sourcemap') or headers.get('x-sourcemap')

        if not hint_value:
            body = response.get('body') or ''
            matches = list(SOURCE_MAP_URL_RE.finditer(body))
            if matches:
                hint_value = matches[-1].group('value')

        if not hint_value:
            return None

        hint_value = self.normalize_hint_value(hint_value)
        if not hint_value:
            return None

        hint_url = self.without_fragment(urljoin(response.get('final_url', response['url']), hint_value))
        if not self.is_web_url(hint_url):
            return None

        return hint_url

    def validate_source_map_response(self, response):
        body = response.get('body') or ''
        content_type = (response.get('content_type') or '').lower()
        body = body.lstrip('\ufeff\r\n\t ')

        if not body:
            return {
                'validated': False,
                'potential': False,
                'reason': 'empty_body',
                'source_count': 0,
            }

        preview = body[:512].lower()
        if (
            'text/html' in content_type
            or 'application/xhtml+xml' in content_type
            or HTML_FALLBACK_RE.match(body)
            or '<html' in preview
            or '<body' in preview
        ):
            return {
                'validated': False,
                'potential': False,
                'reason': 'html_fallback',
                'source_count': 0,
            }

        if not body.startswith('{'):
            return {
                'validated': False,
                'potential': False,
                'reason': 'non_json_body',
                'source_count': 0,
            }

        if response.get('body_truncated'):
            preview_chunk = body[:16384]
            if '"version"' in preview_chunk and (
                '"sources"' in preview_chunk or '"sections"' in preview_chunk
            ):
                return {
                    'validated': False,
                    'potential': True,
                    'reason': 'body_truncated_before_validation',
                    'source_count': 0,
                }

            return {
                'validated': False,
                'potential': False,
                'reason': 'body_truncated',
                'source_count': 0,
            }

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return {
                'validated': False,
                'potential': False,
                'reason': 'invalid_json',
                'source_count': 0,
            }

        return self.validate_source_map_payload(payload)

    async def inspect_map_url(self, map_url):
        cached_task = self.map_check_cache.get(map_url)
        if cached_task is None:
            cached_task = asyncio.create_task(self._inspect_map_url_uncached(map_url))
            self.map_check_cache[map_url] = cached_task

        try:
            return await cached_task
        except Exception:
            self.map_check_cache.pop(map_url, None)
            raise

    async def _inspect_map_url_uncached(self, map_url):
        if self.delay > 0:
            await asyncio.sleep(self.delay)

        head_result = await self.fetch(map_url, method='HEAD')
        head_status = head_result.get('status', 0)

        should_get = (
            200 <= head_status < 300
            or head_status in (0, 403, 405, 500, 501)
        )
        if not should_get:
            return {
                'map_url': map_url,
                'final_url': head_result.get('final_url', map_url),
                'status': head_status,
                'exists': False,
                'validated': False,
                'potential': False,
                'reason': head_result.get('error') or f'HTTP {head_status}',
                'content_type': '',
                'source_count': 0,
            }

        get_result = await self.fetch(
            map_url,
            method='GET',
            headers=MAP_ACCEPT_HEADERS,
            read_body=True,
            max_bytes=self.max_map_bytes,
            request_timeout=self.build_request_timeout(self.effective_restore_timeout()),
        )
        get_status = get_result.get('status', 0)

        if not (200 <= get_status < 300):
            return {
                'map_url': map_url,
                'final_url': get_result.get('final_url', map_url),
                'status': get_status,
                'exists': False,
                'validated': False,
                'potential': False,
                'reason': get_result.get('error') or f'HTTP {get_status}',
                'content_type': get_result.get('content_type', ''),
                'source_count': 0,
            }

        validation = self.validate_source_map_response(get_result)
        should_retry_full_validation = (
            get_result.get('body_truncated')
            and validation['reason'] == 'body_truncated_before_validation'
            and (
                self.max_map_bytes is not None
                and (
                    self.max_restore_map_bytes is None
                    or self.max_restore_map_bytes > self.max_map_bytes
                )
            )
        )

        if should_retry_full_validation:
            full_get_result = await self.fetch(
                map_url,
                method='GET',
                headers=MAP_ACCEPT_HEADERS,
                read_body=True,
                max_bytes=self.max_restore_map_bytes,
                request_timeout=self.build_request_timeout(self.effective_restore_timeout()),
            )
            if 200 <= full_get_result.get('status', 0) < 300:
                get_result = full_get_result
                validation = self.validate_source_map_response(get_result)

        return {
            'map_url': map_url,
            'final_url': get_result.get('final_url', map_url),
            'status': get_status,
            'exists': True,
            'validated': validation['validated'],
            'potential': validation['potential'],
            'reason': validation['reason'],
            'content_type': get_result.get('content_type', ''),
            'source_count': validation['source_count'],
        }

    async def download_source_map(self, map_url, reuse_metadata=None):
        metadata_key = None
        if reuse_metadata:
            metadata_key = (
                reuse_metadata.get('etag'),
                reuse_metadata.get('last_modified'),
                reuse_metadata.get('map_sha256'),
            )
        cache_key = (map_url, metadata_key)

        cached_task = self.map_download_cache.get(cache_key)
        if cached_task is None:
            cached_task = asyncio.create_task(
                self._download_source_map_uncached(map_url, reuse_metadata=reuse_metadata)
            )
            self.map_download_cache[cache_key] = cached_task

        try:
            return await cached_task
        except Exception:
            self.map_download_cache.pop(cache_key, None)
            raise

    async def _download_source_map_uncached(self, map_url, reuse_metadata=None):
        async with self.asset_semaphore:
            if self.delay > 0:
                await asyncio.sleep(self.delay)

            request_headers = dict(MAP_ACCEPT_HEADERS)
            if reuse_metadata:
                if reuse_metadata.get('etag'):
                    request_headers['If-None-Match'] = reuse_metadata['etag']
                if reuse_metadata.get('last_modified'):
                    request_headers['If-Modified-Since'] = reuse_metadata['last_modified']

            response = await self.fetch(
                map_url,
                method='GET',
                headers=request_headers,
                read_body=True,
                max_bytes=self.max_restore_map_bytes,
                request_timeout=self.build_request_timeout(self.effective_restore_timeout()),
            )

        status = response.get('status', 0)
        response_headers = response.get('headers', {})
        if status == 304:
            return {
                'ok': True,
                'status': status,
                'not_modified': True,
                'matches_existing': True,
                'final_url': response.get(
                    'final_url',
                    reuse_metadata.get('final_map_url', map_url) if reuse_metadata else map_url,
                ),
                'content_type': reuse_metadata.get('content_type', '') if reuse_metadata else '',
                'etag': reuse_metadata.get('etag') if reuse_metadata else '',
                'last_modified': reuse_metadata.get('last_modified') if reuse_metadata else '',
                'content_length': reuse_metadata.get('content_length') if reuse_metadata else 0,
                'map_sha256': reuse_metadata.get('map_sha256') if reuse_metadata else None,
            }

        if not (200 <= status < 300):
            return {
                'ok': False,
                'status': status,
                'error': response.get('error') or f"HTTP {status}",
                'final_url': response.get('final_url', map_url),
                'content_type': response.get('content_type', ''),
            }

        if response.get('body_truncated'):
            return {
                'ok': False,
                'status': status,
                'error': (
                    f"Source map larger than max restore size "
                    f"({self.max_restore_map_bytes} bytes)"
                ),
                'final_url': response.get('final_url', map_url),
                'content_type': response.get('content_type', ''),
            }

        validation = self.validate_source_map_response(response)
        if not validation['potential']:
            return {
                'ok': False,
                'status': status,
                'error': validation['reason'],
                'final_url': response.get('final_url', map_url),
                'content_type': response.get('content_type', ''),
            }

        try:
            payload = json.loads(response.get('body') or '')
        except json.JSONDecodeError as exc:
            return {
                'ok': False,
                'status': status,
                'error': f"invalid_json: {exc}",
                'final_url': response.get('final_url', map_url),
                'content_type': response.get('content_type', ''),
            }

        body = response.get('body') or ''
        body_sha256 = hashlib.sha256(body.encode('utf-8')).hexdigest()
        return {
            'ok': True,
            'status': status,
            'body': body,
            'payload': payload,
            'final_url': response.get('final_url', map_url),
            'content_type': response.get('content_type', ''),
            'source_count': validation['source_count'],
            'validated': validation['validated'],
            'not_modified': False,
            'matches_existing': (
                bool(reuse_metadata and reuse_metadata.get('map_sha256'))
                and body_sha256 == reuse_metadata.get('map_sha256')
            ),
            'map_sha256': body_sha256,
            'etag': response_headers.get('etag', ''),
            'last_modified': response_headers.get('last-modified', ''),
            'content_length': response.get('body_bytes', 0),
        }

    def save_downloaded_source_map(self, artifact_dir, final_map_url, body):
        artifact_dir.mkdir(parents=True, exist_ok=True)
        raw_map_filename = Path(urlparse(final_map_url).path).name or 'source.map'
        map_filename = self.fit_artifact_file_name(
            artifact_dir,
            raw_map_filename,
            identity=final_map_url,
            fallback='source.map',
            default_suffix='.map',
        )
        map_path = artifact_dir / map_filename
        map_path.write_text(body, encoding='utf-8')
        return map_path

    async def restore_saved_map_artifact(
        self,
        url_result,
        map_file,
        artifact_dir,
        map_path,
        source_lookup_path=None,
        final_map_url=None,
        content_type='',
        validated=False,
        reused=False,
        map_sha256=None,
        etag='',
        last_modified='',
        content_length=0,
    ):
        restored_map = dict(map_file)

        loaded_map = self.load_saved_source_map(map_path)
        if not loaded_map['ok']:
            try:
                metadata = self.persist_failure_restore_metadata(
                    artifact_dir,
                    url_result,
                    restored_map,
                    restore_error=loaded_map['error'],
                    map_path=map_path,
                    final_map_url=final_map_url or restored_map.get(
                        'final_map_url',
                        restored_map.get('map_url'),
                    ),
                    content_type=content_type,
                    validated=validated,
                    map_sha256=map_sha256,
                    etag=etag,
                    last_modified=last_modified,
                    content_length=content_length,
                    source_count=loaded_map.get('source_count', restored_map.get('source_count', 0)),
                )
                return self.build_restored_map_from_metadata(
                    restored_map,
                    artifact_dir,
                    metadata,
                    reused=reused,
                )
            except OSError:
                pass

            restored_map.update({
                'restore_status': 'failed',
                'restore_error': loaded_map['error'],
                'restore_dir': str(artifact_dir),
                'saved_map_path': str(map_path),
                'metadata_path': str(artifact_dir / 'metadata.json'),
                'restored_source_count': 0,
                'missing_source_count': 0,
                'unresolved_section_count': 0,
                'restore_reused': reused,
            })
            return restored_map

        payload = loaded_map['payload']
        collected_sources = await self.collect_source_entries(
            payload,
            base_map_path=source_lookup_path or map_path,
            base_map_url=final_map_url or restored_map.get(
                'final_map_url',
                restored_map['map_url'],
            ),
            artifact_dir=artifact_dir,
        )
        source_entries = collected_sources['entries']
        unresolved_sections = collected_sources['unresolved_sections']
        seen_paths = {}
        restored_files = []
        missing_sources = []
        write_errors = []
        sources_root_dir = artifact_dir / 'sources'
        effective_final_map_url = final_map_url or restored_map.get(
            'final_map_url',
            restored_map['map_url'],
        )

        for source_entry in source_entries:
            source_name = source_entry.get('source')
            relative_path = self.allocate_restore_output_path(
                sources_root_dir,
                source_entry.get('source_root'),
                source_name,
                source_entry.get('index', 0),
                seen_paths,
            )
            if relative_path is None:
                missing_sources.append({
                    'index': source_entry.get('index', 0),
                    'source': source_name,
                    'output_path': None,
                    'reason': 'unable_to_allocate_short_output_path',
                })
                write_errors.append({
                    'index': source_entry.get('index', 0),
                    'source': source_name,
                    'output_path': None,
                    'error': 'unable_to_allocate_short_output_path',
                })
                continue

            relative_output = Path('sources') / relative_path

            content = source_entry.get('content')
            if content is None:
                loaded_source = await self.load_missing_source_content(
                    source_entry,
                    base_map_path=source_lookup_path or map_path,
                    base_map_url=effective_final_map_url,
                )
                if loaded_source.get('ok'):
                    content = loaded_source.get('content')
                else:
                    missing_sources.append({
                        'index': source_entry.get('index', 0),
                        'source': source_name,
                        'output_path': relative_output.as_posix(),
                        'reason': loaded_source.get('error'),
                    })
                    continue

            output_path = sources_root_dir / relative_path
            try:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, str):
                    file_content = content
                else:
                    file_content = json.dumps(content, ensure_ascii=False, indent=2)
                output_path.write_text(file_content, encoding='utf-8')
                restored_files.append(relative_output.as_posix())
            except (OSError, ValueError, TypeError) as exc:
                error_message = str(exc)
                missing_sources.append({
                    'index': source_entry.get('index', 0),
                    'source': source_name,
                    'output_path': relative_output.as_posix(),
                    'reason': error_message,
                })
                write_errors.append({
                    'index': source_entry.get('index', 0),
                    'source': source_name,
                    'output_path': relative_output.as_posix(),
                    'error': error_message,
                })

        restored_source_count = len(restored_files)
        missing_source_count = len(missing_sources)
        unresolved_section_count = len(unresolved_sections)
        restore_error = self.summarize_restore_errors(write_errors)
        if write_errors:
            restore_status = 'partial' if restored_source_count else 'failed'
        else:
            restore_status = self.infer_restore_status(
                restored_source_count,
                missing_source_count,
                unresolved_section_count,
            )
        metadata = {
            'saved_at': datetime.now().isoformat(),
            'scan_url': url_result.get('url'),
            'scan_final_url': url_result.get('final_url'),
            'domain': self.hostname_from_url(
                url_result.get('final_url') or url_result.get('url')
            ),
            'js_url': restored_map.get('js_url'),
            'map_url': restored_map['map_url'],
            'final_map_url': effective_final_map_url,
            'discovered_by': restored_map.get('discovered_by'),
            'content_type': content_type,
            'source_map_validated': validated or loaded_map.get('validated', False),
            'source_map_version': payload.get('version'),
            'source_root': payload.get('sourceRoot'),
            'source_count': loaded_map.get('source_count', len(source_entries)),
            'map_sha256': map_sha256 or loaded_map.get('map_sha256'),
            'etag': etag or '',
            'last_modified': last_modified or '',
            'content_length': content_length or loaded_map.get('content_length', 0),
            'restore_status': restore_status,
            'restore_error': restore_error,
            'saved_map_path': str(map_path),
            'restored_source_root': (
                str(sources_root_dir) if restored_source_count else None
            ),
            'restored_source_count': restored_source_count,
            'missing_source_count': missing_source_count,
            'unresolved_section_count': unresolved_section_count,
            'restored_files': restored_files,
            'missing_sources': missing_sources,
            'write_errors': write_errors,
            'unresolved_sections': unresolved_sections,
        }
        self.write_restore_metadata(artifact_dir, metadata)

        return self.build_restored_map_from_metadata(
            restored_map,
            artifact_dir,
            metadata,
            reused=reused,
        )

    async def restore_map_file(self, url_result, map_file, shared_download_cache=False):
        restored_map = dict(map_file)
        artifact_dir = self.build_restore_directory(url_result, restored_map)
        previous_download_cache = self.map_download_cache
        if not shared_download_cache:
            self.map_download_cache = {}

        try:
            existing_metadata = None
            artifact_complete = False
            saved_map_path = None
            if not self.overwrite_existing_restores:
                existing_metadata = self.load_existing_restore_metadata(artifact_dir)
                if existing_metadata:
                    artifact_complete = self.restore_artifact_is_complete(
                        artifact_dir,
                        existing_metadata,
                    )
                    saved_map_path = self.resolve_saved_map_path(
                        artifact_dir,
                        existing_metadata,
                    )

            downloaded = await self.download_source_map(
                restored_map.get('final_map_url', restored_map['map_url']),
                reuse_metadata=existing_metadata,
            )
            if (
                downloaded.get('ok')
                and downloaded.get('not_modified')
                and (not saved_map_path or not saved_map_path.exists())
            ):
                downloaded = await self.download_source_map(
                    restored_map.get('final_map_url', restored_map['map_url']),
                    reuse_metadata=None,
                )
            if not downloaded['ok']:
                if existing_metadata and artifact_complete:
                    return self.build_restored_map_from_metadata(
                        restored_map,
                        artifact_dir,
                        existing_metadata,
                        reused=True,
                    )
                if existing_metadata and saved_map_path and saved_map_path.exists():
                    self.prepare_artifact_dir(artifact_dir, preserve_paths=[saved_map_path])
                    return await self.restore_saved_map_artifact(
                        url_result,
                        restored_map,
                        artifact_dir,
                        saved_map_path,
                        source_lookup_path=saved_map_path,
                        final_map_url=existing_metadata.get(
                            'final_map_url',
                            restored_map.get('final_map_url', restored_map['map_url']),
                        ),
                        content_type=existing_metadata.get('content_type', ''),
                        validated=existing_metadata.get('source_map_validated', False),
                        reused=False,
                        map_sha256=existing_metadata.get('map_sha256'),
                        etag=existing_metadata.get('etag', ''),
                        last_modified=existing_metadata.get('last_modified', ''),
                        content_length=existing_metadata.get('content_length', 0),
                    )
                restored_map.update({
                    'restore_status': 'failed',
                    'restore_error': downloaded['error'],
                    'restore_dir': str(artifact_dir),
                    'restored_source_count': 0,
                    'missing_source_count': 0,
                })
                try:
                    metadata = self.persist_failure_restore_metadata(
                        artifact_dir,
                        url_result,
                        restored_map,
                        restore_error=downloaded['error'],
                        final_map_url=restored_map.get(
                            'final_map_url',
                            restored_map.get('map_url'),
                        ),
                        content_type=downloaded.get('content_type', ''),
                    )
                    return self.build_restored_map_from_metadata(
                        restored_map,
                        artifact_dir,
                        metadata,
                        reused=False,
                    )
                except OSError:
                    pass
                return restored_map

            if (
                existing_metadata
                and (
                    downloaded.get('not_modified')
                    or downloaded.get('matches_existing')
                )
            ):
                if artifact_complete:
                    return self.build_restored_map_from_metadata(
                        restored_map,
                        artifact_dir,
                        existing_metadata,
                        reused=True,
                    )
                if saved_map_path and saved_map_path.exists():
                    self.prepare_artifact_dir(artifact_dir, preserve_paths=[saved_map_path])
                    return await self.restore_saved_map_artifact(
                        url_result,
                        restored_map,
                        artifact_dir,
                        saved_map_path,
                        source_lookup_path=saved_map_path,
                        final_map_url=existing_metadata.get(
                            'final_map_url',
                            downloaded.get(
                                'final_url',
                                restored_map.get('final_map_url', restored_map['map_url']),
                            ),
                        ),
                        content_type=existing_metadata.get(
                            'content_type',
                            downloaded.get('content_type', ''),
                        ),
                        validated=existing_metadata.get('source_map_validated', False),
                        reused=False,
                        map_sha256=existing_metadata.get(
                            'map_sha256',
                            downloaded.get('map_sha256'),
                        ),
                        etag=existing_metadata.get('etag', downloaded.get('etag', '')),
                        last_modified=existing_metadata.get(
                            'last_modified',
                            downloaded.get('last_modified', ''),
                        ),
                        content_length=existing_metadata.get(
                            'content_length',
                            downloaded.get('content_length', 0),
                        ),
                    )

            self.prepare_artifact_dir(artifact_dir)
            map_path = self.save_downloaded_source_map(
                artifact_dir,
                downloaded['final_url'],
                downloaded['body'],
            )
            return await self.restore_saved_map_artifact(
                url_result,
                restored_map,
                artifact_dir,
                map_path,
                source_lookup_path=map_path,
                final_map_url=downloaded['final_url'],
                content_type=downloaded.get('content_type', ''),
                validated=downloaded.get('validated', False),
                map_sha256=downloaded.get('map_sha256'),
                etag=downloaded.get('etag', ''),
                last_modified=downloaded.get('last_modified', ''),
                content_length=downloaded.get('content_length', 0),
            )
        except Exception as exc:
            restored_map.update({
                'restore_status': 'failed',
                'restore_error': str(exc),
                'restore_dir': str(artifact_dir),
                'restored_source_count': 0,
                'missing_source_count': 0,
            })
            try:
                metadata = self.persist_failure_restore_metadata(
                    artifact_dir,
                    url_result,
                    restored_map,
                    restore_error=str(exc),
                    final_map_url=restored_map.get(
                        'final_map_url',
                        restored_map.get('map_url'),
                    ),
                )
                return self.build_restored_map_from_metadata(
                    restored_map,
                    artifact_dir,
                    metadata,
                    reused=False,
                )
            except OSError:
                pass
            return restored_map
        finally:
            if not shared_download_cache:
                self.map_download_cache = previous_download_cache

    async def restore_map_files(self, url_result, map_files):
        if not self.restore_source_maps or not map_files:
            return map_files

        restored_maps = await asyncio.gather(
            *(
                self.restore_map_file(
                    url_result,
                    map_file,
                    shared_download_cache=True,
                )
                for map_file in map_files
            )
        )
        return restored_maps

    async def restore_local_map_file(self, map_path, shared_download_cache=False):
        map_path = Path(map_path).expanduser().resolve()
        local_result = {
            'input_map_path': str(map_path),
            'status': 'failed',
            'domain': None,
            'restore_dir': None,
            'saved_map_path': None,
            'metadata_path': None,
            'restored_source_root': None,
            'restored_source_count': 0,
            'missing_source_count': 0,
            'unresolved_section_count': 0,
            'error': None,
            'reused': False,
        }
        previous_download_cache = self.map_download_cache
        if not shared_download_cache:
            self.map_download_cache = {}

        if not map_path.exists():
            local_result['error'] = 'File not found'
            return local_result

        try:
            current_map_sha256 = self.compute_file_sha256(map_path)
        except (OSError, ValueError) as exc:
            local_result['error'] = str(exc)
            return local_result

        domain_name = self.infer_restore_domain_for_map(map_path)
        local_result['domain'] = domain_name
        artifact_dir = self.resolve_local_artifact_dir(map_path, domain_name)

        try:
            existing_metadata = None
            artifact_complete = False
            if not self.overwrite_existing_restores:
                existing_metadata = self.load_existing_restore_metadata(artifact_dir)
                if existing_metadata:
                    artifact_complete = self.restore_artifact_is_complete(
                        artifact_dir,
                        existing_metadata,
                    )
                    if (
                        artifact_complete
                        and existing_metadata.get('map_sha256') == current_map_sha256
                    ):
                        saved_map_path = self.resolve_saved_map_path(artifact_dir, existing_metadata)
                        local_result.update({
                            'status': existing_metadata.get('restore_status')
                            or self.infer_restore_status(
                                existing_metadata.get('restored_source_count', 0),
                                existing_metadata.get('missing_source_count', 0),
                            ),
                            'restore_dir': str(artifact_dir),
                            'saved_map_path': str(saved_map_path) if saved_map_path else None,
                            'metadata_path': str(artifact_dir / 'metadata.json'),
                            'restored_source_root': existing_metadata.get('restored_source_root'),
                            'restored_source_count': int(
                                existing_metadata.get('restored_source_count', 0) or 0
                            ),
                            'missing_source_count': int(
                                existing_metadata.get('missing_source_count', 0) or 0
                            ),
                            'unresolved_section_count': int(
                                existing_metadata.get('unresolved_section_count', 0) or 0
                            ),
                            'error': existing_metadata.get('restore_error'),
                            'reused': True,
                        })
                        return local_result

            preserve_paths = [map_path] if artifact_dir == map_path.parent else []
            self.prepare_artifact_dir(artifact_dir, preserve_paths=preserve_paths)
            target_map_filename = self.fit_artifact_file_name(
                artifact_dir,
                map_path.name,
                identity=str(map_path),
                fallback='source.map',
                default_suffix='.map',
            )
            target_map_path = artifact_dir / target_map_filename
            if target_map_path != map_path:
                target_map_path.write_bytes(self.read_limited_file_bytes(map_path))

            restored_map = await self.restore_saved_map_artifact(
                {
                    'url': str(map_path),
                    'final_url': f'https://{domain_name}',
                    'restore_domain': domain_name,
                },
                {
                    'js_url': None,
                    'map_url': str(map_path),
                    'final_map_url': str(map_path),
                    'discovered_by': 'local_file',
                    'source_count': 0,
                },
                artifact_dir,
                target_map_path,
                source_lookup_path=map_path,
                final_map_url=str(map_path),
                reused=False,
                map_sha256=current_map_sha256,
                content_length=map_path.stat().st_size,
            )
            local_result.update({
                'status': restored_map.get('restore_status', 'failed'),
                'restore_dir': restored_map.get('restore_dir'),
                'saved_map_path': restored_map.get('saved_map_path'),
                'metadata_path': restored_map.get('metadata_path'),
                'restored_source_root': restored_map.get('restored_source_root'),
                'restored_source_count': restored_map.get('restored_source_count', 0),
                'missing_source_count': restored_map.get('missing_source_count', 0),
                'unresolved_section_count': restored_map.get('unresolved_section_count', 0),
                'error': restored_map.get('restore_error'),
                'reused': restored_map.get('restore_reused', False),
            })
            return local_result
        except Exception as exc:
            local_result['error'] = str(exc)
            local_result['restore_dir'] = str(artifact_dir)
            try:
                metadata = self.persist_failure_restore_metadata(
                    artifact_dir,
                    {
                        'url': str(map_path),
                        'final_url': f'https://{domain_name}',
                        'restore_domain': domain_name,
                    },
                    {
                        'js_url': None,
                        'map_url': str(map_path),
                        'final_map_url': str(map_path),
                        'discovered_by': 'local_file',
                        'source_count': 0,
                    },
                    restore_error=str(exc),
                    map_path=map_path if map_path.exists() else None,
                    final_map_url=str(map_path),
                    map_sha256=current_map_sha256,
                    content_length=map_path.stat().st_size if map_path.exists() else 0,
                )
                local_result['metadata_path'] = str(artifact_dir / 'metadata.json')
                local_result['saved_map_path'] = metadata.get('saved_map_path')
            except OSError:
                pass
            return local_result
        finally:
            if not shared_download_cache:
                self.map_download_cache = previous_download_cache

    async def restore_local_map_files(self, map_paths):
        self.source_content_cache = {}
        result_slots = [None] * len(map_paths)
        queue = asyncio.Queue()
        for index, map_path in enumerate(map_paths):
            queue.put_nowait((index, map_path))

        completed = 0
        total = len(map_paths)

        async def worker():
            nonlocal completed
            while True:
                item = await queue.get()
                if item is None:
                    queue.task_done()
                    return

                index, map_path = item
                try:
                    result = await self.restore_local_map_file(
                        map_path,
                        shared_download_cache=True,
                    )
                except Exception as exc:
                    result = {
                        'input_map_path': str(map_path),
                        'status': 'failed',
                        'domain': None,
                        'restore_dir': None,
                        'saved_map_path': None,
                        'metadata_path': None,
                        'restored_source_root': None,
                        'restored_source_count': 0,
                        'missing_source_count': 0,
                        'unresolved_section_count': 0,
                        'error': str(exc),
                        'reused': False,
                    }

                result_slots[index] = result
                completed += 1

                markers = []
                if result.get('reused'):
                    markers.append('REUSED')
                if result.get('unresolved_section_count'):
                    markers.append(
                        f"SECTIONS:{result.get('unresolved_section_count', 0)}"
                    )
                marker_text = f" [{' | '.join(markers)}]" if markers else ''
                print(
                    f"[{completed}/{total}] {result['status'].upper()}{marker_text} "
                    f"{str(result['input_map_path'])[:100]}",
                    flush=True,
                )
                queue.task_done()

        worker_count = min(total, max(1, min(self.concurrency, 16))) or 1
        workers = [asyncio.create_task(worker()) for _ in range(worker_count)]

        await queue.join()
        for _ in workers:
            queue.put_nowait(None)
        await asyncio.gather(*workers)

        return result_slots

    async def discover_js_map_hint(self, js_url):
        cached_task = self.js_hint_cache.get(js_url)
        if cached_task is None:
            cached_task = asyncio.create_task(self._discover_js_map_hint_uncached(js_url))
            self.js_hint_cache[js_url] = cached_task

        try:
            return await cached_task
        except Exception:
            self.js_hint_cache.pop(js_url, None)
            raise

    async def _discover_js_map_hint_uncached(self, js_url):
        head_response = await self.fetch(js_url, method='HEAD')
        if head_response.get('status') in range(200, 400):
            hinted_url = self.extract_hint_from_js_response(head_response)
            if hinted_url:
                return hinted_url

        range_header = {'Range': f'bytes=-{self.js_hint_bytes}'}
        response = await self.fetch(
            js_url,
            method='GET',
            headers=range_header,
            read_body=True,
            max_bytes=self.js_hint_bytes,
        )

        if response.get('status') not in (200, 206):
            return None

        hinted_url = self.extract_hint_from_js_response(response)
        if hinted_url:
            return hinted_url

        content_length = response.get('headers', {}).get('content-length')
        if response.get('status') == 200 and response.get('body_truncated'):
            try:
                content_length = int(content_length)
            except (TypeError, ValueError):
                content_length = None

            should_fetch_full = (
                self.max_full_js_hint_bytes is None
                or (content_length and content_length <= self.max_full_js_hint_bytes)
            )

            if should_fetch_full:
                full_response = await self.fetch(
                    js_url,
                    method='GET',
                    read_body=True,
                    max_bytes=self.max_full_js_hint_bytes,
                )
                if (
                    full_response.get('status') == 200
                    and not full_response.get('body_truncated')
                ):
                    return self.extract_hint_from_js_response(full_response)

        return None

    @staticmethod
    def summarize_map_hit(js_url, candidate, discovered_by):
        return {
            'js_url': js_url,
            'map_url': candidate['map_url'],
            'final_map_url': candidate.get('final_url', candidate['map_url']),
            'status': candidate['status'],
            'reason': candidate['reason'],
            'discovered_by': discovered_by,
            'content_type': candidate.get('content_type', ''),
            'source_count': candidate.get('source_count', 0),
            'restore_status': None,
            'restore_error': None,
            'restore_dir': None,
            'saved_map_path': None,
            'metadata_path': None,
            'restored_source_root': None,
            'restored_source_count': 0,
            'missing_source_count': 0,
            'unresolved_section_count': 0,
            'restore_reused': False,
        }

    async def check_map_file(self, js_url):
        async with self.asset_semaphore:
            checked_candidates = []
            seen_map_urls = set()
            confirmed_hits = []
            potential_hits = []

            for discovered_by, map_url in self.map_candidate_urls(js_url):
                if map_url in seen_map_urls:
                    continue

                candidate_result = await self.inspect_map_url(map_url)
                checked_candidates.append(
                    self.summarize_map_hit(js_url, candidate_result, discovered_by)
                )
                seen_map_urls.add(map_url)

                if candidate_result['validated']:
                    confirmed_hits.append(checked_candidates[-1])
                    break

                if candidate_result['exists'] and candidate_result['potential']:
                    potential_hits.append(checked_candidates[-1])

            if not confirmed_hits:
                hint_url = await self.discover_js_map_hint(js_url)
                if hint_url and hint_url not in seen_map_urls:
                    hinted_result = await self.inspect_map_url(hint_url)
                    checked_candidates.append(
                        self.summarize_map_hit(js_url, hinted_result, 'sourceMappingURL')
                    )
                    if hinted_result['validated']:
                        confirmed_hits.append(checked_candidates[-1])
                    elif hinted_result['exists'] and hinted_result['potential']:
                        potential_hits.append(checked_candidates[-1])

            return {
                'js_url': js_url,
                'confirmed_hits': confirmed_hits,
                'potential_hits': potential_hits,
                'checked_candidates': checked_candidates,
            }

    async def process_js_urls(self, js_urls):
        result_slots = [None] * len(js_urls)
        queue = asyncio.Queue()
        for index, js_url in enumerate(js_urls):
            queue.put_nowait((index, js_url))

        worker_errors = []

        async def worker():
            while True:
                item = await queue.get()
                if item is None:
                    queue.task_done()
                    return

                index, js_url = item
                try:
                    result_slots[index] = await self.check_map_file(js_url)
                except Exception as exc:
                    worker_errors.append((js_url, str(exc)))
                finally:
                    queue.task_done()

        worker_count = min(
            len(js_urls),
            max(1, min(16, self.per_host_concurrency * 2, self.asset_concurrency)),
        ) or 1
        workers = [asyncio.create_task(worker()) for _ in range(worker_count)]

        await queue.join()
        for _ in workers:
            queue.put_nowait(None)
        await asyncio.gather(*workers)

        if worker_errors:
            js_url, message = worker_errors[0]
            raise RuntimeError(f"Asset scan failed for {js_url}: {message}")

        return result_slots

    async def scan_url(self, raw_url):
        requested_url, response = await self.fetch_entry_page(raw_url)

        url_result = {
            'input_url': raw_url,
            'url': requested_url,
            'final_url': response.get('final_url', requested_url),
            'status': 'checking',
            'js_files': [],
            'third_party_js_files': [],
            'map_files': [],
            'suspicious_map_files': [],
            'leaked': False,
            'suspicious': False,
            'error': None,
        }

        try:
            if response['status'] != 200:
                url_result['status'] = 'failed'
                url_result['error'] = response.get('error') or f"HTTP {response['status']}"
                return url_result

            html_content = response.get('body')
            if not html_content:
                url_result['status'] = 'failed'
                url_result['error'] = 'Empty response'
                return url_result

            if not self.looks_like_html_document(response):
                url_result['status'] = 'failed'
                url_result['error'] = 'Entry response is not HTML-like'
                return url_result

            final_url = response.get('final_url', requested_url)
            js_urls, third_party_js_urls = self.extract_js_files(html_content, final_url)

            if not js_urls:
                url_result['status'] = 'no_js'
                if third_party_js_urls:
                    url_result['error'] = 'Only third-party JS files found'
                    url_result['third_party_js_files'] = third_party_js_urls
                return url_result

            url_result['url'] = requested_url
            url_result['final_url'] = final_url
            url_result['js_files'] = js_urls
            url_result['third_party_js_files'] = third_party_js_urls

            map_results = await self.process_js_urls(js_urls)

            leaked_maps = []
            suspicious_maps = []
            for item in map_results:
                if item['confirmed_hits']:
                    leaked_maps.extend(item['confirmed_hits'])
                elif item['potential_hits']:
                    suspicious_maps.extend(item['potential_hits'])

            if leaked_maps:
                leaked_maps = await self.restore_map_files(
                    url_result,
                    sorted(leaked_maps, key=lambda entry: (entry['map_url'], entry['js_url'])),
                )
                url_result['status'] = 'leaked'
                url_result['leaked'] = True
                url_result['map_files'] = leaked_maps
            elif suspicious_maps:
                url_result['status'] = 'suspicious'
                url_result['suspicious'] = True
                url_result['suspicious_map_files'] = sorted(
                    suspicious_maps,
                    key=lambda entry: (entry['map_url'], entry['js_url']),
                )
            else:
                url_result['status'] = 'clean'

        except Exception as exc:
            url_result['status'] = 'error'
            url_result['error'] = str(exc)

        return url_result

    async def scan_urls(self, urls):
        self.total = len(urls)
        self.completed = 0
        self.leaked_count = 0
        self.suspicious_count = 0
        self.map_check_cache = {}
        self.map_download_cache = {}
        self.js_hint_cache = {}
        self.source_content_cache = {}
        self.host_semaphores = {}

        self.results = []
        await self.init_session()
        result_slots = [None] * len(urls)
        queue = asyncio.Queue()
        active_sites = {}
        for index, url in enumerate(urls):
            queue.put_nowait((index, url))

        async def progress_reporter():
            last_completed = self.completed
            while True:
                await asyncio.sleep(30)
                if not active_sites:
                    last_completed = self.completed
                    continue

                if self.completed != last_completed:
                    last_completed = self.completed
                    continue

                now = monotonic()
                longest_running = sorted(
                    active_sites.values(),
                    key=lambda item: item['started_at'],
                )[:3]
                slow_text = ', '.join(
                    f"{item['url'][:80]} ({int(now - item['started_at'])}s)"
                    for item in longest_running
                )
                print(
                    f"[progress] still scanning {len(active_sites)} site(s); "
                    f"slowest: {slow_text}",
                    flush=True,
                )

        async def worker():
            while True:
                item = await queue.get()
                if item is None:
                    queue.task_done()
                    return

                index, url = item
                try:
                    active_sites[index] = {
                        'url': url,
                        'started_at': monotonic(),
                    }
                    result = await self.scan_url(url)
                except Exception as exc:
                    result = {
                        'input_url': url,
                        'url': url,
                        'final_url': url,
                        'status': 'error',
                        'js_files': [],
                        'third_party_js_files': [],
                        'map_files': [],
                        'suspicious_map_files': [],
                        'leaked': False,
                        'suspicious': False,
                        'error': str(exc),
                    }
                finally:
                    active_sites.pop(index, None)

                result_slots[index] = result
                self.completed += 1

                if result['status'] == 'leaked':
                    self.leaked_count += 1
                elif result['status'] == 'suspicious':
                    self.suspicious_count += 1

                progress = f"{self.completed}/{self.total}"
                markers = []
                if result['leaked']:
                    markers.append(f"LEAKED:{self.leaked_count}")
                if result['suspicious']:
                    markers.append(f"SUSPICIOUS:{self.suspicious_count}")
                marker_text = f" [{' | '.join(markers)}]" if markers else ''
                status = result['status'].upper()
                print(f"[{progress}] {status}{marker_text} {result['url'][:100]}", flush=True)
                queue.task_done()

        worker_count = min(self.concurrency, len(urls)) or 1
        workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
        reporter = asyncio.create_task(progress_reporter())

        try:
            await queue.join()
            for _ in workers:
                queue.put_nowait(None)
            await asyncio.gather(*workers)
            self.results = result_slots
        except asyncio.CancelledError:
            self.results = [item for item in result_slots if item is not None]
            raise
        finally:
            reporter.cancel()
            try:
                await reporter
            except asyncio.CancelledError:
                pass
            for worker in workers:
                if not worker.done():
                    worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            await self.close_session()

        return self.results

    def build_scan_summary(self):
        return {
            'total': len(self.results),
            'leaked': sum(1 for result in self.results if result['status'] == 'leaked'),
            'suspicious': sum(
                1 for result in self.results if result['status'] == 'suspicious'
            ),
            'clean': sum(1 for result in self.results if result['status'] == 'clean'),
            'failed': sum(
                1
                for result in self.results
                if result['status'] in ('failed', 'no_js', 'error')
            ),
            'restored': sum(
                1
                for result in self.results
                for map_file in result.get('map_files', [])
                if map_file.get('restore_status') == 'restored'
            ),
            'partial': sum(
                1
                for result in self.results
                for map_file in result.get('map_files', [])
                if map_file.get('restore_status') == 'partial'
            ),
            'metadata_only': sum(
                1
                for result in self.results
                for map_file in result.get('map_files', [])
                if map_file.get('restore_status') == 'metadata_only'
            ),
            'restore_failed': sum(
                1
                for result in self.results
                for map_file in result.get('map_files', [])
                if map_file.get('restore_status') == 'failed'
            ),
            'unresolved_sections': sum(
                map_file.get('unresolved_section_count', 0)
                for result in self.results
                for map_file in result.get('map_files', [])
            ),
        }

    def print_summary(self):
        summary = self.build_scan_summary()

        print("\n" + "=" * 70)
        print("SCAN COMPLETED")
        print("=" * 70)
        print(f"\nTotal:       {self.total}")
        print(f"  Leaked:    {summary['leaked']}")
        print(f"  Suspicious:{summary['suspicious']}")
        print(f"  Clean:     {summary['clean']}")
        print(f"  Failed:    {summary['failed']}")
        if self.restore_source_maps:
            print(f"  Restored:  {summary['restored']}")
            print(f"  Partial:   {summary['partial']}")
            print(f"  MetaOnly:  {summary['metadata_only']}")
            print(f"  RestoreErr:{summary['restore_failed']}")
            print(f"  Sections:  {summary['unresolved_sections']}")
            print(f"  Output Dir:{self.restore_root}")

        if summary['leaked'] > 0:
            print(f"\n{'=' * 70}")
            print("CONFIRMED SOURCE MAP LEAKS")
            print("=" * 70)
            for result in self.results:
                if result['status'] != 'leaked':
                    continue
                print(f"\n{result['url']}")
                for map_file in result['map_files']:
                    restore_status = map_file.get('restore_status')
                    restore_summary = ''
                    if restore_status:
                        restore_summary = (
                            f", restore={restore_status}, restored_sources="
                            f"{map_file.get('restored_source_count', 0)}, "
                            f"missing_sources={map_file.get('missing_source_count', 0)}"
                        )
                        if map_file.get('unresolved_section_count'):
                            restore_summary += (
                                f", unresolved_sections="
                                f"{map_file.get('unresolved_section_count', 0)}"
                            )
                    print(
                        f"  -> {map_file['map_url']} "
                        f"[via={map_file['discovered_by']}, sources={map_file['source_count']}"
                        f"{restore_summary}]"
                    )
                    if map_file.get('restore_dir'):
                        print(f"     saved: {map_file['restore_dir']}")

        if summary['suspicious'] > 0:
            print(f"\n{'=' * 70}")
            print("SUSPICIOUS MAP RESPONSES (REVIEW)")
            print("=" * 70)
            for result in self.results:
                if result['status'] != 'suspicious':
                    continue
                print(f"\n{result['url']}")
                for map_file in result['suspicious_map_files'][:5]:
                    print(
                        f"  -> {map_file['map_url']} "
                        f"[reason={map_file['reason']}, via={map_file['discovered_by']}]"
                    )
                if len(result['suspicious_map_files']) > 5:
                    print(
                        f"  ... and {len(result['suspicious_map_files']) - 5} more suspicious hits"
                    )

        print("\n" + "=" * 70)

    def save_report(self, filename):
        if filename.endswith('.html'):
            self.save_html_report(filename)
        elif filename.endswith('.json'):
            self.save_json_report(filename)
        else:
            self.save_json_report(filename + '.json')

    def save_json_report(self, filename):
        summary = self.build_scan_summary()
        with open(filename, 'w', encoding='utf-8') as handle:
            report = {
                'scan_time': datetime.now().isoformat(),
                'total': summary['total'],
                'leaked': summary['leaked'],
                'suspicious': summary['suspicious'],
                'clean': summary['clean'],
                'failed': summary['failed'],
                'restore_enabled': self.restore_source_maps,
                'restore_root': str(self.restore_root),
                'restored': summary['restored'],
                'partial': summary['partial'],
                'metadata_only': summary['metadata_only'],
                'restore_failed': summary['restore_failed'],
                'unresolved_sections': summary['unresolved_sections'],
                'results': self.results,
            }
            json.dump(report, handle, indent=2, ensure_ascii=False)
        print(f"\nJSON report saved to: {filename}")

    def save_html_report(self, filename):
        summary = self.build_scan_summary()
        leaked = [r for r in self.results if r['status'] == 'leaked']
        suspicious = [r for r in self.results if r['status'] == 'suspicious']
        clean = [r for r in self.results if r['status'] == 'clean']
        failed = [r for r in self.results if r['status'] in ('failed', 'no_js', 'error')]
        restore_info = (
            f" | Restore Output: {html_lib.escape(str(self.restore_root))}"
            if self.restore_source_maps else ''
        )
        restore_cards = ''
        if self.restore_source_maps:
            restore_cards = f"""
            <div class="stat clean">
                <h2>{summary['restored']}</h2>
                <p>Restored</p>
            </div>
            <div class="stat suspicious">
                <h2>{summary['partial']}</h2>
                <p>Partial</p>
            </div>
            <div class="stat suspicious">
                <h2>{summary['metadata_only']}</h2>
                <p>Metadata Only</p>
            </div>
            <div class="stat failed">
                <h2>{summary['restore_failed']}</h2>
                <p>Restore Errors</p>
            </div>
            <div class="stat suspicious">
                <h2>{summary['unresolved_sections']}</h2>
                <p>Unresolved Sections</p>
            </div>"""

        html_report = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>JS.map Leak Scan Report</title>
    <style>
        :root {{
            --bg: #f4f6fb;
            --card: #ffffff;
            --text: #1c2434;
            --muted: #6c7689;
            --border: #dbe1ec;
            --danger: #d43f3a;
            --warning: #d18d14;
            --success: #248a3d;
            --info: #2d72d2;
        }}
        body {{ font-family: Arial, sans-serif; margin: 20px; background: var(--bg); color: var(--text); }}
        .container {{ max-width: 1280px; margin: 0 auto; }}
        h1, h2 {{ color: var(--text); }}
        .summary {{ display: flex; flex-wrap: wrap; gap: 16px; margin: 20px 0; }}
        .stat {{
            min-width: 180px;
            background: var(--card);
            padding: 20px;
            border-radius: 10px;
            border: 1px solid var(--border);
            box-shadow: 0 4px 10px rgba(28, 36, 52, 0.05);
            text-align: center;
        }}
        .stat.leaked {{ border-left: 6px solid var(--danger); }}
        .stat.suspicious {{ border-left: 6px solid var(--warning); }}
        .stat.clean {{ border-left: 6px solid var(--success); }}
        .stat.failed {{ border-left: 6px solid var(--info); }}
        .stat h2 {{ margin: 0; font-size: 34px; }}
        .stat p {{ margin: 8px 0 0; color: var(--muted); }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: var(--card);
            border-radius: 10px;
            overflow: hidden;
            border: 1px solid var(--border);
            box-shadow: 0 4px 10px rgba(28, 36, 52, 0.05);
            margin-top: 16px;
        }}
        th {{ background: #30415d; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #edf1f7; vertical-align: top; }}
        tr:hover {{ background: #f8faff; }}
        .status {{ display: inline-block; padding: 4px 8px; border-radius: 999px; font-weight: bold; color: white; }}
        .status.leaked {{ background: var(--danger); }}
        .status.suspicious {{ background: var(--warning); }}
        .status.clean {{ background: var(--success); }}
        .status.failed {{ background: var(--info); }}
        .map-link {{ color: #0f5cc0; text-decoration: none; }}
        .map-link:hover {{ text-decoration: underline; }}
        .info {{ color: var(--muted); font-size: 14px; margin-top: 20px; }}
        .mono {{ font-family: Consolas, monospace; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>JS.map Leak Scan Report</h1>
        <div class="info">Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Total URLs: {self.total}{restore_info}</div>

        <div class="summary">
            <div class="stat leaked">
                <h2>{len(leaked)}</h2>
                <p>Confirmed Leaks</p>
            </div>
            <div class="stat suspicious">
                <h2>{len(suspicious)}</h2>
                <p>Suspicious</p>
            </div>
            <div class="stat clean">
                <h2>{len(clean)}</h2>
                <p>Clean</p>
            </div>
            <div class="stat failed">
                <h2>{len(failed)}</h2>
                <p>Failed / No JS</p>
            </div>
            {restore_cards}
        </div>

        <h2>Confirmed Leaks ({len(leaked)})</h2>
        <table>
            <tr>
                <th>#</th>
                <th>URL</th>
                <th>Status</th>
                <th>Leaked Map Files</th>
            </tr>"""

        for index, result in enumerate(leaked, 1):
            map_files = '<br>'.join([
                (
                    f'<a href="{html_lib.escape(map_file["map_url"], quote=True)}" class="map-link" target="_blank">'
                    f'{html_lib.escape(map_file["map_url"])}</a>'
                    f' <span class="mono">[{html_lib.escape(map_file["discovered_by"])}; '
                    f'sources={map_file["source_count"]}]</span>'
                    f'{self.render_html_restore_meta(map_file)}'
                )
                for map_file in result['map_files']
            ])
            html_report += f"""
            <tr>
                <td>{index}</td>
                <td><a href="{html_lib.escape(result["url"], quote=True)}" target="_blank">{html_lib.escape(result["url"])}</a></td>
                <td><span class="status leaked">LEAKED</span></td>
                <td>{map_files}</td>
            </tr>"""

        html_report += f"""
        </table>

        <h2>Suspicious Responses ({len(suspicious)})</h2>
        <table>
            <tr>
                <th>#</th>
                <th>URL</th>
                <th>Status</th>
                <th>Suspicious Map Files</th>
            </tr>"""

        for index, result in enumerate(suspicious, 1):
            suspicious_files = '<br>'.join([
                (
                    f'<a href="{html_lib.escape(map_file["map_url"], quote=True)}" class="map-link" target="_blank">'
                    f'{html_lib.escape(map_file["map_url"])}</a>'
                    f' <span class="mono">[{html_lib.escape(map_file["reason"])}; '
                    f'{html_lib.escape(map_file["discovered_by"])}]</span>'
                )
                for map_file in result['suspicious_map_files']
            ])
            html_report += f"""
            <tr>
                <td>{index}</td>
                <td><a href="{html_lib.escape(result["url"], quote=True)}" target="_blank">{html_lib.escape(result["url"])}</a></td>
                <td><span class="status suspicious">SUSPICIOUS</span></td>
                <td>{suspicious_files}</td>
            </tr>"""

        html_report += """
        </table>

        <h2>Clean Sites</h2>
        <table>
            <tr>
                <th>#</th>
                <th>URL</th>
                <th>Status</th>
                <th>JS Files Checked</th>
            </tr>"""

        for index, result in enumerate(clean[:100], 1):
            js_count = len(result['js_files'])
            third_party_count = len(result.get('third_party_js_files', []))
            checked_text = (
                f"{js_count} (+{third_party_count} third-party skipped)"
                if third_party_count else str(js_count)
            )
            html_report += f"""
            <tr>
                <td>{index}</td>
                <td><a href="{html_lib.escape(result["url"], quote=True)}" target="_blank">{html_lib.escape(result["url"])}</a></td>
                <td><span class="status clean">CLEAN</span></td>
                <td>{checked_text}</td>
            </tr>"""

        if len(clean) > 100:
            html_report += f"""
            <tr>
                <td colspan="4" style="text-align:center; color:#666;">... and {len(clean) - 100} more clean sites</td>
            </tr>"""

        html_report += """
        </table>

        <div class="info">Generated by JS.map Leak Scanner 2.0</div>
    </div>
</body>
</html>"""

        with open(filename, 'w', encoding='utf-8') as handle:
            handle.write(html_report)
        print(f"\nHTML report saved to: {filename}")


JSMapeScanner = JSMapScanner


async def main():
    parser = argparse.ArgumentParser(description='JS.map Leak Scanner')
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument('-u', '--url', help='Single URL to scan')
    source_group.add_argument('-f', '--file', help='File containing URLs (one per line)')
    source_group.add_argument('--map-file', help='Restore a local source map file')
    source_group.add_argument('--map-dir', help='Restore all .map files under a local directory')
    parser.add_argument('-o', '--output', default='results.json', help='Output file for JSON/HTML report')
    parser.add_argument('-c', '--concurrency', type=int, default=20, help='Concurrent sites to scan (default: 20)')
    parser.add_argument(
        '--asset-concurrency',
        type=int,
        default=None,
        help='Concurrent JS/map checks (default: 4x site concurrency, minimum 40)',
    )
    parser.add_argument('-t', '--timeout', type=int, default=15, help='Request timeout in seconds (default: 15)')
    parser.add_argument('-d', '--delay', type=float, default=0.0, help='Delay between map checks (default: 0)')
    parser.add_argument('--include-third-party', action='store_true', help='Include third-party JS assets in leak checks')
    parser.add_argument(
        '--max-html-bytes',
        type=int,
        default=0,
        help='Max bytes to read from the entry HTML page; 0 means unlimited (default: 0)',
    )
    parser.add_argument(
        '--max-map-bytes',
        type=int,
        default=0,
        help='Max bytes to read when validating a source map; 0 means unlimited (default: 0)',
    )
    parser.add_argument(
        '--js-hint-bytes',
        type=int,
        default=16 * 1024,
        help='Tail bytes to read from JS when looking for sourceMappingURL (default: 16384)',
    )
    parser.add_argument(
        '--max-full-js-hint-bytes',
        type=int,
        default=0,
        help=(
            'Max bytes to read when falling back to a full JS fetch for '
            'sourceMappingURL discovery; 0 means unlimited (default: 0)'
        ),
    )
    parser.add_argument(
        '--retries',
        type=int,
        default=1,
        help='Retry count for transient network/server errors (default: 1)',
    )
    parser.add_argument(
        '--per-host-concurrency',
        type=int,
        default=6,
        help='Max concurrent requests to the same host (default: 6)',
    )
    parser.add_argument(
        '--restore-root',
        default='restored_sources',
        help='Directory for downloaded source maps and restored sources (default: restored_sources)',
    )
    parser.add_argument(
        '--max-restore-map-bytes',
        type=int,
        default=0,
        help='Max bytes to download per source map for restoration; 0 means unlimited (default: 0)',
    )
    parser.add_argument(
        '--restore-timeout',
        type=float,
        default=0,
        help=(
            'Timeout in seconds for source map download and source fallback fetches; '
            '0 means auto (default: max(request timeout, 30s))'
        ),
    )
    parser.add_argument(
        '--no-restore-sources',
        action='store_true',
        help='Do not download confirmed source maps or restore source files',
    )
    parser.add_argument(
        '--overwrite-restored',
        action='store_true',
        help='Overwrite existing restored artifacts instead of reusing them',
    )

    args = parser.parse_args()

    asset_concurrency = args.asset_concurrency or max(args.concurrency * 4, 40)
    restore_root = Path(args.restore_root).expanduser().resolve()
    restore_only_mode = bool(args.map_file or args.map_dir)

    if restore_only_mode:
        map_paths, duplicate_count = load_map_paths(args)
        if not map_paths:
            print("Error: No .map files to restore")
            sys.exit(1)
    else:
        urls, duplicate_count = load_urls(args)
        if not urls:
            print("Error: No URLs to scan")
            sys.exit(1)

    print("=" * 70)
    print("JS.map Leak Scanner 2.0")
    print("jsmapscanner by capperflag-plm")
    print("=" * 70)
    print(f"Mode: {'restore-only' if restore_only_mode else 'scan-and-restore'}")
    if restore_only_mode:
        print(f"Maps to restore: {len(map_paths)}")
    else:
        print(f"URLs to scan: {len(urls)}")
        print(f"Site concurrency: {args.concurrency}")
        print(f"Asset concurrency: {asset_concurrency}")
        print(f"Timeout: {args.timeout}s")
        print(f"Delay between checks: {args.delay}s")
        print(
            f"Max HTML bytes: "
            f"{JSMapScanner.format_byte_limit(JSMapScanner.normalize_byte_limit(args.max_html_bytes))}"
        )
        print(
            f"Max map bytes: "
            f"{JSMapScanner.format_byte_limit(JSMapScanner.normalize_byte_limit(args.max_map_bytes))}"
        )
        print(f"JS hint bytes: {args.js_hint_bytes}")
        print(
            f"Max full JS hint bytes: "
            f"{JSMapScanner.format_byte_limit(JSMapScanner.normalize_byte_limit(args.max_full_js_hint_bytes))}"
        )
        print(f"Retries: {args.retries}")
        print(f"Per-host concurrency: {args.per_host_concurrency}")
        print(f"Include third-party JS: {'yes' if args.include_third_party else 'no'}")
        print(f"Restore source maps: {'no' if args.no_restore_sources else 'yes'}")
    print(f"Restore root: {restore_root}")
    print(
        f"Restore timeout: "
        f"{JSMapScanner.format_timeout_value(JSMapScanner.normalize_timeout_seconds(args.restore_timeout))}"
    )
    print(
        f"Max restore map bytes: "
        f"{JSMapScanner.format_byte_limit(JSMapScanner.normalize_byte_limit(args.max_restore_map_bytes))}"
    )
    print(f"Overwrite restored artifacts: {'yes' if args.overwrite_restored else 'no'}")
    if duplicate_count:
        print(f"Deduplicated entries: {duplicate_count}")
    print(f"Output: {args.output}")
    print("=" * 70)
    print(f"\n{'Restoring' if restore_only_mode else 'Scanning'}...\n")

    scanner = JSMapScanner(
        concurrency=args.concurrency,
        timeout=args.timeout,
        restore_timeout=args.restore_timeout,
        delay=args.delay,
        include_third_party=args.include_third_party,
        asset_concurrency=asset_concurrency,
        max_html_bytes=args.max_html_bytes,
        max_map_bytes=args.max_map_bytes,
        js_hint_bytes=args.js_hint_bytes,
        max_full_js_hint_bytes=args.max_full_js_hint_bytes,
        retries=args.retries,
        per_host_concurrency=args.per_host_concurrency,
        restore_source_maps=not args.no_restore_sources,
        restore_root=args.restore_root,
        max_restore_map_bytes=args.max_restore_map_bytes,
        overwrite_existing_restores=args.overwrite_restored,
    )

    if restore_only_mode:
        start_time = datetime.now()
        try:
            restore_results = await scanner.restore_local_map_files(map_paths)
        finally:
            await scanner.close_session()
        elapsed = (datetime.now() - start_time).total_seconds()
        print_restore_only_summary(restore_results, restore_root)
        save_restore_only_report(args.output, restore_results, restore_root)
    else:
        async with scanner:
            start_time = datetime.now()
            try:
                await scanner.scan_urls(urls)
            except asyncio.CancelledError:
                elapsed = (datetime.now() - start_time).total_seconds()
                if scanner.results:
                    print("\nPartial scan interrupted; saving current report...", flush=True)
                    scanner.print_summary()
                    scanner.save_report(args.output)
                raise
            elapsed = (datetime.now() - start_time).total_seconds()
            scanner.print_summary()
            scanner.save_report(args.output)
    print(f"\nTotal time: {elapsed:.2f} seconds ({elapsed / 60:.2f} minutes)")


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\nScan interrupted by user")
        sys.exit(1)
