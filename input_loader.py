import sys
from pathlib import Path


def load_urls(args):
    urls = []

    if args.url:
        urls.append(args.url.strip())

    if args.file:
        path = Path(args.file)
        if not path.exists():
            print(f"Error: File not found: {args.file}")
            sys.exit(1)

        file_urls = [
            line.strip()
            for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]
        urls.extend(file_urls)

    unique_urls = list(dict.fromkeys(urls))
    return unique_urls, len(urls) - len(unique_urls)


def load_map_paths(args):
    map_paths = []

    if getattr(args, 'map_file', None):
        map_paths.append(Path(args.map_file))

    if getattr(args, 'map_dir', None):
        directory = Path(args.map_dir)
        if not directory.exists():
            print(f"Error: Directory not found: {args.map_dir}")
            sys.exit(1)
        if not directory.is_dir():
            print(f"Error: Not a directory: {args.map_dir}")
            sys.exit(1)
        map_paths.extend(sorted(directory.rglob('*.map')))

    resolved_paths = []
    for map_path in map_paths:
        if not map_path.exists():
            print(f"Error: File not found: {map_path}")
            sys.exit(1)
        if map_path.is_dir():
            print(f"Error: Expected file but got directory: {map_path}")
            sys.exit(1)
        resolved_paths.append(str(map_path.expanduser().resolve()))

    unique_paths = list(dict.fromkeys(resolved_paths))
    return unique_paths, len(resolved_paths) - len(unique_paths)
