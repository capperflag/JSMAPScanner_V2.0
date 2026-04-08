import html as html_lib
import json
from datetime import datetime


def build_restore_only_summary(results, restore_root):
    return {
        'total_maps': len(results),
        'restore_root': str(restore_root),
        'restored': sum(1 for item in results if item['status'] == 'restored'),
        'partial': sum(1 for item in results if item['status'] == 'partial'),
        'metadata_only': sum(1 for item in results if item['status'] == 'metadata_only'),
        'failed': sum(1 for item in results if item['status'] == 'failed'),
        'reused': sum(1 for item in results if item.get('reused')),
        'unresolved_sections': sum(
            item.get('unresolved_section_count', 0) for item in results
        ),
    }


def print_restore_only_summary(results, restore_root):
    summary = build_restore_only_summary(results, restore_root)

    print("\n" + "=" * 70)
    print("RESTORE COMPLETED")
    print("=" * 70)
    print(f"\nTotal maps:    {summary['total_maps']}")
    print(f"  Restored:    {summary['restored']}")
    print(f"  Partial:     {summary['partial']}")
    print(f"  MetadataOnly:{summary['metadata_only']}")
    print(f"  Failed:      {summary['failed']}")
    print(f"  Reused:      {summary['reused']}")
    print(f"  Sections:    {summary['unresolved_sections']}")
    print(f"  Output Dir:  {summary['restore_root']}")

    for item in results:
        status = item['status'].upper()
        reused = ' [reused]' if item.get('reused') else ''
        print(f"\n{status}{reused} {item['input_map_path']}")
        if item.get('restore_dir'):
            print(f"  -> {item['restore_dir']}")
        if item.get('unresolved_section_count'):
            print(f"  ~~ unresolved sections: {item['unresolved_section_count']}")
        if item.get('error'):
            print(f"  !! {item['error']}")

    print("\n" + "=" * 70)


def save_restore_only_report(filename, results, restore_root):
    if not filename.endswith(('.html', '.json')):
        filename += '.json'

    report = {
        'scan_time': datetime.now().isoformat(),
        'mode': 'restore_only',
        **build_restore_only_summary(results, restore_root),
        'results': results,
    }

    if filename.endswith('.html'):
        rows = []
        for index, item in enumerate(results, 1):
            rows.append(
                f"""
            <tr>
                <td>{index}</td>
                <td>{html_lib.escape(item['input_map_path'])}</td>
                <td>{html_lib.escape(item.get('domain') or '')}</td>
                <td>{html_lib.escape(item['status'])}</td>
                <td>{item.get('restored_source_count', 0)}</td>
                <td>{item.get('missing_source_count', 0)}</td>
                <td>{html_lib.escape(item.get('restore_dir') or '')}</td>
                <td>{item.get('unresolved_section_count', 0)}</td>
                <td>{html_lib.escape(item.get('error') or '')}</td>
            </tr>"""
            )

        html_report = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Source Map Restore Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f4f6fb; color: #1c2434; }}
        .container {{ max-width: 1280px; margin: 0 auto; }}
        table {{ width: 100%; border-collapse: collapse; background: #fff; }}
        th {{ background: #30415d; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #edf1f7; vertical-align: top; }}
        .info {{ color: #6c7689; font-size: 14px; margin-top: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Source Map Restore Report</h1>
        <div class="info">Restore Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Total Maps: {len(results)} | Output: {html_lib.escape(str(restore_root))}</div>
        <table>
            <tr>
                <th>#</th>
                <th>Input Map</th>
                <th>Domain</th>
                <th>Status</th>
                <th>Restored</th>
                <th>Missing</th>
                <th>Artifact Dir</th>
                <th>Sections</th>
                <th>Error</th>
            </tr>
            {''.join(rows)}
        </table>
    </div>
</body>
</html>"""
        with open(filename, 'w', encoding='utf-8') as handle:
            handle.write(html_report)
        print(f"\nHTML report saved to: {filename}")
        return

    with open(filename, 'w', encoding='utf-8') as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
    print(f"\nJSON report saved to: {filename}")
