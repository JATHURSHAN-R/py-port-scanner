# src/reporter.py
"""Output formatters — JSON and HTML reports."""

import json
import html


def save_json(results, path):
    """Write results dict to a JSON file."""
    with open(path, "w") as f:
        json.dump(results, f, indent=2)


def save_html(results, path):
    """Write results dict to a styled HTML report."""
    rows = ""
    for entry in results["open_ports"]:
        port = entry["port"]
        banner = html.escape(entry["banner"]) if entry["banner"] else "<em>(no banner)</em>"
        rows += f"""
        <tr>
          <td class="port">{port}</td>
          <td class="banner"><pre>{banner}</pre></td>
        </tr>"""

    content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Port Scan Report — {results['target']}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif;
         max-width: 900px; margin: 2em auto; padding: 0 1em; color: #222; }}
  h1 {{ border-bottom: 2px solid #0a5; padding-bottom: 0.3em; }}
  .meta {{ background: #f4f4f4; padding: 1em; border-radius: 6px; font-size: 0.9em; }}
  .meta strong {{ display: inline-block; min-width: 140px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1em; }}
  th, td {{ text-align: left; padding: 0.6em; border-bottom: 1px solid #ddd; vertical-align: top; }}
  th {{ background: #0a5; color: white; }}
  td.port {{ font-weight: bold; width: 80px; color: #0a5; font-family: monospace; }}
  td.banner pre {{ margin: 0; font-size: 0.85em; white-space: pre-wrap; word-break: break-word; }}
  .empty {{ color: #888; font-style: italic; padding: 1em; text-align: center; }}
</style>
</head>
<body>
<h1>Port Scan Report</h1>
<div class="meta">
  <div><strong>Target:</strong> {results['target']}</div>
  <div><strong>Scanned at:</strong> {results['scanned_at']}</div>
  <div><strong>Port range:</strong> {results['port_range']}</div>
  <div><strong>Duration:</strong> {results['duration_seconds']} seconds</div>
  <div><strong>Open ports found:</strong> {len(results['open_ports'])}</div>
</div>
<table>
  <thead><tr><th>Port</th><th>Banner</th></tr></thead>
  <tbody>{rows if rows else '<tr><td colspan="2" class="empty">No open ports found.</td></tr>'}
  </tbody>
</table>
</body>
</html>
"""
    with open(path, "w") as f:
        f.write(content)
