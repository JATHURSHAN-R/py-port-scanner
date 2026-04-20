# scanner.py
import socket
import json
import time
import html
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

# --- Protocol probes ----------------------------------------------------------

PROBES = {
    80:   b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
}

# --- Core scanning logic ------------------------------------------------------

def grab_banner(sock, port, read_size=1024):
    try:
        if port in PROBES:
            sock.sendall(PROBES[port])
        data = sock.recv(read_size)
        return data.decode("utf-8", errors="ignore").strip()
    except (socket.timeout, OSError):
        return ""

def check_port(host, port, timeout=1.0):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
        except (socket.timeout, ConnectionRefusedError, OSError):
            return (port, False, "")
        banner = grab_banner(s, port)
        return (port, True, banner)

def scan(host, port_range, max_workers=100, timeout=1.0):
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(check_port, host, port, timeout)
                   for port in port_range]
        results = [f.result() for f in futures]
    return [(port, banner) for port, is_open, banner in results if is_open]

# --- Reporters ----------------------------------------------------------------

def save_json(results, path):
    """Write results dict to a JSON file."""
    with open(path, "w") as f:
        json.dump(results, f, indent=2)

def save_html(results, path):
    """Write results dict to a simple, clean HTML report."""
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
  th, td {{ text-align: left; padding: 0.6em; border-bottom: 1px solid #ddd;
           vertical-align: top; }}
  th {{ background: #0a5; color: white; }}
  td.port {{ font-weight: bold; width: 80px; color: #0a5; font-family: monospace; }}
  td.banner pre {{ margin: 0; font-size: 0.85em; white-space: pre-wrap;
                   word-break: break-word; }}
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

# --- Main ---------------------------------------------------------------------

if __name__ == "__main__":
    host = "127.0.0.1"
    port_range = range(1, 10001)

    print(f"Scanning {host} ports {port_range.start}-{port_range.stop - 1}...")
    start = time.time()
    open_ports = scan(host, port_range)
    elapsed = time.time() - start

    # Build the unified results dict — both reporters consume this
    results = {
        "target": host,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "duration_seconds": round(elapsed, 2),
        "port_range": f"{port_range.start}-{port_range.stop - 1}",
        "open_ports": [{"port": p, "banner": b} for p, b in open_ports],
    }

    # Make results/ directory and write both files with timestamped names
    Path("results").mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = Path("results") / f"scan_{timestamp}.json"
    html_path = Path("results") / f"scan_{timestamp}.html"

    save_json(results, json_path)
    save_html(results, html_path)

    # Terminal summary (as before)
    print(f"\nDone in {elapsed:.2f} seconds.")
    print(f"Found {len(open_ports)} open port(s):")
    for port, banner in open_ports:
        display = banner[:80] + "..." if banner and len(banner) > 80 else (banner or "(no banner)")
        print(f"  {port:>5}  {display}")

    print(f"\nReports saved:")
    print(f"  JSON: {json_path}")
    print(f"  HTML: {html_path}")
