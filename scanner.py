# scanner.py
"""Entry point — parse CLI args and run a scan."""

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

from src.scanner_core import scan
from src.reporter import save_json, save_html


def parse_ports(spec):
    """Turn a CLI spec like '1-1000', '22,80,443', or '22,80,8000-8100' into a list."""
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    for p in ports:
        if not 0 < p < 65536:
            raise ValueError(f"Port {p} is out of range (1-65535)")
    return ports


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="Multi-threaded TCP port scanner with banner grabbing.",
        epilog="Example: python scanner.py --target 127.0.0.1 --ports 1-1000",
    )
    parser.add_argument("--target", required=True, help="IP address or hostname to scan")
    parser.add_argument("--ports", default="1-1000",
                        help="Ports to scan. e.g. '1-1000', '22,80,443', "
                             "or '22,80,8000-8100' (default: 1-1000)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Per-port timeout in seconds (default: 1.0)")
    parser.add_argument("--workers", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--output-dir", default="results",
                        help="Where to save reports (default: results/)")
    return parser


def main():
    args = build_arg_parser().parse_args()

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"Error parsing --ports: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Scanning {args.target} ({len(ports)} ports, {args.workers} workers, "
          f"{args.timeout}s timeout)...")
    start = time.time()
    open_ports = scan(args.target, ports, max_workers=args.workers, timeout=args.timeout)
    elapsed = time.time() - start

    results = {
        "target": args.target,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "duration_seconds": round(elapsed, 2),
        "port_range": args.ports,
        "open_ports": [{"port": p, "banner": b} for p, b in open_ports],
    }

    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"scan_{timestamp}.json"
    html_path = output_dir / f"scan_{timestamp}.html"
    save_json(results, json_path)
    save_html(results, html_path)

    print(f"\nDone in {elapsed:.2f} seconds.")
    print(f"Found {len(open_ports)} open port(s):")
    for port, banner in open_ports:
        display = banner[:80] + "..." if banner and len(banner) > 80 else (banner or "(no banner)")
        print(f"  {port:>5}  {display}")

    print(f"\nReports saved:")
    print(f"  JSON: {json_path}")
    print(f"  HTML: {html_path}")


if __name__ == "__main__":
    main()
