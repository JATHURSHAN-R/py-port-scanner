# py-port-scanner

A multi-threaded TCP port scanner built from raw sockets in Python — detects open ports, grabs service banners, and exports results to JSON and HTML.

Written from scratch without relying on Nmap or third-party scanning libraries, to demonstrate low-level socket programming and concurrent I/O.

![Scanner in action](demo/01_terminal_scan.png)

## Features

- Multi-threaded TCP scanning via `ThreadPoolExecutor` (configurable pool size)
- Banner grabbing for HTTP, HTTPS, SSH, FTP, SMTP
- Flexible port syntax: `1-1000`, `22,80,443`, or `22,80,8000-8100`
- JSON output for tooling integration
- Styled HTML report for human review
- Configurable per-port timeout
- Clean argparse CLI with `--help` documentation
- Graceful input validation

## Quick start

```bash
git clone https://github.com/JATHURSHAN-R/py-port-scanner.git
cd py-port-scanner
python3 -m venv venv
source venv/bin/activate
python scanner.py --target 127.0.0.1 --ports 1-1000
```

Results are written to `results/scan_<timestamp>.json` and `.html`.

## Usage

```bash
python scanner.py --target TARGET [OPTIONS]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--target` | *required* | IP address or hostname to scan |
| `--ports` | `1-1000` | Port spec: `80`, `1-1000`, `22,80,443`, or mixed |
| `--timeout` | `1.0` | Per-port timeout (seconds) |
| `--workers` | `100` | Thread pool size |
| `--output-dir` | `results` | Where JSON and HTML reports are written |

### Examples

```bash
# Scan top 1000 ports on localhost
python scanner.py --target 127.0.0.1

# Scan specific services
python scanner.py --target 192.168.56.10 --ports 22,80,443,3306,8080

# Fast scan with reduced timeout
python scanner.py --target 10.0.0.5 --ports 1-10000 --timeout 0.5
```

## Example output

### Terminal
```

Scanning 127.0.0.1 ports 1-10000...

Done in 2.88 seconds.
Found 3 open port(s):

	22  SSH-2.0-OpenSSH_10.2p1 Debian-6
      8080  HTTP/1.0 200 OK	
	    Server: SimpleHTTP/0.6 Python/3.13.12
      9999  (no banner)
```

### HTML report

![HTML report](demo/02_html_report.png)

## Project structure

```

port-scanner/
├── scanner.py              # CLI entry point
├── src/
│   ├── init.py
│   ├── scanner_core.py     # socket + threading logic
│   ├── banner_grabber.py   # protocol probes
│   └── reporter.py         # JSON and HTML output
├── results/                # scan outputs (gitignored)
├── demo/                   # portfolio screenshots
├── requirements.txt
├── LICENSE
└── README.md
```

## How it works

1. For each port, a worker thread attempts a TCP connection using Python's `socket` module with a configurable timeout.
2. If the TCP three-way handshake completes, the port is marked open.
3. For services that speak first (SSH, FTP, SMTP), the scanner reads the initial greeting. For services that expect a client probe (HTTP), it sends a `HEAD` request and reads the response.
4. `ThreadPoolExecutor` manages concurrency, bounded to prevent file-descriptor exhaustion.
5. Results are collected in the main thread and written to timestamped JSON and HTML files.

## Graceful error handling

Invalid input is caught before scanning begins:

![CLI validation](demo/03_cli_validation.png)

## Legal notice

This tool is for **educational use on authorized targets only**. Port scanning infrastructure you do not own or have explicit written permission to test is illegal in most jurisdictions, including Sri Lanka under the Computer Crimes Act No. 24 of 2007.

Acceptable targets include localhost, virtual machines on your own isolated networks, public learning platforms like `scanme.nmap.org`, and infrastructure you personally own.

Do not scan networks you do not own.

## Requirements

- Python 3.10+
- Standard library only — no external dependencies

## License

MIT — see [LICENSE](LICENSE) file.

## Author

Jathurshan Rasathurai — Cybersecurity Internship Portfolio, Project 1 of 10.
