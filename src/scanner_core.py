# src/scanner_core.py
"""Core TCP port scanning logic. No CLI, no reporting — just scanning."""

import socket
from concurrent.futures import ThreadPoolExecutor

from src.banner_grabber import grab_banner


def check_port(host, port, timeout=1.0):
    """Check a single TCP port. Returns (port, is_open, banner)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
        except (socket.timeout, ConnectionRefusedError, OSError):
            return (port, False, "")
        banner = grab_banner(s, port)
        return (port, True, banner)


def scan(host, ports, max_workers=100, timeout=1.0):
    """Scan multiple ports concurrently. Returns list of (port, banner) for open ones."""
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(check_port, host, port, timeout) for port in ports]
        results = [f.result() for f in futures]
    return [(port, banner) for port, is_open, banner in results if is_open]
