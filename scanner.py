# scanner.py
import socket
from concurrent.futures import ThreadPoolExecutor
import time

# Protocol-specific probes — bytes to send for services that wait for client
PROBES = {
    80:   b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
}

def grab_banner(sock, port, read_size=1024):
    """Try to grab a service banner from an already-connected socket.
    Returns a string (possibly empty) — never raises."""
    try:
        # If this port expects a client probe, send it
        if port in PROBES:
            sock.sendall(PROBES[port])
        # Read whatever the service says
        data = sock.recv(read_size)
        # Bytes -> string, tolerate weird encodings, strip whitespace
        return data.decode("utf-8", errors="ignore").strip()
    except (socket.timeout, OSError):
        return ""

def check_port(host, port, timeout=1.0):
    """Check if a TCP port is open and grab banner if so.
    Returns (port, is_open, banner)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
        except (socket.timeout, ConnectionRefusedError, OSError):
            return (port, False, "")
        # Connection succeeded — try for a banner
        banner = grab_banner(s, port)
        return (port, True, banner)

def scan(host, port_range, max_workers=100, timeout=1.0):
    """Scan a range of ports, returning only open ones with their banners."""
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(check_port, host, port, timeout)
                   for port in port_range]
        results = [f.result() for f in futures]
    return [(port, banner) for port, is_open, banner in results if is_open]

if __name__ == "__main__":
    host = "127.0.0.1"
    port_range = range(1, 10001)

    print(f"Scanning {host} ports {port_range.start}-{port_range.stop - 1}...")
    start = time.time()

    open_ports = scan(host, port_range)

    elapsed = time.time() - start
    print(f"\nDone in {elapsed:.2f} seconds.")
    print(f"Found {len(open_ports)} open port(s):\n")
    for port, banner in open_ports:
        banner_display = banner if banner else "(no banner)"
        # Truncate long banners for clean display
        if len(banner_display) > 100:
            banner_display = banner_display[:100] + "..."
        print(f"  {port:>5}  {banner_display}")
