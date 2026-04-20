# scanner.py
import socket
from concurrent.futures import ThreadPoolExecutor
import time

def check_port(host, port, timeout=1.0):
    """Check if a single TCP port is open. Returns (port, is_open)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            return (port, True)
        except (socket.timeout, ConnectionRefusedError, OSError):
            return (port, False)

def scan(host, port_range, max_workers=100, timeout=1.0):
    """Scan a range of ports on host using a thread pool."""
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        # Submit one check_port task per port, all at once
        futures = [pool.submit(check_port, host, port, timeout) 
                   for port in port_range]
        # Wait for each to finish and collect results
        results = [f.result() for f in futures]
    # Filter down to just the open ones
    return [port for port, is_open in results if is_open]

if __name__ == "__main__":
    host = "127.0.0.1"
    port_range = range(1, 1001)   # ports 1 through 1000

    print(f"Scanning {host} ports {port_range.start}-{port_range.stop - 1}...")
    start = time.time()

    open_ports = scan(host, port_range)

    elapsed = time.time() - start
    print(f"\nDone in {elapsed:.2f} seconds.")
    print(f"Open ports ({len(open_ports)}): {open_ports}")
