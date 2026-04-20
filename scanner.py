# scanner.py
import socket

def is_port_open(host, port, timeout=1.0):
    """Check if a single TCP port is open on the given host."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

if __name__ == "__main__":
    host = "127.0.0.1"
    ports_to_check = [22, 80, 443, 3306, 8080]
    
    print(f"Scanning {host}...")
    for port in ports_to_check:
        status = "OPEN" if is_port_open(host, port) else "closed"
        print(f"  {host}:{port} -> {status}")
    print("Done.")
