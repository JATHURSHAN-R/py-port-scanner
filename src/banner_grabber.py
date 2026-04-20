# src/banner_grabber.py
"""Protocol-specific probes and banner extraction."""

import socket

# Protocol probes — bytes to send for services that wait for client
PROBES = {
    80:   b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
}


def grab_banner(sock, port, read_size=1024):
    """Extract banner from a connected socket. Never raises — returns '' on failure."""
    try:
        if port in PROBES:
            sock.sendall(PROBES[port])
        data = sock.recv(read_size)
        return data.decode("utf-8", errors="ignore").strip()
    except (socket.timeout, OSError):
        return ""
