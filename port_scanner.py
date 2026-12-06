#!/usr/bin/env python3
"""
Port Scanner
------------
A fast TCP port scanner built with Python sockets and threading.
Scan a host for open ports and see the service name for each one.

Usage:
    python port_scanner.py 127.0.0.1                # scan common ports
    python port_scanner.py 127.0.0.1 1-100          # scan a port range
    python port_scanner.py scanme.nmap.org 20-100

Only scan hosts you own or have permission to test.
"""

import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5432, 5900, 8000, 8080, 8443, 8888, 27017,
]


def scan_port(host: str, port: int, timeout: float = 0.5) -> tuple[int, bool]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            return port, result == 0
    except (socket.error, OverflowError):
        return port, False


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port)
    except OSError:
        return "unknown"


def parse_ports(spec: str | None) -> list[int]:
    if not spec:
        return COMMON_PORTS
    if "-" in spec:
        start, end = spec.split("-", 1)
        return list(range(int(start), int(end) + 1))
    return [int(p) for p in spec.split(",") if p.strip()]


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        print("Example: python port_scanner.py 127.0.0.1 1-100")
        return

    host_input = sys.argv[1]
    port_spec = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        host = socket.gethostbyname(host_input)
    except socket.gaierror:
        print(f"Error: could not resolve host '{host_input}'")
        sys.exit(1)

    try:
        ports = parse_ports(port_spec)
    except ValueError:
        print("Error: invalid port specification. Use e.g. 1-100 or 80,443,8080")
        sys.exit(1)

    print(f"Scanning {host_input} ({host}) — {len(ports)} ports...")
    open_ports: list[int] = []
    lock = threading.Lock()

    def worker(port: int) -> None:
        _, is_open = scan_port(host, port)
        if is_open:
            with lock:
                open_ports.append(port)

    with ThreadPoolExecutor(max_workers=100) as executor:
        executor.map(worker, ports)

    open_ports.sort()
    print("\n--- Results ---")
    if not open_ports:
        print("No open ports found.")
    else:
        print(f"{'Port':>6}  {'State':<6}  Service")
        for port in open_ports:
            print(f"{port:>6}  {'OPEN':<6}  {service_name(port)}")
        print(f"\n{len(open_ports)} open port(s) found out of {len(ports)} scanned.")


if __name__ == "__main__":
    main()
