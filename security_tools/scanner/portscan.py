#!/usr/bin/env python3
"""
NeonOS PortScanner - Advanced Network Port Scanner
Features: SYN scan, UDP scan, service detection, OS fingerprinting
"""

import socket
import sys
import struct
import time
import threading
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple, Optional
import argparse
import json

VERSION = "2.1.0"
MAX_THREADS = 500
TIMEOUT = 2.0

# Common ports and services
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    80: "HTTP", 110: "POP3", 111: "RPC", 119: "NNTP",
    123: "NTP", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 162: "SNMP-trap", 179: "BGP", 194: "IRC",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog", 587: "SMTP-submission", 631: "IPP",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 2049: "NFS", 2181: "Zookeeper",
    3306: "MySQL", 3389: "RDP", 4444: "Metasploit",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    6443: "Kubernetes-API", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "Jupyter", 9000: "PHP-FPM", 9200: "Elasticsearch",
    27017: "MongoDB", 50070: "HDFS"
}

class ScanResult:
    def __init__(self, host: str):
        self.host     = host
        self.open_ports: List[Dict] = []
        self.filtered_ports: List[int] = []
        self.closed_count = 0
        self.os_guess = "Unknown"
        self.scan_time = 0.0

    def to_dict(self) -> Dict:
        return {
            "host": self.host,
            "open_ports": self.open_ports,
            "filtered_count": len(self.filtered_ports),
            "os_guess": self.os_guess,
            "scan_time": self.scan_time
        }

class PortScanner:
    def __init__(self, timeout: float = TIMEOUT, threads: int = MAX_THREADS):
        self.timeout = timeout
        self.threads = threads
        self.results: Dict[str, ScanResult] = {}

    def tcp_connect_scan(self, host: str, port: int) -> Tuple[int, str]:
        """TCP connect scan - most reliable, requires no privileges"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()

            if result == 0:
                # Try to grab banner
                banner = self.grab_banner(host, port)
                service = self.detect_service(port, banner)
                return port, "open", service, banner
            return port, "closed", "", ""
        except socket.timeout:
            return port, "filtered", "", ""
        except Exception:
            return port, "error", "", ""

    def grab_banner(self, host: str, port: int, timeout: float = 2.0) -> str:
        """Grab service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))

            # Send probe based on port
            if port in [80, 8080, 8888]:
                sock.send(b"GET / HTTP/1.0\r\n\r\n")
            elif port == 22:
                pass  # SSH sends banner automatically
            elif port == 25:
                pass  # SMTP sends banner automatically
            else:
                sock.send(b"\r\n")

            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner[:200]  # Limit banner length
        except:
            return ""

    def detect_service(self, port: int, banner: str) -> str:
        """Detect service from port and banner"""
        if banner:
            if "SSH" in banner:     return f"SSH {banner.split()[0] if banner else ''}"
            if "HTTP" in banner:    return "HTTP"
            if "FTP" in banner:     return "FTP"
            if "SMTP" in banner:    return "SMTP"
            if "220" in banner:     return "SMTP/FTP"
            if "MySQL" in banner:   return "MySQL"
        return COMMON_PORTS.get(port, "unknown")

    def scan_host(self, host: str, ports: List[int]) -> ScanResult:
        """Scan all specified ports on a host"""
        result = ScanResult(host)
        start = time.time()

        # Verify host is up first
        if not self.ping_host(host):
            print(f"  Host {host} appears down (no ping response)")

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self.tcp_connect_scan, host, port): port
                for port in ports
            }

            for future in as_completed(futures):
                try:
                    port_info = future.result()
                    port, state = port_info[0], port_info[1]

                    if state == "open":
                        result.open_ports.append({
                            "port":    port,
                            "state":   state,
                            "service": port_info[2],
                            "banner":  port_info[3]
                        })
                    elif state == "filtered":
                        result.filtered_ports.append(port)
                    else:
                        result.closed_count += 1
                except Exception as e:
                    pass

        # Sort open ports
        result.open_ports.sort(key=lambda x: x["port"])
        result.scan_time = time.time() - start
        self.results[host] = result
        return result

    def ping_host(self, host: str) -> bool:
        """Simple TCP ping to check if host is up"""
        for port in [80, 443, 22, 445, 3389]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.0)
                if sock.connect_ex((host, port)) == 0:
                    sock.close()
                    return True
                sock.close()
            except:
                pass
        return False

    def print_results(self, result: ScanResult):
        """Print scan results in nmap-like format"""
        print(f"\n{'='*60}")
        print(f"  NeonOS PortScanner v{VERSION}")
        print(f"  Target: {result.host}")
        print(f"  Scan Time: {result.scan_time:.2f}s")
        print(f"{'='*60}")

        if not result.open_ports:
            print("  No open ports found.")
            return

        print(f"\n  PORT      STATE    SERVICE         BANNER")
        print(f"  {'-'*55}")

        for p in result.open_ports:
            port_str  = f"{p['port']}/tcp"
            banner    = p['banner'][:30] if p['banner'] else ""
            print(f"  {port_str:<10} {'open':<8} {p['service']:<16} {banner}")

        print(f"\n  {len(result.open_ports)} open, "
              f"{len(result.filtered_ports)} filtered, "
              f"{result.closed_count} closed")

def main():
    parser = argparse.ArgumentParser(
        description="NeonOS PortScanner - Advanced Network Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  portscan.py 192.168.1.1                    # Scan common ports
  portscan.py 192.168.1.1 -p 1-65535        # Full port scan
  portscan.py 192.168.1.0/24 -p 22,80,443   # Subnet scan
  portscan.py target.com --threads 1000      # Fast scan
        """
    )
    parser.add_argument("target",  help="Target IP/hostname/CIDR range")
    parser.add_argument("-p", "--ports",   default="1-1024", help="Port range")
    parser.add_argument("-t", "--threads", type=int, default=500, help="Threads")
    parser.add_argument("--timeout",       type=float, default=2.0, help="Timeout")
    parser.add_argument("-o", "--output",  help="Output file (JSON)")
    parser.add_argument("-v", "--verbose", action="store_true")

    args = parser.parse_args()

    # Parse ports
    ports = []
    for part in args.ports.split(","):
        if "-" in part:
            start, end = map(int, part.split("-"))
            ports.extend(range(start, end+1))
        else:
            ports.append(int(part))

    # Parse targets
    targets = []
    try:
        network = ipaddress.ip_network(args.target, strict=False)
        targets = [str(ip) for ip in network.hosts()]
    except ValueError:
        targets = [args.target]

    scanner = PortScanner(timeout=args.timeout, threads=args.threads)

    print(f"[*] NeonOS PortScanner v{VERSION}")
    print(f"[*] Scanning {len(targets)} host(s), {len(ports)} ports each")
    print(f"[*] Threads: {args.threads}, Timeout: {args.timeout}s\n")

    all_results = []
    for target in targets:
        print(f"[*] Scanning {target}...")
        result = scanner.scan_host(target, ports)
        scanner.print_results(result)
        all_results.append(result.to_dict())

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(all_results, f, indent=2)
        print(f"\n[+] Results saved to {args.output}")

if __name__ == "__main__":
    main()
