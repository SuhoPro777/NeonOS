#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   NeonOS — Tarmoq Xavfsizlik Skaneri                   ║
║   net_scanner.py — Port skan, banner, CVE tahlili      ║
╚══════════════════════════════════════════════════════════╝
"""

import socket, struct, time, threading
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor

@dataclass
class PortResult:
    port:    int
    state:   str          # open / closed / filtered
    service: str = ""
    banner:  str = ""
    version: str = ""
    cves:    List[str] = field(default_factory=list)

@dataclass
class ScanResult:
    target:     str
    ip:         str
    scan_time:  float
    open_ports: List[PortResult] = field(default_factory=list)
    os_guess:   str = ""

# ── Mashhur portlar ──────────────────────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP",     22: "SSH",    23: "Telnet",   25: "SMTP",
    53: "DNS",     80: "HTTP",   110: "POP3",    143: "IMAP",
    443: "HTTPS",  445: "SMB",   3306: "MySQL",  3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-alt",
    8443: "HTTPS-alt",  27017: "MongoDB",
}

# ── Banner → CVE xaritalari (namuna) ─────────────────────────────────────────
BANNER_CVES = {
    "OpenSSH_7.4": ["CVE-2018-15473 (username enumeration)"],
    "Apache/2.4.49": ["CVE-2021-41773 (path traversal, kritik)"],
    "vsftpd 2.3.4": ["CVE-2011-2523 (backdoor)"],
    "ProFTPD 1.3.3": ["CVE-2010-4221 (RCE)"],
}

class NetworkScanner:
    def __init__(self, timeout: float = 1.0, threads: int = 100):
        self.timeout = timeout
        self.threads = threads

    def _resolve(self, target: str) -> str:
        try: return socket.gethostbyname(target)
        except: return target

    def _scan_port(self, ip: str, port: int) -> PortResult:
        r = PortResult(port=port, state="closed",
                       service=COMMON_PORTS.get(port, "unknown"))
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            if s.connect_ex((ip, port)) == 0:
                r.state = "open"
                # Banner grab
                try:
                    s.settimeout(0.5)
                    # HTTP ga GET yuborish
                    if port in (80, 8080, 8000):
                        s.send(b"GET / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                    elif port == 21:
                        pass  # FTP o'zi yuboradi
                    raw = s.recv(256)
                    banner = raw.decode('utf-8', errors='replace').strip()[:120]
                    r.banner = banner
                    # CVE tekshirish
                    for sig, cves in BANNER_CVES.items():
                        if sig in banner:
                            r.cves.extend(cves)
                            r.version = sig
                except: pass
            s.close()
        except: pass
        return r

    def scan(self, target: str,
             ports: Optional[List[int]] = None,
             top_ports: int = 100) -> ScanResult:
        ip = self._resolve(target)
        if ports is None:
            ports = list(COMMON_PORTS.keys())

        start = time.time()
        result = ScanResult(target=target, ip=ip, scan_time=0.0)

        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._scan_port, ip, p): p for p in ports}
            for f in futures:
                pr = f.result()
                if pr.state == "open":
                    result.open_ports.append(pr)

        result.open_ports.sort(key=lambda x: x.port)
        result.scan_time = round(time.time() - start, 2)
        return result

    def print_report(self, r: ScanResult) -> None:
        print(f"\n{'═'*55}")
        print(f"  NeonOS Tarmoq Skan Hisoboti")
        print(f"{'═'*55}")
        print(f"  Maqsad: {r.target}  ({r.ip})")
        print(f"  Vaqt:   {r.scan_time}s")
        print(f"  Ochiq portlar: {len(r.open_ports)}")
        print(f"{'─'*55}")
        if not r.open_ports:
            print("  Ochiq port topilmadi.")
        else:
            print(f"  {'Port':<8} {'Xizmat':<14} {'Banner/Versiya'}")
            print(f"  {'────':<8} {'──────':<14} {'─────────────'}")
            for p in r.open_ports:
                flag = "⚠" if p.cves else " "
                print(f"{flag} {p.port:<8} {p.service:<14} {p.banner[:40]}")
                for cve in p.cves:
                    print(f"    ⚡ {cve}")
        print(f"{'═'*55}\n")


def main():
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    scanner = NetworkScanner(timeout=0.8, threads=50)
    result  = scanner.scan(target)
    scanner.print_report(result)


if __name__ == '__main__':
    main()
