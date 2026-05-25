#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   NeoNetScanner v1.0  —  Next-Gen Network Scanner    ║
║   Nmap replacement: risk scoring + device identity   ║
╚══════════════════════════════════════════════════════╝
Features:
  - Real-time network map with risk scoring
  - Device identity detection (not just port listing)
  - Risk score per host (0-100)
  - Service fingerprinting + CVE hint
"""

import socket, struct, time, threading, ipaddress, json, sys, os
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Dict, List, Optional

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

# Risk weight per port (higher = more dangerous if open)
PORT_RISK: Dict[int, tuple] = {
    21:  ("FTP",          30, "cleartext credentials"),
    22:  ("SSH",          10, "brute-force target"),
    23:  ("Telnet",       60, "cleartext, legacy"),
    25:  ("SMTP",         20, "relay abuse"),
    53:  ("DNS",          15, "zone transfer risk"),
    80:  ("HTTP",         10, "web attack surface"),
    110: ("POP3",         25, "cleartext mail"),
    111: ("RPC",          40, "remote code exec history"),
    135: ("MS-RPC",       50, "many CVEs"),
    139: ("NetBIOS",      55, "SMB path traversal"),
    143: ("IMAP",         20, "cleartext mail"),
    161: ("SNMP",         45, "community string sniff"),
    443: ("HTTPS",         5, "encrypted web"),
    445: ("SMB",          65, "EternalBlue, ransomware"),
    512: ("rexec",        70, "remote exec, no auth"),
    513: ("rlogin",       70, "unauthenticated shell"),
    514: ("rsh",          70, "unauthenticated shell"),
    1433:("MSSQL",        55, "SQL injection target"),
    1521:("Oracle",       50, "SQL injection target"),
    2049:("NFS",          50, "unauthorized file access"),
    3306:("MySQL",        45, "SQL injection target"),
    3389:("RDP",          55, "BlueKeep, brute force"),
    4444:("Metasploit",   95, "default backdoor port"),
    5432:("PostgreSQL",   40, "SQL injection target"),
    5900:("VNC",          60, "often weak passwords"),
    6379:("Redis",        65, "often no-auth, RCE"),
    8080:("HTTP-Alt",     15, "debug/admin panels"),
    8443:("HTTPS-Alt",    10, "dev endpoints"),
    9200:("Elasticsearch",60, "often no-auth data leak"),
    27017:("MongoDB",     60, "often no-auth DB"),
}

DEVICE_SIGNATURES = {
    "router":   [80, 443, 8080, 23],
    "linux_srv":[22, 80, 443],
    "windows":  [135, 139, 445, 3389],
    "database": [3306, 5432, 1433, 1521, 27017],
    "iot":      [23, 80, 554, 8080, 9100],
    "camera":   [554, 8554, 80, 8080],
    "printer":  [9100, 515, 631, 80],
}


class HostResult:
    def __init__(self, ip: str):
        self.ip = ip
        self.open_ports: List[Dict] = []
        self.risk_score = 0
        self.device_type = "unknown"
        self.hostname = ""
        self.scan_time = 0.0

    def to_dict(self):
        return {
            "ip": self.ip, "hostname": self.hostname,
            "device_type": self.device_type,
            "risk_score": self.risk_score,
            "open_ports": self.open_ports,
            "scan_time": round(self.scan_time, 2),
        }

    def _classify_device(self):
        open_set = {p["port"] for p in self.open_ports}
        scores = {}
        for dtype, ports in DEVICE_SIGNATURES.items():
            scores[dtype] = sum(1 for p in ports if p in open_set)
        best = max(scores, key=scores.get)
        self.device_type = best if scores[best] > 0 else "unknown"

    def _compute_risk(self):
        score = 0
        for p in self.open_ports:
            port = p["port"]
            if port in PORT_RISK:
                score += PORT_RISK[port][1]
            else:
                score += 5   # unknown open port adds base risk
        self.risk_score = min(score, 100)


def check_port(ip: str, port: int, timeout: float = 1.0) -> Optional[Dict]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                service, risk, reason = PORT_RISK.get(port, ("unknown", 5, ""))
                # Banner grab
                banner = ""
                try:
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(64).decode(errors="ignore").strip().split("\n")[0]
                except Exception:
                    pass
                return {"port": port, "service": service, "risk": risk,
                        "risk_reason": reason, "banner": banner}
    except Exception:
        pass
    return None


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def scan_host(ip: str, ports: List[int], timeout: float = 1.0) -> HostResult:
    result = HostResult(ip)
    t0 = time.time()
    result.hostname = resolve_hostname(ip)
    with ThreadPoolExecutor(max_workers=100) as ex:
        futures = {ex.submit(check_port, ip, p, timeout): p for p in ports}
        for f in as_completed(futures):
            data = f.result()
            if data:
                result.open_ports.append(data)
    result.open_ports.sort(key=lambda x: x["port"])
    result._classify_device()
    result._compute_risk()
    result.scan_time = time.time() - t0
    return result


def risk_color(score: int) -> str:
    if score >= 70: return R + B
    if score >= 40: return Y
    if score >= 20: return C
    return G


def print_host(res: HostResult):
    rc = risk_color(res.risk_score)
    label = res.hostname or res.ip
    print(f"\n{B}{label}{RST}  {DIM}({res.ip}){RST}  "
          f"[{rc}RISK {res.risk_score}/100{RST}]  "
          f"{M}[{res.device_type}]{RST}")
    for p in res.open_ports:
        pr = risk_color(p["risk"])
        banner = f"  {DIM}{p['banner']}{RST}" if p["banner"] else ""
        reason = f"  {DIM}# {p['risk_reason']}{RST}" if p["risk_reason"] else ""
        print(f"  {C}{p['port']:>5}/{p['service']:<18}{RST}{pr}risk={p['risk']}{RST}{banner}{reason}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="NeoNetScanner — NeonOS next-gen scanner")
    parser.add_argument("target", help="IP, CIDR, or hostname")
    parser.add_argument("-p", "--ports", default="common",
                        help="Ports: 'common', 'all', or '22,80,443'")
    parser.add_argument("-t", "--timeout", type=float, default=1.0)
    parser.add_argument("-o", "--output", help="JSON output file")
    args = parser.parse_args()

    print(f"\n{M}{B}NeoNetScanner v{VERSION} — NeonOS{RST}")
    print(f"{DIM}Target: {args.target} | Ports: {args.ports}{RST}\n")

    # Resolve port list
    if args.ports == "common":
        ports = list(PORT_RISK.keys())
    elif args.ports == "all":
        ports = list(range(1, 1025))
    else:
        ports = [int(x) for x in args.ports.split(",") if x.strip().isdigit()]

    # Resolve targets
    try:
        net = ipaddress.ip_network(args.target, strict=False)
        hosts = [str(h) for h in net.hosts()] if net.num_addresses > 1 else [args.target]
    except ValueError:
        hosts = [socket.gethostbyname(args.target)]

    results = []
    print(f"{C}Scanning {len(hosts)} host(s) with {len(ports)} ports each…{RST}")
    t_start = time.time()

    for ip in hosts:
        sys.stdout.write(f"\r  {DIM}→ {ip}{RST}   ")
        sys.stdout.flush()
        res = scan_host(ip, ports, args.timeout)
        if res.open_ports:
            print_host(res)
            results.append(res.to_dict())

    elapsed = time.time() - t_start
    print(f"\n\n{G}✔ Scan complete in {elapsed:.1f}s  |  "
          f"{len(results)}/{len(hosts)} hosts with open ports{RST}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"{G}  Results saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
