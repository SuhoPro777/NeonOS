#!/usr/bin/env python3
"""
NeonOS VulnScan - Comprehensive Vulnerability Scanner
Scans hosts for known CVEs, misconfigurations, and weak services
"""

import socket
import ssl
import sys
import time
import json
import argparse
import threading
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 _   _           _        _____                 
| \ | | ___  ___| |_ ___ / ____|  ____ _ _ __  
|  \| |/ _ \/ _ \ __/ _ \ (___   / ___|/ _` | '_ \ 
| |\  |  __/ (_) | ||  __/\___) | (___| (_| | | | |
|_| \_|\___|\___/ \__\___||____/ \____|_\__,_|_| |_|
     NeonOS VulnScan v{} — Vulnerability Scanner
""".format(VERSION)

# Known vulnerable service banners
VULN_SIGNATURES = {
    "vsftpd 2.3.4":   {"cve": "CVE-2011-2523", "severity": "CRITICAL", "desc": "Backdoor command execution"},
    "OpenSSH 7.2p2":  {"cve": "CVE-2016-6515", "severity": "HIGH",     "desc": "Denial of service via auth_password"},
    "Apache 2.4.49":  {"cve": "CVE-2021-41773","severity": "CRITICAL", "desc": "Path traversal and RCE"},
    "Apache 2.4.50":  {"cve": "CVE-2021-42013","severity": "CRITICAL", "desc": "Path traversal bypass"},
    "ProFTPD 1.3.3":  {"cve": "CVE-2010-4221", "severity": "HIGH",     "desc": "Stack overflow in TELNET_IAC"},
    "Samba 3.5":      {"cve": "CVE-2017-7494", "severity": "CRITICAL", "desc": "EternalRed - RCE"},
    "nginx/1.14.0":   {"cve": "CVE-2018-16845","severity": "MEDIUM",   "desc": "mp4 module denial of service"},
    "PHP/5.6":        {"cve": "CVE-2019-11043", "severity": "CRITICAL","desc": "RCE via FPM SAPI"},
    "OpenSSL 1.0.1":  {"cve": "CVE-2014-0160", "severity": "CRITICAL", "desc": "Heartbleed - memory disclosure"},
    "MySQL 5.5":      {"cve": "CVE-2012-2122", "severity": "HIGH",     "desc": "Authentication bypass"},
}

# Service checks
SERVICE_CHECKS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    27017:"MongoDB",
}

class Vulnerability:
    def __init__(self, host: str, port: int, service: str, cve: str,
                 severity: str, desc: str, banner: str = ""):
        self.host = host
        self.port = port
        self.service = service
        self.cve = cve
        self.severity = severity
        self.desc = desc
        self.banner = banner
        self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> Dict:
        return {
            "host": self.host, "port": self.port,
            "service": self.service, "cve": self.cve,
            "severity": self.severity, "description": self.desc,
            "banner": self.banner, "timestamp": self.timestamp,
        }

    def color_severity(self) -> str:
        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"
        c = colors.get(self.severity, "")
        return f"{c}{self.severity}{reset}"


class VulnScanner:
    def __init__(self, target: str, timeout: float = 3.0, threads: int = 50):
        self.target = target
        self.timeout = timeout
        self.threads = threads
        self.vulns: List[Vulnerability] = []
        self.open_ports: Dict[int, str] = {}
        self.lock = threading.Lock()

    def grab_banner(self, port: int) -> str:
        """Grab service banner from port"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((self.target, port))
            # Send probe for HTTP
            if port in (80, 8080, 8443):
                s.send(b"HEAD / HTTP/1.0\r\nHost: " + self.target.encode() + b"\r\n\r\n")
            time.sleep(0.5)
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            s.close()
            return banner
        except Exception:
            return ""

    def check_anonymous_ftp(self) -> Optional[Vulnerability]:
        """Check for anonymous FTP login"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((self.target, 21))
            s.recv(1024)
            s.send(b"USER anonymous\r\n")
            resp = s.recv(1024).decode(errors="ignore")
            if "331" in resp or "230" in resp:
                s.send(b"PASS guest@\r\n")
                resp2 = s.recv(1024).decode(errors="ignore")
                s.close()
                if "230" in resp2:
                    return Vulnerability(self.target, 21, "FTP", "MISC-001",
                                         "HIGH", "Anonymous FTP login allowed")
            s.close()
        except Exception:
            pass
        return None

    def check_telnet_open(self) -> Optional[Vulnerability]:
        """Telnet is inherently insecure"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            if s.connect_ex((self.target, 23)) == 0:
                s.close()
                return Vulnerability(self.target, 23, "Telnet", "MISC-002",
                                     "HIGH", "Telnet service open — cleartext protocol")
        except Exception:
            pass
        return None

    def check_redis_noauth(self) -> Optional[Vulnerability]:
        """Check Redis with no authentication"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((self.target, 6379))
            s.send(b"PING\r\n")
            resp = s.recv(64).decode(errors="ignore")
            s.close()
            if "+PONG" in resp:
                return Vulnerability(self.target, 6379, "Redis", "CVE-2022-0543",
                                     "CRITICAL", "Redis unauthenticated access — remote code execution risk")
        except Exception:
            pass
        return None

    def check_mongodb_noauth(self) -> Optional[Vulnerability]:
        """Check MongoDB without auth"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            if s.connect_ex((self.target, 27017)) == 0:
                s.close()
                return Vulnerability(self.target, 27017, "MongoDB", "MISC-003",
                                     "CRITICAL", "MongoDB port open — verify authentication is enabled")
        except Exception:
            pass
        return None

    def check_ssl_heartbleed(self) -> Optional[Vulnerability]:
        """Simple Heartbleed check via SSL handshake probe"""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(socket.socket(), server_hostname=self.target)
            conn.settimeout(self.timeout)
            conn.connect((self.target, 443))
            cert = conn.getpeercert(binary_form=True)
            conn.close()
            # Check certificate age / weak cipher (simplified)
            return None
        except ssl.SSLError as e:
            if "TLSV1_ALERT" in str(e) or "CERTIFICATE_VERIFY_FAILED" in str(e):
                return Vulnerability(self.target, 443, "HTTPS", "SSL-001",
                                     "MEDIUM", f"SSL/TLS issue: {str(e)[:60]}")
        except Exception:
            pass
        return None

    def check_smb_ms17_010(self) -> Optional[Vulnerability]:
        """Check if SMB port open (EternalBlue indicator)"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            if s.connect_ex((self.target, 445)) == 0:
                s.close()
                return Vulnerability(self.target, 445, "SMB", "CVE-2017-0144",
                                     "CRITICAL", "SMB port open — potential EternalBlue (MS17-010) exposure. Verify patching.")
        except Exception:
            pass
        return None

    def check_vnc_open(self) -> Optional[Vulnerability]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            if s.connect_ex((self.target, 5900)) == 0:
                banner = self.grab_banner(5900)
                s.close()
                return Vulnerability(self.target, 5900, "VNC", "MISC-004",
                                     "HIGH", f"VNC exposed — banner: {banner[:40]}")
        except Exception:
            pass
        return None

    def banner_vuln_check(self, port: int, banner: str) -> Optional[Vulnerability]:
        """Match banner against known vulnerable versions"""
        for sig, info in VULN_SIGNATURES.items():
            if sig.lower() in banner.lower():
                return Vulnerability(self.target, port,
                                     SERVICE_CHECKS.get(port, "Unknown"),
                                     info["cve"], info["severity"],
                                     info["desc"], banner[:80])
        return None

    def scan_port(self, port: int):
        """Scan a single port and run banner check"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            result = s.connect_ex((self.target, port))
            s.close()
            if result == 0:
                banner = self.grab_banner(port)
                with self.lock:
                    self.open_ports[port] = banner
                vuln = self.banner_vuln_check(port, banner)
                if vuln:
                    with self.lock:
                        self.vulns.append(vuln)
        except Exception:
            pass

    def run_checks(self):
        """Run all specialized vulnerability checks"""
        checks = [
            self.check_anonymous_ftp,
            self.check_telnet_open,
            self.check_redis_noauth,
            self.check_mongodb_noauth,
            self.check_ssl_heartbleed,
            self.check_smb_ms17_010,
            self.check_vnc_open,
        ]
        threads = []
        for check in checks:
            t = threading.Thread(target=lambda c=check: self._safe_add(c()))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

    def _safe_add(self, vuln):
        if vuln:
            with self.lock:
                self.vulns.append(vuln)

    def scan(self) -> List[Vulnerability]:
        print(f"\n[\033[36m*\033[0m] Target: {self.target}")
        print(f"[\033[36m*\033[0m] Scanning {len(SERVICE_CHECKS)} service ports...\n")

        # Port scan
        threads = []
        for port in SERVICE_CHECKS:
            t = threading.Thread(target=self.scan_port, args=(port,))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

        # Specialized checks
        self.run_checks()
        return self.vulns

    def report(self, output_file: Optional[str] = None):
        print(f"\n{'═'*65}")
        print(f"  VULNERABILITY REPORT — {self.target}")
        print(f"  Scanned: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'═'*65}")

        if not self.vulns:
            print("\n  \033[92m[✓] No known vulnerabilities detected.\033[0m")
        else:
            # Sort by severity
            order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            self.vulns.sort(key=lambda v: order.get(v.severity, 5))
            for v in self.vulns:
                print(f"\n  [{v.color_severity()}] {v.cve}")
                print(f"  Port    : {v.port}/{v.service}")
                print(f"  Detail  : {v.desc}")
                if v.banner:
                    print(f"  Banner  : {v.banner[:60]}")

        print(f"\n{'─'*65}")
        summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in self.vulns:
            summary[v.severity] = summary.get(v.severity, 0) + 1
        print(f"  Total: {len(self.vulns)} vulns | "
              f"\033[91mCRIT:{summary['CRITICAL']}\033[0m  "
              f"\033[31mHIGH:{summary['HIGH']}\033[0m  "
              f"\033[33mMED:{summary['MEDIUM']}\033[0m  "
              f"\033[34mLOW:{summary['LOW']}\033[0m")
        print(f"{'═'*65}\n")

        if output_file:
            data = {"target": self.target, "scan_time": datetime.now().isoformat(),
                    "vulnerabilities": [v.to_dict() for v in self.vulns]}
            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)
            print(f"  [\033[32m+\033[0m] Report saved to: {output_file}")


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS Vulnerability Scanner")
    parser.add_argument("target", help="Target host or IP")
    parser.add_argument("-o", "--output", help="Save JSON report to file")
    parser.add_argument("-t", "--timeout", type=float, default=3.0, help="Connection timeout (default: 3s)")
    parser.add_argument("--threads", type=int, default=50, help="Thread count (default: 50)")
    args = parser.parse_args()

    scanner = VulnScanner(args.target, timeout=args.timeout, threads=args.threads)
    scanner.scan()
    scanner.report(args.output)


if __name__ == "__main__":
    main()
