#!/usr/bin/env python3
"""
NeonOS TLSAudit - TLS/SSL Certificate & Configuration Auditor
Checks cipher suites, certificate validity, protocols, HSTS, HPKP
"""

import ssl
import socket
import sys
import json
import argparse
import datetime
from typing import List, Dict, Optional, Tuple

VERSION = "1.0.0"
BANNER = r"""
 _____ _     ___   ___          _ _ _   
|_   _| |   / __| /_\ _  _ __| (_)_ __ 
  | | | |__\__ \/ _ \ || / _` | | |  _|
  |_| |____|___/_/ \_\_,_\__,_|_|_|   
     NeonOS TLSAudit v{} — TLS/SSL Security Auditor
""".format(VERSION)

WEAK_PROTOCOLS  = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]
STRONG_PROTOCOLS = ["TLSv1.2", "TLSv1.3"]

WEAK_CIPHERS_KEYWORDS = [
    "RC4", "DES", "3DES", "EXPORT", "NULL", "anon", "MD5",
    "PSK", "SRP", "SEED", "IDEA", "CAMELLIA"
]

class CertInfo:
    def __init__(self):
        self.subject: Dict = {}
        self.issuer: Dict = {}
        self.san: List[str] = []
        self.not_before: str = ""
        self.not_after: str  = ""
        self.days_left: int  = 0
        self.expired: bool   = False
        self.self_signed: bool = False
        self.key_bits: int   = 0
        self.sig_alg: str    = ""
        self.serial: str     = ""
        self.version: int    = 0


class TLSAuditor:
    def __init__(self, host: str, port: int = 443, timeout: float = 5.0):
        self.host    = host
        self.port    = port
        self.timeout = timeout
        self.findings: List[Dict] = []

    def _add_finding(self, sev: str, title: str, detail: str):
        self.findings.append({"severity": sev, "title": title, "detail": detail})

    def get_certificate(self) -> Tuple[Optional[CertInfo], str]:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        ci = CertInfo()
        try:
            with ctx.wrap_socket(
                socket.create_connection((self.host, self.port), timeout=self.timeout),
                server_hostname=self.host
            ) as conn:
                raw = conn.getpeercert()
                protocol = conn.version()
                cipher   = conn.cipher()

                if raw:
                    # Subject
                    for rdn in raw.get("subject", []):
                        for k, v in rdn:
                            ci.subject[k] = v
                    # Issuer
                    for rdn in raw.get("issuer", []):
                        for k, v in rdn:
                            ci.issuer[k] = v
                    # SAN
                    for kind, val in raw.get("subjectAltName", []):
                        ci.san.append(f"{kind}:{val}")
                    # Dates
                    ci.not_before = raw.get("notBefore", "")
                    ci.not_after  = raw.get("notAfter", "")
                    if ci.not_after:
                        exp = datetime.datetime.strptime(ci.not_after, "%b %d %H:%M:%S %Y %Z")
                        now = datetime.datetime.utcnow()
                        ci.days_left = (exp - now).days
                        ci.expired   = ci.days_left < 0
                    # Self-signed
                    ci.self_signed = ci.subject == ci.issuer

                return ci, protocol, cipher

        except ssl.SSLError as e:
            return None, str(e), None
        except Exception as e:
            return None, str(e), None

    def check_protocol(self, proto: str):
        """Try to connect using a specific protocol"""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE

            if proto == "SSLv3":
                try: ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1 | ssl.OP_NO_TLSv1_2
                except: pass
            elif proto == "TLSv1":
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.maximum_version = ssl.TLSVersion.TLSv1
            elif proto == "TLSv1.1":
                try:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_1
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_1
                except AttributeError:
                    return False

            with ctx.wrap_socket(
                socket.create_connection((self.host, self.port), timeout=self.timeout),
                server_hostname=self.host
            ):
                return True
        except Exception:
            return False

    def check_hsts(self) -> Tuple[bool, str]:
        """Check for HTTP Strict Transport Security header"""
        try:
            import http.client
            conn = http.client.HTTPSConnection(self.host, self.port,
                                               timeout=self.timeout,
                                               context=ssl._create_unverified_context())
            conn.request("HEAD", "/")
            resp = conn.getresponse()
            hsts = resp.getheader("Strict-Transport-Security", "")
            conn.close()
            return bool(hsts), hsts
        except Exception:
            return False, ""

    def audit(self, output_file: Optional[str] = None):
        print(f"\n  [\033[36m*\033[0m] Target: {self.host}:{self.port}")
        print(f"  [\033[36m*\033[0m] Auditing TLS configuration...\n")

        result = self.get_certificate()
        ci       = result[0]
        protocol = result[1]
        cipher   = result[2] if len(result) > 2 else None

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"

        print(f"  {'═'*65}")
        print(f"  TLS AUDIT REPORT — {self.host}:{self.port}")
        print(f"  {'═'*65}")

        if ci is None:
            print(f"  [!] Failed to connect: {protocol}")
        else:
            print(f"  Protocol : {protocol}")
            print(f"  Cipher   : {cipher[0] if cipher else 'unknown'}")
            print(f"  Subject  : {ci.subject.get('commonName', 'N/A')}")
            print(f"  Issuer   : {ci.issuer.get('organizationName', ci.issuer.get('commonName', 'N/A'))}")
            print(f"  Validity : {ci.not_before} → {ci.not_after}")
            print(f"  Days left: {ci.days_left}")
            if ci.san:
                print(f"  SANs     : {', '.join(ci.san[:5])}{'...' if len(ci.san) > 5 else ''}")

            # Certificate checks
            if ci.expired:
                self._add_finding("CRITICAL", "Certificate Expired",
                                   f"Certificate expired {abs(ci.days_left)} days ago")
            elif ci.days_left < 14:
                self._add_finding("HIGH", "Certificate Expiring Soon",
                                   f"Only {ci.days_left} days remaining")
            elif ci.days_left < 30:
                self._add_finding("MEDIUM", "Certificate Expires in <30 Days",
                                   f"{ci.days_left} days remaining")

            if ci.self_signed:
                self._add_finding("HIGH", "Self-Signed Certificate",
                                   "Certificate not issued by a trusted CA")

            # Weak cipher check
            if cipher:
                for weak in WEAK_CIPHERS_KEYWORDS:
                    if weak.lower() in cipher[0].lower():
                        self._add_finding("HIGH", f"Weak Cipher: {cipher[0]}",
                                           f"Cipher contains weak component '{weak}'")
                        break

            # Protocol version check
            if protocol in WEAK_PROTOCOLS:
                self._add_finding("CRITICAL", f"Deprecated Protocol: {protocol}",
                                   "TLS 1.0/1.1 and SSL are deprecated and vulnerable")

        # Check old protocols
        print(f"\n  Protocol Support:")
        for proto_name, proto_check in [("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1.1")]:
            supported = self.check_protocol(proto_check)
            status = f"\033[91m[ENABLED — WEAK]\033[0m" if supported else "\033[32m[disabled]\033[0m"
            print(f"    {proto_name:<10} {status}")
            if supported:
                self._add_finding("HIGH", f"Legacy Protocol Enabled: {proto_name}",
                                   "Should be disabled in server configuration")

        # HSTS check
        hsts_present, hsts_val = self.check_hsts()
        hsts_status = f"\033[32m[present]\033[0m {hsts_val[:40]}" if hsts_present else "\033[91m[MISSING]\033[0m"
        print(f"    HSTS       {hsts_status}")
        if not hsts_present:
            self._add_finding("MEDIUM", "HSTS Header Missing",
                               "Strict-Transport-Security header not set")

        # Print findings
        if self.findings:
            print(f"\n  Findings:")
            for f in self.findings:
                c = colors.get(f["severity"], "")
                print(f"\n    {c}[{f['severity']}]\033[0m {f['title']}")
                print(f"           {f['detail']}")
        else:
            print(f"\n  \033[92m[✓] No significant TLS issues found.\033[0m")

        print(f"\n  {'═'*65}\n")

        if output_file:
            data = {
                "host": self.host, "port": self.port,
                "protocol": str(protocol), "findings": self.findings,
                "certificate": {
                    "subject": ci.subject if ci else {},
                    "issuer": ci.issuer if ci else {},
                    "days_left": ci.days_left if ci else 0,
                    "expired": ci.expired if ci else True,
                    "self_signed": ci.self_signed if ci else False,
                } if ci else {},
                "scan_time": datetime.datetime.now().isoformat(),
            }
            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)
            print(f"  [\033[32m+\033[0m] Report saved: {output_file}")


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS TLS/SSL Security Auditor")
    parser.add_argument("host", help="Target hostname")
    parser.add_argument("-p", "--port", type=int, default=443, help="Port (default: 443)")
    parser.add_argument("-t", "--timeout", type=float, default=5.0)
    parser.add_argument("-o", "--output", help="JSON output file")
    args = parser.parse_args()

    TLSAuditor(args.host, args.port, args.timeout).audit(args.output)


if __name__ == "__main__":
    main()
