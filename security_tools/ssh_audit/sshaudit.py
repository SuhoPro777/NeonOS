#!/usr/bin/env python3
"""
NeonOS SSHAudit - SSH Server Security Auditor
Checks SSH config, ciphers, host keys, algorithms, and known CVEs
"""

import socket
import struct
import os
import sys
import json
import argparse
from typing import List, Dict, Tuple, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 _____ _____ _   _             _ _ _   
/  ___/  ___| | | |  /\  _  _ __| (_)_ __ 
\ `--.\\ `--.| |_| | /  \| || / _` | | |  _|
 `--. \`--. \  _  |/ /\ \ \_/ / _` | | |\ \
/\__/ /\__/ / | | / ____ \__,_\__,_|_|_| \_\
\____/\____/\_| |_/_/    \_\
     NeonOS SSHAudit v{} — SSH Security Auditor
""".format(VERSION)

# Weak/deprecated algorithms
WEAK_KEXALGS    = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                   "gss-group1-sha1-*", "diffie-hellman-group-exchange-sha1"}
WEAK_CIPHERS    = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
                   "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256"}
WEAK_MACS       = {"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
                   "hmac-ripemd160", "umac-64@openssh.com"}
WEAK_HOSTKEYS   = {"ssh-dss", "ssh-rsa"}
STRONG_KEXALGS  = {"curve25519-sha256", "diffie-hellman-group16-sha512",
                   "diffie-hellman-group18-sha512", "ecdh-sha2-nistp521"}
STRONG_CIPHERS  = {"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com",
                   "aes128-gcm@openssh.com"}

# CVE database for SSH
SSH_CVES = [
    {"versions": ["7.2", "7.1", "7.0", "6."],
     "cve": "CVE-2016-6515", "severity": "HIGH",
     "desc": "Auth password DoS via large password"},
    {"versions": ["6.8", "6.9"],
     "cve": "CVE-2015-6564", "severity": "HIGH",
     "desc": "UseLogin privilege escalation"},
    {"versions": ["5.", "6."],
     "cve": "CVE-2014-2532", "severity": "MEDIUM",
     "desc": "AcceptEnv wildcard bypass"},
    {"versions": ["6.2", "6.3"],
     "cve": "CVE-2014-1692", "severity": "HIGH",
     "desc": "J-PAKE memory corruption (if enabled)"},
    {"versions": ["3.", "4."],
     "cve": "CVE-2008-4109", "severity": "HIGH",
     "desc": "Memory leak in CBC mode decryption"},
]


class SSHAuditResult:
    def __init__(self, host: str, port: int):
        self.host    = host
        self.port    = port
        self.banner  = ""
        self.version = ""
        self.kexalgs:  List[str] = []
        self.ciphers_c2s: List[str] = []
        self.ciphers_s2c: List[str] = []
        self.macs_c2s: List[str] = []
        self.macs_s2c: List[str] = []
        self.hostkeys: List[str] = []
        self.compression: List[str] = []
        self.findings: List[Dict] = []
        self.cves: List[Dict] = []

    def add_finding(self, severity: str, title: str, detail: str, algs: List[str] = None):
        self.findings.append({
            "severity": severity, "title": title,
            "detail": detail, "algorithms": algs or []
        })


class SSHAuditor:
    MSG_KEXINIT = 20

    def __init__(self, host: str, port: int = 22, timeout: float = 5.0):
        self.host    = host
        self.port    = port
        self.timeout = timeout

    def _recv_packet(self, sock: socket.socket) -> bytes:
        raw_len = sock.recv(4)
        if len(raw_len) < 4:
            return b""
        pkt_len = struct.unpack(">I", raw_len)[0]
        data = b""
        remaining = pkt_len
        while remaining > 0:
            chunk = sock.recv(min(remaining, 4096))
            if not chunk:
                break
            data += chunk
            remaining -= len(chunk)
        return data

    def _parse_name_list(self, data: bytes, offset: int) -> Tuple[List[str], int]:
        if offset + 4 > len(data):
            return [], offset
        length = struct.unpack(">I", data[offset:offset+4])[0]
        offset += 4
        raw = data[offset:offset+length].decode("utf-8", errors="ignore")
        offset += length
        return [s.strip() for s in raw.split(",") if s.strip()], offset

    def get_server_kexinit(self) -> Optional[SSHAuditResult]:
        result = SSHAuditResult(self.host, self.port)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))

            # Read banner
            banner_line = b""
            while True:
                ch = sock.recv(1)
                if not ch or ch == b"\n":
                    break
                banner_line += ch
            result.banner = banner_line.decode("utf-8", errors="ignore").strip()

            # Parse version from banner: SSH-2.0-OpenSSH_8.2
            if "OpenSSH_" in result.banner:
                m = result.banner.split("OpenSSH_")
                if len(m) > 1:
                    result.version = m[1].split()[0].split("p")[0]

            # Send our banner
            sock.send(b"SSH-2.0-NeonOS_SSHAudit\r\n")

            # Receive KEXINIT
            pkt = self._recv_packet(sock)
            sock.close()

            if not pkt:
                return result

            # pkt[0] = padding_length, pkt[1] = message type
            offset = 2  # skip padding_length + message_type
            if len(pkt) < 2 or pkt[1] != self.MSG_KEXINIT:
                return result

            # Skip 16 bytes cookie
            offset += 16

            # Parse algorithm lists
            result.kexalgs,      offset = self._parse_name_list(pkt, offset)
            result.hostkeys,     offset = self._parse_name_list(pkt, offset)
            result.ciphers_c2s,  offset = self._parse_name_list(pkt, offset)
            result.ciphers_s2c,  offset = self._parse_name_list(pkt, offset)
            result.macs_c2s,     offset = self._parse_name_list(pkt, offset)
            result.macs_s2c,     offset = self._parse_name_list(pkt, offset)
            result.compression,  offset = self._parse_name_list(pkt, offset)

        except Exception as e:
            result.add_finding("INFO", "Connection failed", str(e))
        return result

    def check_cves(self, result: SSHAuditResult):
        if not result.version:
            return
        for entry in SSH_CVES:
            for ver_prefix in entry["versions"]:
                if result.version.startswith(ver_prefix.rstrip(".")):
                    result.cves.append(entry)
                    break

    def analyze(self, result: SSHAuditResult):
        # Weak KEX
        weak_kex = [k for k in result.kexalgs if k in WEAK_KEXALGS]
        if weak_kex:
            result.add_finding("HIGH", "Weak Key Exchange Algorithms",
                                "Deprecated KEX algorithms supported", weak_kex)

        # Weak ciphers
        weak_c = [c for c in result.ciphers_s2c if c in WEAK_CIPHERS]
        if weak_c:
            result.add_finding("HIGH", "Weak Encryption Ciphers",
                                "CBC mode and legacy ciphers enabled", weak_c)

        # Weak MACs
        weak_m = [m for m in result.macs_s2c if m in WEAK_MACS]
        if weak_m:
            result.add_finding("MEDIUM", "Weak MAC Algorithms",
                                "MD5/SHA1-based MACs in use", weak_m)

        # Weak host keys
        weak_hk = [h for h in result.hostkeys if h in WEAK_HOSTKEYS]
        if weak_hk:
            result.add_finding("HIGH", "Weak Host Key Types",
                                "RSA/DSA host keys — prefer Ed25519/ECDSA", weak_hk)

        # No strong kex?
        strong_kex_present = any(k in STRONG_KEXALGS for k in result.kexalgs)
        if result.kexalgs and not strong_kex_present:
            result.add_finding("MEDIUM", "No Strong KEX Algorithms",
                                "Server does not advertise curve25519 or group16/18", [])

        # No strong ciphers?
        strong_cipher_present = any(c in STRONG_CIPHERS for c in result.ciphers_s2c)
        if result.ciphers_s2c and not strong_cipher_present:
            result.add_finding("MEDIUM", "No ChaCha20/AES-GCM Ciphers",
                                "Server lacks AEAD cipher support", [])

        # Compression
        if "zlib" in result.compression:
            result.add_finding("LOW", "Compression Enabled",
                                "zlib compression may leak data via CRIME-like attacks", ["zlib"])

    def audit(self, output_file: Optional[str] = None) -> SSHAuditResult:
        print(f"\n  [\033[36m*\033[0m] Target: {self.host}:{self.port}")
        print(f"  [\033[36m*\033[0m] Fetching SSH KEXInit...\n")

        result = self.get_server_kexinit()
        self.check_cves(result)
        self.analyze(result)

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"

        print(f"  {'═'*65}")
        print(f"  SSH AUDIT REPORT — {self.host}:{self.port}")
        print(f"  {'═'*65}")
        print(f"  Banner  : {result.banner}")
        print(f"  Version : OpenSSH {result.version or 'unknown'}\n")

        if result.kexalgs:
            print(f"  KEX Algorithms     : {', '.join(result.kexalgs[:4])}{'...' if len(result.kexalgs) > 4 else ''}")
            print(f"  Ciphers (s→c)      : {', '.join(result.ciphers_s2c[:4])}{'...' if len(result.ciphers_s2c) > 4 else ''}")
            print(f"  MACs (s→c)         : {', '.join(result.macs_s2c[:4])}{'...' if len(result.macs_s2c) > 4 else ''}")
            print(f"  Host Key Types     : {', '.join(result.hostkeys)}")
            print(f"  Compression        : {', '.join(result.compression)}")

        if result.cves:
            print(f"\n  [\033[91m!\033[0m] CVE Matches (version-based):")
            for cve in result.cves:
                c = colors.get(cve["severity"], "")
                print(f"      {c}[{cve['severity']}]\033[0m {cve['cve']} — {cve['desc']}")

        if result.findings:
            print(f"\n  Findings:")
            for f in result.findings:
                c = colors.get(f["severity"], "")
                print(f"\n  {c}[{f['severity']}]\033[0m {f['title']}")
                print(f"         {f['detail']}")
                if f["algorithms"]:
                    print(f"         Algs: {', '.join(f['algorithms'])}")
        else:
            print(f"\n  \033[92m[✓] No issues found in advertised algorithms.\033[0m")

        total = len(result.findings) + len(result.cves)
        print(f"\n  {'─'*65}")
        print(f"  Total issues: {total} ({len(result.cves)} CVEs + {len(result.findings)} config findings)")
        print(f"  {'═'*65}\n")

        if output_file:
            data = {
                "host": self.host, "port": self.port,
                "banner": result.banner, "version": result.version,
                "algorithms": {
                    "kex": result.kexalgs, "ciphers_s2c": result.ciphers_s2c,
                    "macs_s2c": result.macs_s2c, "hostkeys": result.hostkeys,
                },
                "cves": result.cves, "findings": result.findings,
                "scan_time": datetime.now().isoformat(),
            }
            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)
            print(f"  [\033[32m+\033[0m] Report saved: {output_file}")

        return result


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS SSH Security Auditor")
    parser.add_argument("host", help="Target SSH host")
    parser.add_argument("-p", "--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("-t", "--timeout", type=float, default=5.0, help="Timeout seconds")
    parser.add_argument("-o", "--output", help="Save JSON report")
    args = parser.parse_args()

    auditor = SSHAuditor(args.host, args.port, args.timeout)
    auditor.audit(args.output)


if __name__ == "__main__":
    main()
