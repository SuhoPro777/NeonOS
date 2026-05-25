#!/usr/bin/env python3
"""NeonOS CryptoAudit - Cryptography Implementation Auditor"""
import re, os, sys, json, argparse
from typing import List, Dict
from datetime import datetime

VERSION = "1.0.0"
BANNER = "\033[36m  NeonOS CryptoAudit v{} — Cryptographic Security Auditor\033[0m\n".format(VERSION)

# Dangerous patterns by language
CRYPTO_ANTIPATTERNS = {
    "python": [
        (re.compile(r"\bMD5\b|\bhashlib\.md5\b"),        "CRITICAL", "MD5 — collision-vulnerable, not for security"),
        (re.compile(r"\bSHA1\b|\bhashlib\.sha1\b"),       "HIGH",     "SHA1 — deprecated for cryptographic use"),
        (re.compile(r"\bDES\b|\b3DES\b|\bTripleDES\b"),   "CRITICAL", "DES/3DES — insecure, use AES-256"),
        (re.compile(r"\bRC4\b|\bArcfour\b"),              "CRITICAL", "RC4 — broken stream cipher"),
        (re.compile(r"random\.random\(\)|random\.randint\(\).*(?:key|secret|token|nonce)", re.IGNORECASE),
                                                           "CRITICAL", "Using non-cryptographic RNG for secret material"),
        (re.compile(r"ECB"),                              "HIGH",     "ECB mode — deterministic, leaks patterns"),
        (re.compile(r"key\s*=\s*[\"'][a-zA-Z0-9]{4,32}[\"']"), "HIGH", "Hardcoded cryptographic key in source"),
        (re.compile(r"password\s*=\s*[\"'][^\"']+[\"']"), "CRITICAL", "Hardcoded password in source"),
        (re.compile(r"verify=False|CERT_NONE|check_hostname\s*=\s*False"), "HIGH", "SSL verification disabled"),
        (re.compile(r"secrets?\s*=\s*[\"'][^\"']{4,}[\"']"), "HIGH",  "Hardcoded secret in source"),
    ],
    "javascript": [
        (re.compile(r"md5\(|CryptoJS\.MD5"),              "CRITICAL", "MD5 usage detected"),
        (re.compile(r"sha1\(|CryptoJS\.SHA1"),            "HIGH",     "SHA1 usage detected"),
        (re.compile(r"Math\.random\(\).*(?:token|key|secret|nonce)", re.IGNORECASE),
                                                           "CRITICAL", "Math.random() for crypto — use crypto.getRandomValues()"),
        (re.compile(r"'use strict'.*DES\b|require.*des\b", re.IGNORECASE), "CRITICAL", "DES usage detected"),
        (re.compile(r"password\s*[:=]\s*[\"'][^\"']+[\"']"), "CRITICAL", "Hardcoded password"),
        (re.compile(r"jwt\.sign.*algorithm.*none", re.IGNORECASE), "CRITICAL", "JWT algorithm:none — auth bypass"),
    ],
    "c": [
        (re.compile(r"\bMD5\b|\bmd5\b|\bMD5_Init\b"),    "CRITICAL", "MD5 usage in C code"),
        (re.compile(r"\bSHA1\b|\bSHA1_Init\b"),           "HIGH",     "SHA1 usage in C code"),
        (re.compile(r"\brand\(\)|srand\(\d+\)"),          "HIGH",     "Weak C rand() for crypto"),
        (re.compile(r"EVP_des_ecb|DES_ecb"),              "CRITICAL", "DES ECB mode in C"),
        (re.compile(r'char\s+key\[\d+\]\s*=\s*"'),        "CRITICAL", "Hardcoded key in C string"),
        (re.compile(r"SSL_CTX_set_verify.*SSL_VERIFY_NONE"), "HIGH",  "SSL_VERIFY_NONE — disables cert check"),
    ],
}

LANG_EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".ts": "javascript",
    ".c": "c", ".cpp": "c", ".h": "c",
    ".java": "java", ".go": "go", ".rb": "python",
}

class CryptoAuditor:
    def __init__(self):
        self.findings: List[Dict] = []
        self.files_scanned = 0

    def scan_file(self, filepath: str):
        ext  = os.path.splitext(filepath)[1].lower()
        lang = LANG_EXTENSIONS.get(ext, "python")
        patterns = CRYPTO_ANTIPATTERNS.get(lang, CRYPTO_ANTIPATTERNS["python"])
        try:
            with open(filepath, errors="ignore") as f:
                for lineno, line in enumerate(f, 1):
                    for pattern, sev, desc in patterns:
                        if pattern.search(line):
                            self.findings.append({
                                "file": filepath, "line": lineno,
                                "severity": sev, "description": desc,
                                "code": line.strip()[:80],
                                "language": lang,
                            })
            self.files_scanned += 1
        except Exception as e:
            pass

    def scan_directory(self, dirpath: str):
        for root, _, files in os.walk(dirpath):
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in LANG_EXTENSIONS:
                    self.scan_file(os.path.join(root, fname))

    def report(self, output_file=None):
        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[32m"}
        reset = "\033[0m"

        print(BANNER)
        print(f"\n  {'═'*70}")
        print(f"  CRYPTO AUDIT REPORT  —  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  {'═'*70}")
        print(f"  Files scanned: {self.files_scanned}  |  Issues: {len(self.findings)}\n")

        if not self.findings:
            print("  \033[92m[✓] No cryptographic issues found.\033[0m")
        else:
            for f in sorted(self.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM","LOW"] else 4):
                c = colors.get(f["severity"], "")
                print(f"  {c}[{f['severity']}]\033[0m  {f['file']}:{f['line']}")
                print(f"    Issue : {f['description']}")
                print(f"    Code  : {f['code']}\n")

        print(f"  {'═'*70}\n")
        if output_file:
            with open(output_file, "w") as fout:
                json.dump({"findings": self.findings, "files_scanned": self.files_scanned,
                           "scan_time": datetime.now().isoformat()}, fout, indent=2)
            print(f"  [\033[32m+\033[0m] Saved: {output_file}")

def main():
    parser = argparse.ArgumentParser(description="NeonOS Crypto Implementation Auditor")
    parser.add_argument("target", help="File or directory to scan")
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    auditor = CryptoAuditor()
    if os.path.isdir(args.target):
        print(f"  Scanning directory: {args.target}")
        auditor.scan_directory(args.target)
    else:
        auditor.scan_file(args.target)
    auditor.report(args.output)

if __name__ == "__main__":
    main()
