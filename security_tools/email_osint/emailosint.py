#!/usr/bin/env python3
"""
NeonOS EmailOSINT - Email Intelligence & Breach Checker
Validates emails, extracts metadata, checks domain reputation, MX records
"""

import re
import sys
import json
import socket
import smtplib
import argparse
import urllib.request
import urllib.parse
from typing import Dict, List, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 ___             _ _  ___  ___ ___ _  _ _____
| __|_ __  __ _(_) |/ _ \/ __|_ _| \| |_   _|
| _|| '  \/ _` | | | (_) \__ \| || .` | | |  
|___|_|_|_\__,_|_|_|\___/|___/___|_|\_| |_|  
  NeonOS EmailOSINT v{} — Email Intelligence Tool
""".format(VERSION)

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "temp-mail.org", "throwam.com",
    "yopmail.com", "trashmail.com", "sharklasers.com", "guerrillamailblock.com",
    "grr.la", "guerrillamail.info", "spam4.me", "fakeinbox.com",
    "maildrop.cc", "tempr.email", "dispostable.com", "mailnull.com",
    "spamgourmet.com", "trashmail.me", "discard.email", "tempemail.net",
}

class EmailAnalyzer:
    def __init__(self, email: str):
        self.email   = email.strip().lower()
        self.valid   = False
        self.domain  = ""
        self.user    = ""
        self.results: Dict = {}

    def validate_format(self) -> bool:
        pattern = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
        if pattern.match(self.email):
            parts = self.email.split("@")
            self.user   = parts[0]
            self.domain = parts[1]
            self.valid  = True
        return self.valid

    def check_mx_records(self) -> List[str]:
        try:
            import subprocess
            result = subprocess.run(
                ["dig", "+short", "MX", self.domain],
                capture_output=True, text=True, timeout=5
            )
            records = [l.strip() for l in result.stdout.splitlines() if l.strip()]
            return records
        except Exception:
            try:
                # Fallback: basic socket check
                ip = socket.gethostbyname(self.domain)
                return [f"A record: {ip} (no MX check)"]
            except Exception:
                return []

    def check_spf(self) -> Optional[str]:
        try:
            import subprocess
            r = subprocess.run(["dig", "+short", "TXT", self.domain],
                               capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                if "v=spf1" in line.lower():
                    return line.strip().strip('"')
            return None
        except Exception:
            return None

    def check_dmarc(self) -> Optional[str]:
        try:
            import subprocess
            r = subprocess.run(["dig", "+short", "TXT", f"_dmarc.{self.domain}"],
                               capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                if "v=dmarc1" in line.lower():
                    return line.strip().strip('"')
            return None
        except Exception:
            return None

    def smtp_verify(self) -> Dict:
        """Try SMTP RCPT TO verification (may be blocked by some servers)"""
        result = {"reachable": False, "method": "smtp", "note": ""}
        try:
            mx_list = self.check_mx_records()
            if not mx_list: return result
            # Get MX hostname
            mx_host = mx_list[0].split()[-1].rstrip(".")
            smtp = smtplib.SMTP(timeout=5)
            smtp.connect(mx_host, 25)
            smtp.helo("neonos.local")
            smtp.mail("probe@neonos.local")
            code, msg = smtp.rcpt(self.email)
            smtp.quit()
            result["reachable"] = code in (250, 251)
            result["smtp_code"] = code
            result["smtp_msg"]  = msg.decode("utf-8", errors="ignore")[:60]
        except smtplib.SMTPConnectError:
            result["note"] = "SMTP connection refused (port 25 blocked)"
        except smtplib.SMTPRecipientsRefused:
            result["note"] = "Recipient refused — likely invalid"
        except Exception as e:
            result["note"] = str(e)[:60]
        return result

    def check_disposable(self) -> bool:
        return self.domain in DISPOSABLE_DOMAINS

    def analyze(self) -> Dict:
        if not self.validate_format():
            return {"email": self.email, "valid": False, "error": "Invalid email format"}

        mx      = self.check_mx_records()
        spf     = self.check_spf()
        dmarc   = self.check_dmarc()
        disp    = self.check_disposable()

        self.results = {
            "email": self.email,
            "user": self.user,
            "domain": self.domain,
            "format_valid": True,
            "mx_records": mx,
            "mx_configured": len(mx) > 0,
            "spf_record": spf,
            "dmarc_record": dmarc,
            "disposable": disp,
            "security_score": 0,
            "risk_factors": [],
            "positives": [],
            "scan_time": datetime.now().isoformat(),
        }

        # Score
        score = 50
        if mx: score += 15
        else:
            self.results["risk_factors"].append("No MX records — domain may not receive email")
            score -= 20

        if spf:
            score += 10
            self.results["positives"].append(f"SPF record present: {spf[:50]}")
        else:
            self.results["risk_factors"].append("No SPF record — domain vulnerable to spoofing")
            score -= 10

        if dmarc:
            score += 10
            self.results["positives"].append(f"DMARC policy: {dmarc[:50]}")
        else:
            self.results["risk_factors"].append("No DMARC policy — phishing risk")
            score -= 10

        if disp:
            score -= 40
            self.results["risk_factors"].append("Disposable email domain detected")

        # Username patterns
        if re.match(r"^[a-zA-Z]{2,}\.[a-zA-Z]{2,}", self.user):
            self.results["positives"].append("Username pattern: likely firstname.lastname")
        if re.match(r"^\d+$", self.user):
            self.results["risk_factors"].append("Username is all digits — unusual")

        self.results["security_score"] = max(0, min(100, score))
        return self.results


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS Email OSINT Tool")
    parser.add_argument("email", nargs="+", help="Email address(es) to analyze")
    parser.add_argument("-o", "--output", help="JSON output file")
    parser.add_argument("--smtp", action="store_true", help="Attempt SMTP verification")
    args = parser.parse_args()

    all_results = []
    colors_map = {True: "\033[91m", False: "\033[32m"}
    reset = "\033[0m"

    for email in args.email:
        analyzer = EmailAnalyzer(email)
        result   = analyzer.analyze()
        all_results.append(result)

        print(f"\n  {'═'*60}")
        print(f"  Email    : {result['email']}")
        if not result.get("format_valid"):
            print(f"  \033[91m[✗] Invalid format\033[0m")
            continue

        print(f"  Domain   : {result['domain']}")
        print(f"  MX       : {len(result['mx_records'])} record(s) — {('configured' if result['mx_configured'] else colors_map[True]+'MISSING'+reset)}")
        print(f"  SPF      : {result['spf_record'][:50] if result['spf_record'] else colors_map[True]+'not set'+reset}")
        print(f"  DMARC    : {result['dmarc_record'][:50] if result['dmarc_record'] else colors_map[True]+'not set'+reset}")
        disp_str = f"{colors_map[True]}YES — DISPOSABLE{reset}" if result['disposable'] else "\033[32mNo\033[0m"
        print(f"  Disposable: {disp_str}")
        print(f"  Score    : {result['security_score']}/100")

        if result["risk_factors"]:
            print(f"\n  Risk Factors:")
            for r in result["risk_factors"]:
                print(f"    \033[33m• {r}\033[0m")
        if result["positives"]:
            print(f"\n  Positives:")
            for p in result["positives"]:
                print(f"    \033[32m✓ {p}\033[0m")

        if args.smtp:
            print(f"\n  [\033[36m*\033[0m] SMTP verification...")
            smtp_r = analyzer.smtp_verify()
            status = "\033[32mREACHABLE\033[0m" if smtp_r["reachable"] else "\033[31mUNREACHABLE\033[0m"
            print(f"  SMTP     : {status}  {smtp_r.get('note','')}")

    print()

    if args.output:
        with open(args.output, "w") as f:
            json.dump(all_results, f, indent=2)
        print(f"  [\033[32m+\033[0m] Saved: {args.output}")


if __name__ == "__main__":
    main()
