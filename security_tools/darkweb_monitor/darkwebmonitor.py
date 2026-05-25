#!/usr/bin/env python3
"""
NeonOS DarkwebMonitor - Dark Web & Breach Intelligence Monitor
Monitors for leaked credentials, domain mentions, and breach data
Uses HaveIBeenPwned API (HIBP) and public breach feeds
"""

import re
import sys
import json
import hashlib
import argparse
import urllib.request
import urllib.parse
import urllib.error
import time
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 ___           _              _     __  __         _ _
|   \ __ _ _ _| |____ __ ___|_)_  |  \/  |___ _ _(_) |_ ___ _ _
| |) / _` | '_| / /\ V  V / -_) _ | |\/| / _ \ ' \| |  _/ _ \ '_|
|___/\__,_|_| |_\_\ \_/\_/\___|_(_)|_|  |_\___/_||_|_|\__\___/_|
  NeonOS DarkwebMonitor v{} — Breach Intelligence Monitor
""".format(VERSION)

# Public breach intelligence endpoints
HIBP_BREACH_URL  = "https://haveibeenpwned.com/api/v3/breachedaccount/{}"
HIBP_PASTE_URL   = "https://haveibeenpwned.com/api/v3/pasteaccount/{}"
HIBP_PWNED_URL   = "https://api.pwnedpasswords.com/range/{}"
HIBP_BREACHES_URL = "https://haveibeenpwned.com/api/v3/breaches"

# Simulated dark web source categories (for display/training purposes)
DARKWEB_SOURCE_TYPES = [
    "paste_site", "ransomware_blog", "hacking_forum", "credential_dump",
    "data_broker", "telegram_channel", "breach_archive"
]

class BreachRecord:
    def __init__(self, name: str, domain: str, breach_date: str,
                 pwn_count: int, data_classes: List[str], description: str = ""):
        self.name        = name
        self.domain      = domain
        self.breach_date = breach_date
        self.pwn_count   = pwn_count
        self.data_classes = data_classes
        self.description = description
        self.severity    = self._calc_severity()

    def _calc_severity(self) -> str:
        sensitive = {"Passwords", "Credit cards", "Bank account numbers",
                     "Social security numbers", "Medical records", "Private messages"}
        if any(d in sensitive for d in self.data_classes):
            return "CRITICAL"
        if self.pwn_count > 1_000_000:
            return "HIGH"
        if self.pwn_count > 100_000:
            return "MEDIUM"
        return "LOW"

    def to_dict(self) -> Dict:
        return {
            "name": self.name, "domain": self.domain,
            "breach_date": self.breach_date, "pwn_count": self.pwn_count,
            "data_classes": self.data_classes, "severity": self.severity
        }


class DarkwebMonitor:
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.findings: List[Dict] = []

    def _request(self, url: str, headers: Dict = None) -> Optional[Dict]:
        try:
            hdrs = {"User-Agent": "NeonOS-DarkwebMonitor/1.0"}
            if self.api_key:
                hdrs["hibp-api-key"] = self.api_key
            if headers:
                hdrs.update(headers)
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = resp.read()
                return json.loads(data)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None   # Not found = not breached
            if e.code == 401:
                print(f"  [!] HIBP API key required. Get one at: haveibeenpwned.com/API/Key")
                return None
            if e.code == 429:
                print(f"  [!] Rate limited — waiting 2s...")
                time.sleep(2)
                return None
            return None
        except Exception as e:
            return None

    def check_email_breaches(self, email: str) -> List[BreachRecord]:
        """Check email against HIBP breach database"""
        print(f"  [\033[36m*\033[0m] Checking breaches: {email}")
        url    = HIBP_BREACH_URL.format(urllib.parse.quote(email))
        data   = self._request(url + "?truncateResponse=false")
        records = []
        if data and isinstance(data, list):
            for item in data:
                record = BreachRecord(
                    name        = item.get("Name", ""),
                    domain      = item.get("Domain", ""),
                    breach_date = item.get("BreachDate", ""),
                    pwn_count   = item.get("PwnCount", 0),
                    data_classes = item.get("DataClasses", []),
                    description = re.sub(r"<[^>]+>", "", item.get("Description", ""))[:100],
                )
                records.append(record)
                self.findings.append({
                    "type": "email_breach", "target": email,
                    **record.to_dict()
                })
        return records

    def check_pastes(self, email: str) -> List[Dict]:
        """Check if email appears in paste sites"""
        print(f"  [\033[36m*\033[0m] Checking paste sites: {email}")
        url  = HIBP_PASTE_URL.format(urllib.parse.quote(email))
        data = self._request(url)
        pastes = []
        if data and isinstance(data, list):
            for paste in data:
                entry = {
                    "source": paste.get("Source", ""),
                    "id":     paste.get("Id", ""),
                    "date":   paste.get("Date", ""),
                    "count":  paste.get("EmailCount", 0),
                }
                pastes.append(entry)
                self.findings.append({
                    "type": "paste_site", "target": email,
                    "severity": "HIGH", **entry,
                    "detail": f"Email found in {paste.get('Source','')} paste"
                })
        return pastes

    def check_password_pwned(self, password: str) -> int:
        """Check password hash prefix against HIBP Pwned Passwords (k-anonymity)"""
        sha1  = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        print(f"  [\033[36m*\033[0m] Checking password hash (k-anonymity)...")

        try:
            url = HIBP_PWNED_URL.format(prefix)
            req = urllib.request.Request(url, headers={"User-Agent": "NeonOS-DarkwebMonitor/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read().decode("utf-8")
                for line in body.splitlines():
                    parts = line.split(":")
                    if len(parts) == 2 and parts[0] == suffix:
                        count = int(parts[1])
                        self.findings.append({
                            "type": "pwned_password",
                            "severity": "CRITICAL" if count > 1000 else "HIGH",
                            "pwn_count": count,
                            "detail": f"Password found {count:,} times in breach databases"
                        })
                        return count
        except Exception as e:
            pass
        return 0

    def check_domain_breaches(self, domain: str) -> List[BreachRecord]:
        """Get all breaches related to a domain"""
        print(f"  [\033[36m*\033[0m] Checking domain breaches: {domain}")
        url  = HIBP_BREACHES_URL + f"?domain={urllib.parse.quote(domain)}"
        data = self._request(url)
        records = []
        if data and isinstance(data, list):
            for item in data:
                record = BreachRecord(
                    name        = item.get("Name", ""),
                    domain      = item.get("Domain", ""),
                    breach_date = item.get("BreachDate", ""),
                    pwn_count   = item.get("PwnCount", 0),
                    data_classes = item.get("DataClasses", []),
                )
                records.append(record)
                self.findings.append({"type": "domain_breach", "target": domain,
                                       **record.to_dict()})
        return records

    def monitor_report(self, targets: Dict, output_file: Optional[str] = None):
        """Generate comprehensive breach monitoring report"""
        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"

        print(f"\n  {'═'*70}")
        print(f"  BREACH INTELLIGENCE REPORT")
        print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  {'═'*70}")

        # Email results
        for email, data in targets.get("emails", {}).items():
            breaches = data.get("breaches", [])
            pastes   = data.get("pastes", [])
            print(f"\n  Email: {email}")
            if not breaches and not pastes:
                print(f"    \033[92m[✓] Not found in any known breaches.\033[0m")
            else:
                print(f"    Found in {len(breaches)} breach(es), {len(pastes)} paste(s)")
                for b in sorted(breaches, key=lambda x: x.severity if hasattr(x,'severity') else 'LOW'):
                    c = colors.get(b.severity, "")
                    print(f"\n    {c}[{b.severity}]\033[0m {b.name} ({b.breach_date})")
                    print(f"           {b.pwn_count:,} accounts | Data: {', '.join(b.data_classes[:4])}")
                for p in pastes:
                    print(f"\n    \033[31m[HIGH]\033[0m Paste: {p.get('source','')} — {p.get('date','')}")

        # Password check
        for check in targets.get("password_checks", []):
            count = check.get("count", 0)
            if count > 0:
                print(f"\n  Password: [REDACTED]")
                c = "\033[91m" if count > 1000 else "\033[31m"
                print(f"    {c}[PWNED]\033[0m Seen {count:,} times in breach databases")
                print(f"    This password should NEVER be used.")
            else:
                print(f"\n  Password: [REDACTED]")
                print(f"    \033[92m[✓] Not found in known password databases.\033[0m")

        # Domain results
        for domain, breaches in targets.get("domains", {}).items():
            print(f"\n  Domain: {domain}")
            if not breaches:
                print(f"    \033[92m[✓] No breaches found for this domain.\033[0m")
            else:
                total_accounts = sum(b.pwn_count for b in breaches)
                print(f"    {len(breaches)} breach(es) | {total_accounts:,} total accounts exposed")
                for b in sorted(breaches, key=lambda x: x.pwn_count, reverse=True)[:5]:
                    c = colors.get(b.severity, "")
                    print(f"    {c}[{b.severity}]\033[0m {b.name:<30} {b.pwn_count:>10,} accounts  ({b.breach_date})")

        print(f"\n  {'─'*70}")
        print(f"  Total findings: {len(self.findings)}")
        by_sev = {}
        for f in self.findings:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1
        print(f"  \033[91mCRIT:{by_sev.get('CRITICAL',0)}\033[0m  "
              f"\033[31mHIGH:{by_sev.get('HIGH',0)}\033[0m  "
              f"\033[33mMED:{by_sev.get('MEDIUM',0)}\033[0m  "
              f"\033[34mLOW:{by_sev.get('LOW',0)}\033[0m")
        print(f"  {'═'*70}\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"findings": self.findings,
                           "scan_time": datetime.now().isoformat()}, f, indent=2)
            print(f"  [\033[32m+\033[0m] Report saved: {output_file}")


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="NeonOS Dark Web & Breach Intelligence Monitor"
    )
    parser.add_argument("-e", "--email",    nargs="+", help="Email(s) to check")
    parser.add_argument("-d", "--domain",   nargs="+", help="Domain(s) to check")
    parser.add_argument("-p", "--password", help="Password to check (never logs it)")
    parser.add_argument("-k", "--api-key",  help="HIBP API key (required for email checks)")
    parser.add_argument("-o", "--output",   help="JSON output file")
    parser.add_argument("--no-pastes",      action="store_true", help="Skip paste site checks")
    args = parser.parse_args()

    if not any([args.email, args.domain, args.password]):
        parser.print_help()
        sys.exit(0)

    monitor = DarkwebMonitor(api_key=args.api_key)
    targets = {"emails": {}, "domains": {}, "password_checks": []}

    # Email checks
    if args.email:
        if not args.api_key:
            print("  [\033[33m!\033[0m] HIBP API key not provided (-k). Email breach checks require a paid key.")
            print("       Get one at: https://haveibeenpwned.com/API/Key\n")
        for email in args.email:
            breaches = monitor.check_email_breaches(email) if args.api_key else []
            pastes   = monitor.check_pastes(email) if (args.api_key and not args.no_pastes) else []
            targets["emails"][email] = {"breaches": breaches, "pastes": pastes}
            time.sleep(1.5)  # Rate limiting

    # Domain checks
    if args.domain:
        for domain in args.domain:
            breaches = monitor.check_domain_breaches(domain)
            targets["domains"][domain] = breaches
            time.sleep(1.5)

    # Password check (uses k-anonymity, password never sent in full)
    if args.password:
        count = monitor.check_password_pwned(args.password)
        targets["password_checks"].append({"count": count})

    monitor.monitor_report(targets, args.output)


if __name__ == "__main__":
    main()
