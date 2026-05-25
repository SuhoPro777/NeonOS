#!/usr/bin/env python3
"""
NeonOS PhishSim - Phishing Campaign Simulator & Awareness Tool
Generates phishing reports, analyzes URLs, detects lookalike domains
For authorized security awareness training ONLY.
"""

import re
import sys
import json
import socket
import argparse
import urllib.parse
import urllib.request
import difflib
from typing import List, Dict, Optional, Tuple
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 ___ _    _    _    ___ _       
| _ \ |_ (_)__| |_ / __(_)_ __  
|  _/ ' \| (_-< ' \\__ \ | '  \ 
|_| |_||_|_/__/_||_|___/_|_|_|_|
  NeonOS PhishSim v{} — Phishing Analysis & Awareness Tool
  [FOR AUTHORIZED SECURITY AWARENESS TRAINING ONLY]
""".format(VERSION)

# Trusted domains for lookalike detection
TRUSTED_DOMAINS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "facebook.com", "twitter.com", "linkedin.com", "github.com",
    "paypal.com", "netflix.com", "instagram.com", "youtube.com",
    "office.com", "outlook.com", "gmail.com", "yahoo.com",
    "dropbox.com", "slack.com", "zoom.us", "cloudflare.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
]

# Homoglyph character map (Unicode lookalikes)
HOMOGLYPHS = {
    'a': ['а','α','@'],  'b': ['ƅ','ḃ'],  'c': ['с','ϲ'],
    'd': ['ԁ','ḋ'],      'e': ['е','ё','ε'], 'g': ['ɡ','ġ'],
    'i': ['і','ї','ı'],  'l': ['ӏ','ḷ','|'], 'm': ['м','ṁ'],
    'n': ['ṅ','η'],      'o': ['о','ο','0'], 'p': ['р','ρ'],
    'r': ['г','ṙ'],      's': ['ѕ','ṡ','$'], 't': ['т','ṫ'],
    'u': ['υ','ü'],      'v': ['ν','ṿ'],     'w': ['ω','ẇ'],
    'x': ['х','×'],      'y': ['у','γ'],     'z': ['ζ','ż'],
}

# Phishing indicator keywords
PHISHING_KEYWORDS = {
    "urgent": "MEDIUM", "verify": "MEDIUM", "suspended": "HIGH",
    "confirm": "LOW", "update": "LOW", "account": "LOW",
    "security": "LOW", "login": "LOW", "password": "HIGH",
    "click here": "MEDIUM", "limited time": "HIGH", "act now": "HIGH",
    "your account": "MEDIUM", "unusual activity": "HIGH",
    "validate": "MEDIUM", "expire": "HIGH", "unauthorized": "HIGH",
    "blocked": "HIGH", "locked": "HIGH", "won": "HIGH",
    "prize": "HIGH", "congratulations": "MEDIUM", "selected": "MEDIUM",
    "claim": "HIGH", "free": "MEDIUM", "bitcoin": "HIGH",
    "crypto": "MEDIUM", "wire transfer": "CRITICAL", "gift card": "CRITICAL",
}

# Suspicious URL patterns
SUSPICIOUS_URL_PATTERNS = [
    (re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),
     "HIGH", "IP address instead of domain"),
    (re.compile(r"https?://[^/]+@"),
     "CRITICAL", "Credentials in URL (user@host)"),
    (re.compile(r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|is\.gd|shorte\.st"),
     "HIGH", "URL shortener — hides true destination"),
    (re.compile(r"\.tk$|\.ml$|\.ga$|\.cf$|\.gq$"),
     "HIGH", "Free TLD domain — common in phishing"),
    (re.compile(r"secure.*login|login.*secure|account.*verify|verify.*account",
                re.IGNORECASE),
     "HIGH", "Suspicious path combining security words"),
    (re.compile(r"https?://[^/]*\.(ru|cn|pk|ng|xyz|top|click|link|work|download)",
                re.IGNORECASE),
     "MEDIUM", "High-risk TLD associated with phishing"),
    (re.compile(r"paypal.*\.(?!com)|microsoft.*\.(?!com)|apple.*\.(?!com)|"
                r"amazon.*\.(?!com)|google.*\.(?!com)", re.IGNORECASE),
     "CRITICAL", "Brand name in subdomain — likely spoofing"),
    (re.compile(r"--"),
     "MEDIUM", "Double hyphen in domain — often used in phishing"),
    (re.compile(r"%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}"),
     "HIGH", "Heavy URL encoding — obfuscation attempt"),
    (re.compile(r"data:text/html"),
     "CRITICAL", "Data URI — used to bypass URL filters"),
]

class URLAnalyzer:
    def __init__(self, url: str):
        self.url = url
        self.findings: List[Dict] = []
        self.score = 0  # Risk score 0-100

    def _add(self, sev: str, title: str, detail: str):
        weights = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 15, "LOW": 5}
        self.score += weights.get(sev, 0)
        self.findings.append({"severity": sev, "title": title, "detail": detail})

    def parse_url(self) -> Optional[urllib.parse.ParseResult]:
        try:
            p = urllib.parse.urlparse(self.url)
            if not p.scheme:
                p = urllib.parse.urlparse("http://" + self.url)
            return p
        except Exception:
            return None

    def check_lookalike(self, domain: str) -> Optional[Tuple[str, float]]:
        """Check if domain is a lookalike of a trusted domain"""
        # Strip TLD for comparison
        domain_base = re.sub(r"\.[a-z]{2,6}$", "", domain.lower().split(".")[-2] + "." +
                             domain.lower().split(".")[-1] if "." in domain else domain)
        for trusted in TRUSTED_DOMAINS:
            trusted_base = trusted.rsplit(".", 1)[0]
            ratio = difflib.SequenceMatcher(None, domain_base, trusted_base).ratio()
            if ratio >= 0.75 and domain.lower() != trusted:
                return trusted, ratio
        return None

    def check_homoglyphs(self, domain: str) -> List[str]:
        """Detect homoglyph substitutions"""
        found = []
        for char, variants in HOMOGLYPHS.items():
            for variant in variants:
                if variant in domain:
                    found.append(f"'{variant}' looks like '{char}'")
        return found

    def analyze(self) -> Dict:
        parsed = self.parse_url()
        if not parsed:
            return {"url": self.url, "error": "Cannot parse URL", "findings": []}

        domain = parsed.netloc or parsed.path
        path   = parsed.path
        scheme = parsed.scheme

        # HTTPS check
        if scheme == "http":
            self._add("HIGH", "HTTP (no encryption)", "Login/payment pages should use HTTPS")
        elif not scheme:
            self._add("MEDIUM", "No scheme specified", "URL missing http/https scheme")

        # Pattern checks
        for pattern, sev, desc in SUSPICIOUS_URL_PATTERNS:
            if pattern.search(self.url):
                self._add(sev, desc, f"Matched in: {self.url[:60]}")

        # Lookalike detection
        lookalike = self.check_lookalike(domain)
        if lookalike:
            trusted, ratio = lookalike
            self._add("CRITICAL", f"Lookalike domain detected",
                       f"'{domain}' resembles '{trusted}' ({ratio:.0%} similarity)")

        # Homoglyphs
        homoglyph_hits = self.check_homoglyphs(domain)
        for hit in homoglyph_hits:
            self._add("CRITICAL", "Homoglyph character detected",
                       f"Domain contains: {hit}")

        # Long domain
        if len(domain) > 40:
            self._add("MEDIUM", "Unusually long domain",
                       f"Domain length: {len(domain)} chars — may hide true destination")

        # Subdomain depth
        parts = domain.split(".")
        if len(parts) > 4:
            self._add("MEDIUM", "Deep subdomain structure",
                       f"{len(parts)-2} subdomain levels — {domain}")

        # Phishing keywords in URL
        url_lower = self.url.lower()
        for kw, sev in PHISHING_KEYWORDS.items():
            if kw in url_lower:
                self._add(sev, f"Phishing keyword: '{kw}'",
                           f"Keyword found in URL")
                break

        self.score = min(100, self.score)
        risk = ("CRITICAL" if self.score >= 70 else
                "HIGH"     if self.score >= 50 else
                "MEDIUM"   if self.score >= 30 else
                "LOW"      if self.score >= 10 else "SAFE")

        return {
            "url": self.url, "domain": domain, "scheme": scheme,
            "risk_score": self.score, "risk_level": risk,
            "findings": self.findings,
            "scan_time": datetime.now().isoformat(),
        }


def analyze_email_content(content: str) -> List[Dict]:
    """Analyze email body for phishing indicators"""
    findings = []
    content_lower = content.lower()

    for kw, sev in PHISHING_KEYWORDS.items():
        if kw in content_lower:
            findings.append({"severity": sev, "indicator": kw,
                              "type": "phishing_keyword"})

    # Extract URLs
    urls = re.findall(r"https?://[^\s<>\"']+", content)
    for url in urls[:10]:
        analyzer = URLAnalyzer(url)
        result = analyzer.analyze()
        if result.get("risk_score", 0) >= 20:
            findings.append({"severity": result["risk_level"],
                              "indicator": url[:60],
                              "type": "suspicious_url",
                              "score": result["risk_score"]})

    # Grammar/urgency patterns
    urgency = re.findall(r"within \d+ hours?|immediately|urgent|right now|expires",
                          content, re.IGNORECASE)
    if urgency:
        findings.append({"severity": "HIGH",
                          "indicator": f"Urgency language: {', '.join(urgency[:3])}",
                          "type": "social_engineering"})

    # Generic greeting
    if re.search(r"dear (customer|user|client|member|account holder)", content, re.IGNORECASE):
        findings.append({"severity": "MEDIUM",
                          "indicator": "Generic greeting (not personalized)",
                          "type": "phishing_pattern"})

    return findings


def generate_awareness_report(target_domain: str) -> str:
    """Generate a phishing awareness training template (educational)"""
    report = f"""
╔═══════════════════════════════════════════════════════════════╗
║       PHISHING AWARENESS TRAINING REPORT                     ║
║       Target Domain: {target_domain:<38} ║
║       Generated: {datetime.now().strftime('%Y-%m-%d %H:%M'):<42} ║
╚═══════════════════════════════════════════════════════════════╝

PHISHING INDICATORS TO LOOK FOR:
─────────────────────────────────
1. SENDER ADDRESS SPOOFING
   • Check if "From:" matches the actual sending domain
   • Watch for: paypa1.com, microsofft.com, app1e.com
   • Tip: Hover over sender before clicking anything

2. URGENCY & FEAR TACTICS
   • "Your account will be suspended in 24 hours"
   • "Unauthorized access detected — verify immediately"
   • "Your package could not be delivered"
   • Legitimate organizations rarely demand immediate action

3. SUSPICIOUS LINKS
   • Hover before clicking — check URL in status bar
   • Watch for: ip-address URLs, URL shorteners, misspelled domains
   • HTTPS doesn't guarantee safety — phishing sites use SSL too

4. ATTACHMENT RISKS
   • .docm, .xlsm — macro-enabled documents
   • Password-protected ZIPs — evade email scanners
   • .iso, .img files — recent delivery mechanism

5. GENERIC GREETINGS
   • "Dear Customer" instead of your name
   • "Dear Valued Member" — lacks personalization

REPORTING PROCEDURE:
────────────────────
If you receive a suspicious email:
  1. Do NOT click any links
  2. Do NOT download attachments
  3. Forward to: security@{target_domain}
  4. Delete from your inbox

WHAT TO DO IF YOU CLICKED:
───────────────────────────
  1. Disconnect from network immediately
  2. Change your password from a clean device
  3. Contact IT Security: +X-XXX-XXX-XXXX
  4. Document: time, URL clicked, data entered

"""
    return report


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="NeonOS PhishSim — Phishing Analysis & Awareness Tool\n"
                    "AUTHORIZED USE ONLY: For security awareness training programs.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="cmd")

    # URL analysis
    p_url = sub.add_parser("url", help="Analyze URL for phishing indicators")
    p_url.add_argument("url", help="URL to analyze")
    p_url.add_argument("-o", "--output", help="JSON output file")

    # Bulk URL check
    p_bulk = sub.add_parser("bulk", help="Analyze multiple URLs from file")
    p_bulk.add_argument("file", help="Text file with one URL per line")
    p_bulk.add_argument("-o", "--output", help="JSON output file")

    # Email analysis
    p_email = sub.add_parser("email", help="Analyze email content")
    p_email.add_argument("file", help="Email text file to analyze")

    # Awareness report
    p_report = sub.add_parser("report", help="Generate awareness training report")
    p_report.add_argument("domain", help="Your organization's domain")
    p_report.add_argument("-o", "--output", help="Save report to file")

    args = parser.parse_args()

    colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
              "MEDIUM": "\033[33m", "LOW": "\033[34m", "SAFE": "\033[32m"}
    reset = "\033[0m"

    if args.cmd == "url":
        print(f"\n  [\033[36m*\033[0m] Analyzing URL: {args.url}\n")
        result = URLAnalyzer(args.url).analyze()
        c = colors.get(result["risk_level"], "")
        print(f"  {'═'*60}")
        print(f"  Risk Level : {c}{result['risk_level']}\033[0m  ({result['risk_score']}/100)")
        print(f"  Domain     : {result.get('domain', 'N/A')}")
        print(f"  Scheme     : {result.get('scheme', 'N/A')}")
        if result["findings"]:
            print(f"\n  Indicators ({len(result['findings'])}):")
            for f in result["findings"]:
                fc = colors.get(f["severity"], "")
                print(f"    {fc}[{f['severity']}]\033[0m {f['title']}: {f['detail']}")
        else:
            print(f"\n  \033[92m[✓] No phishing indicators detected.\033[0m")
        print(f"  {'═'*60}\n")

        if args.output:
            with open(args.output, "w") as f:
                json.dump(result, f, indent=2)

    elif args.cmd == "bulk":
        try:
            with open(args.file) as f:
                urls = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except Exception as e:
            print(f"  [!] {e}"); sys.exit(1)

        print(f"\n  Analyzing {len(urls)} URLs...\n")
        results = []
        for url in urls:
            r = URLAnalyzer(url).analyze()
            results.append(r)
            c = colors.get(r["risk_level"], "")
            print(f"  {c}[{r['risk_level']:<8}]\033[0m {r['risk_score']:>3}/100  {url[:55]}")

        print(f"\n  {'═'*60}")
        high_risk = sum(1 for r in results if r["risk_score"] >= 50)
        print(f"  Total: {len(results)}  High-risk: {high_risk}")

        if args.output:
            with open(args.output, "w") as f:
                json.dump(results, f, indent=2)
            print(f"  Saved: {args.output}")

    elif args.cmd == "email":
        try:
            with open(args.file) as f:
                content = f.read()
        except Exception as e:
            print(f"  [!] {e}"); sys.exit(1)

        print(f"\n  [\033[36m*\033[0m] Analyzing email content ({len(content)} chars)\n")
        findings = analyze_email_content(content)

        if not findings:
            print("  \033[92m[✓] No phishing indicators found.\033[0m")
        else:
            print(f"  Found {len(findings)} indicators:")
            for f in findings:
                c = colors.get(f["severity"], "")
                print(f"    {c}[{f['severity']}]\033[0m [{f['type']}] {f['indicator']}")
        print()

    elif args.cmd == "report":
        report = generate_awareness_report(args.domain)
        print(report)
        if args.output:
            with open(args.output, "w") as f:
                f.write(report)
            print(f"  [\033[32m+\033[0m] Saved: {args.output}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
