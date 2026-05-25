#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Web Risk Analyzer v1.0  —  NeonOS                  ║
║   Phishing prediction | UI spoof | Script scoring    ║
╚══════════════════════════════════════════════════════╝
"""
import re, sys, json, urllib.request, urllib.parse, socket, ssl, time
from datetime import datetime
from typing import Dict, List, Tuple

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

# ── Phishing Indicators ────────────────────────────────────────────
PHISHING_KEYWORDS = [
    "verify-account", "login-secure", "account-suspended",
    "update-billing", "confirm-identity", "secure-login",
    "paypal-", "amazon-", "google-secure", "apple-id-",
    "bank-login", "signin-", "password-reset", "unlock-account",
]

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan"}
TRUSTED_DOMAINS = {
    "google.com", "facebook.com", "amazon.com", "apple.com",
    "microsoft.com", "github.com", "paypal.com", "twitter.com",
    "linkedin.com", "instagram.com",
}

# ── Script Behavior Patterns ───────────────────────────────────────
SCRIPT_RISK_PATTERNS = [
    (r"eval\(", 20, "eval() — dynamic code execution"),
    (r"document\.write\(", 10, "document.write — injection risk"),
    (r"setTimeout.*eval", 25, "Deferred eval — obfuscation"),
    (r"atob\(", 15, "Base64 decode — potential payload"),
    (r"String\.fromCharCode", 20, "Char encoding — obfuscation"),
    (r"window\[.+\]\(", 20, "Computed method call — obfuscation"),
    (r"new Function\(", 25, "Dynamic function — code injection"),
    (r"unescape\(", 15, "Unescape — shellcode pattern"),
    (r"crypto\.subtle", 5, "Crypto API — crypto-jacking risk"),
    (r"navigator\.sendBeacon", 10, "Beacon tracking"),
    (r"fetch.*then.*eval", 30, "Fetch + eval chain — RCE pattern"),
    (r"WebSocket\(", 8, "WebSocket — C2 channel risk"),
    (r"localStorage\[.+\]", 5, "Local storage access"),
    (r"document\.cookie", 10, "Cookie access — session theft risk"),
    (r"innerHTML\s*=", 8, "innerHTML write — XSS risk"),
]

# ── UI Spoof Patterns ──────────────────────────────────────────────
UI_SPOOF_PATTERNS = [
    (r"position:\s*fixed", 5, "Fixed overlay — UI spoof"),
    (r"z-index:\s*9\d{3,}", 10, "Extreme z-index — overlay attack"),
    (r"opacity:\s*0\.0*[01]", 10, "Near-transparent element — clickjacking"),
    (r"pointer-events:\s*none", 8, "Event blocking — overlay deception"),
    (r"cursor:\s*none", 10, "Hidden cursor — UI deception"),
    (r"user-select:\s*none", 3, "Text selection blocked"),
]


class WebRiskResult:
    def __init__(self, url: str):
        self.url = url
        self.domain = ""
        self.ip = ""
        self.phishing_score = 0
        self.script_score = 0
        self.ui_spoof_score = 0
        self.ssl_ok = False
        self.findings: List[Dict] = []
        self.total_risk = 0

    def add(self, category: str, weight: int, detail: str):
        self.findings.append({"category": category, "weight": weight, "detail": detail})


def extract_domain(url: str) -> str:
    m = re.search(r"https?://([^/?\s]+)", url)
    return m.group(1).lower() if m else url.lower()


def check_ssl(domain: str) -> Tuple[bool, str]:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            cert = s.getpeercert()
            exp = cert.get("notAfter", "")
            return True, exp
    except ssl.SSLCertVerificationError as e:
        return False, f"Invalid cert: {e}"
    except Exception as e:
        return False, str(e)


def fetch_content(url: str, timeout: int = 8) -> str:
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (NeonOS WebRiskAnalyzer/1.0)"}
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.read(50_000).decode(errors="ignore")
    except Exception as e:
        return ""


def analyze_url(url: str) -> WebRiskResult:
    if not url.startswith("http"):
        url = "https://" + url

    result = WebRiskResult(url)
    result.domain = extract_domain(url)

    # ── Resolve IP ────────────────────────────────────────────────
    try:
        result.ip = socket.gethostbyname(result.domain)
    except Exception:
        result.ip = "unresolvable"
        result.add("DNS", 20, "Domain does not resolve — likely fake")

    # ── SSL check ─────────────────────────────────────────────────
    ssl_ok, ssl_detail = check_ssl(result.domain)
    result.ssl_ok = ssl_ok
    if not ssl_ok:
        result.add("SSL", 25, f"SSL failure: {ssl_detail}")

    # ── Phishing URL analysis ─────────────────────────────────────
    url_lower = url.lower()
    for kw in PHISHING_KEYWORDS:
        if kw in url_lower:
            result.add("PHISHING", 30, f"Phishing keyword in URL: '{kw}'")
            result.phishing_score += 30

    for tld in SUSPICIOUS_TLDS:
        if result.domain.endswith(tld):
            result.add("PHISHING", 20, f"Suspicious TLD: {tld}")
            result.phishing_score += 20

    # Check for brand impersonation
    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split(".")[0]
        if brand in result.domain and trusted not in result.domain:
            result.add("PHISHING", 35, f"Impersonates '{trusted}' (domain: {result.domain})")
            result.phishing_score += 35

    # Hyphens in domain (typosquatting signal)
    if result.domain.count("-") >= 2:
        result.add("PHISHING", 10, f"Many hyphens in domain: {result.domain}")
        result.phishing_score += 10

    # ── Content analysis ──────────────────────────────────────────
    content = fetch_content(url)
    if content:
        # Script behavior
        for pattern, weight, desc in SCRIPT_RISK_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                result.add("SCRIPT", weight, desc)
                result.script_score += weight

        # UI spoof
        for pattern, weight, desc in UI_SPOOF_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                result.add("UI_SPOOF", weight, desc)
                result.ui_spoof_score += weight

        # Hidden iframes
        if re.search(r'<iframe[^>]+(?:width="0"|height="0"|display:none)', content, re.I):
            result.add("UI_SPOOF", 30, "Hidden iframe detected — clickjacking risk")
            result.ui_spoof_score += 30

    result.total_risk = min(
        result.phishing_score + result.script_score + result.ui_spoof_score +
        (0 if ssl_ok else 25), 100
    )
    return result


def risk_color(score: int) -> str:
    if score >= 70: return R + B
    if score >= 40: return Y
    if score >= 20: return C
    return G


def risk_label(score: int) -> str:
    if score >= 70: return "DANGEROUS"
    if score >= 40: return "HIGH RISK"
    if score >= 20: return "SUSPICIOUS"
    return "LOW RISK"


def print_result(r: WebRiskResult):
    rc = risk_color(r.total_risk)
    print(f"\n{M}{B}Web Risk Analyzer v{VERSION} — NeonOS{RST}")
    print(f"{'─'*58}")
    print(f"  URL:    {C}{r.url}{RST}")
    print(f"  Domain: {C}{r.domain}{RST}  IP: {DIM}{r.ip}{RST}")
    print(f"  SSL:    {'✔ OK' if r.ssl_ok else R+'✘ FAILED'+RST}")
    print(f"\n  {rc}Overall Risk: {r.total_risk}/100 — {risk_label(r.total_risk)}{RST}")

    scores = [
        ("Phishing Score",  r.phishing_score,  60),
        ("Script Risk",     r.script_score,     60),
        ("UI Spoof Risk",   r.ui_spoof_score,   60),
    ]
    for label, score, max_score in scores:
        bar_len = int(score / max_score * 30) if max_score else 0
        bar = "█" * bar_len + "░" * (30 - bar_len)
        col = risk_color(score)
        print(f"  {label:<18} {col}[{bar}]{RST} {score}")

    if r.findings:
        print(f"\n  {Y}Findings:{RST}")
        for f in sorted(r.findings, key=lambda x: -x["weight"]):
            col = risk_color(f["weight"])
            print(f"    {col}[{f['category']:8}  +{f['weight']:3}]{RST}  {f['detail']}")
    else:
        print(f"\n  {G}✔ No significant risks found.{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Web Risk Analyzer — NeonOS")
    parser.add_argument("url", help="URL to analyze")
    parser.add_argument("-o", "--output", help="JSON output file")
    args = parser.parse_args()

    result = analyze_url(args.url)
    print_result(result)

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "url": result.url, "domain": result.domain, "ip": result.ip,
                "ssl_ok": result.ssl_ok, "total_risk": result.total_risk,
                "phishing_score": result.phishing_score,
                "script_score": result.script_score,
                "ui_spoof_score": result.ui_spoof_score,
                "findings": result.findings,
            }, f, indent=2)
        print(f"\n{G}✔ Report saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
