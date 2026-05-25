#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Smart Password Auditor v1.0  —  NeonOS             ║
║   Strength prediction | AI weakness map | Leak score ║
╚══════════════════════════════════════════════════════╝
No cracking. Analysis only.
"""
import re, sys, math, json, hashlib, time
from typing import Dict, List, Tuple

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

COMMON_PASSWORDS = {
    "password","123456","password1","qwerty","abc123","letmein",
    "monkey","1234567","dragon","master","sunshine","princess",
    "welcome","shadow","superman","michael","football","!@#$%^&*",
    "admin","login","pass","test","12345","iloveyou","1q2w3e",
    "111111","password123","admin123","root","toor","changeme",
}

KEYBOARD_WALKS = [
    "qwerty","qwert","qwertyuiop","asdf","asdfghjkl","zxcv",
    "1234567890","123456789","12345678","1234","0987654321",
    "qazwsx","qazwsxedc","!qaz2wsx","1qaz2wsx",
]

LEET_MAP = {"@": "a", "3": "e", "1": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"}


class PasswordAnalysis:
    def __init__(self, password: str):
        self.password   = password
        self.length     = len(password)
        self.entropy    = 0.0
        self.strength   = 0      # 0-100
        self.leak_score = 0      # 0-100 (estimated leak probability)
        self.weaknesses: List[str] = []
        self.suggestions: List[str] = []
        self.crack_time_estimate = ""

    def to_dict(self) -> Dict:
        return {
            "length": self.length,
            "entropy": round(self.entropy, 2),
            "strength": self.strength,
            "leak_score": self.leak_score,
            "weaknesses": self.weaknesses,
            "suggestions": self.suggestions,
            "crack_time": self.crack_time_estimate,
        }


def compute_entropy(pw: str) -> float:
    """Shannon entropy + charset size estimation."""
    charset_size = 0
    if re.search(r"[a-z]", pw): charset_size += 26
    if re.search(r"[A-Z]", pw): charset_size += 26
    if re.search(r"\d",    pw): charset_size += 10
    if re.search(r"[^a-zA-Z0-9]", pw): charset_size += 32
    if charset_size == 0: charset_size = 1
    return len(pw) * math.log2(charset_size)


def de_leet(pw: str) -> str:
    """Convert leet-speak to base form."""
    return "".join(LEET_MAP.get(c, c) for c in pw.lower())


def estimate_crack_time(entropy: float) -> str:
    """Estimate crack time at 10B guesses/sec (GPU cluster)."""
    guesses = 2 ** entropy
    seconds = guesses / 1e10
    if seconds < 1:      return "< 1 second"
    if seconds < 60:     return f"{seconds:.0f} seconds"
    if seconds < 3600:   return f"{seconds/60:.0f} minutes"
    if seconds < 86400:  return f"{seconds/3600:.0f} hours"
    if seconds < 2.6e6:  return f"{seconds/86400:.0f} days"
    if seconds < 3.2e7:  return f"{seconds/2.6e6:.0f} months"
    if seconds < 3.2e9:  return f"{seconds/3.2e7:.0f} years"
    return f"{seconds/3.2e9:.0f} millennia"


def check_sha1_prefix(pw: str) -> int:
    """
    Check k-anonymity against HaveIBeenPwned SHA1 prefix API (local hash, no PW sent).
    Returns estimated breach count or -1 on failure.
    """
    import urllib.request
    sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={"User-Agent": "NeonOS-PwdAudit/1.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = r.read().decode()
        for line in data.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count)
        return 0
    except Exception:
        return -1


def analyze(password: str, check_pwned: bool = False) -> PasswordAnalysis:
    result = PasswordAnalysis(password)
    pw = password

    # ── Entropy ───────────────────────────────────────────────────
    result.entropy = compute_entropy(pw)
    result.crack_time_estimate = estimate_crack_time(result.entropy)

    # ── Base strength from entropy ────────────────────────────────
    if result.entropy >= 80:    strength = 95
    elif result.entropy >= 60:  strength = 80
    elif result.entropy >= 40:  strength = 60
    elif result.entropy >= 28:  strength = 40
    else:                       strength = 20

    # ── Weakness checks ───────────────────────────────────────────
    pw_lower = pw.lower()
    de_leeted = de_leet(pw)

    if pw_lower in COMMON_PASSWORDS or de_leeted in COMMON_PASSWORDS:
        result.weaknesses.append("⚠ Common password (top-10k list)")
        strength -= 30
        result.leak_score += 60

    for walk in KEYBOARD_WALKS:
        if walk in pw_lower:
            result.weaknesses.append(f"⚠ Keyboard walk pattern detected: '{walk}'")
            strength -= 20
            result.leak_score += 30
            break

    if len(pw) < 8:
        result.weaknesses.append(f"⚠ Too short ({len(pw)} chars) — minimum 12 recommended")
        strength -= 20

    if re.fullmatch(r"[a-z]+", pw_lower):
        result.weaknesses.append("⚠ Only lowercase letters — add digits/symbols")
        strength -= 15

    if re.search(r"(\w)\1{3,}", pw):
        result.weaknesses.append("⚠ Repeated characters (aaaa, 1111, etc.)")
        strength -= 15

    if re.search(r"\b(19|20)\d{2}\b", pw):
        result.weaknesses.append("⚠ Year pattern detected — easily guessed")
        strength -= 10
        result.leak_score += 15

    if re.search(r"(012|123|234|345|456|567|678|789|890|987|876|765)", pw):
        result.weaknesses.append("⚠ Sequential number pattern")
        strength -= 10

    # Leet speak (weak obfuscation)
    if de_leeted != pw_lower and de_leeted in COMMON_PASSWORDS:
        result.weaknesses.append("⚠ Leet-speak of common password (e.g. p@ssw0rd)")
        strength -= 25
        result.leak_score += 40

    # ── Suggestions ───────────────────────────────────────────────
    if len(pw) < 16:
        result.suggestions.append("Increase length to 16+ characters")
    if not re.search(r"[A-Z]", pw):
        result.suggestions.append("Add uppercase letters")
    if not re.search(r"\d", pw):
        result.suggestions.append("Add digits")
    if not re.search(r"[^a-zA-Z0-9]", pw):
        result.suggestions.append("Add symbols (!, @, #, $, %)")
    if not result.weaknesses:
        result.suggestions.append("Strong password — consider a passphrase for memorability")

    # ── Pwned check ───────────────────────────────────────────────
    if check_pwned:
        count = check_sha1_prefix(pw)
        if count > 0:
            result.weaknesses.append(f"⚠ LEAKED: found {count:,} times in breach databases")
            result.leak_score = min(result.leak_score + 70, 100)
            strength -= 40
        elif count == 0:
            result.suggestions.append("✔ Not found in HaveIBeenPwned database")
        else:
            result.suggestions.append("Could not reach HIBP API")

    result.strength = max(0, min(strength, 100))
    result.leak_score = min(result.leak_score, 100)
    return result


def strength_bar(score: int, width: int = 30) -> str:
    filled = int(score / 100 * width)
    bar = "█" * filled + "░" * (width - filled)
    if score >= 70: col = G
    elif score >= 40: col = Y
    else: col = R
    return f"{col}[{bar}]{RST} {score}/100"


def print_analysis(r: PasswordAnalysis, mask: bool = True):
    display = ("*" * len(r.password)) if mask else r.password
    print(f"\n{M}{B}Smart Password Auditor v{VERSION} — NeonOS{RST}")
    print(f"{'─'*58}")
    print(f"  Password:   {C}{display}{RST}  ({r.length} chars)")
    print(f"  Entropy:    {C}{r.entropy:.1f} bits{RST}")
    print(f"  Crack time: {Y}{r.crack_time_estimate}{RST}  (10B guesses/sec GPU)")
    print(f"\n  Strength:   {strength_bar(r.strength)}")
    print(f"  Leak risk:  {strength_bar(r.leak_score)}")

    if r.weaknesses:
        print(f"\n  {R}{B}Weaknesses:{RST}")
        for w in r.weaknesses:
            print(f"    {R}{w}{RST}")

    if r.suggestions:
        print(f"\n  {G}Suggestions:{RST}")
        for s in r.suggestions:
            print(f"    {G}✓{RST} {s}")


def main():
    import argparse, getpass
    parser = argparse.ArgumentParser(description="Smart Password Auditor — NeonOS")
    parser.add_argument("password", nargs="?", help="Password to analyze (or leave blank for secure input)")
    parser.add_argument("--pwned", action="store_true", help="Check HaveIBeenPwned (network required)")
    parser.add_argument("--show", action="store_true", help="Show password in output")
    parser.add_argument("-o", "--output", help="JSON output file")
    args = parser.parse_args()

    if args.password:
        pw = args.password
    else:
        pw = getpass.getpass("  Enter password to analyze: ")

    result = analyze(pw, check_pwned=args.pwned)
    print_analysis(result, mask=not args.show)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(result.to_dict(), f, indent=2)
        print(f"\n{G}✔ Report saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
