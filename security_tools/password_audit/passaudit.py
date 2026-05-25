#!/usr/bin/env python3
"""
NeonOS PassAudit - Password Security Auditor
Analyzes password files, checks strength, detects common passwords, entropy
"""

import hashlib
import re
import sys
import math
import json
import argparse
import string
from typing import List, Dict, Tuple, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 ___                 _         _ _ _   
| _ \__ _ ______ / \ _  _ __| (_)_ __ 
|  _/ _` (_-<_-</ _ \ || / _` | | |  _|
|_| \__,_/__/__/_/ \_\_,_\__,_|_|_|   
  NeonOS PassAudit v{} — Password Security Auditor
""".format(VERSION)

# Top 100 most common passwords
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "1234567890", "qwerty", "abc123", "football", "iloveyou", "admin",
    "letmein", "monkey", "1234", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "1234567890", "michael", "superman", "batman",
    "dragon", "hello", "charlie", "donald", "password1", "qwerty123",
    "princess", "sunshine", "trustno1", "pass", "test", "root", "toor",
    "user", "login", "pass123", "welcome", "access", "default", "secret",
    "123abc", "azerty", "000000", "111111", "222222", "333333", "555555",
    "777777", "888888", "999999", "1111111", "11111111", "123123", "654321",
    "asdfgh", "zxcvbn", "qazwsx", "qweasd", "1q2w3e", "1q2w3e4r",
}

# Character set entropy sources
CHARSETS = [
    (string.ascii_lowercase, 26),
    (string.ascii_uppercase, 26),
    (string.digits, 10),
    (string.punctuation, 32),
]

def entropy(password: str) -> float:
    """Shannon entropy of password"""
    pool_size = 0
    for chars, size in CHARSETS:
        if any(c in chars for c in password):
            pool_size += size
    if pool_size == 0: return 0.0
    return math.log2(pool_size) * len(password)

def strength_score(password: str) -> Tuple[int, str, List[str]]:
    """
    Returns (score 0-100, label, issues[])
    """
    issues = []
    score  = 0

    if len(password) >= 8:  score += 10
    if len(password) >= 12: score += 15
    if len(password) >= 16: score += 15
    if len(password) >= 20: score += 10
    else:
        issues.append(f"Too short ({len(password)} chars, minimum recommended: 12)")

    has_lower  = bool(re.search(r"[a-z]", password))
    has_upper  = bool(re.search(r"[A-Z]", password))
    has_digit  = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    if has_lower:  score += 5
    if has_upper:  score += 5
    if has_digit:  score += 10
    if has_symbol: score += 15

    if not has_upper:  issues.append("No uppercase letters")
    if not has_lower:  issues.append("No lowercase letters")
    if not has_digit:  issues.append("No digits")
    if not has_symbol: issues.append("No special characters")

    # Common password penalty
    if password.lower() in COMMON_PASSWORDS:
        score -= 50
        issues.append("Matches a common password list")

    # Repeated chars
    if re.search(r"(.)\1{2,}", password):
        score -= 10
        issues.append("Contains repeated characters (e.g. aaa)")

    # Sequential
    seq = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl"]
    for s in seq:
        for i in range(len(s) - 3):
            if s[i:i+4] in password.lower():
                score -= 10
                issues.append(f"Contains sequential pattern: {s[i:i+4]}")
                break

    # Entropy
    ent = entropy(password)
    if ent >= 60: score += 20
    elif ent >= 40: score += 10
    else:
        issues.append(f"Low entropy: {ent:.1f} bits (target: 60+)")

    score = max(0, min(100, score))
    if   score >= 80: label = "\033[92mSTRONG\033[0m"
    elif score >= 60: label = "\033[32mGOOD\033[0m"
    elif score >= 40: label = "\033[33mFAIR\033[0m"
    elif score >= 20: label = "\033[31mWEAK\033[0m"
    else:             label = "\033[91mVERY WEAK\033[0m"

    return score, label, issues

def crack_time_estimate(password: str) -> str:
    """Rough offline crack time estimate (10B guesses/sec GPU)"""
    pool = 0
    for chars, size in CHARSETS:
        if any(c in chars for c in password):
            pool += size
    if pool == 0: return "instant"
    combos = pool ** len(password)
    rate   = 10_000_000_000  # 10 billion/sec
    secs   = combos / rate / 2  # average half keyspace

    if   secs < 1:           return "instant"
    elif secs < 60:          return f"{secs:.0f} seconds"
    elif secs < 3600:        return f"{secs/60:.0f} minutes"
    elif secs < 86400:       return f"{secs/3600:.0f} hours"
    elif secs < 2592000:     return f"{secs/86400:.0f} days"
    elif secs < 31536000:    return f"{secs/2592000:.0f} months"
    elif secs < 3.15e10:     return f"{secs/31536000:.0f} years"
    else:                    return "centuries+"

def check_hash_type(h: str) -> str:
    """Identify hash type by length/format"""
    h = h.strip()
    if re.match(r"^\$2[aby]\$\d+\$", h):    return "bcrypt"
    if re.match(r"^\$argon2", h):            return "argon2"
    if re.match(r"^\$6\$", h):               return "sha512crypt"
    if re.match(r"^\$5\$", h):               return "sha256crypt"
    if re.match(r"^\$1\$", h):               return "md5crypt (WEAK)"
    if re.match(r"^[0-9a-fA-F]{32}$", h):   return "MD5 (WEAK)"
    if re.match(r"^[0-9a-fA-F]{40}$", h):   return "SHA1 (WEAK)"
    if re.match(r"^[0-9a-fA-F]{64}$", h):   return "SHA256"
    if re.match(r"^[0-9a-fA-F]{128}$", h):  return "SHA512"
    if re.match(r"^[0-9a-fA-F]{56}$", h):   return "SHA224"
    return "unknown"

def audit_passwd_file(filepath: str) -> List[Dict]:
    """Audit /etc/shadow or a password list file"""
    findings = []
    try:
        with open(filepath) as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"): continue
                parts = line.split(":")
                if len(parts) >= 2:
                    user   = parts[0]
                    hashed = parts[1]
                    htype  = check_hash_type(hashed)
                    weak   = "WEAK" in htype or htype in ("MD5 (WEAK)", "SHA1 (WEAK)", "md5crypt (WEAK)")
                    if hashed in ("*", "!", "x", ""):
                        status = "disabled/locked"
                        sev    = "INFO"
                    elif weak:
                        status = f"weak hash: {htype}"
                        sev    = "HIGH"
                    else:
                        status = f"hash: {htype}"
                        sev    = "LOW"
                    findings.append({
                        "line": lineno, "user": user,
                        "hash_type": htype, "severity": sev, "status": status
                    })
    except Exception as e:
        print(f"  [!] Cannot read file: {e}")
    return findings


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS Password Security Auditor")
    sub = parser.add_subparsers(dest="cmd")

    # Check single password
    p_check = sub.add_parser("check", help="Analyze password strength")
    p_check.add_argument("password", help="Password to analyze (use quotes)")

    # Audit file
    p_file = sub.add_parser("file", help="Audit /etc/shadow or password list")
    p_file.add_argument("path", help="Path to shadow/password file")

    # Hash check
    p_hash = sub.add_parser("hash", help="Identify and assess hash type")
    p_hash.add_argument("hash", help="Hash string to analyze")

    args = parser.parse_args()

    if args.cmd == "check":
        pw = args.password
        score, label, issues = strength_score(pw)
        ent  = entropy(pw)
        ctime = crack_time_estimate(pw)

        print(f"\n  {'═'*55}")
        print(f"  Password Analysis")
        print(f"  {'═'*55}")
        print(f"  Password   : {'*' * len(pw)} ({len(pw)} chars)")
        print(f"  Strength   : {label} ({score}/100)")
        print(f"  Entropy    : {ent:.1f} bits")
        print(f"  Crack Time : {ctime}  (offline, GPU)")
        print(f"  Common List: {'YES ⚠' if pw.lower() in COMMON_PASSWORDS else 'No'}")

        if issues:
            print(f"\n  Issues:")
            for i in issues:
                print(f"    • {i}")
        else:
            print(f"\n  \033[92m✓ No issues found.\033[0m")
        print()

    elif args.cmd == "file":
        print(f"\n  [\033[36m*\033[0m] Auditing: {args.path}\n")
        findings = audit_passwd_file(args.path)
        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[32m", "INFO": "\033[36m"}
        reset = "\033[0m"
        for f in findings:
            c = colors.get(f["severity"], "")
            print(f"  {c}[{f['severity']:<8}]\033[0m  {f['user']:<20} {f['status']}")
        print(f"\n  Total entries: {len(findings)}")
        weak = sum(1 for f in findings if f["severity"] in ("HIGH", "CRITICAL"))
        if weak: print(f"  \033[31mWeak hashes: {weak}\033[0m")
        print()

    elif args.cmd == "hash":
        htype = check_hash_type(args.hash)
        weak  = "WEAK" in htype
        color = "\033[91m" if weak else "\033[32m"
        print(f"\n  Hash Type : {color}{htype}\033[0m")
        if weak:
            print(f"  \033[31m[!] Weak hashing algorithm — susceptible to rainbow tables / GPU cracking\033[0m")
        print()

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
