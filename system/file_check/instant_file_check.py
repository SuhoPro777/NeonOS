#!/usr/bin/env python3
"""
NeonOS Instant File Check v1.0
================================
Right-click → "Check Security" equivalent for terminal.
Hotkey: Ctrl+Shift+N+F (selected file)
Fayl xavfli/xavfsizmi, nima qiladi, networkga chiqadimi — tezkor tahlil.
"""
import os, sys, json, hashlib, math, re, argparse, struct, time
from pathlib import Path
from datetime import datetime
from typing import List, Tuple

VERSION = "1.0.0"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m';    RESET='\033[0m'; MAG='\033[0;35m'

FILE_TYPES = {
    b'\x7fELF'        : ("ELF Executable",    "⚙",  "MEDIUM"),
    b'MZ'              : ("Windows PE",        "⚙",  "MEDIUM"),
    b'\x89PNG\r\n'     : ("PNG Image",         "🖼",  "SAFE"),
    b'\xff\xd8\xff'    : ("JPEG Image",        "🖼",  "SAFE"),
    b'%PDF'            : ("PDF Document",      "📄",  "LOW"),
    b'PK\x03\x04'      : ("ZIP Archive",       "📦",  "LOW"),
    b'\x1f\x8b'        : ("GZIP Archive",      "📦",  "LOW"),
    b'7z\xbc\xaf'      : ("7-Zip Archive",     "📦",  "LOW"),
    b'Rar!'             : ("RAR Archive",       "📦",  "LOW"),
    b'#!/'              : ("Shell Script",      "📜",  "MEDIUM"),
    b'#!'               : ("Script",           "📜",  "MEDIUM"),
    b'-----BEGIN'       : ("PEM Certificate",  "🔑",  "SAFE"),
    b'RIFF'             : ("WAV/AVI Media",    "🎵",  "SAFE"),
    b'\x00\x00\x01\xba': ("MPEG Stream",      "🎬",  "SAFE"),
    b'OggS'             : ("OGG Media",        "🎵",  "SAFE"),
    b'ID3'              : ("MP3 Audio",        "🎵",  "SAFE"),
    b'<?xml'            : ("XML Document",     "📋",  "SAFE"),
    b'<!DOCTYPE'        : ("HTML Document",    "🌐",  "SAFE"),
    b'{"'               : ("JSON Data",        "📋",  "SAFE"),
    b'SQLite'           : ("SQLite Database",  "🗄",   "LOW"),
}

DANGEROUS_STRINGS = [
    # Credentials
    (b'/etc/shadow',          "CRITICAL", "Password hash file access"),
    (b'/etc/passwd',          "HIGH",     "User database access"),
    (b'authorized_keys',      "HIGH",     "SSH key manipulation"),
    (b'id_rsa',               "HIGH",     "SSH private key"),
    # Reverse shells
    (b'bash -i >&',           "CRITICAL", "Bash reverse shell"),
    (b'nc -e',                "CRITICAL", "Netcat reverse shell"),
    (b'python -c',            "HIGH",     "Python inline execution"),
    (b'/dev/tcp/',            "HIGH",     "TCP redirect shell"),
    # Malware
    (b'Meterpreter',          "CRITICAL", "Metasploit payload"),
    (b'ReflectiveDll',        "CRITICAL", "DLL injection"),
    (b'VirtualAlloc',         "HIGH",     "Shellcode loader pattern"),
    (b'CreateRemoteThread',   "HIGH",     "Process injection"),
    (b'EICAR-STANDARD',       "HIGH",     "Test virus marker"),
    # Crypto/Ransomware
    (b'ransom',               "CRITICAL", "Ransomware keyword"),
    (b'.onion',               "MEDIUM",   "Tor address"),
    # Encoded payloads
    (b'powershell -enc',      "CRITICAL", "Encoded PowerShell"),
    (b'base64 -d',            "MEDIUM",   "Base64 decode in script"),
    (b'eval(',                "MEDIUM",   "Code evaluation"),
    (b'exec(',                "MEDIUM",   "Code execution"),
    # Downloads
    (b'wget http',            "MEDIUM",   "HTTP download"),
    (b'curl http',            "MEDIUM",   "HTTP download"),
    (b'chmod +x',             "LOW",      "Make executable"),
    (b'sudo',                 "LOW",      "Privilege escalation attempt"),
]

URL_PATTERN     = re.compile(rb'https?://[^\s\x00"\'<>]{8,120}')
IP_PATTERN      = re.compile(rb'\b(\d{1,3}\.){3}\d{1,3}\b')
DOMAIN_PATTERN  = re.compile(rb'\b[a-zA-Z0-9.-]{4,50}\.(com|net|org|io|ru|cn|tk|xyz|onion)\b')


class FileCheckResult:
    def __init__(self, path: str):
        self.path       = path
        self.name       = Path(path).name
        self.size       = 0
        self.md5        = ""
        self.sha256     = ""
        self.file_type  = "Unknown"
        self.type_icon  = "?"
        self.entropy    = 0.0
        self.is_packed  = False
        self.threats    = []
        self.urls       = []
        self.ips        = []
        self.domains    = []
        self.risk_level = "UNKNOWN"
        self.risk_score = 0
        self.summary    = ""
        self.verdict    = ""


def compute_entropy(data: bytes) -> float:
    from collections import Counter
    if not data: return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())


def check_file(path: str) -> FileCheckResult:
    result = FileCheckResult(path)
    p      = Path(path)

    if not p.exists():
        result.verdict = "File not found"
        return result

    stat = p.stat()
    result.size = stat.st_size

    # Read file (first 2MB for analysis)
    try:
        with open(path, 'rb') as f:
            data = f.read(2 * 1024 * 1024)
    except PermissionError:
        result.verdict = "Permission denied"
        result.risk_score = 30
        return result
    except Exception as e:
        result.verdict = str(e)
        return result

    # Hashes
    result.md5    = hashlib.md5(data).hexdigest()
    result.sha256 = hashlib.sha256(data).hexdigest()

    # File type detection
    for magic, (ftype, icon, base_risk) in FILE_TYPES.items():
        if data[:len(magic)] == magic:
            result.file_type = ftype
            result.type_icon = icon
            risk_add = {"SAFE": 0, "LOW": 5, "MEDIUM": 10, "HIGH": 20, "CRITICAL": 40}
            result.risk_score += risk_add.get(base_risk, 0)
            break
    else:
        # Try UTF-8 text
        try:
            data[:512].decode('utf-8')
            result.file_type = "Text File"
            result.type_icon = "📝"
        except:
            result.file_type = "Binary (Unknown)"
            result.type_icon = "❓"
            result.risk_score += 5

    # Entropy analysis
    result.entropy = compute_entropy(data)
    if result.entropy > 7.5:
        result.is_packed = True
        result.risk_score += 20
        result.threats.append({
            "severity": "MEDIUM",
            "desc": f"High entropy ({result.entropy:.2f}/8.0) — possible packed/encrypted content",
        })
    elif result.entropy > 7.0:
        result.risk_score += 10
        result.threats.append({
            "severity": "LOW",
            "desc": f"Elevated entropy ({result.entropy:.2f}) — possible compressed data",
        })

    # Dangerous string scan
    dl = data.lower()
    for sig, severity, desc in DANGEROUS_STRINGS:
        if sig.lower() in dl:
            sev_score = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 3}.get(severity, 5)
            result.risk_score += sev_score
            result.threats.append({"severity": severity, "desc": desc, "match": sig.decode('utf-8','ignore')})

    # Extract URLs
    urls = URL_PATTERN.findall(data)
    result.urls = list(set(u.decode('utf-8','ignore') for u in urls[:20]))

    # Extract IPs
    ips = IP_PATTERN.findall(data)
    result.ips = list(set(ip.decode('utf-8','ignore') if isinstance(ip,bytes)
                          else str(ip) for ip in ips[:20]))

    # Extract domains
    doms = DOMAIN_PATTERN.findall(data)
    result.domains = list(set(d[0].decode('utf-8','ignore')
                              if isinstance(d,tuple) else str(d)
                              for d in doms[:20]))

    # Network indicator scoring
    suspicious_tlds = ['.onion', '.tk', '.xyz', '.ru', '.cn']
    for url in result.urls:
        if any(tld in url for tld in suspicious_tlds):
            result.risk_score += 15
            result.threats.append({"severity": "MEDIUM",
                                    "desc": f"Suspicious URL: {url[:60]}"})

    # Executable permission on script
    if stat.st_mode & 0o111 and result.file_type in ("Shell Script", "Script"):
        result.risk_score += 5

    # Script with setuid
    if stat.st_mode & 0o4000:
        result.risk_score += 30
        result.threats.append({"severity": "HIGH", "desc": "SETUID bit set!"})

    # World-writable
    if stat.st_mode & 0o002:
        result.risk_score += 10
        result.threats.append({"severity": "LOW", "desc": "World-writable file"})

    # Clamp and determine level
    result.risk_score = max(0, min(100, result.risk_score))
    if   result.risk_score >= 70: result.risk_level = "DANGEROUS"
    elif result.risk_score >= 45: result.risk_level = "SUSPICIOUS"
    elif result.risk_score >= 20: result.risk_level = "CAUTION"
    elif result.risk_score >= 5:  result.risk_level = "LOW RISK"
    else:                         result.risk_level = "SAFE"

    # Verdict
    if result.risk_level == "DANGEROUS":
        result.verdict = "⛔ DO NOT EXECUTE — High threat indicators detected"
    elif result.risk_level == "SUSPICIOUS":
        result.verdict = "⚠  Suspicious — Verify source before use"
    elif result.risk_level == "CAUTION":
        result.verdict = "🔶 Caution — Some indicators present, use with care"
    elif result.risk_level == "LOW RISK":
        result.verdict = "🔵 Low Risk — Probably safe, from known type"
    else:
        result.verdict = "✅ Clean — No threats detected"

    return result


def print_report(result: FileCheckResult, detailed=False):
    # Color by risk
    c = (RED    if result.risk_level in ("DANGEROUS","SUSPICIOUS") else
         YELLOW if result.risk_level == "CAUTION" else
         CYAN   if result.risk_level == "LOW RISK" else GREEN)

    print(f"\n{BOLD}{'═'*60}{RESET}")
    print(f"  {result.type_icon}  NeonOS File Security Check v{VERSION}")
    print(f"{'─'*60}")
    print(f"  File    : {result.name}")
    print(f"  Path    : {result.path}")
    print(f"  Type    : {result.file_type}")
    print(f"  Size    : {result.size:,} bytes ({result.size/1024:.1f} KB)")
    print(f"  MD5     : {result.md5}")
    print(f"  SHA-256 : {result.sha256[:32]}...")
    print(f"  Entropy : {result.entropy:.3f}/8.000"
          + (" ← HIGH (packed/encrypted?)" if result.is_packed else ""))

    print(f"\n{'─'*60}")
    risk_bar = '█' * (result.risk_score // 5) + '░' * (20 - result.risk_score // 5)
    print(f"  Risk    : {c}[{risk_bar}] {result.risk_score}%{RESET}")
    print(f"  Level   : {c}{BOLD}{result.risk_level}{RESET}")
    print(f"  Verdict : {result.verdict}")

    if result.threats:
        print(f"\n  ⚠  Threats Found ({len(result.threats)}):")
        for t in result.threats[:8]:
            tc = RED if t["severity"]=="CRITICAL" else(YELLOW if t["severity"]=="HIGH" else CYAN)
            print(f"    {tc}[{t['severity']:8}]{RESET} {t['desc']}")

    if detailed:
        if result.urls:
            print(f"\n  🌐 URLs Found ({len(result.urls)}):")
            for url in result.urls[:5]:
                print(f"    {url[:70]}")
        if result.ips:
            print(f"\n  🔌 IP Addresses ({len(result.ips)}):")
            print(f"    {', '.join(result.ips[:10])}")
        if result.domains:
            print(f"\n  🔗 Domains ({len(result.domains)}):")
            print(f"    {', '.join(result.domains[:10])}")

    print(f"\n{'═'*60}\n")


def main():
    ap = argparse.ArgumentParser(description=f"NeonOS Instant File Check v{VERSION}",
        epilog="Hotkey: Ctrl+Shift+N+F  |  Right-click → Check Security")
    ap.add_argument("files",  nargs='*', help="Files to check")
    ap.add_argument("-d","--detailed", action="store_true", help="Show URLs/IPs/domains")
    ap.add_argument("-j","--json",     help="Save JSON report")
    ap.add_argument("-r","--recursive",action="store_true", help="Scan directory")
    a = ap.parse_args()

    if not a.files:
        path = input("Enter file path: ").strip()
        a.files = [path]

    all_results = []
    for fpath in a.files:
        p = Path(fpath)
        if p.is_dir() and a.recursive:
            files = list(p.rglob("*"))
            print(f"{CYAN}[*] Scanning {len(files)} files in {fpath}...{RESET}")
            for fp in files:
                if fp.is_file():
                    r = check_file(str(fp))
                    all_results.append(r)
                    if r.risk_score > 0:
                        c = RED if r.risk_level=="DANGEROUS" else YELLOW
                        print(f"  {c}[{r.risk_level:10}]{RESET} {fp.name:40} {r.risk_score}%")
        else:
            result = check_file(fpath)
            print_report(result, detailed=a.detailed)
            all_results.append(result)

    # Summary for batch scan
    if len(all_results) > 1:
        dangerous = sum(1 for r in all_results if r.risk_level == "DANGEROUS")
        suspicious = sum(1 for r in all_results if r.risk_level == "SUSPICIOUS")
        print(f"\n{BOLD}Scan Summary:{RESET} {len(all_results)} files")
        print(f"  {RED}Dangerous : {dangerous}{RESET}")
        print(f"  {YELLOW}Suspicious: {suspicious}{RESET}")
        print(f"  {GREEN}Safe      : {len(all_results)-dangerous-suspicious}{RESET}")

    if a.json:
        data = [{"path": r.path, "type": r.file_type, "risk": r.risk_score,
                 "level": r.risk_level, "sha256": r.sha256,
                 "threats": r.threats, "urls": r.urls}
                for r in all_results]
        with open(a.json, 'w') as f: json.dump(data, f, indent=2)
        print(f"{GREEN}[+] Report saved: {a.json}{RESET}")

if __name__ == "__main__": main()
