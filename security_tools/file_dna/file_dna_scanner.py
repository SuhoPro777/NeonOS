#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Smart File DNA Scanner v1.0                 ║
║     Digital fingerprint + behavior DNA + malware pattern ║
╚══════════════════════════════════════════════════════════╝

Har bir fayl uchun "digital fingerprint" yaratadi:
  - Kriptografik hash (MD5, SHA1, SHA256, SHA512)
  - Entropy analizi
  - Magic bytes identifikatsiya
  - Fayl "xulq-atvor DNAsi" (tuzilma, content pattern)
  - Anomaliya aniqlash
  - O'zgarish monitoring
"""

import os
import sys
import math
import json
import struct
import hashlib
import datetime
import argparse
import binascii
from pathlib import Path
from typing import Optional
from collections import Counter

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# ── Magic bytes database ───────────────────────────────────────────────────────
MAGIC_SIGNATURES = {
    b"\x4d\x5a":                   ("Windows PE/EXE",   "HIGH_RISK"),
    b"\x7f\x45\x4c\x46":           ("Linux ELF",        "MEDIUM_RISK"),
    b"\xca\xfe\xba\xbe":           ("Java Class",       "MEDIUM_RISK"),
    b"\x50\x4b\x03\x04":           ("ZIP Archive",      "LOW_RISK"),
    b"\x52\x61\x72\x21":           ("RAR Archive",      "LOW_RISK"),
    b"\x37\x7a\xbc\xaf\x27\x1c":   ("7-Zip Archive",   "LOW_RISK"),
    b"\x1f\x8b":                   ("GZIP",             "SAFE"),
    b"\x25\x50\x44\x46":           ("PDF",              "LOW_RISK"),
    b"\xff\xd8\xff":               ("JPEG Image",       "SAFE"),
    b"\x89\x50\x4e\x47":           ("PNG Image",        "SAFE"),
    b"\x47\x49\x46\x38":           ("GIF Image",        "SAFE"),
    b"\x49\x44\x33":               ("MP3 Audio",        "SAFE"),
    b"\x00\x00\x00\x18\x66\x74\x79\x70": ("MP4 Video", "SAFE"),
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": ("MS Office OLE2", "MEDIUM_RISK"),
    b"\x4f\x54\x54\x4f":           ("OpenType Font",    "SAFE"),
    b"\x23\x21":                   ("Script (shebang)", "MEDIUM_RISK"),
    b"\xfe\xed\xfa\xce":           ("Mach-O 32-bit",    "MEDIUM_RISK"),
    b"\xfe\xed\xfa\xcf":           ("Mach-O 64-bit",    "MEDIUM_RISK"),
    b"\x4c\x01":                   ("COFF Object",      "MEDIUM_RISK"),
}

DNA_VERSION = "1.0"


def compute_hashes(filepath: str) -> dict:
    """Ko'p algoritmli hash hisoblaydi"""
    h = {
        "md5":    hashlib.md5(),
        "sha1":   hashlib.sha1(),
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512(),
    }
    size = 0
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                for hobj in h.values():
                    hobj.update(chunk)
                size += len(chunk)
        return {k: v.hexdigest() for k, v in h.items()} | {"size": size}
    except (OSError, PermissionError):
        return {"md5": "?", "sha1": "?", "sha256": "?", "sha512": "?", "size": 0}


def detect_magic(data: bytes) -> tuple:
    """Fayl turini magic bytes orqali aniqlaydi"""
    for magic, (ftype, risk) in MAGIC_SIGNATURES.items():
        if data[:len(magic)] == magic:
            return ftype, risk
    # Text fayl tekshir
    try:
        data[:512].decode("utf-8")
        return "Text/Script", "MEDIUM_RISK"
    except UnicodeDecodeError:
        pass
    return "Unknown Binary", "LOW_RISK"


def compute_entropy(data: bytes, block_size: int = 256) -> dict:
    """
    Shannon entropy hisoblaydi:
      - overall_entropy: butun fayl
      - block_entropies: har bir blok (packed qismlarni topish uchun)
      - high_entropy_blocks: yuqori entropy bloklar soni
    """
    if not data:
        return {"overall": 0.0, "max_block": 0.0, "high_blocks": 0}

    def shannon(d: bytes) -> float:
        c = Counter(d)
        total = len(d)
        return -sum((n/total)*math.log2(n/total) for n in c.values())

    overall = shannon(data)
    blocks  = [data[i:i+block_size] for i in range(0, len(data), block_size) if data[i:i+block_size]]
    block_ents = [shannon(b) for b in blocks]

    high_threshold = 7.2
    high_blocks = sum(1 for e in block_ents if e > high_threshold)

    return {
        "overall":     round(overall, 4),
        "max_block":   round(max(block_ents, default=0), 4),
        "avg_block":   round(sum(block_ents)/len(block_ents) if block_ents else 0, 4),
        "high_blocks": high_blocks,
        "total_blocks": len(blocks),
    }


def extract_strings(data: bytes, min_len: int = 6) -> list:
    """Fayldagi printable stringlarni chiqaradi"""
    strings = []
    current = []
    for byte in data[:50000]:  # Max 50KB
        if 32 <= byte <= 126:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings[:200]


def analyze_strings(strings: list) -> dict:
    """Stringlardan xatti-harakat ko'rsatkichlari oladi"""
    patterns = {
        "urls":      [],
        "ips":       [],
        "domains":   [],
        "paths":     [],
        "commands":  [],
        "suspicious":[],
    }

    suspicious_keywords = [
        "cmd.exe", "powershell", "wget", "curl", "nc ", "ncat",
        "base64", "eval(", "exec(", "system(", "shell_exec",
        "reverse", "payload", "exploit", "shellcode", "meterpreter",
        "/etc/passwd", "/etc/shadow", "id_rsa", ".ssh",
        "token=", "password=", "secret=",
    ]

    import re
    url_re = re.compile(r'https?://[^\s"\'<>]+', re.I)
    ip_re  = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
    path_re = re.compile(r'[/\\][\w/\\._-]{5,}')

    for s in strings:
        if url_re.search(s):
            patterns["urls"].append(s[:80])
        if ip_re.search(s):
            patterns["ips"].append(s[:30])
        if path_re.search(s):
            patterns["paths"].append(s[:60])
        for kw in suspicious_keywords:
            if kw.lower() in s.lower():
                patterns["suspicious"].append(s[:80])
                break

    # Deduplicate
    for k in patterns:
        patterns[k] = list(dict.fromkeys(patterns[k]))[:10]

    return patterns


def compute_dna(filepath: str) -> dict:
    """
    Fayl DNA: butun analiz natijasi.
    Bu "fingerprint" faylni kelajakda identifikatsiya va taqqoslash uchun ishlatiladi.
    """
    path_obj = Path(filepath)

    dna = {
        "version":    DNA_VERSION,
        "path":       str(path_obj.resolve()),
        "filename":   path_obj.name,
        "extension":  path_obj.suffix.lower(),
        "timestamp":  datetime.datetime.now().isoformat(),
        "hashes":     {},
        "file_type":  "Unknown",
        "risk_level": "SAFE",
        "entropy":    {},
        "strings":    {},
        "anomalies":  [],
        "risk_score": 0,
        "metadata":   {},
    }

    try:
        stat = os.stat(filepath)
        dna["metadata"] = {
            "size":   stat.st_size,
            "mtime":  stat.st_mtime,
            "ctime":  stat.st_ctime,
            "mode":   oct(stat.st_mode),
            "inode":  stat.st_ino,
        }
    except OSError:
        return dna

    if stat.st_size == 0:
        return dna

    # Hashes
    dna["hashes"] = compute_hashes(filepath)

    # Read sample for analysis
    sample_size = min(stat.st_size, 5 * 1024 * 1024)
    try:
        with open(filepath, "rb") as f:
            data = f.read(sample_size)
    except (OSError, PermissionError):
        return dna

    # Magic detection
    ftype, risk = detect_magic(data)
    dna["file_type"]  = ftype
    dna["risk_level"] = risk

    # Entropy
    dna["entropy"] = compute_entropy(data)

    # Strings analysis
    strings = extract_strings(data)
    dna["strings"] = analyze_strings(strings)

    # ── Anomaly scoring ─────────────────────────────────────────────────────
    score = 0

    # High entropy → pack/encrypt
    if dna["entropy"]["overall"] > 7.5:
        score += 20
        dna["anomalies"].append(f"Juda yuqori entropy: {dna['entropy']['overall']:.2f}/8.0")

    if dna["entropy"]["high_blocks"] > 5:
        score += 15
        dna["anomalies"].append(f"{dna['entropy']['high_blocks']} ta yuqori entropy blok")

    # Risk by type
    risk_scores = {"HIGH_RISK": 25, "MEDIUM_RISK": 10, "LOW_RISK": 5, "SAFE": 0}
    score += risk_scores.get(risk, 0)

    # Suspicious strings
    n_susp = len(dna["strings"]["suspicious"])
    if n_susp > 0:
        score += min(n_susp * 8, 40)
        dna["anomalies"].append(f"{n_susp} ta shubhali string topildi")

    # Remote IPs in binary
    if dna["strings"]["ips"]:
        score += 10
        dna["anomalies"].append(f"IP manzillar: {dna['strings']['ips'][:3]}")

    # Extension mismatch check
    ext = dna["extension"]
    if ext in (".jpg", ".png", ".gif") and ftype not in ("JPEG Image", "PNG Image", "GIF Image"):
        score += 30
        dna["anomalies"].append(f"Extension/magic noto'g'ri: {ext} fayl aslida {ftype}")

    dna["risk_score"] = min(score, 100)

    return dna


def print_dna_report(dna: dict):
    """DNA natijasini chiqaradi"""
    score = dna["risk_score"]
    color = RED if score >= 70 else MAGENTA if score >= 40 else YELLOW if score >= 20 else GREEN

    print(f"\n{CYAN}{BOLD}{'═'*65}{RESET}")
    print(f"{CYAN}{BOLD}  🧬 FILE DNA REPORT{RESET}")
    print(f"{CYAN}{'═'*65}{RESET}")
    print(f"  {DIM}Fayl   : {dna['path']}{RESET}")
    print(f"  {DIM}Hajmi  : {dna['metadata'].get('size', 0):,} bytes{RESET}")
    print(f"  {DIM}Tur    : {dna['file_type']}{RESET}")
    print(f"  {DIM}Vaqt   : {dna['timestamp']}{RESET}")

    print(f"\n  {BOLD}[HASHES]{RESET}")
    for algo, val in dna["hashes"].items():
        if algo != "size":
            print(f"  {DIM}{algo.upper():<8}: {val}{RESET}")

    print(f"\n  {BOLD}[ENTROPY]{RESET}")
    ent = dna["entropy"]
    print(f"  {DIM}Overall : {ent.get('overall',0):.4f} / 8.0{RESET}")
    print(f"  {DIM}Max blok: {ent.get('max_block',0):.4f}{RESET}")
    print(f"  {DIM}Yuqori bloklar: {ent.get('high_blocks',0)} / {ent.get('total_blocks',0)}{RESET}")

    str_info = dna["strings"]
    if any(str_info.values()):
        print(f"\n  {BOLD}[STRINGS]{RESET}")
        for cat, items in str_info.items():
            if items:
                print(f"  {DIM}{cat}: {items[:2]}{RESET}")

    if dna["anomalies"]:
        print(f"\n  {YELLOW}{BOLD}[ANOMALIYALAR]{RESET}")
        for a in dna["anomalies"]:
            print(f"  {YELLOW}  • {a}{RESET}")

    print(f"\n  {color}{BOLD}Risk Score: {score}/100 [{dna['risk_level']}]{RESET}")
    if score >= 70:
        print(f"  {RED}⚠ XAVFLI: Bu fayl zararli bo'lishi mumkin!{RESET}")
    elif score >= 40:
        print(f"  {MAGENTA}⚠ SHUBHALI: Tekshirilsin.{RESET}")
    elif score >= 20:
        print(f"  {YELLOW}⚠ E'tibor: Ba'zi anomaliyalar bor.{RESET}")
    else:
        print(f"  {GREEN}✓ Fayl toza ko'rinadi.{RESET}")

    print(f"{CYAN}{'═'*65}{RESET}")


def save_dna_db(dnas: list, dbfile: str = "~/.neon_file_dna.json"):
    """DNA bazasiga saqlaydi (kelajakda solishtirish uchun)"""
    dbfile = os.path.expanduser(dbfile)
    try:
        existing = []
        if os.path.exists(dbfile):
            with open(dbfile) as f:
                existing = json.load(f)
        existing.extend(dnas)
        with open(dbfile, "w") as f:
            json.dump(existing[-10000:], f, indent=2)
        return True
    except (OSError, json.JSONDecodeError):
        return False


def main():
    print(f"""
{MAGENTA}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Smart File DNA Scanner                             ║
║   Digital Fingerprint | Entropy | Behavior DNA             ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    parser = argparse.ArgumentParser(description="NeonOS File DNA Scanner")
    parser.add_argument("paths", nargs="*", default=["."], help="Fayl yoki papka yo'li")
    parser.add_argument("--recursive", "-r", action="store_true",  help="Rekursiv skan")
    parser.add_argument("--save",      "-s", action="store_true",  help="DNA bazasiga saqlash")
    parser.add_argument("--json",      "-j", action="store_true",  help="JSON formatda chiqarish")
    args = parser.parse_args()

    all_dnas = []

    for target in args.paths:
        if os.path.isfile(target):
            print(f"{CYAN}[*] DNA olish: {target}{RESET}")
            dna = compute_dna(target)
            all_dnas.append(dna)
            if args.json:
                print(json.dumps(dna, indent=2))
            else:
                print_dna_report(dna)

        elif os.path.isdir(target):
            files = []
            if args.recursive:
                for root, _, fnames in os.walk(target):
                    for f in fnames:
                        files.append(os.path.join(root, f))
            else:
                files = [os.path.join(target, f) for f in os.listdir(target)
                         if os.path.isfile(os.path.join(target, f))]

            print(f"{CYAN}[*] {len(files)} fayl skan qilinadi...{RESET}\n")
            for fp in files:
                dna = compute_dna(fp)
                all_dnas.append(dna)
                if dna["risk_score"] >= 20:
                    if args.json:
                        print(json.dumps(dna, indent=2))
                    else:
                        print_dna_report(dna)

    if args.save and all_dnas:
        if save_dna_db(all_dnas):
            print(f"\n{GREEN}✓ {len(all_dnas)} ta DNA saqlandi.{RESET}")

    # Summary
    total  = len(all_dnas)
    risky  = sum(1 for d in all_dnas if d["risk_score"] >= 40)
    print(f"\n{CYAN}[XULOSA] {total} fayl tekshirildi | {risky} shubhali{RESET}")


if __name__ == "__main__":
    main()
