#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Portable Threat Scanner (Offline) v1.0      ║
║     Internet bo'lmasdan USB/HDD malware skaneri          ║
╚══════════════════════════════════════════════════════════╝

Xususiyatlar:
  - Internetga bog'liq emas (offline signatures database)
  - YARA-style pattern matching
  - Entropy analizi (packed/encrypted fayl aniqlash)
  - PE header analizi
  - Script injection aniqlash
  - USB'dan ishga tushadi
"""

import os
import sys
import math
import struct
import hashlib
import datetime
import argparse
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

# ── Offline Malware Signatures ─────────────────────────────────────────────────
# Haqiqiy antivirus uchun bu yerda minglab signaturalar bo'ladi.
# Namuna uchun asosiy pattern kategoriyalari:

MALWARE_SIGNATURES = {
    # ── Shellcode patterns ────────────────────────────────────────────────────
    "SHELLCODE_NOP_SLED": {
        "pattern": b"\x90" * 16,
        "severity": "HIGH",
        "description": "NOP sled aniqlandi (shellcode belgisi)",
    },
    "SHELLCODE_INT3": {
        "pattern": b"\xcc\xcc\xcc\xcc",
        "severity": "MEDIUM",
        "description": "Ketma-ket INT3 breakpointlar",
    },
    # ── Reverse shell patterns ────────────────────────────────────────────────
    "POWERSHELL_ENCODED": {
        "pattern": b"powershell -enc",
        "severity": "HIGH",
        "description": "Encoded PowerShell buyrug'i",
    },
    "POWERSHELL_BYPASS": {
        "pattern": b"-ExecutionPolicy Bypass",
        "severity": "HIGH",
        "description": "PowerShell execution policy bypass",
    },
    "METERPRETER_MAGIC": {
        "pattern": b"METERPRETER",
        "severity": "CRITICAL",
        "description": "Meterpreter payload belgisi",
    },
    # ── Web shells ────────────────────────────────────────────────────────────
    "PHP_EVAL_BASE64": {
        "pattern": b"eval(base64_decode(",
        "severity": "CRITICAL",
        "description": "PHP webshell pattern (eval+base64)",
    },
    "PHP_SYSTEM_EXEC": {
        "pattern": b"system($_GET",
        "severity": "CRITICAL",
        "description": "PHP remote command execution",
    },
    "PHP_PASSTHRU": {
        "pattern": b"passthru($_",
        "severity": "HIGH",
        "description": "PHP passthru exploit",
    },
    "JSP_RUNTIME": {
        "pattern": b"Runtime.getRuntime().exec(",
        "severity": "CRITICAL",
        "description": "JSP/Java shell execution",
    },
    # ── Ransomware patterns ───────────────────────────────────────────────────
    "RANSOM_NOTE_KEYWORD": {
        "pattern": b"YOUR FILES HAVE BEEN ENCRYPTED",
        "severity": "CRITICAL",
        "description": "Ransomware noti aniqlandi",
    },
    "CRYPTO_LOCKER_REG": {
        "pattern": b"CryptoLocker",
        "severity": "CRITICAL",
        "description": "CryptoLocker ransomware belgisi",
    },
    # ── Keylogger patterns ────────────────────────────────────────────────────
    "WIN_KEYLOG_API": {
        "pattern": b"SetWindowsHookEx",
        "severity": "HIGH",
        "description": "Windows keyboard hook (keylogger belgisi)",
    },
    "LOW_LEVEL_KEYLOG": {
        "pattern": b"GetAsyncKeyState",
        "severity": "MEDIUM",
        "description": "Klaviatura holati so'rovi",
    },
    # ── C2 patterns ───────────────────────────────────────────────────────────
    "COBALT_STRIKE": {
        "pattern": b"cobaltstrike",
        "severity": "CRITICAL",
        "description": "Cobalt Strike C2 belgisi",
    },
    "METASPLOIT_STR": {
        "pattern": b"Metasploit",
        "severity": "HIGH",
        "description": "Metasploit framework belgisi",
    },
    # ── Script injections ─────────────────────────────────────────────────────
    "SCRIPT_ALERT_XSS": {
        "pattern": b"<script>alert(",
        "severity": "MEDIUM",
        "description": "XSS script injection",
    },
    "IFRAME_INJECTION": {
        "pattern": b'<iframe src="http',
        "severity": "MEDIUM",
        "description": "Iframe injection",
    },
    # ── Suspicious imports ────────────────────────────────────────────────────
    "PYTHON_SUBPROCESS_SHELL": {
        "pattern": b"subprocess.call(shell=True",
        "severity": "MEDIUM",
        "description": "Python shell execution",
    },
    "CURL_DATA_EXFIL": {
        "pattern": b"curl -d @/etc/passwd",
        "severity": "CRITICAL",
        "description": "Data exfiltration attempt",
    },
}

# ── Malware MD5 hash blacklist (namuna) ────────────────────────────────────────
KNOWN_MALWARE_HASHES = {
    "md5": {
        "44d88612fea8a8f36de82e1278abb02f": "EICAR test file",
        "a87f1709e88ab461c66ec3b33abb7e66": "Generic trojan",
    },
    "sha256": {
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR test file",
    }
}

# ── Suspicious file extensions ────────────────────────────────────────────────
HIGH_RISK_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".ps2", ".hta",
    ".msi", ".msp", ".jar", ".py", ".rb", ".sh", ".php", ".asp",
}

MEDIUM_RISK_EXTENSIONS = {
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz",
}


def calc_entropy(data: bytes) -> float:
    """Shannon entropy hisoblaydi (0.0 - 8.0)"""
    if not data:
        return 0.0
    counter = Counter(data)
    total   = len(data)
    entropy = 0.0
    for count in counter.values():
        prob     = count / total
        entropy -= prob * math.log2(prob)
    return entropy


def is_pe_file(data: bytes) -> bool:
    """PE (Windows executable) formatini tekshiradi"""
    if len(data) < 64:
        return False
    if data[:2] != b"MZ":
        return False
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 4 > len(data):
        return False
    return data[pe_offset:pe_offset+4] == b"PE\x00\x00"


def analyze_pe_header(data: bytes) -> dict:
    """PE header tahlili"""
    result = {"is_pe": True, "flags": [], "warnings": []}
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        # Characteristics
        chars = struct.unpack_from("<H", data, pe_offset + 22)[0]
        if chars & 0x2000:
            result["flags"].append("DLL")
        if chars & 0x0002:
            result["flags"].append("EXECUTABLE")
        if not (chars & 0x0100):
            result["warnings"].append("32-bit fayl — eski system target")
    except (struct.error, IndexError):
        result["warnings"].append("PE header parse xatosi")
    return result


def scan_file(filepath: str) -> dict:
    """Bitta faylni to'liq skan qiladi"""
    result = {
        "path":       filepath,
        "size":       0,
        "md5":        "",
        "sha256":     "",
        "entropy":    0.0,
        "extension":  Path(filepath).suffix.lower(),
        "risk_level": "CLEAN",
        "risk_score": 0,
        "findings":   [],
        "is_pe":      False,
    }

    try:
        stat = os.stat(filepath)
        result["size"] = stat.st_size

        # Bo'sh fayl
        if stat.st_size == 0:
            return result

        # Katta fayllarni chunklab o'qish
        md5_h    = hashlib.md5()
        sha256_h = hashlib.sha256()
        data     = bytearray()
        sample_size = min(stat.st_size, 10 * 1024 * 1024)  # Max 10 MB sample

        with open(filepath, "rb") as f:
            while len(data) < sample_size:
                chunk = f.read(65536)
                if not chunk:
                    break
                md5_h.update(chunk)
                sha256_h.update(chunk)
                data.extend(chunk)

        result["md5"]    = md5_h.hexdigest()
        result["sha256"] = sha256_h.hexdigest()
        data = bytes(data)

        # Hash blacklist
        if result["md5"] in KNOWN_MALWARE_HASHES["md5"]:
            name = KNOWN_MALWARE_HASHES["md5"][result["md5"]]
            result["findings"].append({
                "type": "KNOWN_MALWARE_HASH",
                "severity": "CRITICAL",
                "detail": f"Ma'lum malware: {name}",
            })
            result["risk_score"] += 100

        if result["sha256"] in KNOWN_MALWARE_HASHES["sha256"]:
            name = KNOWN_MALWARE_HASHES["sha256"][result["sha256"]]
            result["findings"].append({
                "type": "KNOWN_MALWARE_HASH_SHA256",
                "severity": "CRITICAL",
                "detail": f"Ma'lum malware (SHA256): {name}",
            })
            result["risk_score"] += 100

        # Entropy analizi
        result["entropy"] = calc_entropy(data)
        if result["entropy"] > 7.5:
            result["findings"].append({
                "type": "HIGH_ENTROPY",
                "severity": "MEDIUM",
                "detail": f"Entropy: {result['entropy']:.2f}/8.0 — pack/encrypt bo'lgan bo'lishi mumkin",
            })
            result["risk_score"] += 15

        # PE analiz
        result["is_pe"] = is_pe_file(data)
        if result["is_pe"]:
            pe_info = analyze_pe_header(data)
            for w in pe_info.get("warnings", []):
                result["findings"].append({
                    "type": "PE_WARNING",
                    "severity": "LOW",
                    "detail": w,
                })

        # Signature scanning
        for sig_name, sig in MALWARE_SIGNATURES.items():
            pattern = sig["pattern"]
            if pattern in data:
                sev = sig["severity"]
                score = {"CRITICAL": 50, "HIGH": 30, "MEDIUM": 15, "LOW": 5}.get(sev, 5)
                result["findings"].append({
                    "type": sig_name,
                    "severity": sev,
                    "detail": sig["description"],
                })
                result["risk_score"] += score

        # Extension risk
        if result["extension"] in HIGH_RISK_EXTENSIONS:
            result["risk_score"] += 10
        elif result["extension"] in MEDIUM_RISK_EXTENSIONS:
            result["risk_score"] += 5

        # Risk level belgilash
        score = result["risk_score"]
        if score >= 80:
            result["risk_level"] = "CRITICAL"
        elif score >= 50:
            result["risk_level"] = "HIGH"
        elif score >= 20:
            result["risk_level"] = "MEDIUM"
        elif score > 0:
            result["risk_level"] = "LOW"
        else:
            result["risk_level"] = "CLEAN"

    except (PermissionError, OSError, IsADirectoryError):
        result["risk_level"] = "SKIP"

    return result


def scan_directory(path: str, recursive: bool = True, extensions: set = None) -> list:
    """Direktoriyani skan qiladi"""
    results  = []
    skipped  = 0
    scanned  = 0

    walker = os.walk(path) if recursive else [(path, [], os.listdir(path))]

    for root, dirs, files in walker:
        for fname in files:
            full_path = os.path.join(root, fname)
            ext = Path(fname).suffix.lower()

            if extensions and ext not in extensions:
                skipped += 1
                continue

            r = scan_file(full_path)
            scanned += 1
            if r["risk_level"] not in ("CLEAN", "SKIP"):
                results.append(r)

            if scanned % 100 == 0:
                print(f"  {DIM}... {scanned} fayl skan qilindi, {len(results)} shubhali{RESET}", end="\r")

    print(f"  {GREEN}Jami {scanned} fayl skan qilindi, {skipped} o'tkazib yuborildi{RESET}    ")
    return results


def print_results(results: list, total_scanned: int = 0):
    """Skan natijalarini chiqaradi"""
    sev_colors = {
        "CRITICAL": RED,
        "HIGH":     MAGENTA,
        "MEDIUM":   YELLOW,
        "LOW":      CYAN,
        "CLEAN":    GREEN,
    }

    print(f"\n{CYAN}{BOLD}{'═'*65}{RESET}")
    print(f"{CYAN}{BOLD}  PORTABLE THREAT SCANNER — NATIJALAR{RESET}")
    print(f"{CYAN}{'═'*65}{RESET}")

    if not results:
        print(f"\n  {GREEN}{BOLD}✓ Hech qanday tahdid topilmadi!{RESET}")
    else:
        critical = [r for r in results if r["risk_level"] == "CRITICAL"]
        high     = [r for r in results if r["risk_level"] == "HIGH"]
        medium   = [r for r in results if r["risk_level"] == "MEDIUM"]
        low      = [r for r in results if r["risk_level"] == "LOW"]

        print(f"\n  {RED}CRITICAL : {len(critical)}{RESET}")
        print(f"  {MAGENTA}HIGH     : {len(high)}{RESET}")
        print(f"  {YELLOW}MEDIUM   : {len(medium)}{RESET}")
        print(f"  {CYAN}LOW      : {len(low)}{RESET}")
        print()

        for r in sorted(results, key=lambda x: -x["risk_score"]):
            lv    = r["risk_level"]
            color = sev_colors.get(lv, RESET)
            path  = r["path"]
            if len(path) > 55:
                path = "..." + path[-52:]
            print(f"\n  {color}{BOLD}[{lv}]{RESET} {path}")
            print(f"  {DIM}Score: {r['risk_score']} | Entropy: {r['entropy']:.2f} | "
                  f"MD5: {r['md5'][:16]}...{RESET}")
            for f in r["findings"]:
                fc = sev_colors.get(f["severity"], RESET)
                print(f"  {fc}  ⚠ {f['type']}: {f['detail']}{RESET}")

    print(f"\n{CYAN}{'═'*65}{RESET}")


def main():
    print(f"""
{MAGENTA}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Portable Threat Scanner — Offline Edition          ║
║   Internet kerak emas | USB'dan ishga tushadi               ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    parser = argparse.ArgumentParser(description="NeonOS Portable Threat Scanner")
    parser.add_argument("path", nargs="?", default=".", help="Skan qilish yo'li")
    parser.add_argument("--no-recursive", action="store_true",  help="Faqat yuqori papka")
    parser.add_argument("--ext-only",     nargs="*",            help="Faqat bu kengaytmalar")
    args = parser.parse_args()

    target = args.path
    if not os.path.exists(target):
        print(f"{RED}[ERROR] Yo'l topilmadi: {target}{RESET}")
        sys.exit(1)

    exts = set(args.ext_only) if args.ext_only else None

    print(f"{CYAN}[*] Skan boshlanmoqda: {target}{RESET}")
    print(f"{DIM}    Signatures: {len(MALWARE_SIGNATURES)} | Hash blacklist: "
          f"{len(KNOWN_MALWARE_HASHES['md5'])} MD5, {len(KNOWN_MALWARE_HASHES['sha256'])} SHA256{RESET}\n")

    start = datetime.datetime.now()

    if os.path.isfile(target):
        r = scan_file(target)
        print_results([r] if r["risk_level"] not in ("CLEAN", "SKIP") else [], 1)
    else:
        results = scan_directory(target, not args.no_recursive, exts)
        print_results(results)

    elapsed = (datetime.datetime.now() - start).total_seconds()
    print(f"  {DIM}Skan vaqti: {elapsed:.1f} sekund{RESET}\n")


if __name__ == "__main__":
    main()
