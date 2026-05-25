#!/usr/bin/env python3
"""
NeonOS BinAnalyze - Binary File Analyzer & Disassembler
ELF/PE/Mach-O header parsing, strings extraction, entropy analysis,
import/export tables, section analysis, packing detection
"""

import struct
import sys
import os
import math
import re
import argparse
import json
from typing import List, Dict, Tuple, Optional
from datetime import datetime

VERSION = "1.8.0"
BANNER = f"""
\033[38;5;208m ██████╗ ██╗███╗  ██╗ █████╗ ███╗  ██╗ █████╗ ██╗    ██╗   ██╗███████╗███████╗
\033[38;5;214m ██╔══██╗██║████╗ ██║██╔══██╗████╗ ██║██╔══██╗██║    ╚██╗ ██╔╝╚════██║██╔════╝
\033[38;5;220m ██████╔╝██║██╔██╗██║███████║██╔██╗██║███████║██║     ╚████╔╝     ██╔╝█████╗
\033[38;5;226m ██╔══██╗██║██║╚████║██╔══██║██║╚████║██╔══██║██║      ╚██╔╝     ██╔╝ ██╔══╝
\033[38;5;228m ██████╔╝██║██║ ╚███║██║  ██║██║ ╚███║██║  ██║███████╗  ██║     ██║   ███████╗
\033[38;5;230m ╚═════╝ ╚═╝╚═╝  ╚══╝╚═╝  ╚═╝╚═╝  ╚══╝╚═╝  ╚═╝╚══════╝  ╚═╝     ╚═╝   ╚══════╝\033[0m
\033[38;5;244m              NeonOS BinAnalyze v{VERSION} | Binary Reverse Engineering Tool\033[0m
"""

# ── Entropy ───────────────────────────────────────────────────────

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((f/n) * math.log2(f/n) for f in freq if f > 0)

def entropy_label(e: float) -> str:
    if e < 1.0:    return "\033[38;5;82mnull/sparse\033[0m"
    if e < 5.0:    return "\033[38;5;226mlow\033[0m"
    if e < 6.5:    return "\033[38;5;220mnormal text/code\033[0m"
    if e < 7.2:    return "\033[38;5;208mpossibly compressed/encrypted\033[0m"
    return "\033[38;5;196mhigh – likely packed/encrypted\033[0m"

# ── ELF Parser ────────────────────────────────────────────────────

ELF_TYPES   = {1:"REL", 2:"EXEC", 3:"DYN", 4:"CORE"}
ELF_ARCHS   = {0x03:"x86",0x28:"ARM",0x3E:"x86_64",0xB7:"ARM64",0xF3:"RISC-V"}
ELF_OSABI   = {0:"System V",3:"Linux",6:"Solaris",9:"FreeBSD"}
SHT_NAMES   = {0:"NULL",1:"PROGBITS",2:"SYMTAB",3:"STRTAB",4:"RELA",
               5:"HASH",6:"DYNAMIC",7:"NOTE",8:"NOBITS",9:"REL",11:"DYNSYM"}
PT_NAMES    = {0:"NULL",1:"LOAD",2:"DYNAMIC",3:"INTERP",4:"NOTE",
               5:"SHLIB",6:"PHDR",7:"TLS"}

def parse_elf(data: bytes) -> Optional[Dict]:
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return None

    bits     = 64 if data[4] == 2 else 32
    endian   = "little" if data[5] == 1 else "big"
    bo       = "<" if endian == "little" else ">"
    osabi    = ELF_OSABI.get(data[7], f"0x{data[7]:02x}")
    elf_type = ELF_TYPES.get(struct.unpack_from(f"{bo}H", data, 16)[0], "?")
    arch     = ELF_ARCHS.get(struct.unpack_from(f"{bo}H", data, 18)[0], f"0x{struct.unpack_from('<H', data, 18)[0]:04x}")

    info = {
        "format":  "ELF",
        "bits":    bits,
        "endian":  endian,
        "osabi":   osabi,
        "type":    elf_type,
        "arch":    arch,
        "sections": [],
        "segments": [],
        "imports":  [],
        "exports":  [],
        "interp":   None,
    }

    if bits == 64:
        e_phoff, e_shoff = struct.unpack_from(f"{bo}QQ", data, 32)
        e_phentsize = struct.unpack_from(f"{bo}H", data, 54)[0]
        e_phnum     = struct.unpack_from(f"{bo}H", data, 56)[0]
        e_shentsize = struct.unpack_from(f"{bo}H", data, 58)[0]
        e_shnum     = struct.unpack_from(f"{bo}H", data, 60)[0]
        e_shstrndx  = struct.unpack_from(f"{bo}H", data, 62)[0]
    else:
        e_phoff, e_shoff = struct.unpack_from(f"{bo}II", data, 28)
        e_phentsize = struct.unpack_from(f"{bo}H", data, 42)[0]
        e_phnum     = struct.unpack_from(f"{bo}H", data, 44)[0]
        e_shentsize = struct.unpack_from(f"{bo}H", data, 46)[0]
        e_shnum     = struct.unpack_from(f"{bo}H", data, 48)[0]
        e_shstrndx  = struct.unpack_from(f"{bo}H", data, 50)[0]

    # Parse section headers
    shstrtab_off = shstrtab_size = 0
    if e_shstrndx < e_shnum and e_shoff:
        sh_base = e_shoff + e_shstrndx * e_shentsize
        if bits == 64:
            _, _, _, _, sh_ofs, sh_sz = struct.unpack_from(f"{bo}IIQQQ", data, sh_base)[:6]
        else:
            _, _, _, _, sh_ofs, sh_sz = struct.unpack_from(f"{bo}IIIIII", data, sh_base)[:6]
        shstrtab_off, shstrtab_size = sh_ofs, sh_sz

    def sh_name(off):
        if shstrtab_off and off < shstrtab_size:
            end = data.find(b'\x00', shstrtab_off + off)
            return data[shstrtab_off + off: end].decode("latin-1") if end != -1 else "?"
        return "?"

    for i in range(min(e_shnum, 64)):
        off = e_shoff + i * e_shentsize
        if bits == 64:
            sn, st, sf, sa, so, ssz = struct.unpack_from(f"{bo}IIQQqq", data, off)[:6]
        else:
            sn, st, sf, sa, so, ssz = struct.unpack_from(f"{bo}IIIIII", data, off)[:6]
        name = sh_name(sn)
        ent  = entropy(data[so:so+min(ssz, 65536)]) if ssz else 0.0
        info["sections"].append({
            "name": name, "type": SHT_NAMES.get(st, f"0x{st:x}"),
            "offset": so, "size": ssz, "entropy": round(ent, 3)
        })

    # Parse program headers (look for INTERP)
    for i in range(min(e_phnum, 32)):
        off = e_phoff + i * e_phentsize
        pt = struct.unpack_from(f"{bo}I", data, off)[0]
        pt_name = PT_NAMES.get(pt, f"0x{pt:x}")
        if bits == 64:
            p_offset, p_filesz = struct.unpack_from(f"{bo}QQ", data, off+8)[0], \
                                  struct.unpack_from(f"{bo}QQ", data, off+32)[0]
        else:
            p_offset, p_filesz = struct.unpack_from(f"{bo}II", data, off+4)[:2]

        info["segments"].append({"type": pt_name, "offset": p_offset, "size": p_filesz})

        if pt == 3 and p_filesz < 256:   # PT_INTERP
            try:
                interp = data[p_offset:p_offset+p_filesz].rstrip(b'\x00').decode()
                info["interp"] = interp
            except Exception:
                pass

    return info

# ── PE Parser ─────────────────────────────────────────────────────

PE_MACHINES = {0x14c:"x86",0x8664:"x86_64",0xaa64:"ARM64",0x1c0:"ARM"}
PE_CHARS    = {0x0002:"EXE",0x0020:"LARGE_ADDR",0x0100:"32BIT",
               0x0200:"DEBUG_STRIPPED",0x2000:"DLL"}

def parse_pe(data: bytes) -> Optional[Dict]:
    if len(data) < 64 or data[:2] != b'MZ':
        return None
    pe_offset = struct.unpack_from("<I", data, 0x3c)[0]
    if pe_offset + 4 > len(data) or data[pe_offset:pe_offset+4] != b'PE\x00\x00':
        return None

    machine    = struct.unpack_from("<H", data, pe_offset+4)[0]
    num_secs   = struct.unpack_from("<H", data, pe_offset+6)[0]
    timestamp  = struct.unpack_from("<I", data, pe_offset+8)[0]
    chars      = struct.unpack_from("<H", data, pe_offset+22)[0]
    opt_size   = struct.unpack_from("<H", data, pe_offset+20)[0]
    magic      = struct.unpack_from("<H", data, pe_offset+24)[0] if opt_size else 0
    bits       = 64 if magic == 0x20b else 32

    char_names = [v for k,v in PE_CHARS.items() if chars & k]

    info = {
        "format":     "PE",
        "bits":       bits,
        "arch":       PE_MACHINES.get(machine, f"0x{machine:04x}"),
        "timestamp":  datetime.fromtimestamp(timestamp).isoformat() if timestamp else "N/A",
        "characteristics": char_names,
        "sections":   [],
        "imports":    [],
        "exports":    [],
    }

    # Parse section table
    sec_table_off = pe_offset + 24 + opt_size
    for i in range(min(num_secs, 96)):
        off = sec_table_off + i * 40
        if off + 40 > len(data):
            break
        name   = data[off:off+8].rstrip(b'\x00').decode("latin-1")
        vsize  = struct.unpack_from("<I", data, off+8)[0]
        raw_off= struct.unpack_from("<I", data, off+20)[0]
        raw_sz = struct.unpack_from("<I", data, off+16)[0]
        ent    = entropy(data[raw_off:raw_off+min(raw_sz, 65536)]) if raw_sz else 0.0
        info["sections"].append({
            "name": name, "vsize": vsize, "offset": raw_off,
            "size": raw_sz, "entropy": round(ent, 3)
        })

    return info

# ── Strings extraction ────────────────────────────────────────────

def extract_strings(data: bytes, min_len: int = 6) -> Dict[str, List[str]]:
    ascii_pat = re.compile(rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}')
    utf16_pat = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_len).encode() + rb',}')

    ascii_strs  = [m.group().decode("ascii", errors="replace")
                   for m in ascii_pat.finditer(data)]
    utf16_strs  = [m.group().decode("utf-16-le", errors="replace")
                   for m in utf16_pat.finditer(data)]

    # Categorize interesting strings
    categories: Dict[str, List[str]] = {
        "urls": [], "ips": [], "emails": [], "paths": [],
        "registry": [], "functions": [], "crypto_hints": [],
    }
    url_re    = re.compile(r'https?://[^\s"\'<>]{4,}', re.I)
    ip_re     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    email_re  = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
    path_re   = re.compile(r'(?:[A-Z]:\\|/(?:etc|usr|home|tmp|var|bin|sbin)/)[\w./\\-]+', re.I)
    reg_re    = re.compile(r'(?:HKEY_|SOFTWARE\\|SYSTEM\\)\S+', re.I)
    func_re   = re.compile(r'\b(?:CreateProcess|VirtualAlloc|LoadLibrary|GetProcAddress|'
                            r'WinExec|ShellExecute|WriteProcessMemory|connect|recv|send|'
                            r'socket|WSAStartup|RegOpenKey|CreateFile|DownloadFile)\b')
    crypto_re = re.compile(r'\b(?:AES|RSA|DES|MD5|SHA|RC4|ChaCha|ECDSA|base64|'
                            r'encrypt|decrypt|cipher|key|private|certificate)\b', re.I)

    for s in ascii_strs:
        if url_re.search(s):    categories["urls"].append(s[:200])
        if ip_re.search(s):     categories["ips"].append(s[:100])
        if email_re.search(s):  categories["emails"].append(s[:100])
        if path_re.search(s):   categories["paths"].append(s[:200])
        if reg_re.search(s):    categories["registry"].append(s[:200])
        if func_re.search(s):   categories["functions"].append(s[:100])
        if crypto_re.search(s): categories["crypto_hints"].append(s[:100])

    # Deduplicate
    for k in categories:
        categories[k] = list(dict.fromkeys(categories[k]))[:50]

    categories["all_ascii"] = ascii_strs[:500]
    categories["all_utf16"] = utf16_strs[:200]
    return categories

# ── Main ──────────────────────────────────────────────────────────

def section_hdr(title: str):
    print(f"\n\033[38;5;208m{'━'*60}\033[0m")
    print(f"\033[38;5;208m  {title}\033[0m")
    print(f"\033[38;5;208m{'━'*60}\033[0m")

def kv(k, v, c="\033[38;5;220m"):
    print(f"  \033[38;5;244m{k:<24}\033[0m {c}{v}\033[0m")

def analyze(path: str, full_strings: bool) -> Dict:
    with open(path, "rb") as f:
        data = f.read()

    size = len(data)
    overall_entropy = entropy(data)
    magic = data[:16].hex()

    print(BANNER)
    section_hdr("FILE OVERVIEW")
    kv("File", path)
    kv("Size", f"{size:,} bytes ({size/1024:.1f} KB)")
    kv("MD5",  __import__("hashlib").md5(data).hexdigest())
    kv("SHA1", __import__("hashlib").sha1(data).hexdigest())
    kv("SHA256",__import__("hashlib").sha256(data).hexdigest())
    kv("Magic bytes", magic)
    kv("Entropy", f"{overall_entropy:.3f} / 8.0  →  {entropy_label(overall_entropy)}")

    report = {
        "file": path, "size": size,
        "entropy": round(overall_entropy, 3),
        "md5": __import__("hashlib").md5(data).hexdigest(),
        "sha256": __import__("hashlib").sha256(data).hexdigest(),
    }

    # Format detection
    parsed = parse_elf(data) or parse_pe(data)
    if parsed:
        fmt = parsed["format"]
        section_hdr(f"{fmt} BINARY ANALYSIS")
        kv("Format",  fmt)
        kv("Arch",    str(parsed.get("arch")))
        kv("Bits",    str(parsed.get("bits", "?")))
        if fmt == "ELF":
            kv("Type",    str(parsed.get("type")))
            kv("OS ABI",  str(parsed.get("osabi")))
            if parsed.get("interp"):
                kv("Interpreter", parsed["interp"])
        elif fmt == "PE":
            kv("Timestamp", str(parsed.get("timestamp")))
            kv("Chars",     ", ".join(parsed.get("characteristics", [])))

        # Sections
        if parsed["sections"]:
            section_hdr("SECTIONS")
            print(f"  {'Name':<20} {'Size':>10} {'Entropy':>8}  {'Notes'}")
            print(f"  {'─'*18} {'─'*10} {'─'*8}  {'─'*20}")
            for sec in parsed["sections"]:
                note = ""
                e = sec["entropy"]
                if e > 7.0: note = "\033[38;5;196m← HIGH ENTROPY (packed?)\033[0m"
                elif e < 0.5: note = "\033[38;5;244m← null/empty\033[0m"
                print(f"  \033[38;5;220m{sec['name']:<20}\033[0m "
                      f"{sec['size']:>10,} "
                      f"{e:>8.3f}  {note}")

        report["binary"] = parsed

    # Strings analysis
    section_hdr("STRING ANALYSIS")
    strs = extract_strings(data)

    for cat, items in strs.items():
        if cat.startswith("all_"):
            continue
        if items:
            label = cat.replace("_", " ").upper()
            print(f"\n  \033[38;5;51m[{label}]\033[0m")
            for s in items[:20]:
                print(f"    \033[38;5;244m{s[:120]}\033[0m")

    if full_strings:
        section_hdr("ALL STRINGS (ASCII)")
        for s in strs["all_ascii"][:200]:
            print(f"  {s}")

    report["strings"] = {k: v for k, v in strs.items() if k != "all_ascii"}

    return report

def main():
    ap = argparse.ArgumentParser(description="NeonOS Binary Analyzer")
    ap.add_argument("file",             help="Binary file to analyze")
    ap.add_argument("-s", "--strings",  action="store_true",
                    help="Print all extracted strings")
    ap.add_argument("-o", "--output",   help="Save JSON report")
    args = ap.parse_args()

    if not os.path.exists(args.file):
        print(f"\033[38;5;196m[!] File not found: {args.file}\033[0m")
        sys.exit(1)

    report = analyze(args.file, args.strings)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n\033[38;5;82m[✓] Report saved → {args.output}\033[0m")

if __name__ == "__main__":
    main()
