#!/usr/bin/env python3
"""
NeonOS HashID - Hash Identifier & Offline Cracker
Identify hash type + crack via dictionary/brute-force using hashlib
"""

import hashlib
import argparse
import sys
import re
import os
import time
from typing import List, Dict, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

VERSION = "1.5.0"
BANNER = f"""
\033[38;5;196m ██╗  ██╗ █████╗ ███████╗██╗  ██╗██╗██████╗
\033[38;5;202m ██║  ██║██╔══██╗██╔════╝██║  ██║██║██╔══██╗
\033[38;5;208m ███████║███████║███████╗███████║██║██║  ██║
\033[38;5;214m ██╔══██║██╔══██║╚════██║██╔══██║██║██║  ██║
\033[38;5;220m ██║  ██║██║  ██║███████║██║  ██║██║██████╔╝
\033[38;5;226m ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═════╝\033[0m
\033[38;5;244m         NeonOS HashID v{VERSION} | Hash Identifier & Cracker\033[0m
"""

# Hash pattern definitions (regex, name, hashlib_name or None)
HASH_SIGNATURES: List[Tuple[re.Pattern, str, Optional[str]]] = [
    (re.compile(r'^[0-9a-f]{32}$',  re.I), "MD5",        "md5"),
    (re.compile(r'^[0-9a-f]{40}$',  re.I), "SHA-1",      "sha1"),
    (re.compile(r'^[0-9a-f]{56}$',  re.I), "SHA-224",    "sha224"),
    (re.compile(r'^[0-9a-f]{64}$',  re.I), "SHA-256",    "sha256"),
    (re.compile(r'^[0-9a-f]{96}$',  re.I), "SHA-384",    "sha384"),
    (re.compile(r'^[0-9a-f]{128}$', re.I), "SHA-512",    "sha512"),
    (re.compile(r'^\$2[aby]\$\d{2}\$.{53}$'),  "bcrypt",  None),
    (re.compile(r'^\$6\$.{1,16}\$.{86}$'),     "SHA-512-crypt", None),
    (re.compile(r'^\$5\$.{1,16}\$.{43}$'),     "SHA-256-crypt", None),
    (re.compile(r'^\$1\$.{1,8}\$.{22}$'),      "MD5-crypt",    None),
    (re.compile(r'^\$argon2id\$'),              "Argon2id", None),
    (re.compile(r'^\$y\$'),                     "yescrypt", None),
    (re.compile(r'^[0-9a-f]{8}$',  re.I),  "CRC32",      None),
    (re.compile(r'^[A-Za-z0-9+/]{24}={0,2}$'), "Base64",  None),
    (re.compile(r'^[0-9a-f]{48}$',  re.I), "Tiger-192",  None),
    (re.compile(r'^[0-9a-f]{16}$',  re.I), "Half-MD5 / CRC64", None),
    (re.compile(r'^\*[0-9A-F]{40}$'),          "MySQL 4.1+", "sha1"),
    (re.compile(r'^[0-9a-f]{16}$',  re.I), "MySQL 3.x",  None),
    (re.compile(r'^[a-zA-Z0-9]{13}$'),         "DES-crypt",None),
]

def identify(hash_str: str) -> List[str]:
    """Return a list of matching hash type names."""
    matches = []
    for pattern, name, _ in HASH_SIGNATURES:
        try:
            if pattern.match(hash_str.strip()):
                matches.append(name)
        except Exception:
            pass
    return matches or ["Unknown"]

def _hash_it(algo: str, word: str) -> str:
    try:
        h = hashlib.new(algo)
        h.update(word.encode("utf-8", errors="replace"))
        return h.hexdigest()
    except Exception:
        return ""

def crack_dictionary(target: str, algo: str, wordlist_path: str,
                     threads: int = 8) -> Optional[str]:
    """Dictionary attack using multiple threads."""
    target = target.strip().lower()

    try:
        with open(wordlist_path, "r", errors="replace") as f:
            words = [l.rstrip("\n") for l in f]
    except FileNotFoundError:
        print(f"\033[38;5;196m[!] Wordlist not found: {wordlist_path}\033[0m")
        return None

    total   = len(words)
    result  = [None]
    found   = [False]
    checked = [0]

    def test_chunk(chunk: List[str]):
        if found[0]:
            return None
        for w in chunk:
            if found[0]:
                return None
            digest = _hash_it(algo, w)
            checked[0] += 1
            if checked[0] % 50000 == 0:
                rate = checked[0] / max(1, time.time() - start_time)
                sys.stderr.write(f"\r  {checked[0]:,}/{total:,} ({rate:,.0f} H/s) ")
                sys.stderr.flush()
            if digest == target:
                found[0]  = True
                result[0] = w
                return w
        return None

    chunk_size = max(1, total // threads)
    chunks = [words[i:i+chunk_size] for i in range(0, total, chunk_size)]

    start_time = time.time()
    with ThreadPoolExecutor(max_workers=threads) as exe:
        futures = [exe.submit(test_chunk, c) for c in chunks]
        for future in as_completed(futures):
            r = future.result()
            if r:
                break

    sys.stderr.write("\n")
    elapsed = time.time() - start_time
    print(f"\033[38;5;244m[i] Checked {checked[0]:,} passwords in {elapsed:.2f}s "
          f"({checked[0]/max(1,elapsed):,.0f} H/s)\033[0m")
    return result[0]

def crack_brute(target: str, algo: str, charset: str, max_len: int) -> Optional[str]:
    """Brute-force attack (use for short hashes only)."""
    import itertools
    target = target.strip().lower()
    start  = time.time()
    count  = 0

    for length in range(1, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            word   = "".join(combo)
            digest = _hash_it(algo, word)
            count += 1
            if count % 100000 == 0:
                rate = count / max(1, time.time() - start)
                sys.stderr.write(f"\r  Trying length {length}: {word:<20} ({rate:,.0f} H/s) ")
                sys.stderr.flush()
            if digest == target:
                sys.stderr.write("\n")
                return word
    sys.stderr.write("\n")
    return None

def main():
    print(BANNER)
    ap = argparse.ArgumentParser(description="NeonOS Hash Identifier & Cracker")
    sub = ap.add_subparsers(dest="cmd")

    # identify sub-command
    id_p = sub.add_parser("id", help="Identify hash type")
    id_p.add_argument("hash", help="Hash string to identify")

    # crack sub-command
    cr_p = sub.add_parser("crack", help="Crack a hash")
    cr_p.add_argument("hash",    help="Hash to crack")
    cr_p.add_argument("-a", "--algo",
                      help="Hash algorithm (auto-detect if omitted)")
    cr_p.add_argument("-w", "--wordlist", help="Wordlist for dictionary attack")
    cr_p.add_argument("--brute",          action="store_true", help="Brute-force mode")
    cr_p.add_argument("--charset",        default="abcdefghijklmnopqrstuvwxyz0123456789",
                      help="Charset for brute-force")
    cr_p.add_argument("--max-len",        type=int, default=6,
                      help="Max length for brute-force")
    cr_p.add_argument("-t", "--threads",  type=int, default=8)

    # hash sub-command
    mk_p = sub.add_parser("hash", help="Compute hash of a string")
    mk_p.add_argument("text",  help="Input text")
    mk_p.add_argument("-a", "--algo", default="sha256")

    args = ap.parse_args()

    if args.cmd == "id":
        matches = identify(args.hash)
        print(f"\033[38;5;39m[*] Hash   : {args.hash}")
        print(f"[*] Length : {len(args.hash)} chars\033[0m\n")
        for m in matches:
            print(f"  \033[38;5;82m[+]\033[0m {m}")

    elif args.cmd == "crack":
        matches = identify(args.hash)
        algo = args.algo
        if not algo:
            # Pick first crackable match
            for pattern, name, hl_name in HASH_SIGNATURES:
                if pattern.match(args.hash.strip()) and hl_name:
                    algo = hl_name
                    break
        if not algo:
            print(f"\033[38;5;196m[!] Cannot auto-detect crackable algo. Use -a\033[0m")
            sys.exit(1)

        print(f"\033[38;5;39m[*] Hash   : {args.hash}")
        print(f"[*] Type   : {' / '.join(matches)}")
        print(f"[*] Algo   : {algo}\033[0m\n")

        result = None
        if args.wordlist:
            print(f"\033[38;5;39m[*] Dictionary attack → {args.wordlist}\033[0m")
            result = crack_dictionary(args.hash, algo, args.wordlist, args.threads)
        if not result and args.brute:
            print(f"\033[38;5;39m[*] Brute-force attack (max len {args.max_len})\033[0m")
            result = crack_brute(args.hash, algo, args.charset, args.max_len)

        if result:
            print(f"\n\033[38;5;82m[✓] CRACKED: {args.hash} → \033[38;5;220m{result}\033[0m")
        else:
            print(f"\n\033[38;5;196m[✗] Not found\033[0m")

    elif args.cmd == "hash":
        try:
            h = hashlib.new(args.algo)
            h.update(args.text.encode())
            print(f"\033[38;5;82m{h.hexdigest()}\033[0m")
        except ValueError:
            print(f"\033[38;5;196m[!] Unknown algorithm: {args.algo}\033[0m")
            print(f"Available: {', '.join(sorted(hashlib.algorithms_guaranteed))}")
    else:
        ap.print_help()

if __name__ == "__main__":
    main()
