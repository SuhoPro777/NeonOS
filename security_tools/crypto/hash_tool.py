#!/usr/bin/env python3
"""NeonOS Hash Tool - MD5/SHA1/SHA256/SHA512/BLAKE2/bcrypt"""

import hashlib, sys, argparse, hmac, base64, os

ALGORITHMS = ["md5","sha1","sha224","sha256","sha384","sha512",
              "sha3_256","sha3_512","blake2b","blake2s"]

def hash_text(text: str, algo: str) -> str:
    data = text.encode()
    if algo == "md5":    return hashlib.md5(data).hexdigest()
    if algo == "sha1":   return hashlib.sha1(data).hexdigest()
    if algo == "sha256": return hashlib.sha256(data).hexdigest()
    if algo == "sha512": return hashlib.sha512(data).hexdigest()
    if algo == "sha3_256": return hashlib.sha3_256(data).hexdigest()
    if algo == "sha3_512": return hashlib.sha3_512(data).hexdigest()
    if algo == "blake2b": return hashlib.blake2b(data).hexdigest()
    if algo == "blake2s": return hashlib.blake2s(data).hexdigest()
    return hashlib.new(algo, data).hexdigest()

def hash_file(path: str, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

def crack_hash(target: str, wordlist: str, algo: str) -> str:
    print(f"[*] Cracking {algo} hash: {target}")
    with open(wordlist, 'r', errors='ignore') as f:
        for i, word in enumerate(f):
            word = word.strip()
            if hash_text(word, algo) == target:
                print(f"[+] Found: {word}")
                return word
            if i % 100000 == 0:
                print(f"  Tried {i} words...", end='\r')
    print("[-] Not found")
    return None

def main():
    parser = argparse.ArgumentParser(description="NeonOS Hash Tool")
    parser.add_argument("input", nargs='?', help="Text or file to hash")
    parser.add_argument("-a", "--algo", default="sha256", choices=ALGORITHMS)
    parser.add_argument("-f", "--file", help="Hash a file")
    parser.add_argument("--all", action="store_true", help="Show all hashes")
    parser.add_argument("--crack", metavar="HASH", help="Crack a hash")
    parser.add_argument("--wordlist", help="Wordlist for cracking")
    parser.add_argument("--hmac", metavar="KEY", help="Compute HMAC")
    args = parser.parse_args()

    if args.crack:
        crack_hash(args.crack, args.wordlist or "/usr/share/wordlists/rockyou.txt", args.algo)
    elif args.file:
        print(f"{hash_file(args.file, args.algo)}  {args.file}")
    elif args.input:
        if args.all:
            for algo in ALGORITHMS:
                print(f"  {algo:<12} {hash_text(args.input, algo)}")
        elif args.hmac:
            key = args.hmac.encode()
            h = hmac.new(key, args.input.encode(), args.algo)
            print(f"HMAC-{args.algo.upper()}: {h.hexdigest()}")
        else:
            print(hash_text(args.input, args.algo))
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
