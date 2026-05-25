#!/usr/bin/env python3
"""
NeonOS Memory Forensics Tool
Analyze memory dumps, extract strings, find artifacts
"""

import sys, os, struct, re, json, argparse
from datetime import datetime

class MemoryAnalyzer:
    def __init__(self, dump_file: str):
        self.dump_file = dump_file
        self.data = b""
        self.size = 0

    def load(self) -> bool:
        try:
            with open(self.dump_file, 'rb') as f:
                self.data = f.read()
            self.size = len(self.data)
            print(f"[+] Loaded {self.size/1024/1024:.2f}MB memory dump")
            return True
        except Exception as e:
            print(f"[-] Error: {e}"); return False

    def extract_strings(self, min_len=8) -> list:
        strings = []
        pattern = rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}'
        for m in re.finditer(pattern, self.data):
            strings.append({"offset": m.start(), "string": m.group().decode()})
        return strings

    def find_urls(self) -> list:
        pattern = rb'https?://[^\x00\s<>"]{5,200}'
        urls = []
        for m in re.finditer(pattern, self.data):
            urls.append({"offset": hex(m.start()), "url": m.group().decode()})
        return urls

    def find_ips(self) -> list:
        pattern = rb'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = []
        seen = set()
        for m in re.finditer(pattern, self.data):
            ip = m.group().decode()
            if ip not in seen:
                seen.add(ip)
                ips.append({"offset": hex(m.start()), "ip": ip})
        return ips

    def find_credentials(self) -> list:
        patterns = [
            (rb'password[=:]\s*(\S+)', "password"),
            (rb'passwd[=:]\s*(\S+)',   "passwd"),
            (rb'api[_-]?key[=:]\s*(\S+)', "api_key"),
            (rb'token[=:]\s*(\S+)',    "token"),
            (rb'secret[=:]\s*(\S+)',   "secret"),
        ]
        creds = []
        for pattern, ctype in patterns:
            for m in re.finditer(pattern, self.data, re.IGNORECASE):
                creds.append({"type": ctype, "offset": hex(m.start()),
                              "value": m.group().decode()[:100]})
        return creds

    def find_pe_headers(self) -> list:
        # Find Windows PE executables in memory
        pe_files = []
        offset = 0
        while True:
            idx = self.data.find(b'MZ', offset)
            if idx == -1: break
            if idx + 0x40 < self.size:
                pe_offset_bytes = self.data[idx+0x3c:idx+0x40]
                pe_offset = struct.unpack('<I', pe_offset_bytes)[0]
                if idx + pe_offset + 4 < self.size:
                    if self.data[idx+pe_offset:idx+pe_offset+2] == b'PE':
                        pe_files.append({"offset": hex(idx), "pe_offset": hex(pe_offset)})
            offset = idx + 1
        return pe_files

    def hexdump(self, offset: int, length: int = 256) -> str:
        data = self.data[offset:offset+length]
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            hex_part  = ' '.join(f'{b:02x}' for b in chunk)
            ascii_part = ''.join(chr(b) if 32<=b<127 else '.' for b in chunk)
            lines.append(f"  {offset+i:08x}  {hex_part:<48}  |{ascii_part}|")
        return '\n'.join(lines)

    def analyze(self) -> dict:
        print("[*] Analyzing memory dump...")
        results = {
            "file": self.dump_file,
            "size": self.size,
            "timestamp": datetime.now().isoformat(),
            "urls": self.find_urls(),
            "ips": self.find_ips(),
            "credentials": self.find_credentials(),
            "pe_headers": self.find_pe_headers(),
        }
        strings = self.extract_strings()
        results["string_count"] = len(strings)
        results["interesting_strings"] = [
            s for s in strings
            if any(kw in s["string"].lower() for kw in
                   ["password", "secret", "key", "token", "admin", "root"])
        ][:100]
        return results

def main():
    parser = argparse.ArgumentParser(description="NeonOS Memory Forensics")
    parser.add_argument("dump", help="Memory dump file")
    parser.add_argument("--strings", action="store_true")
    parser.add_argument("--urls", action="store_true")
    parser.add_argument("--creds", action="store_true")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("-o", "--output", help="Output JSON file")
    args = parser.parse_args()

    analyzer = MemoryAnalyzer(args.dump)
    if not analyzer.load(): sys.exit(1)

    results = analyzer.analyze()

    print(f"\n{'='*50}")
    print(f"  MEMORY FORENSICS REPORT")
    print(f"{'='*50}")
    print(f"  File:    {results['file']}")
    print(f"  Size:    {results['size']/1024/1024:.2f} MB")
    print(f"  URLs:    {len(results['urls'])}")
    print(f"  IPs:     {len(results['ips'])}")
    print(f"  Creds:   {len(results['credentials'])}")
    print(f"  PE Hdrs: {len(results['pe_headers'])}")
    print(f"  Strings: {results['string_count']}")

    if args.urls:
        print("\n[URLs Found]")
        for u in results['urls'][:20]:
            print(f"  {u['offset']}: {u['url']}")

    if args.creds:
        print("\n[Credentials Found]")
        for c in results['credentials'][:20]:
            print(f"  [{c['type']}] @ {c['offset']}: {c['value']}")

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Full report saved: {args.output}")

if __name__ == "__main__":
    main()
