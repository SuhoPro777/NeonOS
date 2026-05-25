#!/usr/bin/env python3
"""
NeonOS APIFuzz - REST API Security Fuzzer
Fuzzes API endpoints for injection, auth bypass, rate limiting, IDOR, etc.
"""

import urllib.request
import urllib.error
import urllib.parse
import json
import time
import sys
import argparse
import threading
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
    _   ___ ___ ___ _   _ ____ ____
   /_\ | _ \_ _| __| | | |_  /|_  /
  / _ \|  _/| || _|| |_| |/ /  / / 
 /_/ \_\_| |___|_|  \___//___| /___|
  NeonOS APIFuzz v{} — REST API Security Fuzzer
""".format(VERSION)

SQLI_PAYLOADS = ["'", "\"", "' OR '1'='1", "' OR 1=1--", "'; DROP TABLE users--",
                 "1 AND 1=1", "1 AND 1=2", "' UNION SELECT NULL--"]
XSS_PAYLOADS  = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>",
                 "javascript:alert(1)", "'><svg onload=alert(1)>"]
SSTI_PAYLOADS = ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "${7*'7'}"]
PATH_PAYLOADS = ["../etc/passwd", "../../etc/shadow", "%2e%2e/etc/passwd",
                 "....//....//etc/passwd", "/etc/passwd%00"]
AUTH_HEADERS  = [
    {},
    {"Authorization": "Bearer null"},
    {"Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."},
    {"X-Original-URL": "/admin"},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
]

class FuzzResult:
    def __init__(self, url: str, method: str, payload: str,
                 status: int, response_time: float, finding: str, severity: str):
        self.url = url; self.method = method; self.payload = payload
        self.status = status; self.response_time = response_time
        self.finding = finding; self.severity = severity
        self.timestamp = datetime.now().isoformat()

class APIFuzzer:
    def __init__(self, base_url: str, timeout: float = 5.0, delay: float = 0.1):
        self.base_url = base_url.rstrip("/")
        self.timeout  = timeout
        self.delay    = delay
        self.results: List[FuzzResult] = []
        self.lock = threading.Lock()
        self.headers = {"User-Agent": "NeonOS-APIFuzz/1.0", "Accept": "application/json"}

    def request(self, url: str, method: str = "GET",
                data: Optional[bytes] = None,
                extra_headers: Dict = None) -> tuple:
        try:
            hdrs = {**self.headers, **(extra_headers or {})}
            if data:
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            start = time.time()
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read(2048).decode("utf-8", errors="ignore")
                return resp.status, body, time.time() - start
        except urllib.error.HTTPError as e:
            body = e.read(512).decode("utf-8", errors="ignore") if e.fp else ""
            return e.code, body, 0.0
        except Exception as e:
            return 0, str(e), 0.0

    def fuzz_sqli(self, endpoint: str):
        for payload in SQLI_PAYLOADS:
            url = f"{self.base_url}{endpoint}?id={urllib.parse.quote(payload)}"
            status, body, rt = self.request(url)
            indicators = ["sql", "syntax", "mysql", "ora-", "pg::", "sqlite",
                          "unclosed quotation", "unterminated string"]
            if any(i in body.lower() for i in indicators):
                with self.lock:
                    self.results.append(FuzzResult(url, "GET", payload, status, rt,
                                                    "SQL Injection — error in response", "CRITICAL"))
            time.sleep(self.delay)

    def fuzz_xss(self, endpoint: str):
        for payload in XSS_PAYLOADS:
            url = f"{self.base_url}{endpoint}?q={urllib.parse.quote(payload)}"
            status, body, rt = self.request(url)
            if payload.lower() in body.lower():
                with self.lock:
                    self.results.append(FuzzResult(url, "GET", payload, status, rt,
                                                    "Reflected XSS — payload echoed in response", "HIGH"))
            time.sleep(self.delay)

    def fuzz_ssti(self, endpoint: str):
        for payload in SSTI_PAYLOADS:
            url = f"{self.base_url}{endpoint}?name={urllib.parse.quote(payload)}"
            status, body, rt = self.request(url)
            if "49" in body:  # 7*7=49
                with self.lock:
                    self.results.append(FuzzResult(url, "GET", payload, status, rt,
                                                    "SSTI — template expression evaluated (49)", "CRITICAL"))
            time.sleep(self.delay)

    def fuzz_auth_bypass(self, endpoint: str):
        for hdrs in AUTH_HEADERS:
            url = f"{self.base_url}{endpoint}"
            status, body, rt = self.request(url, extra_headers=hdrs)
            if status in (200, 201, 204) and hdrs:
                desc = f"Auth bypass with header: {list(hdrs.keys())[0] if hdrs else 'none'}"
                with self.lock:
                    self.results.append(FuzzResult(url, "GET", str(hdrs), status, rt,
                                                    desc, "HIGH"))
            time.sleep(self.delay)

    def fuzz_rate_limit(self, endpoint: str, count: int = 20):
        url = f"{self.base_url}{endpoint}"
        statuses = []
        for _ in range(count):
            status, _, _ = self.request(url)
            statuses.append(status)
        if statuses.count(429) == 0 and len(set(statuses)) == 1 and statuses[0] == 200:
            with self.lock:
                self.results.append(FuzzResult(url, "GET", f"{count} requests",
                                                200, 0.0,
                                                "No rate limiting detected", "MEDIUM"))

    def fuzz_idor(self, endpoint: str):
        for i in [0, -1, 999999, "admin", "test", "../admin"]:
            url = f"{self.base_url}{endpoint}/{i}"
            status, body, rt = self.request(url)
            if status == 200 and len(body) > 10:
                with self.lock:
                    self.results.append(FuzzResult(url, "GET", str(i), status, rt,
                                                    f"Potential IDOR — ID {i} accessible", "HIGH"))
            time.sleep(self.delay)

    def run(self, endpoints: List[str], output_file: Optional[str] = None):
        print(BANNER)
        print(f"\n  [\033[36m*\033[0m] Base URL: {self.base_url}")
        print(f"  [\033[36m*\033[0m] Endpoints: {len(endpoints)}")
        print(f"  [\033[36m*\033[0m] Fuzzing...\n")

        for ep in endpoints:
            print(f"  [→] {ep}")
            threads = [
                threading.Thread(target=self.fuzz_sqli,       args=(ep,)),
                threading.Thread(target=self.fuzz_xss,        args=(ep,)),
                threading.Thread(target=self.fuzz_ssti,       args=(ep,)),
                threading.Thread(target=self.fuzz_auth_bypass,args=(ep,)),
                threading.Thread(target=self.fuzz_rate_limit, args=(ep,)),
                threading.Thread(target=self.fuzz_idor,       args=(ep,)),
            ]
            for t in threads: t.start()
            for t in threads: t.join()

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m"}
        reset = "\033[0m"

        print(f"\n  {'═'*70}")
        print(f"  API FUZZ RESULTS")
        print(f"  {'═'*70}")
        if not self.results:
            print("  \033[92m[✓] No vulnerabilities detected.\033[0m")
        else:
            for r in sorted(self.results, key=lambda x: x.severity):
                c = colors.get(r.severity, "")
                print(f"\n  {c}[{r.severity}]\033[0m {r.finding}")
                print(f"    URL    : {r.url}")
                print(f"    Status : {r.status}  Time: {r.response_time:.2f}s")
                print(f"    Payload: {r.payload[:60]}")

        print(f"\n  Total findings: {len(self.results)}\n")

        if output_file:
            data = {"base_url": self.base_url, "endpoints": endpoints,
                    "findings": [vars(r) for r in self.results],
                    "scan_time": datetime.now().isoformat()}
            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)
            print(f"  [\033[32m+\033[0m] Report saved: {output_file}")


def main():
    parser = argparse.ArgumentParser(description="NeonOS API Security Fuzzer")
    parser.add_argument("url", help="Base API URL (e.g. https://api.example.com)")
    parser.add_argument("-e", "--endpoints", nargs="+",
                        default=["/users", "/api/v1/users", "/admin", "/login", "/search"],
                        help="API endpoints to fuzz")
    parser.add_argument("-o", "--output", help="JSON output file")
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between requests")
    args = parser.parse_args()

    APIFuzzer(args.url, delay=args.delay).run(args.endpoints, args.output)


if __name__ == "__main__":
    main()
