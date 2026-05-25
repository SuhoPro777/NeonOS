#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   NeonOS — Web Xavfsizlik Skaneri                       ║
║   web_scanner.py — HTTP xavfsizlik tahlili             ║
╚══════════════════════════════════════════════════════════╝
"""

import urllib.request, urllib.error, urllib.parse, re, time
from dataclasses import dataclass, field
from typing import List, Dict

@dataclass
class WebFinding:
    severity: str    # HIGH / MEDIUM / LOW / INFO
    category: str
    detail:   str
    url:      str = ""

@dataclass
class WebScanResult:
    url:       str
    status:    int
    server:    str
    findings:  List[WebFinding] = field(default_factory=list)
    headers:   Dict[str, str]   = field(default_factory=dict)
    scan_time: float = 0.0

# ── Xavfsizlik sarlavhalari ─────────────────────────────────────────────────
REQUIRED_HEADERS = {
    "Strict-Transport-Security": "HSTS yo'q — HTTPS majburiy emas",
    "Content-Security-Policy":   "CSP yo'q — XSS xavfi yuqori",
    "X-Frame-Options":           "Clickjacking himoyasi yo'q",
    "X-Content-Type-Options":    "MIME sniffing himoyasi yo'q",
    "Referrer-Policy":           "Referer siyosati belgilanmagan",
    "Permissions-Policy":        "Brauzer ruxsatlar siyosati yo'q",
}

DANGEROUS_HEADERS = {
    "Server":        "Server versiyasi oshkor",
    "X-Powered-By":  "Texnologiya steki oshkor",
    "X-AspNet-Version": "ASP.NET versiyasi oshkor",
}

# ── XSS test yuklamalari ─────────────────────────────────────────────────────
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "'><img src=x onerror=alert(1)>",
    "javascript:alert(1)",
]

class WebScanner:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def _fetch(self, url: str) -> tuple:
        """(status_code, headers_dict, body) qaytaradi."""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NeonOS-WebScanner/2.0"})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read(65536).decode('utf-8', errors='replace')
                return resp.status, dict(resp.headers), body
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), ""
        except Exception as e:
            return 0, {}, str(e)

    def _check_headers(self, headers: Dict, findings: List) -> None:
        hdrs_low = {k.lower(): v for k, v in headers.items()}
        # Majburiy sarlavhalar
        for hdr, desc in REQUIRED_HEADERS.items():
            if hdr.lower() not in hdrs_low:
                findings.append(WebFinding("MEDIUM", "Sarlavha", desc))
        # Xavfli sarlavhalar
        for hdr, desc in DANGEROUS_HEADERS.items():
            if hdr.lower() in hdrs_low:
                findings.append(WebFinding(
                    "LOW", "Oshkorlanish",
                    f"{desc}: {hdrs_low[hdr.lower()][:60]}"
                ))
        # Cookie tekshirish
        cookies = hdrs_low.get('set-cookie', '')
        if cookies:
            if 'secure' not in cookies.lower():
                findings.append(WebFinding("HIGH", "Cookie", "Secure atributi yo'q"))
            if 'httponly' not in cookies.lower():
                findings.append(WebFinding("MEDIUM", "Cookie", "HttpOnly atributi yo'q"))
            if 'samesite' not in cookies.lower():
                findings.append(WebFinding("LOW", "Cookie", "SameSite atributi yo'q"))

    def _check_body(self, body: str, url: str, findings: List) -> None:
        # Email manzillar oshkorligi
        emails = re.findall(r'[\w.+-]+@[\w-]+\.[\w.]+', body)
        if emails:
            findings.append(WebFinding("LOW", "Ma'lumot oshkorligi",
                                       f"Email topildi: {emails[0]}"))
        # Stack trace / xato xabarlari
        err_patterns = [
            r'stack trace', r'exception in thread',
            r'mysql_fetch', r'ORA-\d+', r'SQLSTATE',
            r'at \w+\.java:\d+', r'Traceback \(most recent',
        ]
        for pat in err_patterns:
            if re.search(pat, body, re.IGNORECASE):
                findings.append(WebFinding("MEDIUM", "Xato oshkorligi",
                                           f"Server xatosi sahifada ko'rinmoqda"))
                break
        # SQL injection izlari
        sql_patterns = [
            r"you have an error in your sql syntax",
            r"unclosed quotation mark",
            r"quoted string not properly terminated",
        ]
        for pat in sql_patterns:
            if re.search(pat, body, re.IGNORECASE):
                findings.append(WebFinding("HIGH", "SQL Injection",
                                           "SQL xato xabari oshkor bo'ldi"))
                break

    def _check_common_paths(self, base_url: str, findings: List) -> None:
        """Standart nozik yo'llarni tekshirish."""
        sensitive_paths = [
            "/.git/HEAD", "/.env", "/admin", "/phpinfo.php",
            "/wp-admin", "/robots.txt", "/.htaccess", "/backup.zip",
            "/api/v1/users", "/.DS_Store",
        ]
        for path in sensitive_paths:
            url = base_url.rstrip('/') + path
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "NeonOS-WebScanner/2.0"})
                with urllib.request.urlopen(req, timeout=1.5) as r:
                    if r.status < 400:
                        findings.append(WebFinding(
                            "HIGH" if path in ("/.git/HEAD", "/.env", "/phpinfo.php") else "MEDIUM",
                            "Ochiq resurs",
                            f"{path} ochiq ({r.status})", url
                        ))
            except: pass
            time.sleep(0.05)

    def scan(self, url: str, deep: bool = False) -> WebScanResult:
        start = time.time()
        status, headers, body = self._fetch(url)
        result = WebScanResult(
            url=url, status=status,
            server=headers.get('Server', headers.get('server', 'Noma\'lum')),
            headers=headers,
        )
        if status == 0:
            result.findings.append(WebFinding("HIGH", "Ulanish", "Server javob bermadi"))
            return result

        self._check_headers(headers, result.findings)
        self._check_body(body, url, result.findings)
        if deep:
            self._check_common_paths(url, result.findings)

        result.scan_time = round(time.time() - start, 2)
        return result

    def print_report(self, r: WebScanResult) -> None:
        sev_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        r.findings.sort(key=lambda f: sev_order.get(f.severity, 9))
        icons = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}

        print(f"\n{'═'*58}")
        print(f"  NeonOS Web Xavfsizlik Hisoboti")
        print(f"{'═'*58}")
        print(f"  URL:    {r.url}")
        print(f"  Status: {r.status}  |  Server: {r.server}")
        print(f"  Vaqt:   {r.scan_time}s  |  Topilmalar: {len(r.findings)}")
        print(f"{'─'*58}")
        if not r.findings:
            print("  Jiddiy muammo topilmadi.")
        for f in r.findings:
            print(f"  {icons.get(f.severity,'?')} [{f.severity:<6}] {f.category}: {f.detail}")
            if f.url:
                print(f"             → {f.url}")
        print(f"{'═'*58}\n")


def main():
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost"
    deep = "--deep" in sys.argv
    scanner = WebScanner()
    result = scanner.scan(url, deep=deep)
    scanner.print_report(result)


if __name__ == '__main__':
    main()
