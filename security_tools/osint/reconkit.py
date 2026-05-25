#!/usr/bin/env python3
"""
NeonOS ReconKit - Domain & IP Reconnaissance
WHOIS, DNS records, GeoIP, reverse DNS, SSL cert info, HTTP headers
"""

import socket
import ssl
import json
import argparse
import sys
import re
import time
import subprocess
import ipaddress
from datetime import datetime
from typing import Dict, List, Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

VERSION = "1.6.0"
BANNER = f"""
\033[38;5;39m ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗██╗  ██╗██╗████████╗
\033[38;5;75m ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║██║ ██╔╝██║╚══██╔══╝
\033[38;5;111m ██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║█████╔╝ ██║   ██║
\033[38;5;147m ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║██╔═██╗ ██║   ██║
\033[38;5;183m ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║██║  ██╗██║   ██║
\033[38;5;219m ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝╚═╝  ╚═╝╚═╝   ╚═╝\033[0m
\033[38;5;244m           NeonOS ReconKit v{VERSION} | Domain & IP Reconnaissance\033[0m
"""

DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "PTR", "CAA"]

def section(title: str):
    print(f"\n\033[38;5;39m{'─'*50}")
    print(f"  {title}")
    print(f"{'─'*50}\033[0m")

def kv(key: str, value, color: str = "\033[38;5;220m"):
    print(f"  \033[38;5;244m{key:<22}\033[0m {color}{value}\033[0m")

# ── DNS Resolution ────────────────────────────────────────────────

def dns_lookup(target: str) -> Dict:
    results = {}
    try:
        import dns.resolver
        HAS_DNSPYTHON = True
    except ImportError:
        HAS_DNSPYTHON = False

    if HAS_DNSPYTHON:
        import dns.resolver
        for rtype in DNS_TYPES:
            try:
                answers = dns.resolver.resolve(target, rtype, lifetime=5)
                results[rtype] = [str(r) for r in answers]
            except Exception:
                pass
    else:
        # Fallback: only A records via socket
        try:
            results["A"] = list({r[4][0] for r in socket.getaddrinfo(target, None)})
        except Exception:
            pass
    return results

# ── Reverse DNS ───────────────────────────────────────────────────

def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "N/A"

# ── SSL Certificate ───────────────────────────────────────────────

def ssl_info(host: str, port: int = 443) -> Optional[Dict]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                cipher = ss.cipher()
                return {
                    "subject":    dict(x[0] for x in cert.get("subject", [])),
                    "issuer":     dict(x[0] for x in cert.get("issuer", [])),
                    "not_before": cert.get("notBefore"),
                    "not_after":  cert.get("notAfter"),
                    "san":        [v for t, v in cert.get("subjectAltName", [])],
                    "cipher":     f"{cipher[0]} / {cipher[2]}-bit",
                    "version":    ss.version(),
                }
    except Exception:
        return None

# ── HTTP Headers ──────────────────────────────────────────────────

def http_headers(url: str) -> Dict:
    if not HAS_REQUESTS:
        return {}
    try:
        r = requests.head(url, timeout=8, allow_redirects=True,
                           headers={"User-Agent": "Mozilla/5.0 NeonOS-ReconKit"})
        return dict(r.headers)
    except Exception:
        return {}

# ── GeoIP (via free API) ──────────────────────────────────────────

def geoip(ip: str) -> Dict:
    if not HAS_REQUESTS:
        return {}
    try:
        r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=6)
        if r.status_code == 200:
            d = r.json()
            return {
                "ip":       d.get("ip"),
                "country":  d.get("country_name"),
                "region":   d.get("region"),
                "city":     d.get("city"),
                "org":      d.get("org"),
                "asn":      d.get("asn"),
                "timezone": d.get("timezone"),
                "lat":      d.get("latitude"),
                "lon":      d.get("longitude"),
            }
    except Exception:
        pass
    return {}

# ── WHOIS (subprocess) ────────────────────────────────────────────

def whois_lookup(target: str) -> str:
    try:
        result = subprocess.run(["whois", target], capture_output=True,
                                 text=True, timeout=15)
        return result.stdout[:3000]  # limit output
    except FileNotFoundError:
        return "whois not available (install whois package)"
    except Exception as e:
        return str(e)

# ── Open ports check ──────────────────────────────────────────────

COMMON_PORTS = [21,22,23,25,53,80,110,143,443,445,465,587,
                993,995,1433,3306,3389,5432,5900,6379,8080,8443,27017]

def quick_portscan(host: str, ports: List[int]) -> List[int]:
    open_ports = []
    for port in ports:
        try:
            s = socket.socket()
            s.settimeout(1.0)
            if s.connect_ex((host, port)) == 0:
                open_ports.append(port)
            s.close()
        except Exception:
            pass
    return open_ports

# ── Main recon function ───────────────────────────────────────────

def recon(target: str, full: bool = False) -> Dict:
    report = {"target": target, "timestamp": datetime.now().isoformat()}

    # Detect if IP or hostname
    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        section(f"RECON: {target} (IP Address)")
        kv("Reverse DNS", reverse_dns(target))
        geo = geoip(target)
        if geo:
            section("GeoIP")
            for k, v in geo.items():
                if v: kv(k.replace("_"," ").title(), v)
        report["geoip"] = geo

    else:
        section(f"RECON: {target} (Domain)")

        # Resolve A records first
        try:
            ip = socket.gethostbyname(target)
            kv("Resolved IP", ip, "\033[38;5;82m")
            kv("Reverse DNS",  reverse_dns(ip))
            report["resolved_ip"] = ip

            geo = geoip(ip)
            if geo:
                section("GeoIP / ASN")
                for k, v in geo.items():
                    if v: kv(k.replace("_"," ").title(), v)
            report["geoip"] = geo
        except Exception:
            pass

        # DNS records
        section("DNS Records")
        dns_records = dns_lookup(target)
        report["dns"] = dns_records
        for rtype, vals in dns_records.items():
            for v in vals:
                kv(rtype, v)

        # SSL
        section("SSL Certificate")
        cert = ssl_info(target)
        report["ssl"] = cert
        if cert:
            subj = cert.get("subject", {})
            kv("Common Name", subj.get("commonName", "N/A"))
            kv("Issuer",      cert.get("issuer", {}).get("organizationName", "N/A"))
            kv("Valid Until", cert.get("not_after", "N/A"))
            kv("Cipher",      cert.get("cipher", "N/A"))
            kv("Version",     cert.get("version", "N/A"))
            sans = cert.get("san", [])
            if sans:
                kv("SAN Count", str(len(sans)))
                for s in sans[:10]:
                    print(f"  {'':22} \033[38;5;244m{s}\033[0m")

        # HTTP headers
        section("HTTP Headers")
        hdrs = http_headers(f"https://{target}")
        report["http_headers"] = hdrs
        interesting = ["Server","X-Powered-By","X-Frame-Options",
                       "Content-Security-Policy","Strict-Transport-Security",
                       "X-Content-Type-Options","Set-Cookie","Location"]
        for h in interesting:
            val = hdrs.get(h, hdrs.get(h.lower()))
            if val:
                kv(h, str(val)[:80])

        # Quick port scan
        if full:
            section("Quick Port Scan (common ports)")
            try:
                ip = socket.gethostbyname(target)
                open_ports = quick_portscan(ip, COMMON_PORTS)
                report["open_ports"] = open_ports
                if open_ports:
                    kv("Open ports", ", ".join(str(p) for p in open_ports), "\033[38;5;82m")
                else:
                    kv("Open ports", "none found in common list")
            except Exception:
                pass

        # WHOIS
        if full:
            section("WHOIS")
            w = whois_lookup(target)
            print(f"\033[38;5;244m{w}\033[0m")
            report["whois"] = w

    return report

def main():
    print(BANNER)
    ap = argparse.ArgumentParser(description="NeonOS Recon Kit")
    ap.add_argument("target",         help="Domain or IP to recon")
    ap.add_argument("-f", "--full",   action="store_true",
                    help="Full scan (port scan + WHOIS)")
    ap.add_argument("-o", "--output", help="JSON output file")
    args = ap.parse_args()

    report = recon(args.target, args.full)
    print()

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\033[38;5;82m[✓] Report saved → {args.output}\033[0m")

if __name__ == "__main__":
    main()
