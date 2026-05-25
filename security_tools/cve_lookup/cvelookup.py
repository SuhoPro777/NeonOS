#!/usr/bin/env python3
"""
NeonOS CVELookup - CVE Database Query & Threat Intelligence Tool
Search CVEs by keyword, product, severity; get CVSS scores and PoC info
"""

import urllib.request
import urllib.parse
import json
import sys
import argparse
import time
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
  _____   _____ ___ _              _
 / __\ \ / / __| | | |   ___  ___ | | ___ _  _ _ __
| (__ \ V /| _|| | | |__/ _ \/ _ \| |/ / | || | '_ \
 \___| \_/ |___|___\____\___/\___/|_|\_\_|\_,_| .__/
                                              |_|
  NeonOS CVELookup v{} — CVE Threat Intelligence
""".format(VERSION)

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m", "HIGH": "\033[31m",
    "MEDIUM": "\033[33m", "LOW": "\033[32m", "NONE": "\033[37m"
}
RESET = "\033[0m"

def cvss_to_severity(score: float) -> str:
    if   score >= 9.0: return "CRITICAL"
    elif score >= 7.0: return "HIGH"
    elif score >= 4.0: return "MEDIUM"
    elif score > 0:    return "LOW"
    else:              return "NONE"

def query_nvd(params: Dict) -> Optional[Dict]:
    url = NVD_BASE + "?" + urllib.parse.urlencode(params)
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "NeonOS-CVELookup/1.0",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except Exception as e:
        print(f"  [!] NVD API error: {e}")
        return None

def print_cve(item: Dict, verbose: bool = False):
    cve  = item.get("cve", {})
    cveid = cve.get("id", "N/A")
    desc = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")[:120]
            break

    # CVSS score
    score    = 0.0
    cvss_ver = "N/A"
    metrics = cve.get("metrics", {})
    for ver in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if ver in metrics and metrics[ver]:
            m = metrics[ver][0].get("cvssData", {})
            score    = m.get("baseScore", 0.0)
            cvss_ver = m.get("version", ver)
            break

    severity = cvss_to_severity(score)
    c = SEVERITY_COLORS.get(severity, "")
    published = cve.get("published", "")[:10]

    print(f"\n  {c}[{severity}]{RESET}  {cveid}  CVSS:{score:.1f} ({cvss_ver})  {published}")
    print(f"  {desc}...")

    if verbose:
        # References
        refs = cve.get("references", [])[:3]
        if refs:
            print(f"  References:")
            for r in refs:
                print(f"    • {r.get('url', '')[:80]}")
        # CPEs
        configs = cve.get("configurations", [])
        if configs:
            print(f"  Affected (CPE):")
            for cfg in configs[:2]:
                for node in cfg.get("nodes", [])[:1]:
                    for match in node.get("cpeMatch", [])[:2]:
                        print(f"    • {match.get('criteria', '')[:70]}")

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS CVE Lookup Tool")
    sub = parser.add_subparsers(dest="cmd")

    p_search = sub.add_parser("search", help="Search CVEs by keyword")
    p_search.add_argument("keyword", help="Search term (e.g. 'apache log4j')")
    p_search.add_argument("-n", "--count", type=int, default=10, help="Results (default: 10)")
    p_search.add_argument("-v", "--verbose", action="store_true")

    p_id = sub.add_parser("id", help="Look up specific CVE")
    p_id.add_argument("cve_id", help="CVE ID (e.g. CVE-2021-44228)")
    p_id.add_argument("-v", "--verbose", action="store_true")

    p_recent = sub.add_parser("recent", help="Show recent CVEs by severity")
    p_recent.add_argument("-s", "--severity", choices=["CRITICAL","HIGH","MEDIUM","LOW"],
                           default="CRITICAL")
    p_recent.add_argument("-n", "--count", type=int, default=10)

    args = parser.parse_args()

    if args.cmd == "search":
        print(f"\n  [\033[36m*\033[0m] Searching NVD for: '{args.keyword}'")
        data = query_nvd({"keywordSearch": args.keyword,
                          "resultsPerPage": args.count, "startIndex": 0})
        if data:
            total = data.get("totalResults", 0)
            print(f"  [\033[36m*\033[0m] Total results: {total}\n")
            for item in data.get("vulnerabilities", []):
                print_cve(item, args.verbose)
        print()

    elif args.cmd == "id":
        print(f"\n  [\033[36m*\033[0m] Looking up: {args.cve_id}")
        data = query_nvd({"cveId": args.cve_id})
        if data:
            for item in data.get("vulnerabilities", []):
                print_cve(item, True)
        print()

    elif args.cmd == "recent":
        print(f"\n  [\033[36m*\033[0m] Recent {args.severity} CVEs")
        data = query_nvd({"cvssV3Severity": args.severity,
                          "resultsPerPage": args.count,
                          "sortBy": "published", "sortOrder": "dsc"})
        if data:
            for item in data.get("vulnerabilities", []):
                print_cve(item, False)
        print()

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
