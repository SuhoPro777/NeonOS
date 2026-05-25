#!/usr/bin/env python3
"""
NeonOS SubEnum - Subdomain Enumerator
DNS brute-force + certificate transparency logs + permutations
"""

import dns.resolver
import argparse
import sys
import json
import threading
import requests
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Set
from datetime import datetime

VERSION = "1.3.0"
BANNER = f"""
\033[38;5;51m  ██████╗ ██╗   ██╗██████╗ ███████╗███╗   ██╗██╗   ██╗███╗  ███╗
\033[38;5;87m  ██╔════╝██║   ██║██╔══██╗██╔════╝████╗  ██║██║   ██║████╗████║
\033[38;5;123m  ███████╗██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
\033[38;5;159m  ╚════██║██║   ██║██╔══██╗██╔══╝  ██║╚████║██║   ██║██║╚██╔╝██║
\033[38;5;195m  ███████║╚██████╔╝██████╔╝███████╗██║ ╚███║╚██████╔╝██║ ╚═╝ ██║
\033[38;5;231m  ╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚══╝ ╚═════╝ ╚═╝     ╚═╝\033[0m
\033[38;5;244m              NeonOS SubEnum v{VERSION} | Subdomain Enumerator\033[0m
"""

# Top 300 common subdomains
COMMON_SUBS = """
www,mail,remote,blog,webmail,server,ns1,ns2,smtp,secure,vpn,m,
shop,ftp,api,dev,staging,beta,test,testing,admin,portal,cdn,
app,apps,web,www2,www3,static,media,img,images,assets,
login,auth,oauth,sso,iam,
db,database,mysql,sql,postgres,mongo,redis,elastic,
git,gitlab,github,svn,jira,confluence,jenkins,ci,cd,drone,
mail2,email,imap,pop,pop3,smtp2,mx,
support,help,helpdesk,status,monitor,
api-dev,api-v1,api-v2,graphql,rest,
old,legacy,archive,backup,
sandbox,staging2,qa,uat,preprod,
doc,docs,documentation,wiki,kb,
news,blog2,forum,community,
pay,payment,billing,shop2,store,
internal,intranet,corp,office,
panel,cp,cpanel,plesk,whm,
vpn2,remote2,citrix,rdp,
k8s,kubernetes,docker,registry,
aws,azure,gcp,cloud,
metrics,logs,grafana,kibana,influx,
api3,ws,websocket,socket,
staging3,prod,production
""".replace("\n","").split(",")

class SubEnumerator:
    def __init__(self, domain: str, wordlist: List[str], threads: int,
                 timeout: float, use_ct: bool, resolvers: List[str]):
        self.domain    = domain
        self.wordlist  = wordlist
        self.threads   = threads
        self.timeout   = timeout
        self.use_ct    = use_ct
        self.found: Set[str] = set()
        self._lock     = threading.Lock()

        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout       = timeout
        self.resolver.lifetime      = timeout
        if resolvers:
            self.resolver.nameservers = resolvers

    def _resolve(self, sub: str) -> dict | None:
        fqdn = f"{sub}.{self.domain}"
        try:
            answers = self.resolver.resolve(fqdn, "A")
            ips = [str(r) for r in answers]
            try:
                cname = str(self.resolver.resolve(fqdn, "CNAME")[0])
            except Exception:
                cname = None
            return {"subdomain": fqdn, "ips": ips, "cname": cname}
        except Exception:
            return None

    def _ct_logs(self) -> Set[str]:
        """Fetch subdomains from crt.sh certificate transparency."""
        subs = set()
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            r = requests.get(url, timeout=15)
            for entry in r.json():
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lstrip("*.")
                    if line.endswith(self.domain) and line != self.domain:
                        sub = line[:-(len(self.domain)+1)]
                        if sub:
                            subs.add(sub)
        except Exception:
            pass
        return subs

    def run(self) -> List[dict]:
        results = []

        all_subs = list(self.wordlist)

        if self.use_ct:
            print(f"\033[38;5;39m[*] Fetching from crt.sh (CT logs)...\033[0m")
            ct_subs = self._ct_logs()
            print(f"\033[38;5;39m[*] CT logs found {len(ct_subs)} unique subdomains\033[0m")
            all_subs = list(set(all_subs + list(ct_subs)))

        all_subs = list(set(s.strip() for s in all_subs if s.strip()))
        total = len(all_subs)
        print(f"\033[38;5;39m[*] Probing {total} subdomains with {self.threads} threads\033[0m\n")

        done = 0
        with ThreadPoolExecutor(max_workers=self.threads) as exe:
            futures = {exe.submit(self._resolve, s): s for s in all_subs}
            for future in as_completed(futures):
                done += 1
                result = future.result()
                if result:
                    ip_str = ", ".join(result["ips"])
                    cname  = f" → {result['cname']}" if result.get("cname") else ""
                    print(f"\033[38;5;82m[+]\033[0m \033[38;5;220m{result['subdomain']:<45}\033[0m "
                          f"\033[38;5;39m{ip_str}\033[0m{cname}")
                    results.append(result)

                if done % 200 == 0:
                    sys.stderr.write(f"\r  Progress: {done}/{total} | Found: {len(results)}")
                    sys.stderr.flush()

        return results

def main():
    print(BANNER)
    # Check dns dependency
    try:
        import dns.resolver
    except ImportError:
        print("\033[38;5;196m[!] Install dnspython: pip install dnspython\033[0m")
        sys.exit(1)

    ap = argparse.ArgumentParser(description="NeonOS Subdomain Enumerator")
    ap.add_argument("domain",           help="Target domain (e.g. example.com)")
    ap.add_argument("-w", "--wordlist", help="Custom wordlist file")
    ap.add_argument("-t", "--threads",  type=int, default=100)
    ap.add_argument("--timeout",        type=float, default=3.0)
    ap.add_argument("--no-ct",          action="store_true", help="Skip CT log lookup")
    ap.add_argument("-r", "--resolvers", default="", help="DNS resolvers e.g. 1.1.1.1,8.8.8.8")
    ap.add_argument("-o", "--output",   help="JSON output file")
    args = ap.parse_args()

    wordlist = list(COMMON_SUBS)
    if args.wordlist:
        try:
            with open(args.wordlist) as f:
                wordlist += [l.strip() for l in f if l.strip()]
        except FileNotFoundError:
            print(f"\033[38;5;196m[!] Wordlist not found: {args.wordlist}\033[0m")

    resolvers = [r.strip() for r in args.resolvers.split(",") if r.strip()]

    print(f"\033[38;5;39m[*] Domain  : {args.domain}")
    print(f"[*] Threads : {args.threads}")
    print(f"[*] CT logs : {'disabled' if args.no_ct else 'enabled'}\033[0m\n")

    enum = SubEnumerator(args.domain, wordlist, args.threads,
                         args.timeout, not args.no_ct, resolvers)
    results = enum.run()

    print(f"\n\033[38;5;51m{'═'*60}")
    print(f"  Total found: {len(results)} subdomains for {args.domain}")
    print(f"{'═'*60}\033[0m")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\033[38;5;82m[✓] Saved → {args.output}\033[0m")

if __name__ == "__main__":
    main()
