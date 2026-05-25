#!/usr/bin/env python3
"""
NeonOS DirFuzz - Web Directory & File Fuzzer
Fast multi-threaded fuzzer with custom wordlists and extensions
"""

import requests
import argparse
import sys
import os
import time
import threading
from queue import Queue
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Set
from datetime import datetime

VERSION = "2.0.0"
BANNER = f"""
\033[38;5;46m ██████╗ ██╗██████╗ ███████╗██╗   ██╗███████╗███████╗
\033[38;5;82m ██╔══██╗██║██╔══██╗██╔════╝██║   ██║╚════██║╚════██║
\033[38;5;118m ██║  ██║██║██████╔╝█████╗  ██║   ██║    ██╔╝    ██╔╝
\033[38;5;154m ██║  ██║██║██╔══██╗██╔══╝  ██║   ██║   ██╔╝    ██╔╝
\033[38;5;190m ██████╔╝██║██║  ██║██║     ╚██████╔╝   ██║     ██║
\033[38;5;226m ╚═════╝ ╚═╝╚═╝  ╚═╝╚═╝      ╚═════╝    ╚═╝     ╚═╝\033[0m
\033[38;5;244m            NeonOS DirFuzz v{VERSION} | Directory Enumerator\033[0m
"""

# Built-in common wordlist (top 200 paths)
BUILTIN_WORDLIST = """
admin,login,dashboard,panel,wp-admin,phpmyadmin,administrator,
config,configuration,backup,backups,db,database,test,testing,
api,api/v1,api/v2,api/v3,graphql,rest,swagger,docs,documentation,
.env,.git,.svn,.htaccess,web.config,robots.txt,sitemap.xml,
uploads,upload,files,file,media,images,img,static,assets,
console,shell,cmd,exec,command,server-status,server-info,
phpinfo.php,info.php,test.php,config.php,settings.php,
wp-content,wp-includes,wp-login.php,xmlrpc.php,
hidden,secret,private,internal,dev,development,staging,
old,bak,backup.sql,dump.sql,data.sql,
index,home,main,default,portal,
health,status,metrics,monitor,ping,
logout,register,signup,forgot,reset,
users,user,account,accounts,profile,
search,ajax,action,process,handler,submit,
cgi-bin,scripts,bin,lib,include,includes,
tmp,temp,cache,log,logs,error,errors,
feed,rss,atom,newsletter,
install,setup,installer,uninstall,
.well-known,security.txt,humans.txt,
vendor,node_modules,packages,lib,libs
""".replace("\n","").split(",")

STATUS_COLORS = {
    200: "\033[38;5;82m",   # green
    201: "\033[38;5;82m",
    204: "\033[38;5;82m",
    301: "\033[38;5;214m",  # orange - redirect
    302: "\033[38;5;214m",
    307: "\033[38;5;214m",
    401: "\033[38;5;226m",  # yellow - auth required (interesting!)
    403: "\033[38;5;226m",
    405: "\033[38;5;226m",
    500: "\033[38;5;196m",  # red - server error (interesting!)
    503: "\033[38;5;196m",
}

class DirFuzzer:
    def __init__(self, base_url: str, wordlist: List[str], extensions: List[str],
                 threads: int, timeout: float, hide_codes: Set[int],
                 cookies: str, follow_redirects: bool, delay: float):
        self.base_url         = base_url.rstrip("/")
        self.wordlist         = wordlist
        self.extensions       = extensions
        self.threads          = threads
        self.timeout          = timeout
        self.hide_codes       = hide_codes
        self.follow_redirects = follow_redirects
        self.delay            = delay
        self.found: List[dict] = []
        self._lock            = threading.Lock()
        self._count           = 0

        self.session = requests.Session()
        self.session.headers["User-Agent"] = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
        )
        if cookies:
            self.session.headers["Cookie"] = cookies

    def _build_paths(self) -> List[str]:
        paths = []
        for word in self.wordlist:
            word = word.strip()
            if not word:
                continue
            paths.append(word)
            for ext in self.extensions:
                if not word.endswith(ext):
                    paths.append(f"{word}{ext}")
        return paths

    def _probe(self, path: str):
        url = f"{self.base_url}/{path}"
        try:
            if self.delay:
                time.sleep(self.delay)
            resp = self.session.get(url, timeout=self.timeout,
                                     allow_redirects=self.follow_redirects)
            code = resp.status_code
            size = len(resp.content)

            if code in self.hide_codes:
                return

            color = STATUS_COLORS.get(code, "\033[38;5;244m")
            reset = "\033[0m"

            line = (f"{color}[{code}]{reset} "
                    f"\033[38;5;39m{url:<60}{reset} "
                    f"Size: {size:>8} bytes")

            if code in (301, 302, 307) and "Location" in resp.headers:
                line += f"  → {resp.headers['Location']}"

            with self._lock:
                print(line)
                self.found.append({"url": url, "status": code, "size": size})
                self._count += 1

        except requests.exceptions.ConnectionError:
            pass
        except Exception:
            pass

    def run(self):
        paths = self._build_paths()
        total = len(paths)
        print(f"\033[38;5;39m[*] Wordlist: {total} paths | Threads: {self.threads}\033[0m\n")

        start = time.time()
        with ThreadPoolExecutor(max_workers=self.threads) as exe:
            futures = [exe.submit(self._probe, p) for p in paths]
            done = 0
            for _ in as_completed(futures):
                done += 1
                if done % 100 == 0:
                    rate = done / (time.time() - start)
                    sys.stderr.write(f"\r  Progress: {done}/{total} ({rate:.0f} req/s) | Found: {self._count}  ")
                    sys.stderr.flush()

        elapsed = time.time() - start
        print(f"\n\n\033[38;5;244m[i] Completed in {elapsed:.1f}s | "
              f"Requests: {total} | Found: {self._count}\033[0m")
        return self.found

def main():
    print(BANNER)
    ap = argparse.ArgumentParser(description="NeonOS Directory Fuzzer")
    ap.add_argument("url",              help="Target base URL")
    ap.add_argument("-w", "--wordlist", help="Path to wordlist file (default: built-in)")
    ap.add_argument("-x", "--ext",      default="", help="Extensions e.g. .php,.html,.bak")
    ap.add_argument("-t", "--threads",  type=int, default=40)
    ap.add_argument("--timeout",        type=float, default=8.0)
    ap.add_argument("--hide",           default="404", help="Hide status codes e.g. 404,400")
    ap.add_argument("-c", "--cookies",  default="")
    ap.add_argument("--no-redirect",    action="store_true")
    ap.add_argument("-d", "--delay",    type=float, default=0.0)
    ap.add_argument("-o", "--output",   help="JSON output")
    args = ap.parse_args()

    # Load wordlist
    if args.wordlist and os.path.exists(args.wordlist):
        with open(args.wordlist) as f:
            wordlist = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    else:
        wordlist = [w.strip() for w in BUILTIN_WORDLIST if w.strip()]

    extensions = [e if e.startswith(".") else f".{e}"
                  for e in args.ext.split(",") if e] if args.ext else []
    hide = {int(c.strip()) for c in args.hide.split(",") if c.strip()}

    print(f"\033[38;5;39m[*] Target : {args.url}")
    print(f"[*] Threads: {args.threads}")
    print(f"[*] Ext    : {extensions or 'none'}\033[0m\n")

    fuzzer = DirFuzzer(args.url, wordlist, extensions, args.threads,
                       args.timeout, hide, args.cookies,
                       not args.no_redirect, args.delay)
    results = fuzzer.run()

    if args.output:
        import json
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\033[38;5;82m[✓] Saved → {args.output}\033[0m")

if __name__ == "__main__":
    main()
