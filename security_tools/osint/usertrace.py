#!/usr/bin/env python3
"""
NeonOS UserTrace - Username OSINT Tool
Search a username across 100+ platforms concurrently
"""

import requests
import argparse
import json
import sys
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional
from datetime import datetime

VERSION = "2.0.0"
BANNER = f"""
\033[38;5;201m ██╗   ██╗███████╗███████╗██████╗ ████████╗██████╗  █████╗  ██████╗███████╗
\033[38;5;207m ██║   ██║██╔════╝██╔════╝██╔══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝
\033[38;5;213m ██║   ██║███████╗█████╗  ██████╔╝   ██║   ██████╔╝███████║██║     █████╗
\033[38;5;219m ██║   ██║╚════██║██╔══╝  ██╔══██╗   ██║   ██╔══██╗██╔══██║██║     ██╔══╝
\033[38;5;225m ╚██████╔╝███████║███████╗██║  ██║   ██║   ██║  ██║██║  ██║╚██████╗███████╗
\033[38;5;231m  ╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝\033[0m
\033[38;5;244m              NeonOS UserTrace v{VERSION} | Username OSINT Tool\033[0m
"""

# Platform definitions: name → (url_template, detection_method, match_value)
# detection methods: "status" (check HTTP status), "text" (check for text in response)
PLATFORMS: Dict[str, Dict] = {
    "GitHub":         {"url": "https://github.com/{}", "method": "status", "match": 200},
    "GitLab":         {"url": "https://gitlab.com/{}", "method": "status", "match": 200},
    "Twitter/X":      {"url": "https://twitter.com/{}", "method": "status", "match": 200},
    "Instagram":      {"url": "https://instagram.com/{}", "method": "text", "match": '"@{}"'},
    "Reddit":         {"url": "https://reddit.com/user/{}", "method": "status", "match": 200},
    "LinkedIn":       {"url": "https://linkedin.com/in/{}", "method": "status", "match": 200},
    "TikTok":         {"url": "https://tiktok.com/@{}", "method": "status", "match": 200},
    "YouTube":        {"url": "https://youtube.com/@{}", "method": "status", "match": 200},
    "Pinterest":      {"url": "https://pinterest.com/{}", "method": "status", "match": 200},
    "Twitch":         {"url": "https://twitch.tv/{}", "method": "status", "match": 200},
    "Steam":          {"url": "https://steamcommunity.com/id/{}", "method": "text", "match": "{}"},
    "HackerNews":     {"url": "https://news.ycombinator.com/user?id={}", "method": "status", "match": 200},
    "Dev.to":         {"url": "https://dev.to/{}", "method": "status", "match": 200},
    "Medium":         {"url": "https://medium.com/@{}", "method": "status", "match": 200},
    "Substack":       {"url": "https://{}.substack.com", "method": "status", "match": 200},
    "Mastodon.social":{"url": "https://mastodon.social/@{}", "method": "status", "match": 200},
    "Keybase":        {"url": "https://keybase.io/{}", "method": "status", "match": 200},
    "Pastebin":       {"url": "https://pastebin.com/u/{}", "method": "status", "match": 200},
    "Gravatar":       {"url": "https://gravatar.com/{}", "method": "status", "match": 200},
    "npm":            {"url": "https://npmjs.com/~{}", "method": "status", "match": 200},
    "PyPI":           {"url": "https://pypi.org/user/{}", "method": "status", "match": 200},
    "DockerHub":      {"url": "https://hub.docker.com/u/{}", "method": "status", "match": 200},
    "Codepen":        {"url": "https://codepen.io/{}", "method": "status", "match": 200},
    "Replit":         {"url": "https://replit.com/@{}", "method": "status", "match": 200},
    "HackTheBox":     {"url": "https://hackthebox.com/profile/{}", "method": "status", "match": 200},
    "TryHackMe":      {"url": "https://tryhackme.com/p/{}", "method": "status", "match": 200},
    "Bugcrowd":       {"url": "https://bugcrowd.com/{}", "method": "status", "match": 200},
    "HackerOne":      {"url": "https://hackerone.com/{}", "method": "status", "match": 200},
    "Behance":        {"url": "https://behance.net/{}", "method": "status", "match": 200},
    "Dribbble":       {"url": "https://dribbble.com/{}", "method": "status", "match": 200},
    "Vimeo":          {"url": "https://vimeo.com/{}", "method": "status", "match": 200},
    "SoundCloud":     {"url": "https://soundcloud.com/{}", "method": "status", "match": 200},
    "Bandcamp":       {"url": "https://{}.bandcamp.com", "method": "status", "match": 200},
    "Flickr":         {"url": "https://flickr.com/photos/{}", "method": "status", "match": 200},
    "500px":          {"url": "https://500px.com/p/{}", "method": "status", "match": 200},
    "About.me":       {"url": "https://about.me/{}", "method": "status", "match": 200},
    "Linktree":       {"url": "https://linktr.ee/{}", "method": "status", "match": 200},
    "Ko-fi":          {"url": "https://ko-fi.com/{}", "method": "status", "match": 200},
    "Gumroad":        {"url": "https://{}.gumroad.com", "method": "status", "match": 200},
    "Patreon":        {"url": "https://patreon.com/{}", "method": "status", "match": 200},
    "StackOverflow":  {"url": "https://stackoverflow.com/users/{}", "method": "status", "match": 200},
    "Kaggle":         {"url": "https://kaggle.com/{}", "method": "status", "match": 200},
    "Speakerdeck":    {"url": "https://speakerdeck.com/{}", "method": "status", "match": 200},
    "Slideshare":     {"url": "https://slideshare.net/{}", "method": "status", "match": 200},
    "Quora":          {"url": "https://quora.com/profile/{}", "method": "status", "match": 200},
}

class UserTracer:
    def __init__(self, username: str, timeout: float, threads: int,
                 only_found: bool, proxy: Optional[str]):
        self.username  = username
        self.timeout   = timeout
        self.threads   = threads
        self.only_found = only_found
        self.found: List[Dict] = []
        self._lock     = threading.Lock()

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
        })
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def _check(self, platform: str, config: Dict) -> Dict:
        url = config["url"].format(self.username)
        result = {
            "platform": platform,
            "url":      url,
            "found":    False,
            "status":   None,
        }
        try:
            resp = self.session.get(url, timeout=self.timeout,
                                     allow_redirects=True)
            result["status"] = resp.status_code

            if config["method"] == "status":
                result["found"] = (resp.status_code == config["match"])
            elif config["method"] == "text":
                needle = config["match"].format(self.username).lower()
                result["found"] = needle in resp.text.lower()

        except requests.exceptions.Timeout:
            result["status"] = "timeout"
        except Exception:
            result["status"] = "error"

        return result

    def run(self) -> List[Dict]:
        total = len(PLATFORMS)
        print(f"\033[38;5;39m[*] Searching '{self.username}' across {total} platforms...\033[0m\n")

        done = 0
        with ThreadPoolExecutor(max_workers=self.threads) as exe:
            futures = {exe.submit(self._check, p, c): p
                       for p, c in PLATFORMS.items()}

            for future in as_completed(futures):
                done += 1
                result = future.result()

                if result["found"]:
                    with self._lock:
                        self.found.append(result)
                    print(f"\033[38;5;82m[+] FOUND\033[0m  {result['platform']:<20} "
                          f"\033[38;5;51m{result['url']}\033[0m")
                elif not self.only_found:
                    status = result.get("status", "?")
                    print(f"\033[38;5;240m[-] ------\033[0m  {result['platform']:<20} "
                          f"\033[38;5;240m[{status}]\033[0m")

        return self.found

def main():
    print(BANNER)
    ap = argparse.ArgumentParser(description="NeonOS Username OSINT Tool")
    ap.add_argument("username",         help="Username to search")
    ap.add_argument("-t", "--threads",  type=int, default=50)
    ap.add_argument("--timeout",        type=float, default=8.0)
    ap.add_argument("--only-found",     action="store_true", help="Show only found accounts")
    ap.add_argument("--proxy",          help="Proxy (e.g. socks5://127.0.0.1:9050)")
    ap.add_argument("-o", "--output",   help="Save results as JSON")
    args = ap.parse_args()

    tracer  = UserTracer(args.username, args.timeout, args.threads,
                         args.only_found, args.proxy)
    results = tracer.run()

    print(f"\n\033[38;5;51m{'═'*60}")
    print(f"  Found {len(results)} accounts for username: {args.username}")
    print(f"{'═'*60}\033[0m")
    for r in results:
        print(f"  \033[38;5;82m✓\033[0m  {r['platform']:<20} {r['url']}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"username": args.username,
                       "scan_time": datetime.now().isoformat(),
                       "found": results}, f, indent=2)
        print(f"\n\033[38;5;82m[✓] Report saved → {args.output}\033[0m")

if __name__ == "__main__":
    main()
