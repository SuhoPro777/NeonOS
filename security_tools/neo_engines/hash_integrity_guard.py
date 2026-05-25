#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Hash Integrity Guard v1.0  —  NeonOS               ║
║   Real-time file hash monitoring | Ransomware alert  ║
╚══════════════════════════════════════════════════════╝
"""
import os, sys, json, time, hashlib, threading, signal
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

BASELINE_DIR = os.path.expanduser("~/.neon_hash_guard")
os.makedirs(BASELINE_DIR, exist_ok=True)

RANSOMWARE_EXTS = {
    ".locked",".encrypted",".crypt",".enc",".locky",".cerber",
    ".wnry",".wncry",".wannacry",".crypted",".cryp1",".zepto",
    ".globe",".baron",".sage",".matrix",".dharma",".phobos",
    ".GandCrab",".revil",".sodinokibi",".maze",".ryuk",
}

# Typical entropy of encrypted/ransomware files (bits per byte)
ENTROPY_THRESHOLD = 7.2   # near-random (max = 8.0)

def sha256_file(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def file_entropy(path: str, sample: int = 4096) -> float:
    try:
        with open(path, "rb") as f:
            data = f.read(sample)
        if not data:
            return 0.0
        from collections import Counter
        counts = Counter(data)
        total = len(data)
        return -sum((c/total) * __import__("math").log2(c/total) for c in counts.values())
    except Exception:
        return 0.0


class HashGuard:
    def __init__(self, baseline_name: str = "default"):
        self.baseline_file = os.path.join(BASELINE_DIR, f"{baseline_name}.json")
        self.baseline: Dict[str, str] = {}
        self.alerts: List[Dict] = []
        self._stop = False

    def load_baseline(self) -> bool:
        try:
            with open(self.baseline_file) as f:
                self.baseline = json.load(f)
            return True
        except Exception:
            return False

    def save_baseline(self):
        with open(self.baseline_file, "w") as f:
            json.dump(self.baseline, f, indent=2)

    def build_baseline(self, paths: List[str], extensions: Optional[List[str]] = None):
        print(f"\n{M}{B}Building hash baseline…{RST}")
        count = 0
        for target in paths:
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for fname in files:
                    if extensions and not any(fname.endswith(e) for e in extensions):
                        continue
                    fpath = os.path.join(root, fname)
                    h = sha256_file(fpath)
                    if h:
                        self.baseline[fpath] = h
                        count += 1
                        if count % 100 == 0:
                            sys.stdout.write(f"\r  {DIM}Hashed {count} files…{RST}")
                            sys.stdout.flush()
        self.save_baseline()
        print(f"\n{G}✔ Baseline saved: {count} files → {self.baseline_file}{RST}")

    def alert(self, level: str, path: str, detail: str):
        col = {
            "CRITICAL": R + B, "HIGH": R, "MEDIUM": Y, "LOW": C
        }.get(level, DIM)
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"  [{ts}] {col}[{level}]{RST}  {detail}")
        print(f"         {DIM}{path}{RST}")
        self.alerts.append({"level": level, "path": path, "detail": detail,
                             "timestamp": ts})

    def check_file(self, path: str) -> List[Dict]:
        issues = []

        # 1. Ransomware extension check
        ext = Path(path).suffix.lower()
        if ext in RANSOMWARE_EXTS:
            self.alert("CRITICAL", path, f"RANSOMWARE EXTENSION: {ext}")
            issues.append({"type": "ransomware_ext", "path": path})

        # 2. High entropy (encrypted content)
        ent = file_entropy(path)
        if ent > ENTROPY_THRESHOLD:
            self.alert("HIGH", path,
                       f"HIGH ENTROPY ({ent:.2f} bits/byte) — possible encryption")
            issues.append({"type": "high_entropy", "entropy": ent, "path": path})

        # 3. Hash changed vs baseline
        if path in self.baseline:
            current = sha256_file(path)
            if current and current != self.baseline[path]:
                self.alert("MEDIUM", path, "FILE MODIFIED — hash mismatch vs baseline")
                issues.append({"type": "modified", "path": path})
        else:
            # New file not in baseline
            self.alert("LOW", path, "NEW FILE — not in baseline")
            issues.append({"type": "new_file", "path": path})

        return issues

    def scan(self, paths: List[str]) -> List[Dict]:
        print(f"\n{M}{B}Hash Integrity Guard v{VERSION} — Scan{RST}")
        if not self.baseline and not self.load_baseline():
            print(f"{Y}No baseline found. Run --baseline first.{RST}")
        print(f"{DIM}Scanning {len(paths)} path(s)…{RST}\n")

        all_issues = []
        for target in paths:
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    issues = self.check_file(fpath)
                    all_issues.extend(issues)

        if not all_issues:
            print(f"\n{G}✔ All files match baseline. No threats detected.{RST}")
        else:
            print(f"\n{R}{B}⚠ {len(all_issues)} issue(s) detected!{RST}")

        # Summary by type
        by_type = defaultdict(int)
        for i in all_issues:
            by_type[i["type"]] += 1
        for t, n in by_type.items():
            print(f"  {Y}{t:<20}{RST} {n}")

        return all_issues

    def watch(self, paths: List[str], interval: float = 5.0):
        """Real-time watch mode — poll for changes."""
        self.load_baseline()
        print(f"\n{M}{B}Hash Integrity Guard — WATCH MODE{RST}")
        print(f"{DIM}Monitoring {len(paths)} path(s) every {interval}s  (Ctrl+C to stop){RST}\n")

        seen_hashes: Dict[str, str] = {}
        for path in paths:
            for root, _, files in os.walk(path):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    h = sha256_file(fpath)
                    if h:
                        seen_hashes[fpath] = h

        print(f"{G}✔ Initial snapshot: {len(seen_hashes)} files{RST}")

        try:
            while not self._stop:
                time.sleep(interval)
                current_files = {}
                for path in paths:
                    for root, _, files in os.walk(path):
                        for fname in files:
                            fpath = os.path.join(root, fname)
                            h = sha256_file(fpath)
                            if h:
                                current_files[fpath] = h

                # Detect changes
                for fpath, h in current_files.items():
                    ext = Path(fpath).suffix.lower()
                    if ext in RANSOMWARE_EXTS:
                        self.alert("CRITICAL", fpath, f"RANSOMWARE EXT APPEARED: {ext}")

                    if fpath in seen_hashes:
                        if seen_hashes[fpath] != h:
                            ent = file_entropy(fpath)
                            if ent > ENTROPY_THRESHOLD:
                                self.alert("CRITICAL", fpath,
                                           f"MODIFIED + HIGH ENTROPY ({ent:.2f}) — ransomware suspected!")
                            else:
                                self.alert("MEDIUM", fpath, "File modified")
                    else:
                        self.alert("LOW", fpath, "New file appeared")

                # Deleted
                for fpath in set(seen_hashes) - set(current_files):
                    self.alert("LOW", fpath, "File deleted")

                seen_hashes = current_files

        except KeyboardInterrupt:
            print(f"\n{G}Watch stopped. {len(self.alerts)} alerts total.{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Hash Integrity Guard — NeonOS")
    parser.add_argument("paths", nargs="+", help="Paths to monitor/scan")
    parser.add_argument("--baseline", action="store_true", help="Build baseline")
    parser.add_argument("--scan", action="store_true", help="One-time scan vs baseline")
    parser.add_argument("--watch", action="store_true", help="Real-time watch mode")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--name", default="default", help="Baseline profile name")
    parser.add_argument("-o", "--output", help="Save alerts to JSON")
    args = parser.parse_args()

    guard = HashGuard(args.name)

    if args.baseline:
        guard.build_baseline(args.paths)
    elif args.watch:
        guard.watch(args.paths, args.interval)
    else:
        issues = guard.scan(args.paths)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(issues, f, indent=2)
            print(f"{G}✔ Saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
