#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Digital Process DNA v1.0  —  NeonOS                ║
║   Per-process behavioral fingerprint + anomaly       ║
╚══════════════════════════════════════════════════════╝
Each process gets a unique "DNA" profile:
  - Resource pattern  (CPU/RAM over time)
  - File access set
  - Network behavior
  - Syscall fingerprint (estimated via /proc)
Anomaly = DNA doesn't match known good profile.
"""
import os, sys, re, json, time, hashlib, subprocess
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

DNA_DIR = os.path.expanduser("~/.neon_process_dna")
os.makedirs(DNA_DIR, exist_ok=True)


def run(cmd: str, timeout: int = 8) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.DEVNULL
        ).decode(errors="ignore").strip()
    except Exception:
        return ""


class ProcessDNA:
    """Behavioral fingerprint of a single process."""

    def __init__(self, pid: int, name: str):
        self.pid    = pid
        self.name   = name
        self.cpu_samples: List[float] = []
        self.mem_samples: List[float] = []
        self.open_files: List[str]    = []
        self.open_sockets: List[str]  = []
        self.env_vars: List[str]      = []
        self.cmdline: str             = ""
        self.ppid: int                = 0
        self.uid: int                 = 0
        self.dna_hash: str            = ""
        self.anomaly_score: int       = 0
        self.anomaly_reasons: List[str] = []

    def collect(self, samples: int = 3, interval: float = 0.5):
        """Collect behavioral data over several samples."""
        proc_dir = f"/proc/{self.pid}"
        if not os.path.isdir(proc_dir):
            return

        # Cmdline
        try:
            with open(f"{proc_dir}/cmdline", "rb") as f:
                self.cmdline = f.read().replace(b"\x00", b" ").decode(errors="ignore")[:200]
        except Exception:
            pass

        # PPID / UID
        try:
            with open(f"{proc_dir}/status") as f:
                status = f.read()
            m = re.search(r"PPid:\s+(\d+)", status)
            self.ppid = int(m.group(1)) if m else 0
            m = re.search(r"Uid:\s+(\d+)", status)
            self.uid = int(m.group(1)) if m else 0
        except Exception:
            pass

        # CPU / MEM samples
        for _ in range(samples):
            try:
                with open(f"{proc_dir}/stat") as f:
                    stat = f.read().split()
                # utime + stime (fields 13,14)
                cpu = int(stat[13]) + int(stat[14])
                self.cpu_samples.append(cpu)
            except Exception:
                pass

            try:
                with open(f"{proc_dir}/status") as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            self.mem_samples.append(float(line.split()[1]))
                            break
            except Exception:
                pass
            time.sleep(interval)

        # Open files
        try:
            fd_dir = f"{proc_dir}/fd"
            for fd in os.listdir(fd_dir)[:30]:
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                    self.open_files.append(target)
                except Exception:
                    pass
        except Exception:
            pass

        # Network connections
        socks = run(f"ss -tnp 2>/dev/null | grep pid={self.pid}")
        self.open_sockets = [l.strip() for l in socks.split("\n") if l.strip()]

        # Env (limited — requires matching UID)
        try:
            with open(f"{proc_dir}/environ", "rb") as f:
                env_raw = f.read(2048)
            self.env_vars = [
                v.decode(errors="ignore")
                for v in env_raw.split(b"\x00")
                if b"PATH" in v or b"HOME" in v or b"USER" in v or b"SHELL" in v
            ][:10]
        except Exception:
            pass

        self._compute_hash()

    def _compute_hash(self):
        """Stable hash over key behavioral traits (not CPU samples — those vary)."""
        traits = {
            "name":     self.name,
            "cmdline":  self.cmdline,
            "uid":      self.uid,
            "files":    sorted(self.open_files),
            "sockets":  sorted(self.open_sockets),
        }
        self.dna_hash = hashlib.sha256(
            json.dumps(traits, sort_keys=True).encode()
        ).hexdigest()[:16]

    def to_dict(self) -> Dict:
        return {
            "pid": self.pid, "name": self.name, "cmdline": self.cmdline,
            "ppid": self.ppid, "uid": self.uid,
            "dna_hash": self.dna_hash,
            "cpu_samples": self.cpu_samples,
            "mem_samples": self.mem_samples,
            "open_files": self.open_files,
            "open_sockets": self.open_sockets,
            "anomaly_score": self.anomaly_score,
            "anomaly_reasons": self.anomaly_reasons,
        }


class DNADatabase:
    """Store and compare process DNA profiles."""

    def __init__(self):
        self.db_file = os.path.join(DNA_DIR, "dna_profiles.json")
        self.profiles: Dict[str, List[str]] = {}  # name → [known hashes]
        self.load()

    def load(self):
        try:
            with open(self.db_file) as f:
                self.profiles = json.load(f)
        except Exception:
            self.profiles = {}

    def save(self):
        with open(self.db_file, "w") as f:
            json.dump(self.profiles, f, indent=2)

    def register(self, dna: ProcessDNA):
        """Mark current DNA as trusted/normal."""
        if dna.name not in self.profiles:
            self.profiles[dna.name] = []
        if dna.dna_hash not in self.profiles[dna.name]:
            self.profiles[dna.name].append(dna.dna_hash)
        self.save()

    def is_known(self, dna: ProcessDNA) -> bool:
        return dna.dna_hash in self.profiles.get(dna.name, [])


def score_anomaly(dna: ProcessDNA, db: DNADatabase) -> int:
    score = 0

    if not db.is_known(dna):
        dna.anomaly_reasons.append("Unknown DNA hash (not in trusted profiles)")
        score += 20

    # Suspicious file access
    for f in dna.open_files:
        if "/etc/shadow" in f or "/etc/passwd" in f:
            score += 40
            dna.anomaly_reasons.append(f"Accessing credential file: {f}")
        elif "/.ssh/" in f:
            score += 25
            dna.anomaly_reasons.append(f"Accessing SSH keys: {f}")
        elif f.startswith("/dev/shm") or f.startswith("/tmp"):
            score += 10
            dna.anomaly_reasons.append(f"Temp/shm file access: {f}")

    # External network from non-browser process
    if dna.open_sockets and dna.name not in {"firefox","chrome","chromium","curl","wget","python3"}:
        score += 15
        dna.anomaly_reasons.append("Unexpected network socket for this process type")

    # High mem volatility
    if len(dna.mem_samples) >= 2:
        delta = max(dna.mem_samples) - min(dna.mem_samples)
        if delta > 100_000:   # > 100 MB swing
            score += 10
            dna.anomaly_reasons.append(f"High memory volatility: {delta:.0f} kB swing")

    # Running as root unexpectedly
    trusted_root = {"systemd","sshd","cron","kernel","init"}
    if dna.uid == 0 and dna.name not in trusted_root:
        score += 20
        dna.anomaly_reasons.append(f"Process '{dna.name}' running as root unexpectedly")

    # Clone detection: same name, different hash
    known_hashes = db.profiles.get(dna.name, [])
    if known_hashes and dna.dna_hash not in known_hashes:
        score += 30
        dna.anomaly_reasons.append("CLONE DETECTED — same process name, different DNA!")

    dna.anomaly_score = min(score, 100)
    return dna.anomaly_score


def scan_all_processes(db: DNADatabase, register_clean: bool = False) -> List[ProcessDNA]:
    results = []
    pids = [int(d) for d in os.listdir("/proc") if d.isdigit()]

    print(f"\n{M}{B}Digital Process DNA v{VERSION} — NeonOS{RST}")
    print(f"  Profiling {len(pids)} processes…\n")

    for pid in pids:
        try:
            with open(f"/proc/{pid}/comm") as f:
                name = f.read().strip()
        except Exception:
            continue

        dna = ProcessDNA(pid, name)
        dna.collect(samples=2, interval=0.2)
        score_anomaly(dna, db)

        if register_clean and dna.anomaly_score < 20:
            db.register(dna)

        results.append(dna)

    return results


def print_results(results: List[ProcessDNA]):
    anomalies = [r for r in results if r.anomaly_score > 0]
    clean     = [r for r in results if r.anomaly_score == 0]

    print(f"  Total:    {len(results)}")
    print(f"  {G}Clean:    {len(clean)}{RST}")
    print(f"  {R}Anomalies:{len(anomalies)}{RST}\n")

    if anomalies:
        print(f"{R}{B}⚠ Anomalous Processes:{RST}")
        for r in sorted(anomalies, key=lambda x: -x.anomaly_score):
            col = R + B if r.anomaly_score >= 60 else Y
            print(f"\n  PID {C}{r.pid}{RST}  {B}{r.name}{RST}  "
                  f"DNA:{DIM}{r.dna_hash}{RST}  {col}score={r.anomaly_score}/100{RST}")
            print(f"  {DIM}{r.cmdline[:70]}{RST}")
            for reason in r.anomaly_reasons:
                print(f"    {Y}→ {reason}{RST}")
    else:
        print(f"{G}✔ All processes match known-good DNA profiles.{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Digital Process DNA — NeonOS")
    parser.add_argument("--scan",     action="store_true", help="Scan all processes")
    parser.add_argument("--register", action="store_true", help="Build/update baseline (trust clean processes)")
    parser.add_argument("--pid",      type=int, help="Profile a specific PID")
    parser.add_argument("-o",         "--output", help="JSON output file")
    args = parser.parse_args()

    db = DNADatabase()

    if args.pid:
        try:
            with open(f"/proc/{args.pid}/comm") as f:
                name = f.read().strip()
        except Exception:
            print(f"{R}PID {args.pid} not found.{RST}")
            return
        print(f"\n{M}Profiling PID {args.pid} ({name})…{RST}")
        dna = ProcessDNA(args.pid, name)
        dna.collect(samples=3, interval=0.5)
        score_anomaly(dna, db)
        data = dna.to_dict()
        print(json.dumps(data, indent=2))
    else:
        results = scan_all_processes(db, register_clean=args.register)
        print_results(results)
        if args.output:
            with open(args.output, "w") as f:
                json.dump([r.to_dict() for r in results], f, indent=2)
            print(f"\n{G}✔ Saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
