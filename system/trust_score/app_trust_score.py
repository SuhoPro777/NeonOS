#!/usr/bin/env python3
"""
NeonOS App Trust Score System v1.0
=====================================
Har bir app uchun "ishonchlilik reytingi" — 0-100%.
Chrome → 90%  |  Unknown.exe → 20%  |  yangi tool → 55%
Hotkey: Ctrl+Shift+N+C (current app scan)
"""
import os, sys, json, hashlib, time, argparse, re, subprocess
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Dict, Optional

VERSION = "1.0.0"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m';    RESET='\033[0m'

# Known trusted apps database
KNOWN_TRUSTED = {
    # Browser
    "firefox"       : 88,  "chrome"         : 85,  "chromium"    : 84,
    "brave"         : 86,  "opera"          : 80,
    # System
    "systemd"       : 95,  "sshd"           : 90,  "cron"        : 88,
    "bash"          : 92,  "sh"             : 90,  "python3"     : 85,
    "nginx"         : 87,  "apache2"        : 87,
    # Tools
    "vim"           : 95,  "nano"           : 95,  "emacs"       : 93,
    "htop"          : 95,  "git"            : 90,  "curl"        : 82,
    "wget"          : 80,  "ssh"            : 90,  "gpg"         : 92,
    # NeonOS
    "neon-scan"     : 98,  "neon-behavior"  : 98,  "neon-monitor": 98,
    "lockdown_mode" : 99,
}

# Suspicious patterns that reduce trust score
SUSPICIOUS_INDICATORS = [
    (r'\.tmp$',              -15, "Temporary file"),
    (r'\.exe$',              -10, "Windows executable on Linux"),
    (r'no name',             -20, "No process name"),
    (r'^\d+$',               -25, "Numeric-only name"),
    (r'[A-Z]{8,}',           -15, "Random uppercase name"),
    (r'update.*\d{5,}',      -20, "Fake update process"),
    (r'svchost',             -30, "Windows svchost on Linux"),
    (r'cmd\.exe',            -30, "Windows cmd on Linux"),
    (r'powershell',          -20, "PowerShell on Linux"),
]

RISK_BEHAVIORS = {
    "has_network"       : -8,   # Network qilayotgan process
    "root_user"         : -5,   # Root sifatida ishlamoqda
    "no_exe_path"       : -20,  # Executable path yo'q
    "hidden_dir"        : -25,  # /tmp, /dev/shm dan ishlaydi
    "modifies_etc"      : -35,  # /etc fayllariga yozmoqda
    "many_children"     : -10,  # Ko'p child process
    "high_cpu"          : -5,   # Juda ko'p CPU
    "high_memory"       : -5,   # Juda ko'p RAM
    "signed_binary"     : +15,  # Signed binary
    "known_package"     : +20,  # Paket menejeri orqali o'rnatilgan
    "long_running"      : +10,  # Uzoq vaqt ishlab turgan
    "standard_path"     : +15,  # /usr/bin, /bin dan ishlaydi
    "has_manpage"       : +8,   # Man page mavjud
}

@dataclass
class AppProfile:
    pid        : int
    name       : str
    exe        : str = ""
    user       : str = ""
    cpu        : float = 0.0
    mem        : float = 0.0
    net_conns  : int = 0
    ppid       : int = 0
    uptime_sec : float = 0.0
    trust_score: int = 50     # Default 50%
    trust_level: str = "UNKNOWN"
    reasons    : List[str] = field(default_factory=list)
    risk_flags : List[str] = field(default_factory=list)

class TrustScoreEngine:
    def __init__(self, verbose=False):
        self.verbose   = verbose
        self.cache     : Dict[str, int]       = {}  # exe_hash → score
        self.profiles  : Dict[int, AppProfile] = {}
        self.db_path   = Path("/tmp/neonos_trust_db.json")
        self._load_db()

    def _load_db(self):
        if self.db_path.exists():
            try:
                data = json.loads(self.db_path.read_text())
                self.cache = data.get("cache", {})
            except: pass

    def _save_db(self):
        self.db_path.write_text(json.dumps(
            {"cache": self.cache, "updated": datetime.now().isoformat()},
            indent=2
        ))

    def _get_proc_info(self, pid: int) -> Optional[AppProfile]:
        p = Path(f"/proc/{pid}")
        if not p.exists(): return None
        try:
            comm = (p/"comm").read_text().strip()
            stat = (p/"stat").read_text().split()
            ppid = int(stat[3]) if len(stat) > 3 else 0
            cpu  = float(stat[13]) + float(stat[14]) if len(stat) > 14 else 0.0
            mem  = int(stat[23]) * 4096 / 1048576 if len(stat) > 23 else 0.0
            start= float(stat[21]) / 100 if len(stat) > 21 else 0.0
            uptime = 0.0
            try:
                sys_uptime = float(Path("/proc/uptime").read_text().split()[0])
                uptime = sys_uptime - start
            except: pass
            exe = ""
            try: exe = os.readlink(p/"exe")
            except: pass
            user = ""
            try:
                import pwd
                st = (p/"status").read_text()
                m  = re.search(r'Uid:\s+(\d+)', st)
                if m: user = pwd.getpwuid(int(m.group(1))).pw_name
            except: pass
            net = 0
            try:
                tcp = p/"net"/"tcp"
                if tcp.exists(): net = max(0, sum(1 for _ in tcp.open()) - 1)
            except: pass

            return AppProfile(pid=pid, name=comm, exe=exe, user=user,
                              cpu=cpu, mem=mem, net_conns=net, ppid=ppid,
                              uptime_sec=uptime)
        except: return None

    def _simulate_profiles(self) -> List[AppProfile]:
        """Test uchun simulyatsiya"""
        return [
            AppProfile(1,   "systemd", "/sbin/systemd",      "root", 0.5, 50,  0, 0, 86400),
            AppProfile(100, "firefox", "/usr/bin/firefox",   "user", 15,  400, 20, 1, 3600),
            AppProfile(200, "python3", "/usr/bin/python3",   "user", 3,   80,  2,  1, 120),
            AppProfile(300, "sshd",    "/usr/sbin/sshd",     "root", 0.1, 15,  1,  1, 7200),
            AppProfile(500, "",        "",                    "user", 80,  600, 40, 100, 5),
            AppProfile(666, "update99999", "/tmp/update",    "user", 90,  400, 30, 1, 10),
        ]

    def score_app(self, app: AppProfile) -> int:
        score = 50  # Start neutral

        # 1. Known app database
        known_score = KNOWN_TRUSTED.get(app.name)
        if known_score is not None:
            score = known_score
            app.reasons.append(f"Known trusted app ({known_score}%)")
        else:
            app.reasons.append("Unknown app (starting at 50%)")

        # 2. Executable path analysis
        if app.exe:
            trusted_paths = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/",
                             "/usr/lib/", "/opt/"]
            suspicious_paths = ["/tmp/", "/dev/shm/", "/var/tmp/",
                                "/home/", "/root/", "/run/user/"]
            if any(app.exe.startswith(tp) for tp in trusted_paths):
                score += RISK_BEHAVIORS["standard_path"]
                app.reasons.append("✓ Standard system path")
            if any(app.exe.startswith(sp) for sp in suspicious_paths):
                score += RISK_BEHAVIORS["hidden_dir"]
                app.risk_flags.append(f"⚠ Running from suspicious path: {app.exe}")
        else:
            score += RISK_BEHAVIORS["no_exe_path"]
            app.risk_flags.append("⚠ No executable path (deleted/hidden?)")

        # 3. Name analysis
        for pattern, delta, desc in SUSPICIOUS_INDICATORS:
            if re.search(pattern, app.name, re.I):
                score += delta
                app.risk_flags.append(f"⚠ Suspicious name pattern: {desc}")

        # 4. Behavior scoring
        if app.user == "root":
            score += RISK_BEHAVIORS["root_user"]
            app.reasons.append("Root process (-5)")

        if app.net_conns > 10:
            score += RISK_BEHAVIORS["has_network"]
            app.risk_flags.append(f"⚠ {app.net_conns} network connections")

        if app.cpu > 80:
            score += RISK_BEHAVIORS["high_cpu"]
            app.risk_flags.append(f"⚠ High CPU: {app.cpu:.0f}%")

        if app.mem > 1000:
            score += RISK_BEHAVIORS["high_memory"]
            app.risk_flags.append(f"⚠ High memory: {app.mem:.0f}MB")

        # 5. Uptime bonus (stable long-running = more trusted)
        if app.uptime_sec > 3600:
            score += RISK_BEHAVIORS["long_running"]
            app.reasons.append(f"✓ Long-running ({app.uptime_sec/3600:.1f}h)")

        # 6. Package manager check
        if app.exe:
            try:
                result = subprocess.run(
                    ["dpkg", "-S", app.exe],
                    capture_output=True, text=True, timeout=2
                )
                if result.returncode == 0:
                    score += RISK_BEHAVIORS["known_package"]
                    pkg = result.stdout.split(":")[0]
                    app.reasons.append(f"✓ From package: {pkg}")
            except: pass

        # 7. Final clamp & trust level
        score = max(0, min(100, score))
        app.trust_score = score
        if score >= 80:   app.trust_level = "TRUSTED"
        elif score >= 60: app.trust_level = "PROBABLY_SAFE"
        elif score >= 40: app.trust_level = "UNKNOWN"
        elif score >= 20: app.trust_level = "SUSPICIOUS"
        else:             app.trust_level = "DANGEROUS"

        return score

    def scan_all(self) -> List[AppProfile]:
        proc = Path("/proc")
        profiles = []
        if not proc.exists():
            profiles = self._simulate_profiles()
        else:
            for p in proc.iterdir():
                if not p.name.isdigit(): continue
                app = self._get_proc_info(int(p.name))
                if app: profiles.append(app)

        for app in profiles:
            self.score_app(app)
            self.profiles[app.pid] = app
        return sorted(profiles, key=lambda x: x.trust_score)

    def print_dashboard(self, profiles: List[AppProfile]):
        print(f"\n{BOLD}{CYAN}{'═'*75}{RESET}")
        print(f"  🛡 NeonOS App Trust Score System v{VERSION}")
        print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{BOLD}{CYAN}{'═'*75}{RESET}")
        print(f"  {'PID':<7}{'APP NAME':<22}{'TRUST':>7}  {'LEVEL':<16} {'NET':<5} {'CPU%':<7} {'MEM MB'}")
        print(f"  {'-'*73}")

        for app in sorted(profiles, key=lambda x: x.trust_score):
            s = app.trust_score
            c = (RED if s < 30 else YELLOW if s < 60 else
                 CYAN if s < 80 else GREEN)
            bar = '█' * (s // 10) + '░' * (10 - s // 10)
            lvl = app.trust_level
            print(f"  {app.pid:<7}{(app.name or '?')[:21]:<22}"
                  f"{c}{s:4}%{RESET}  {c}{lvl:<16}{RESET} "
                  f"{app.net_conns:<5} {app.cpu:<7.1f} {app.mem:.0f}")

        # Summary
        dangerous    = [a for a in profiles if a.trust_score < 30]
        suspicious   = [a for a in profiles if 30 <= a.trust_score < 60]
        trusted      = [a for a in profiles if a.trust_score >= 80]
        print(f"\n  Summary: {len(profiles)} processes total")
        print(f"  {GREEN}Trusted   : {len(trusted)}{RESET}  "
              f"{YELLOW}Suspicious: {len(suspicious)}{RESET}  "
              f"{RED}Dangerous : {len(dangerous)}{RESET}")

        if dangerous:
            print(f"\n  {RED}⚠ DANGEROUS PROCESSES:{RESET}")
            for a in dangerous[:5]:
                print(f"    PID {a.pid} '{a.name}' [{a.trust_score}%]")
                for r in a.risk_flags[:2]:
                    print(f"      {r}")

    def check_single(self, pid: int):
        """Bitta process uchun batafsil tahlil"""
        if Path("/proc").exists():
            app = self._get_proc_info(pid)
        else:
            app = AppProfile(pid, "demo_app", "/usr/bin/demo", "user",
                             5.0, 100.0, 3, 1, 300.0)

        if not app:
            print(f"{RED}[-] Process {pid} not found{RESET}"); return

        self.score_app(app)
        score = app.trust_score
        c = RED if score < 30 else YELLOW if score < 60 else GREEN
        bar = '█' * (score // 5) + '░' * (20 - score // 5)

        print(f"\n{BOLD}{'═'*55}{RESET}")
        print(f"  App Trust Analysis: PID {app.pid}")
        print(f"{'─'*55}")
        print(f"  Name    : {app.name or 'Unknown'}")
        print(f"  Path    : {app.exe or 'N/A'}")
        print(f"  User    : {app.user or 'unknown'}")
        print(f"  Uptime  : {app.uptime_sec/60:.1f} min")
        print(f"\n  Trust   : {c}[{bar}] {score}%{RESET}")
        print(f"  Level   : {c}{app.trust_level}{RESET}")
        print(f"\n  ✓ Trust reasons:")
        for r in app.reasons: print(f"    {r}")
        if app.risk_flags:
            print(f"\n  Risk flags:")
            for r in app.risk_flags: print(f"    {r}")
        print()


def main():
    ap = argparse.ArgumentParser(description=f"NeonOS App Trust Score v{VERSION}")
    ap.add_argument("command", nargs='?', default="scan",
                    choices=["scan","check","watch","demo"])
    ap.add_argument("--pid",   type=int, help="PID for 'check' command")
    ap.add_argument("-o","--output", help="JSON output file")
    ap.add_argument("-v","--verbose", action="store_true")
    a = ap.parse_args()

    engine = TrustScoreEngine(verbose=a.verbose)

    if a.command == "scan":
        profiles = engine.scan_all()
        engine.print_dashboard(profiles)
        if a.output:
            data = [{"pid": p.pid, "name": p.name, "trust": p.trust_score,
                     "level": p.trust_level, "flags": p.risk_flags}
                    for p in profiles]
            with open(a.output, 'w') as f: json.dump(data, f, indent=2)
            print(f"{GREEN}[+] Report saved: {a.output}{RESET}")

    elif a.command == "check":
        pid = a.pid or int(input("Enter PID: "))
        engine.check_single(pid)

    elif a.command == "watch":
        print(f"{CYAN}[*] Watching for new processes... Ctrl+C to stop{RESET}")
        seen = set()
        while True:
            try:
                profiles = engine.scan_all()
                for p in profiles:
                    if p.pid not in seen:
                        seen.add(p.pid)
                        c = RED if p.trust_score < 40 else YELLOW if p.trust_score < 70 else GREEN
                        print(f"  [NEW] PID {p.pid:6} '{p.name:20}' "
                              f"{c}Trust: {p.trust_score}%{RESET}")
                time.sleep(2)
            except KeyboardInterrupt: break

    elif a.command == "demo":
        profiles = engine._simulate_profiles()
        for p in profiles: engine.score_app(p)
        engine.print_dashboard(profiles)
        print(f"\n{CYAN}[*] Detailed check on suspicious process:{RESET}")
        engine.check_single(666)

if __name__ == "__main__": main()
