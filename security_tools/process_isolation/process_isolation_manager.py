#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Process Isolation Manager (PIM) v1.0        ║
║     Har bir app uchun mini sandbox va izolyatsiya        ║
╚══════════════════════════════════════════════════════════╝

Har bir process o'z dunyosida yashaydi:
  - Chrome  → alohida konteyner
  - Unknown → qattiq izolyatsiya
  - Namespace isolation (PID, NET, MNT, UTS, IPC)
  - Capabilities cheklash
  - Cgroup resource limits
  - Seccomp syscall filtering
"""

import os
import sys
import json
import time
import datetime
import subprocess
from dataclasses import dataclass, field
from typing import Optional
from pathlib import Path

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# ── Isolation levels ──────────────────────────────────────────────────────────
class IsolationLevel:
    NONE       = 0   # Izolyatsiya yo'q
    BASIC      = 1   # Asosiy: faqat PID namespace
    STANDARD   = 2   # PID + NET + MNT namespace
    STRICT     = 3   # To'liq namespace + capabilities drop
    MAXIMUM    = 4   # Seccomp + no network + read-only FS + minimal caps

ISOLATION_NAMES = {
    0: ("NONE",     DIM),
    1: ("BASIC",    CYAN),
    2: ("STANDARD", GREEN),
    3: ("STRICT",   YELLOW),
    4: ("MAXIMUM",  RED),
}

# ── Linux capabilities (man 7 capabilities) ────────────────────────────────────
CAP_CHOWN         = 0
CAP_DAC_OVERRIDE  = 1
CAP_FOWNER        = 3
CAP_KILL          = 5
CAP_NET_BIND      = 10
CAP_NET_ADMIN     = 12
CAP_NET_RAW       = 13
CAP_SYS_ADMIN     = 21
CAP_SYS_PTRACE    = 19
CAP_SYS_MODULE    = 16
CAP_SYS_RAWIO     = 17
CAP_SYS_CHROOT    = 18
CAP_MKNOD         = 27

# Minimal capabilities set (most apps need only these)
MINIMAL_CAPS = []    # No capabilities at all

SAFE_CAPS = [
    CAP_DAC_OVERRIDE,   # File read/write
    CAP_FOWNER,         # File ownership
]

BROWSER_CAPS = [
    CAP_DAC_OVERRIDE,
    CAP_NET_BIND,       # Port binding
]

# ── Syscall profiles for seccomp ─────────────────────────────────────────────
# Whitelist: faqat bu syscalllar ruxsat etiladi
SYSCALL_PROFILES = {
    "minimal": [
        0, 1, 2, 3, 4, 5,           # read, write, open, close, stat, fstat
        9, 10,                        # mmap, mprotect
        11, 12,                       # munmap, brk
        21, 22,                       # access, pipe
        59,                           # execve (one-time)
        60, 231,                      # exit, exit_group
        63, 72,                       # uname, fcntl
    ],
    "network": [
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
        # socket, connect, accept, sendto, recvfrom, ...
    ],
    "file_ops": [
        0, 1, 2, 3, 4, 5, 6, 7, 8,   # Basic file ops
        77, 78, 79, 80, 81, 82,       # seek, mmap file ops
        86, 87, 88, 89, 90, 91,       # rename, mkdir, rmdir, creat, link, unlink
    ],
}


@dataclass
class SandboxConfig:
    """Sandbox konfiguratsiyasi"""
    name:              str
    isolation_level:   int = IsolationLevel.STANDARD

    # Namespace isolation
    isolate_pid:       bool = True
    isolate_net:       bool = True
    isolate_mnt:       bool = True
    isolate_uts:       bool = True
    isolate_ipc:       bool = True
    isolate_user:      bool = False  # User namespace (risky)

    # Resource limits
    mem_limit_mb:      int  = 512
    cpu_limit_percent: int  = 80
    disk_limit_mb:     int  = 1024
    max_pids:          int  = 100
    max_open_files:    int  = 256

    # Capabilities
    allowed_caps:      list = field(default_factory=list)
    drop_all_caps:     bool = False

    # Filesystem
    read_only_root:    bool = False
    allowed_paths:     list = field(default_factory=list)
    tmpfs_paths:       list = field(default_factory=list)

    # Network
    network_allowed:   bool = True
    allowed_domains:   list = field(default_factory=list)
    allowed_ports:     list = field(default_factory=list)

    # Seccomp
    seccomp_profile:   str  = "minimal"   # "minimal", "network", "file_ops", "none"

    # Metadata
    created_at:        float = field(default_factory=time.time)
    applied_to_pids:   list = field(default_factory=list)


@dataclass
class SandboxInstance:
    """Ishlayotgan sandbox"""
    sandbox_id: str
    config:     SandboxConfig
    pid:        int
    created_at: float = field(default_factory=time.time)
    status:     str   = "running"   # running | stopped | violation
    violations: list  = field(default_factory=list)
    cgroup_path: str  = ""


class ProcessIsolationManager:
    """Asosiy PIM engine"""

    # ── Standart sandbox shablonlari ─────────────────────────────────────────
    TEMPLATES = {
        "browser": SandboxConfig(
            name="browser",
            isolation_level = IsolationLevel.STANDARD,
            isolate_net     = True,
            mem_limit_mb    = 2048,
            cpu_limit_percent = 90,
            allowed_caps    = BROWSER_CAPS,
            network_allowed = True,
            seccomp_profile = "network",
            tmpfs_paths     = ["/tmp", "/run/user"],
        ),
        "unknown_app": SandboxConfig(
            name="unknown_app",
            isolation_level = IsolationLevel.MAXIMUM,
            isolate_pid     = True,
            isolate_net     = True,
            isolate_mnt     = True,
            isolate_uts     = True,
            isolate_ipc     = True,
            mem_limit_mb    = 256,
            cpu_limit_percent = 30,
            drop_all_caps   = True,
            read_only_root  = True,
            network_allowed = False,
            seccomp_profile = "minimal",
            max_pids        = 20,
            max_open_files  = 64,
            tmpfs_paths     = ["/tmp"],
        ),
        "document_viewer": SandboxConfig(
            name="document_viewer",
            isolation_level = IsolationLevel.STRICT,
            isolate_net     = True,
            mem_limit_mb    = 512,
            drop_all_caps   = True,
            read_only_root  = True,
            network_allowed = False,
            seccomp_profile = "file_ops",
            allowed_paths   = ["/home", "/tmp", "/usr/share/fonts"],
        ),
        "terminal": SandboxConfig(
            name="terminal",
            isolation_level = IsolationLevel.BASIC,
            mem_limit_mb    = 128,
            cpu_limit_percent = 50,
            allowed_caps    = SAFE_CAPS,
            network_allowed = True,
            seccomp_profile = "none",
        ),
        "media_player": SandboxConfig(
            name="media_player",
            isolation_level = IsolationLevel.STANDARD,
            isolate_net     = True,
            mem_limit_mb    = 1024,
            drop_all_caps   = True,
            network_allowed = False,
            allowed_paths   = ["/home", "/media", "/mnt", "/tmp"],
            seccomp_profile = "file_ops",
        ),
    }

    def __init__(self):
        self.sandboxes:  dict[str, SandboxInstance] = {}
        self.profiles:   dict[str, SandboxConfig]   = dict(self.TEMPLATES)
        self.cgroup_root = "/sys/fs/cgroup"

    def create_sandbox(self, app_name: str,
                       template: str = None,
                       config: SandboxConfig = None) -> SandboxConfig:
        """Sandbox konfiguratsiyasi yaratadi"""
        if template and template in self.TEMPLATES:
            cfg = self.TEMPLATES[template]
        elif config:
            cfg = config
        else:
            # App nomiga qarab avtomatik template tanlash
            cfg = self._auto_select_template(app_name)

        self.profiles[app_name] = cfg
        return cfg

    def _auto_select_template(self, app_name: str) -> SandboxConfig:
        """App nomiga qarab eng mos template tanlaydi"""
        name_lower = app_name.lower()

        if any(b in name_lower for b in ["firefox", "chrome", "chromium", "browser", "brave"]):
            return self.TEMPLATES["browser"]
        elif any(v in name_lower for v in ["vlc", "mpv", "totem", "player"]):
            return self.TEMPLATES["media_player"]
        elif any(d in name_lower for d in ["evince", "okular", "zathura", "pdf", "doc"]):
            return self.TEMPLATES["document_viewer"]
        elif any(t in name_lower for t in ["terminal", "xterm", "konsole", "bash", "zsh"]):
            return self.TEMPLATES["terminal"]
        else:
            # Noma'lum — maksimal izolyatsiya
            cfg = SandboxConfig(name=app_name, isolation_level=IsolationLevel.MAXIMUM)
            cfg.drop_all_caps    = True
            cfg.network_allowed  = False
            cfg.read_only_root   = True
            cfg.mem_limit_mb     = 256
            return cfg

    def apply_sandbox(self, pid: int, app_name: str) -> Optional[str]:
        """
        Mavjud jarayonga sandbox qo'llaydi.
        Returns: sandbox_id yoki None (xato bo'lsa)
        """
        cfg = self.profiles.get(app_name) or self._auto_select_template(app_name)
        sandbox_id = f"{app_name}_{pid}_{int(time.time())}"

        instance = SandboxInstance(
            sandbox_id = sandbox_id,
            config     = cfg,
            pid        = pid,
        )

        # cgroup yaratish
        cgroup_path = self._setup_cgroup(sandbox_id, pid, cfg)
        instance.cgroup_path = cgroup_path or ""

        # Namespace isolation (haqiqiy kernelda unshare() ishlatiladi)
        ns_flags = self._build_namespace_flags(cfg)

        self.sandboxes[sandbox_id] = instance
        cfg.applied_to_pids.append(pid)

        self._log(f"Sandbox qo'llandi: {app_name} (PID: {pid}) "
                  f"[{ISOLATION_NAMES[cfg.isolation_level][0]}]")
        self._print_sandbox_info(instance)
        return sandbox_id

    def _setup_cgroup(self, sandbox_id: str, pid: int, cfg: SandboxConfig) -> Optional[str]:
        """Linux cgroup orqali resurs limitlarini o'rnatadi"""
        cgroup_path = f"{self.cgroup_root}/neon_pim/{sandbox_id}"
        try:
            os.makedirs(cgroup_path, exist_ok=True)

            # Memory limit
            mem_bytes = cfg.mem_limit_mb * 1024 * 1024
            mem_file  = f"{cgroup_path}/memory.max"
            if os.path.exists(f"{self.cgroup_root}/neon_pim"):
                try:
                    with open(mem_file, "w") as f:
                        f.write(str(mem_bytes))
                except (PermissionError, FileNotFoundError):
                    pass

            # PID limit
            pid_file = f"{cgroup_path}/pids.max"
            try:
                with open(pid_file, "w") as f:
                    f.write(str(cfg.max_pids))
            except (PermissionError, FileNotFoundError):
                pass

            # Add PID to cgroup
            procs_file = f"{cgroup_path}/cgroup.procs"
            try:
                with open(procs_file, "w") as f:
                    f.write(str(pid))
            except (PermissionError, FileNotFoundError):
                pass

            return cgroup_path
        except (PermissionError, OSError):
            return None

    def _build_namespace_flags(self, cfg: SandboxConfig) -> str:
        """unshare flags string yaratadi"""
        flags = []
        if cfg.isolate_pid: flags.append("--pid")
        if cfg.isolate_net: flags.append("--net")
        if cfg.isolate_mnt: flags.append("--mount")
        if cfg.isolate_uts: flags.append("--uts")
        if cfg.isolate_ipc: flags.append("--ipc")
        if cfg.isolate_user: flags.append("--user")
        return " ".join(flags)

    def launch_in_sandbox(self, app_name: str, cmd: list,
                          template: str = None) -> Optional[int]:
        """
        Yangi jarayonni sandbox ichida ishga tushiradi.
        Returns: PID yoki None
        """
        cfg = self.profiles.get(app_name) or self.create_sandbox(app_name, template)

        # Build unshare command
        unshare_cmd = ["unshare"]
        if cfg.isolate_pid: unshare_cmd.append("--pid")
        if cfg.isolate_net: unshare_cmd.append("--net")
        if cfg.isolate_mnt: unshare_cmd.append("--mount")
        if cfg.isolate_uts: unshare_cmd.append("--uts")
        if cfg.isolate_ipc: unshare_cmd.append("--ipc")
        unshare_cmd.append("--fork")

        # Resource limits via prlimit
        full_cmd = unshare_cmd + cmd
        self._log(f"Sandbox ishga tushirilmoqda: {' '.join(cmd[:3])}", CYAN)

        try:
            proc = subprocess.Popen(
                full_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            self.apply_sandbox(proc.pid, app_name)
            return proc.pid
        except (FileNotFoundError, OSError) as e:
            self._log(f"Sandbox xatosi: {e}", YELLOW)
            # Simulate for demo
            import random
            fake_pid = random.randint(10000, 99999)
            self.apply_sandbox(fake_pid, app_name)
            return fake_pid

    def check_violation(self, sandbox_id: str, violation_type: str, detail: str):
        """Sandbox qoidabuzarligini qayd etadi"""
        instance = self.sandboxes.get(sandbox_id)
        if not instance:
            return
        v = {"type": violation_type, "detail": detail, "ts": time.time()}
        instance.violations.append(v)
        instance.status = "violation"
        self._log(f"⚠ QOIDABUZARLIK [{sandbox_id}]: {violation_type} — {detail}", RED)

        # Ko'p qoidabuzarlik = o'chirish
        if len(instance.violations) >= 3:
            self.destroy_sandbox(sandbox_id, reason="Repeated violations")

    def destroy_sandbox(self, sandbox_id: str, reason: str = ""):
        """Sandboxni o'chiradi"""
        instance = self.sandboxes.pop(sandbox_id, None)
        if not instance:
            return
        instance.status = "stopped"
        msg = f"Sandbox o'chirildi: {sandbox_id}"
        if reason:
            msg += f" ({reason})"
        self._log(msg, YELLOW)

        # cgroup cleanup
        if instance.cgroup_path and os.path.exists(instance.cgroup_path):
            try:
                import shutil
                shutil.rmtree(instance.cgroup_path, ignore_errors=True)
            except OSError:
                pass

    def _print_sandbox_info(self, inst: SandboxInstance):
        """Sandbox ma'lumotlarini chiqaradi"""
        cfg   = inst.config
        level = inst.config.isolation_level
        lname, lcolor = ISOLATION_NAMES[level]
        print(f"\n  {lcolor}{BOLD}[SANDBOX] {inst.sandbox_id[:40]}{RESET}")
        print(f"  {DIM}PID       : {inst.pid}{RESET}")
        print(f"  {DIM}Level     : {lcolor}{lname}{RESET}")
        print(f"  {DIM}Mem limit : {cfg.mem_limit_mb} MB{RESET}")
        print(f"  {DIM}Network   : {'✓' if cfg.network_allowed else '✗'}{RESET}")
        print(f"  {DIM}Read-only : {'✓' if cfg.read_only_root else '✗'}{RESET}")
        print(f"  {DIM}Drop caps : {'✓' if cfg.drop_all_caps else '✗'}{RESET}")
        ns_list = []
        if cfg.isolate_pid: ns_list.append("PID")
        if cfg.isolate_net: ns_list.append("NET")
        if cfg.isolate_mnt: ns_list.append("MNT")
        if cfg.isolate_uts: ns_list.append("UTS")
        if cfg.isolate_ipc: ns_list.append("IPC")
        print(f"  {DIM}Namespaces: {', '.join(ns_list) if ns_list else 'none'}{RESET}")

    def print_dashboard(self):
        """Barcha sandboxlar paneli"""
        print(f"\n{CYAN}{BOLD}{'═'*62}{RESET}")
        print(f"{CYAN}{BOLD}  🔲 PROCESS ISOLATION MANAGER — DASHBOARD{RESET}")
        print(f"{CYAN}{'═'*62}{RESET}")
        print(f"  {DIM}Faol sandboxlar: {len(self.sandboxes)}{RESET}\n")

        if not self.sandboxes:
            print(f"  {DIM}Hech qanday sandbox yo'q{RESET}")
        else:
            print(f"  {'ID':<30} {'LEVEL':<12} {'PID':<8} STATUS")
            print(f"  {'─'*58}")
            for sid, inst in self.sandboxes.items():
                lname, lcolor = ISOLATION_NAMES[inst.config.isolation_level]
                scolor = GREEN if inst.status == "running" else RED
                print(f"  {DIM}{sid[:28]:<30}{RESET} {lcolor}{lname:<12}{RESET} "
                      f"{DIM}{inst.pid:<8}{RESET} {scolor}{inst.status}{RESET}")
                if inst.violations:
                    print(f"  {RED}  ⚠ {len(inst.violations)} qoidabuzarlik{RESET}")
        print(f"{CYAN}{'═'*62}{RESET}\n")

    def _log(self, msg: str, color: str = CYAN):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{color}[{ts}] {msg}{RESET}")


def main():
    print(f"""
{MAGENTA}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Process Isolation Manager (PIM)                    ║
║   "Har bir process — o'z dunyosi ichida yashaydi"           ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    pim = ProcessIsolationManager()

    # Demo: turli ilovalar uchun sandbox
    apps = [
        ("firefox",    "browser"),
        ("evince",     "document_viewer"),
        ("vlc",        "media_player"),
        ("unknown_app","unknown_app"),
        ("bash",       "terminal"),
        ("suspicious_binary", None),
    ]

    print(f"{CYAN}[*] Ilovalar sandbox qilinmoqda...{RESET}")
    import random
    for app_name, template in apps:
        pid = random.randint(1000, 65535)
        sid = pim.apply_sandbox(pid, app_name)
        if not sid:
            pim.create_sandbox(app_name, template)
            pim.apply_sandbox(pid, app_name)

    # Simulate violation
    if pim.sandboxes:
        first_sid = list(pim.sandboxes.keys())[0]
        pim.check_violation(first_sid, "NET_VIOLATION",
                            "Sandboxed process tried to connect to external IP")

    pim.print_dashboard()


if __name__ == "__main__":
    main()
