#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Sandbox Execution Lab v1.0  —  NeonOS              ║
║   Virtual OS clone | Behavior log | Safe preview     ║
╚══════════════════════════════════════════════════════╝
"""
import os, sys, json, time, subprocess, tempfile, shutil, threading
from datetime import datetime
from typing import Dict, List, Optional

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

SANDBOX_BASE = os.path.expanduser("~/.neon_sandbox_lab")
os.makedirs(SANDBOX_BASE, exist_ok=True)


class SandboxReport:
    def __init__(self, cmd: str):
        self.cmd = cmd
        self.start_time = datetime.now().isoformat()
        self.end_time   = ""
        self.exit_code  = None
        self.stdout     = ""
        self.stderr     = ""
        self.files_created: List[str] = []
        self.files_modified: List[str] = []
        self.network_attempts: List[str] = []
        self.risk_score = 0
        self.risk_reasons: List[str] = []

    def to_dict(self) -> Dict:
        return {
            "command": self.cmd,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "exit_code": self.exit_code,
            "stdout_preview": self.stdout[:500],
            "files_created": self.files_created,
            "files_modified": self.files_modified,
            "network_attempts": self.network_attempts,
            "risk_score": self.risk_score,
            "risk_reasons": self.risk_reasons,
        }


def snapshot_dir(path: str) -> Dict[str, float]:
    snap = {}
    try:
        for root, _, files in os.walk(path):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    snap[fp] = os.path.getmtime(fp)
                except Exception:
                    pass
    except Exception:
        pass
    return snap


def run_in_namespace(cmd: str, workdir: str, timeout: int = 30) -> tuple:
    """
    Launch command in user namespace sandbox:
    - New PID namespace (isolated process tree)
    - New network namespace (no external network)
    - New mount namespace
    - New user namespace (root inside, unprivileged outside)
    """
    sandbox_cmd = (
        f"unshare --user --pid --net --mount --fork --map-root-user "
        f"--mount-proc sh -c 'cd {workdir} && {cmd}' 2>&1"
    )
    try:
        proc = subprocess.Popen(
            sandbox_cmd, shell=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=workdir
        )
        try:
            stdout, _ = proc.communicate(timeout=timeout)
            return proc.returncode, stdout.decode(errors="ignore")
        except subprocess.TimeoutExpired:
            proc.kill()
            return -1, "[TIMEOUT — process killed]"
    except Exception as e:
        return -2, f"Sandbox launch error: {e}"


def analyze_output(output: str, report: SandboxReport):
    """Score output for suspicious patterns."""
    import re
    patterns = [
        (r"curl|wget|nc\s",        15, "Network download/connect attempt"),
        (r"chmod\s+[+]?[xs]",      20, "Permission escalation"),
        (r"\/etc\/shadow",         40, "Shadow file access"),
        (r"ssh|authorized_keys",   25, "SSH manipulation"),
        (r"crontab|systemctl",     15, "Persistence attempt"),
        (r"base64.*-d",            15, "Base64 decode (obfuscation)"),
        (r"rm\s+-rf\s+\/",         35, "Destructive delete attempt"),
        (r"eval\s*\(",             20, "Eval (dynamic execution)"),
        (r"\/dev\/null",            5, "Output suppression"),
        (r"nohup|disown|&\s*$",    10, "Background process (persistence)"),
    ]
    for pattern, weight, reason in patterns:
        if re.search(pattern, output, re.IGNORECASE):
            report.risk_score += weight
            report.risk_reasons.append(f"+{weight} {reason}")

    report.risk_score = min(report.risk_score, 100)


def run_sandbox(cmd: str, timeout: int = 30, save_report: bool = True) -> SandboxReport:
    report = SandboxReport(cmd)

    # Create isolated temp workdir
    workdir = tempfile.mkdtemp(prefix="neon_sbx_", dir=SANDBOX_BASE)
    print(f"\n{M}{B}Sandbox Execution Lab v{VERSION} — NeonOS{RST}")
    print(f"  Command: {C}{cmd}{RST}")
    print(f"  Workdir: {DIM}{workdir}{RST}")
    print(f"  Timeout: {timeout}s\n")
    print(f"{Y}Executing in isolated namespace…{RST}")

    # Pre-snapshot
    pre_snap = snapshot_dir(workdir)

    # Execute
    t0 = time.time()
    exit_code, output = run_in_namespace(cmd, workdir, timeout)
    elapsed = time.time() - t0

    report.exit_code = exit_code
    report.stdout = output
    report.end_time = datetime.now().isoformat()

    # Post-snapshot — detect file changes in workdir
    post_snap = snapshot_dir(workdir)
    for fp in set(post_snap) - set(pre_snap):
        report.files_created.append(fp)
    for fp in set(pre_snap) & set(post_snap):
        if pre_snap[fp] != post_snap[fp]:
            report.files_modified.append(fp)

    # Analyze output
    analyze_output(output, report)

    # Display results
    print(f"\n{C}── Sandbox Output ({'%.1f' % elapsed}s) ──{RST}")
    for line in output.split("\n")[:30]:
        print(f"  {DIM}{line}{RST}")
    if output.count("\n") > 30:
        print(f"  {DIM}… ({output.count(chr(10)) - 30} more lines){RST}")

    print(f"\n{C}── Behavior Log ──{RST}")
    print(f"  Exit code:       {G if exit_code == 0 else R}{exit_code}{RST}")
    print(f"  Files created:   {Y}{len(report.files_created)}{RST}")
    for f in report.files_created[:5]:
        print(f"    {DIM}+ {f}{RST}")
    print(f"  Files modified:  {Y}{len(report.files_modified)}{RST}")

    rc = R + B if report.risk_score >= 60 else Y if report.risk_score >= 30 else G
    print(f"\n  {rc}Risk Score: {report.risk_score}/100{RST}")
    for reason in report.risk_reasons:
        print(f"    {Y}• {reason}{RST}")

    if not report.risk_reasons:
        print(f"    {G}✔ No suspicious patterns detected{RST}")

    verdict = "DANGEROUS" if report.risk_score >= 60 else \
              "SUSPICIOUS" if report.risk_score >= 30 else "SAFE"
    verdict_color = R if report.risk_score >= 60 else Y if report.risk_score >= 30 else G
    print(f"\n  Verdict: {verdict_color}{B}{verdict}{RST}")

    # Cleanup workdir
    try:
        shutil.rmtree(workdir, ignore_errors=True)
    except Exception:
        pass

    # Save report
    if save_report:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        rpath = os.path.join(SANDBOX_BASE, f"report_{ts}.json")
        with open(rpath, "w") as f:
            json.dump(report.to_dict(), f, indent=2)
        print(f"\n{G}✔ Report saved → {rpath}{RST}")

    return report


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Sandbox Execution Lab — NeonOS")
    parser.add_argument("command", nargs="+", help="Command to sandbox")
    parser.add_argument("--timeout", type=int, default=30, help="Execution timeout (s)")
    parser.add_argument("--no-report", action="store_true", help="Don't save report")
    args = parser.parse_args()

    cmd = " ".join(args.command)
    run_sandbox(cmd, args.timeout, save_report=not args.no_report)


if __name__ == "__main__":
    main()
