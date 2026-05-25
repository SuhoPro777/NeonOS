#!/usr/bin/env python3
"""NeonPrivEsc - Linux Privilege Escalation Checker v1.0
Checks: SUID, sudo, cron, capabilities, writable paths, kernel CVEs"""
import os,sys,subprocess,stat,pwd,grp,platform,glob,re
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
def run(cmd):
    try: return subprocess.check_output(cmd,shell=True,stderr=subprocess.DEVNULL,timeout=5).decode(errors="replace").strip()
    except: return ""
def check(label,value,is_vuln=True):
    sym=f"{R}⚠{E}" if is_vuln else f"{G}✓{E}"
    print(f"  {sym}  {Y}{label}{E}: {value}")
def header(title):
    print(f"\n{C}{B}{'─'*55}\n  {title}\n{'─'*55}{E}")

print(f"{C}{B}\n  ██████╗ ██████╗ ██╗██╗   ██╗███████╗███████╗ ██████╗\n  ██╔══██╗██╔══██╗██║██║   ██║██╔════╝██╔════╝██╔════╝\n  ██████╔╝██████╔╝██║██║   ██║█████╗  ███████╗██║\n  ██╔═══╝ ██╔══██╗██║╚██╗ ██╔╝██╔══╝  ╚════██║██║\n  ██║     ██║  ██║██║ ╚████╔╝ ███████╗███████║╚██████╗\n  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝  ╚══════╝╚══════╝ ╚═════╝\n  NeonOS PrivEsc Checker v1.0{E}")

# System info
header("SYSTEM INFO")
print(f"  {C}User:{E}      {run('whoami')}  (uid={os.getuid()}, gid={os.getgid()})")
print(f"  {C}Hostname:{E}  {run('hostname')}")
print(f"  {C}Kernel:{E}    {run('uname -r')}")
print(f"  {C}OS:{E}        {run('cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2')}")
print(f"  {C}CPU:{E}       {run('nproc')} cores")

# Sudo rights
header("SUDO RIGHTS")
sudo_out=run("sudo -l 2>/dev/null")
if sudo_out:
    lines=[l.strip() for l in sudo_out.splitlines() if l.strip()]
    for l in lines:
        if "NOPASSWD" in l or "ALL" in l: check("SUDO NOPASSWD",l,True)
        else: check("sudo entry",l,False)
else: print(f"  {G}✓{E}  No sudo rights or sudo not available")

# SUID/GUID binaries
header("SUID BINARIES")
suid_out=run("find / -perm -4000 -type f 2>/dev/null")
dangerous_suid=["nmap","vim","nano","bash","sh","python","perl","ruby","awk","find","cp","mv","tar","zip","curl","wget","nc","netcat","socat"]
if suid_out:
    for f in suid_out.splitlines():
        name=os.path.basename(f)
        if name in dangerous_suid: check(f"DANGEROUS SUID",f,True)
        else: check("SUID",f,False)
else: print(f"  {G}✓{E}  No unusual SUID binaries")

# Writable /etc
header("WRITABLE SENSITIVE FILES")
sensitive=["/etc/passwd","/etc/shadow","/etc/sudoers","/etc/crontab","/etc/hosts",
           "/etc/ld.so.conf","/etc/profile","/etc/bash.bashrc","/root/.bashrc"]
for f in sensitive:
    if os.path.exists(f) and os.access(f,os.W_OK):
        check(f"WRITABLE",f,True)

# Cron jobs
header("CRON JOBS")
cron_files=["/etc/crontab","/etc/cron.d/"]+glob.glob("/var/spool/cron/crontabs/*")
for cf in cron_files:
    if os.path.isdir(cf): continue
    content=run(f"cat {cf} 2>/dev/null")
    if content:
        for line in content.splitlines():
            if not line.startswith("#") and line.strip() and "/" in line:
                parts=line.split(); cmd=parts[-1] if parts else ""
                if cmd and not os.path.exists(cmd.split()[0]):
                    check("CRON missing binary",f"{cf}: {line[:80]}",True)
                else: check("cron job",f"{cf}: {line[:60]}",False)

# Capabilities
header("LINUX CAPABILITIES")
caps_out=run("getcap -r / 2>/dev/null")
dangerous_caps=["cap_setuid","cap_setgid","cap_net_raw","cap_sys_admin","cap_sys_ptrace"]
if caps_out:
    for line in caps_out.splitlines():
        is_danger=any(c in line.lower() for c in dangerous_caps)
        check("capability",line,is_danger)
else: print(f"  {G}✓{E}  No capabilities found")

# World-writable dirs in PATH
header("PATH HIJACKING")
path=os.environ.get("PATH","")
for d in path.split(":"):
    try:
        s=os.stat(d)
        if s.st_mode & stat.S_IWOTH: check("World-writable PATH dir",d,True)
    except: pass

# Services running as root
header("ROOT SERVICES")
ps_out=run("ps aux 2>/dev/null | awk '$1==\"root\" && $11!~/kworker|migration|ksoftirqd|kthreadd/ {print $11\" \"$12}' | sort -u | head -20")
if ps_out:
    for line in ps_out.splitlines():
        if line.strip(): check("Root process",line,False)

# Network
header("NETWORK SERVICES (localhost)")
net_out=run("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
if net_out:
    for line in net_out.splitlines():
        if "127.0.0.1" in line or "::1" in line:
            check("Local-only service",line[:80],False)

print(f"\n{C}{'═'*55}\n  NeonPrivEsc scan complete. Review findings above.\n{'═'*55}{E}\n")
