#!/usr/bin/env python3
"""LinPrivEsc - Linux Privilege Escalation Checker v1.0"""
import os,subprocess,sys,stat,pwd,grp
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{G}{B}\n  LinPrivEsc v1.0 — Linux Privilege Escalation Checker\n  [NeonOS Security Tools]\n{E}"

findings=[]
def run(cmd,timeout=5):
    try: return subprocess.check_output(cmd,shell=True,timeout=timeout,stderr=subprocess.DEVNULL).decode().strip()
    except: return ""

def check(title, result, severity="INFO", detail=""):
    icon={"CRITICAL":f"{R}[!!!]{E}","HIGH":f"{R}[!!]{E}","MEDIUM":f"{Y}[!]{E}",
          "LOW":f"{DIM}[i]{E}","INFO":f"{C}[*]{E}"}[severity]
    if result:
        findings.append({"title":title,"severity":severity,"detail":detail or result})
        print(f"  {icon} {B}{title}{E}")
        for line in str(result).split("\n")[:5]:
            if line: print(f"      {DIM}{line}{E}")
        if detail: print(f"      {Y}→ {detail}{E}")

def check_system():
    print(f"\n{Y}[+] System Information{E}")
    check("Kernel version",run("uname -r"),"INFO","Check for kernel exploits (DirtyCow, etc.)")
    check("OS Release",run("cat /etc/os-release|grep PRETTY_NAME|cut -d= -f2"),"INFO")
    check("Architecture",run("uname -m"),"INFO")

def check_user():
    print(f"\n{Y}[+] Current User & Groups{E}")
    check("Current user",run("id"),"INFO")
    check("Sudo version",run("sudo -V 2>/dev/null|head -1"),"INFO","Check for sudo CVEs")
    # sudo -l
    sudo_l=run("sudo -l 2>/dev/null")
    if "(ALL" in sudo_l or "NOPASSWD" in sudo_l:
        check("SUDO privileges",sudo_l,"CRITICAL","Can run commands as root!")
    elif sudo_l:
        check("SUDO privileges",sudo_l,"MEDIUM")

def check_suid():
    print(f"\n{Y}[+] SUID/SGID Binaries{E}")
    suid_bins=run("find / -perm -4000 -type f 2>/dev/null")
    interesting=["nmap","vim","vi","nano","find","bash","sh","python","perl","ruby",
                 "less","more","cp","mv","awk","env","tee","wget","curl","tar","zip",
                 "node","lua","php","ftp","socat","ncat","nc","openssl","rsync"]
    for line in suid_bins.split("\n"):
        for b in interesting:
            if f"/{b}" in line or f"/{b}." in line:
                check(f"Interesting SUID: {b}",line,"CRITICAL",f"GTFOBins: https://gtfobins.github.io/gtfobins/{b}/")
                break
    total=len([l for l in suid_bins.split("\n") if l])
    if total: check(f"Total SUID binaries ({total})",f"{total} binaries found","LOW")

def check_writable():
    print(f"\n{Y}[+] Writable Files & Directories{E}")
    writable_paths=["/etc/passwd","/etc/shadow","/etc/sudoers","/etc/crontab",
                    "/etc/cron.d","/etc/cron.daily","/etc/cron.weekly",
                    "/etc/ssh/sshd_config","/etc/ld.so.conf","/etc/hosts"]
    for p in writable_paths:
        if os.path.exists(p) and os.access(p,os.W_OK):
            check(f"WRITABLE: {p}",f"{p} is writable!","CRITICAL",
                  "Direct privilege escalation possible!")

def check_cron():
    print(f"\n{Y}[+] Cron Jobs{E}")
    for f in ["/etc/crontab","/var/spool/cron/crontabs/root"]:
        content=run(f"cat {f} 2>/dev/null")
        if content: check(f"Cron file: {f}",content,"MEDIUM","Look for writable scripts in cron")
    # World-writable cron scripts
    cron_scripts=run("find /etc/cron* /var/spool/cron -writable -type f 2>/dev/null")
    if cron_scripts: check("Writable cron scripts",cron_scripts,"CRITICAL")

def check_services():
    print(f"\n{Y}[+] Running Services{E}")
    procs=run("ps aux 2>/dev/null")
    interesting_procs=["mysql","mariadb","postgres","redis","memcached","mongodb","docker","lxd","lxc"]
    for svc in interesting_procs:
        if svc in procs.lower():
            check(f"Service running: {svc}",f"{svc} detected","MEDIUM",
                  "Check for local service exploits or misconfigurations")

def check_network():
    print(f"\n{Y}[+] Network & Ports{E}")
    listeners=run("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
    if listeners: check("Local listeners",listeners,"INFO","Check for internal services")
    hosts=run("cat /etc/hosts")
    if hosts: check("/etc/hosts entries",hosts,"INFO")

def check_docker():
    print(f"\n{Y}[+] Container / Virtualization{E}")
    if os.path.exists("/.dockerenv"):
        check("Running in Docker","/.dockerenv exists!","HIGH","Check docker socket exposure")
    docker_sock=run("ls -la /var/run/docker.sock 2>/dev/null")
    if docker_sock:
        check("Docker socket accessible",docker_sock,"CRITICAL",
              "docker run -v /:/mnt --rm -it alpine chroot /mnt sh")
    if run("id|grep -w docker"): check("User in docker group",run("id"),"CRITICAL","Full root via docker!")
    if run("id|grep -w lxd"): check("User in lxd group",run("id"),"CRITICAL","Full root via lxd!")

def check_credentials():
    print(f"\n{Y}[+] Credential Files{E}")
    for f in [".bash_history",".mysql_history",".psql_history",".python_history"]:
        path=os.path.expanduser(f"~/{f}")
        if os.path.exists(path):
            content=run(f"cat {path} 2>/dev/null|head -20")
            if content: check(f"History file: {f}",content,"MEDIUM","May contain credentials")
    # Config files with passwords
    for pattern in ["password","passwd","secret","token","key","credential"]:
        hits=run(f"grep -ri '{pattern}' /home /var/www /opt /tmp 2>/dev/null|grep -v Binary|head -5")
        if hits: check(f"Files with '{pattern}'",hits,"MEDIUM")

def check_capabilities():
    print(f"\n{Y}[+] Linux Capabilities{E}")
    caps=run("getcap -r / 2>/dev/null")
    if caps:
        dangerous=["cap_setuid","cap_setgid","cap_net_admin","cap_net_raw","cap_sys_admin"]
        for line in caps.split("\n"):
            for d in dangerous:
                if d in line: check(f"Dangerous capability",line,"HIGH",f"GTFOBins exploit available"); break

def summarize():
    print(f"\n{C}{'═'*60}{E}")
    print(f"  {B}Privilege Escalation Summary{E}")
    print(f"{C}{'═'*60}{E}")
    by_sev={"CRITICAL":[],"HIGH":[],"MEDIUM":[],"LOW":[]}
    for f in findings:
        if f["severity"] in by_sev: by_sev[f["severity"]].append(f["title"])
    for sev,items in by_sev.items():
        if items:
            col=R if sev in("CRITICAL","HIGH") else Y if sev=="MEDIUM" else DIM
            print(f"  {col}{B}{sev:<10}{E} ({len(items)})")
            for t in items: print(f"    {DIM}• {t}{E}")
    print(f"\n  Total findings: {R if any(by_sev[s] for s in ['CRITICAL','HIGH']) else G}{len(findings)}{E}")
    print(f"{C}{'═'*60}{E}\n")

def main():
    print(BANNER)
    print(f"  Running as: {G}{run('id')}{E}\n")
    check_system(); check_user(); check_suid()
    check_writable(); check_cron(); check_services()
    check_network(); check_docker(); check_credentials()
    check_capabilities(); summarize()

if __name__=="__main__": main()
