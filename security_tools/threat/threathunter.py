#!/usr/bin/env python3
"""ThreatHunter - Active Threat Hunting Framework v1.0"""
import os,subprocess,sys,re,json,socket,platform
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{P if (P:='\033[38;2;180;0;255m') else ''}{B}\n  ThreatHunter v1.0 — Active Threat Hunting Framework\n{E}"
BANNER=f"\033[38;2;180;0;255m{B}\n  ThreatHunter v1.0 — Active Threat Hunting Framework\n{E}"
alerts=[]; score=0

def run(cmd):
    try: return subprocess.check_output(cmd,shell=True,timeout=10,stderr=subprocess.DEVNULL).decode().strip()
    except: return ""

def alert(title,detail,severity="MEDIUM",mitre=None):
    global score
    s={"CRITICAL":40,"HIGH":20,"MEDIUM":10,"LOW":5,"INFO":1}.get(severity,5)
    score+=s; alerts.append({"title":title,"detail":detail,"severity":severity,"mitre":mitre or ""})
    col={"CRITICAL":R+B,"HIGH":R,"MEDIUM":Y,"LOW":DIM,"INFO":DIM}.get(severity,Y)
    print(f"  {col}[{severity}]{E} {title}")
    for line in str(detail).split("\n")[:3]:
        if line.strip(): print(f"    {DIM}{line.strip()}{E}")
    if mitre: print(f"    {C}MITRE: {mitre}{E}")

def hunt_processes():
    print(f"\n{Y}[HUNT] Suspicious Processes{E}")
    procs=run("ps aux")
    # Suspicious command patterns
    suspicious_cmds=[
        (r"nc\s+.*\s+-e",  "Netcat reverse shell","T1059.004"),
        (r"bash\s+.*-i\s+.*>&",  "Bash reverse shell","T1059.004"),
        (r"python.*-c.*socket",  "Python socket execution","T1059.006"),
        (r"perl.*-e.*exec",  "Perl code execution","T1059.006"),
        (r"wget.*\|.*sh",  "Download and execute","T1105"),
        (r"curl.*\|.*bash",  "Curl pipe to bash","T1105"),
        (r"base64.*-d.*sh",  "Base64 decode and exec","T1140"),
        (r"meterpreter",  "Meterpreter detected","T1055"),
        (r"mimikatz",  "Mimikatz detected","T1003"),
        (r"socat.*exec",  "Socat shell","T1059"),
    ]
    for pattern,desc,mitre in suspicious_cmds:
        for line in procs.split("\n"):
            if re.search(pattern,line,re.IGNORECASE):
                alert(desc,line,"CRITICAL",mitre)

def hunt_network():
    print(f"\n{Y}[HUNT] Network Connections{E}")
    conns=run("ss -tnp 2>/dev/null || netstat -tnp 2>/dev/null")
    suspicious_ports=[4444,5555,1234,31337,8888,9999,6666,7777,6667,6697]
    for port in suspicious_ports:
        for line in conns.split("\n"):
            if f":{port}" in line and ("ESTABLISHED" in line or "LISTEN" in line):
                alert(f"Suspicious port {port}",line,"HIGH","T1571")
    # Check for many concurrent connections
    established=len([l for l in conns.split("\n") if "ESTABLISHED" in l])
    if established>100: alert("High connection count",f"{established} established connections","MEDIUM","T1571")

def hunt_persistence():
    print(f"\n{Y}[HUNT] Persistence Mechanisms{E}")
    # Cron
    for path in["/etc/crontab","/var/spool/cron"]:
        content=run(f"cat {path} 2>/dev/null || ls {path} 2>/dev/null")
        if content: alert("Cron jobs found",content,"INFO","T1053.003")
    # Systemd
    strange_units=run("systemctl list-units --type=service --state=running 2>/dev/null|grep -vE 'systemd|dbus|network|ssh|cron|rsyslog|udev|login'|head -10")
    if strange_units: alert("Unknown running services",strange_units,"MEDIUM","T1543.002")
    # /etc/rc.local
    if os.path.exists("/etc/rc.local"):
        content=run("cat /etc/rc.local")
        if content and "exit 0" not in content: alert("rc.local content",content,"MEDIUM","T1037.004")
    # ~/.bashrc modifications
    bashrc=run("cat ~/.bashrc 2>/dev/null")
    for pattern in["curl","wget","base64","python","perl","nc "]:
        if pattern in bashrc: alert(f"~/.bashrc contains '{pattern}'",f"Possible backdoor in ~/.bashrc","HIGH","T1546.004")

def hunt_files():
    print(f"\n{Y}[HUNT] Suspicious Files{E}")
    # World-writable in sensitive dirs
    ww=run("find /tmp /var/tmp /dev/shm -type f -perm -o+x 2>/dev/null")
    if ww: alert("Executable files in /tmp",ww,"HIGH","T1036.005")
    # Recently modified system files
    recent=run("find /etc /usr/bin /usr/sbin -newer /etc/passwd -type f 2>/dev/null|head -10")
    if recent: alert("Recently modified system files",recent,"HIGH","T1565.001")
    # SUID files in non-standard locations
    suid=run("find /tmp /var/tmp /home -perm -4000 2>/dev/null")
    if suid: alert("SUID file in user directory",suid,"CRITICAL","T1548.001")

def hunt_memory():
    print(f"\n{Y}[HUNT] Memory & Injection{E}")
    # Processes with deleted executables (common indicator of fileless malware)
    deleted_exe=run("ls -la /proc/*/exe 2>/dev/null|grep deleted|head -10")
    if deleted_exe: alert("Process with deleted executable (fileless?)",deleted_exe,"HIGH","T1055")
    # Unusual parent-child process relationships
    shells=run("ps -eo ppid,pid,comm 2>/dev/null|grep -E '(sh|bash|zsh|dash)$'")
    if shells: alert("Shell processes running",shells,"MEDIUM","T1059.004")

def hunt_logs():
    print(f"\n{Y}[HUNT] Log Analysis{E}")
    # Auth failures
    auth_fail=run("grep -cE 'Failed password|authentication failure' /var/log/auth.log 2>/dev/null || echo 0")
    try:
        if int(auth_fail)>50: alert(f"High auth failures ({auth_fail})",auth_fail,"HIGH","T1110")
    except: pass
    # Sudo abuse
    sudo_log=run("grep sudo /var/log/auth.log 2>/dev/null|tail -20")
    if sudo_log: alert("Recent sudo usage",sudo_log,"INFO","T1548.003")

def summarize():
    print(f"\n{B}{C}{'═'*60}{E}")
    print(f"  Threat Score: {R if score>=50 else Y if score>=20 else G}{B}{score}{E}")
    if score>=80: print(f"  {R}{B}  ACTIVE COMPROMISE LIKELY{E}")
    elif score>=40: print(f"  {Y}{B}  SUSPICIOUS ACTIVITY — INVESTIGATE{E}")
    elif score>=10: print(f"  {Y}  LOW RISK — MONITOR{E}")
    else: print(f"  {G}  CLEAN — No significant threats{E}")
    print(f"\n  {B}Findings by severity:{E}")
    for sev in["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
        items=[a for a in alerts if a["severity"]==sev]
        if items:
            col=R+B if sev in("CRITICAL","HIGH") else Y if sev=="MEDIUM" else DIM
            print(f"    {col}{sev:<10}{E} {len(items)} finding(s)")
    print(f"{C}{'═'*60}{E}\n")
    print(f"  {C}MITRE ATT&CK Techniques:{E}")
    mitres=list(set(a["mitre"] for a in alerts if a["mitre"]))
    for m in mitres: print(f"    {DIM}{m}{E}")
    print()

def main():
    print(BANNER)
    print(f"  Host: {G}{platform.node()}{E}  OS: {platform.system()} {platform.release()}")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    hunt_processes(); hunt_network(); hunt_persistence()
    hunt_files(); hunt_memory(); hunt_logs()
    summarize()

if __name__=="__main__": main()
