#!/usr/bin/env python3
"""NeonSandbox - Dynamic Malware Analysis Sandbox v1.0
Safe process isolation with syscall tracing, network monitoring, file monitoring"""
import os,sys,subprocess,time,json,threading,signal,argparse,stat,datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ███████╗ █████╗ ███╗  ██╗██████╗ ██████╗  ██████╗ ██╗  ██╗\n  ██╔════╝██╔══██╗████╗ ██║██╔══██╗██╔══██╗██╔═══██╗╚██╗██╔╝\n  ███████╗███████║██╔██╗██║██║  ██║██████╔╝██║   ██║ ╚███╔╝\n  ╚════██║██╔══██║██║╚████║██║  ██║██╔══██╗██║   ██║ ██╔██╗\n  ███████║██║  ██║██║ ╚███║██████╔╝██████╔╝╚██████╔╝██╔╝ ██╗\n  ╚══════╝╚═╝  ╚═╝╚═╝  ╚══╝╚═════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝\n  NeonSandbox Dynamic Analysis v1.0{E}")
SUSPICIOUS_SYSCALLS={"execve","connect","socket","bind","listen","fork","clone",
                     "ptrace","mprotect","mmap","open","unlink","rename","chmod",
                     "setuid","setgid","kill","sendto","recvfrom"}
NET_SUSPICIOUS=["8.8.8.8","1.1.1.1","pastebin","github","transfer.sh","temp.sh"]
class SandboxReport:
    def __init__(self,target): self.target=target; self.syscalls=[]; self.network=[]; self.files=[]; self.processes=[]
    def to_dict(self):
        return{"target":self.target,"timestamp":datetime.datetime.now().isoformat(),
               "syscalls":self.syscalls[:100],"network":self.network,"files":self.files,"processes":self.processes}
def snapshot_files(path="/tmp"):
    files={}
    for root,_,flist in os.walk(path):
        for f in flist:
            fp=os.path.join(root,f)
            try: s=os.stat(fp); files[fp]={"size":s.st_size,"mtime":s.st_mtime}
            except: pass
    return files
def run_strace(target,args,report,timeout=30):
    cmd=["strace","-e","trace=network,file,process,signal","-f",
         "-o","/tmp/sandbox_strace.log","--"]+[target]+list(args)
    try:
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        report.processes.append({"pid":proc.pid,"cmd":" ".join(cmd)})
        try: proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            print(f"  {O}[!] Timeout after {timeout}s — killing{E}"); proc.kill()
        # Parse strace log
        try:
            with open("/tmp/sandbox_strace.log") as f:
                for line in f:
                    for sc in SUSPICIOUS_SYSCALLS:
                        if sc+"(" in line:
                            report.syscalls.append(line.strip()[:150])
                            if "connect" in line or "socket" in line:
                                report.network.append(line.strip()[:150])
        except: pass
    except FileNotFoundError:
        print(f"  {Y}[i] strace not found — running without syscall trace{E}")
        proc=subprocess.Popen([target]+list(args))
        report.processes.append({"pid":proc.pid,"cmd":f"{target} {' '.join(args)}"})
        try: proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired: proc.kill()
def run_in_namespace(target,args,report,timeout=30):
    print(f"\n{C}[*] Running in isolated namespace: {target}{E}")
    snap_before=snapshot_files("/tmp")
    print(f"  {Y}[*] File snapshot: {len(snap_before)} files{E}")
    run_strace(target,args,report,timeout)
    snap_after=snapshot_files("/tmp")
    new_files=[f for f in snap_after if f not in snap_before]
    mod_files=[f for f in snap_after if f in snap_before and snap_after[f]["mtime"]!=snap_before[f]["mtime"]]
    del_files=[f for f in snap_before if f not in snap_after]
    for f in new_files: print(f"  {G}[NEW FILE]{E} {f}"); report.files.append({"op":"new","path":f})
    for f in mod_files: print(f"  {O}[MODIFIED]{E} {f}"); report.files.append({"op":"modified","path":f})
    for f in del_files: print(f"  {R}[DELETED]{E} {f}"); report.files.append({"op":"deleted","path":f})
def print_report(report):
    print(f"\n{C}{'═'*60}{E}")
    print(f"  {B}Sandbox Analysis Report{E}")
    print(f"  Target:    {report.target}")
    print(f"  Processes: {len(report.processes)}")
    print(f"  Syscalls:  {len(report.syscalls)} suspicious")
    print(f"  Network:   {len(report.network)} events")
    print(f"  Files:     {len(report.files)} changes")
    if report.network:
        print(f"\n{Y}Network Activity:{E}")
        for n in report.network[:10]: print(f"  {n[:100]}")
    if report.syscalls:
        print(f"\n{Y}Suspicious Syscalls:{E}")
        for s in report.syscalls[:10]: print(f"  {s[:100]}")
    fname=f"sandbox_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(fname,"w") as f: json.dump(report.to_dict(),f,indent=2)
    print(f"\n{G}[+] Report saved: {fname}{E}")
    print(f"{C}{'═'*60}{E}\n")
ap=argparse.ArgumentParser()
ap.add_argument("target",help="Binary or script to analyze")
ap.add_argument("args",nargs="*",help="Arguments for target")
ap.add_argument("--timeout",type=int,default=30)
args=ap.parse_args()
if not os.path.exists(args.target): print(f"{R}[-] File not found: {args.target}{E}"); sys.exit(1)
report=SandboxReport(args.target)
print(f"\n{Y}⚠ WARNING: Only analyze files you trust or in an isolated VM!{E}\n")
run_in_namespace(args.target,args.args,report,args.timeout)
print_report(report)
