#!/usr/bin/env python3
"""NeonFIM - File Integrity Monitor v1.0"""
import os,hashlib,json,time,sys,threading
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  NeonFIM v1.0 — File Integrity Monitor\n{E}"

def file_hash(path, algo="sha256"):
    h=hashlib.new(algo)
    try:
        with open(path,"rb") as f:
            while True:
                chunk=f.read(65536)
                if not chunk: break
                h.update(chunk)
        return h.hexdigest()
    except: return None

def scan_dir(path, algos=["sha256"], exclude_exts=None):
    db={}
    exclude_exts=exclude_exts or []
    for root,dirs,files in os.walk(path):
        dirs[:]=[ d for d in dirs if not d.startswith(".")]
        for fname in files:
            if any(fname.endswith(e) for e in exclude_exts): continue
            fpath=os.path.join(root,fname)
            try:
                st=os.stat(fpath)
                hashes={a:file_hash(fpath,a) for a in algos}
                db[fpath]={"size":st.st_size,"mtime":st.st_mtime,
                           "mode":oct(st.st_mode),"hashes":hashes,
                           "scan_time":datetime.now().isoformat()}
            except: pass
    return db

def compare_dbs(baseline, current):
    changes={"added":[],"removed":[],"modified":[],"permission_changed":[]}
    for path,info in current.items():
        if path not in baseline:
            changes["added"].append(path)
        else:
            b=baseline[path]; c=info
            for algo,h in c["hashes"].items():
                if algo in b["hashes"] and b["hashes"][algo]!=h:
                    changes["modified"].append({"path":path,"old":b["hashes"][algo],"new":h}); break
            if b["mode"]!=c["mode"]:
                changes["permission_changed"].append({"path":path,"old":b["mode"],"new":c["mode"]})
    for path in baseline:
        if path not in current: changes["removed"].append(path)
    return changes

def monitor(watch_path, baseline_file="fim_baseline.json", interval=30):
    print(BANNER)
    print(f"{C}[*] Monitoring: {watch_path}{E}")
    print(f"{C}[*] Baseline:   {baseline_file}{E}")
    print(f"{C}[*] Interval:   {interval}s{E}\n")

    if os.path.exists(baseline_file):
        with open(baseline_file) as f: baseline=json.load(f)
        print(f"{G}[+] Loaded baseline: {len(baseline)} files{E}")
    else:
        print(f"{Y}[i] No baseline found. Creating...{E}")
        baseline=scan_dir(watch_path)
        with open(baseline_file,"w") as f: json.dump(baseline,f)
        print(f"{G}[+] Baseline created: {len(baseline)} files{E}")
        return

    alert_count=0
    try:
        while True:
            time.sleep(interval)
            print(f"\n{DIM}[{datetime.now().strftime('%H:%M:%S')}] Scanning...{E}",end="")
            current=scan_dir(watch_path)
            changes=compare_dbs(baseline,current)
            total_changes=sum(len(v) for v in changes.values())
            if total_changes==0:
                print(f" {G}No changes{E}",end="",flush=True)
            else:
                alert_count+=total_changes
                print(f"\n{R}{B}[!] {total_changes} change(s) detected!{E}")
                for path in changes["added"]:
                    print(f"  {G}[ADDED]   {path}{E}")
                for path in changes["removed"]:
                    print(f"  {R}[DELETED] {path}{E}")
                for chg in changes["modified"]:
                    print(f"  {Y}[MODIFIED]{E} {chg['path']}")
                    print(f"    {DIM}Old: {chg['old'][:16]}... New: {chg['new'][:16]}...{E}")
                for chg in changes["permission_changed"]:
                    print(f"  {Y}[PERM]{E} {chg['path']} {chg['old']} -> {chg['new']}")
                # Update baseline
                baseline=current
                with open(baseline_file,"w") as f: json.dump(baseline,f)
    except KeyboardInterrupt:
        print(f"\n{C}[*] FIM stopped. Total alerts: {alert_count}{E}")

def create_baseline(path, outfile="fim_baseline.json"):
    print(BANNER)
    print(f"{C}[*] Creating baseline for: {path}{E}")
    db=scan_dir(path)
    with open(outfile,"w") as f: json.dump(db,f,indent=2)
    print(f"{G}[+] Baseline: {len(db)} files -> {outfile}{E}")

def check_once(path, baseline_file="fim_baseline.json"):
    print(BANNER)
    if not os.path.exists(baseline_file):
        print(f"{R}[-] No baseline: {baseline_file}. Run with --baseline first{E}"); return
    with open(baseline_file) as f: baseline=json.load(f)
    print(f"{C}[*] Checking {path} against baseline ({len(baseline)} files)...{E}\n")
    current=scan_dir(path)
    changes=compare_dbs(baseline,current)
    total=sum(len(v) for v in changes.values())
    if total==0:
        print(f"{G}[+] No integrity violations detected.{E}")
    else:
        print(f"{R}{B}[!] {total} violation(s):{E}")
        for p in changes["added"]: print(f"  {G}[+ADDED]   {p}{E}")
        for p in changes["removed"]: print(f"  {R}[-DELETED] {p}{E}")
        for c in changes["modified"]: print(f"  {Y}[~MODIFIED] {c['path']}{E}")

def main():
    import argparse
    parser=argparse.ArgumentParser(description="NeonFIM")
    parser.add_argument("path",nargs="?",default=".",help="Directory to watch")
    parser.add_argument("-b","--baseline",action="store_true",help="Create baseline")
    parser.add_argument("-m","--monitor",action="store_true",help="Monitor mode")
    parser.add_argument("-c","--check",action="store_true",help="Check once")
    parser.add_argument("--interval",type=int,default=30)
    parser.add_argument("--db",default="fim_baseline.json",help="Baseline file")
    args=parser.parse_args()
    if args.baseline: create_baseline(args.path,args.db)
    elif args.monitor: monitor(args.path,args.db,args.interval)
    elif args.check: check_once(args.path,args.db)
    else: print(BANNER); parser.print_help()

if __name__=="__main__": main()
