#!/usr/bin/env python3
"""NeonFIM - File Integrity Monitor v1.0
Real-time filesystem watchdog: detect modifications, deletions, new files via SHA-256"""
import os,sys,json,hashlib,time,stat,datetime,threading,argparse
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ███████╗██╗███╗   ███╗  NeonFIM - File Integrity Monitor v1.0\n  ██╔════╝██║████╗ ████║  SHA-256 baseline + real-time watch\n  █████╗  ██║██╔████╔██║\n  ██╔══╝  ██║██║╚██╔╝██║\n  ██║     ██║██║ ╚═╝ ██║\n  ╚═╝     ╚═╝╚═╝     ╚═╝{E}")

def sha256(path):
    try:
        h=hashlib.sha256()
        with open(path,"rb") as f:
            for chunk in iter(lambda:f.read(65536),b""): h.update(chunk)
        return h.hexdigest()
    except: return None

def file_meta(path):
    try:
        s=os.stat(path)
        return {"size":s.st_size,"mtime":s.st_mtime,"mode":oct(stat.S_IMODE(s.st_mode)),
                "uid":s.st_uid,"gid":s.st_gid}
    except: return {}

def build_baseline(paths,exclude=None):
    exclude=exclude or []
    baseline={}
    for root_path in paths:
        for dirpath,dirs,files in os.walk(root_path):
            dirs[:]=[d for d in dirs if not any(e in dirpath+"/"+d for e in exclude)]
            for fname in files:
                fp=os.path.join(dirpath,fname)
                if any(e in fp for e in exclude): continue
                h=sha256(fp)
                if h: baseline[fp]={"hash":h,**file_meta(fp)}
    return baseline

def compare(baseline,current):
    alerts=[]
    for path,info in current.items():
        if path not in baseline:
            alerts.append(("NEW",path,None,info))
        elif info["hash"]!=baseline[path]["hash"]:
            alerts.append(("MODIFIED",path,baseline[path],info))
        elif info.get("mode")!=baseline[path].get("mode"):
            alerts.append(("PERMS",path,baseline[path],info))
    for path in baseline:
        if path not in current:
            alerts.append(("DELETED",path,baseline[path],None))
    return alerts

def alert(event_type,path,old,new):
    ts=datetime.datetime.now().strftime("%H:%M:%S")
    colors={"NEW":G,"MODIFIED":R,"DELETED":Y,"PERMS":O}
    col=colors.get(event_type,C)
    print(f"  {col}[{event_type}]{E} {ts}  {path}")
    if event_type=="MODIFIED" and old and new:
        print(f"         Old hash: {C}{old['hash'][:16]}...{E}  size:{old.get('size')}")
        print(f"         New hash: {R}{new['hash'][:16]}...{E}  size:{new.get('size')}")
    elif event_type=="PERMS" and old and new:
        print(f"         {old.get('mode')} → {new.get('mode')}")

ap=argparse.ArgumentParser()
ap.add_argument("paths",nargs="*",default=["/etc","/usr/bin"],help="Paths to monitor")
ap.add_argument("--baseline",default="fim_baseline.json")
ap.add_argument("--interval",type=int,default=30,help="Check interval (seconds)")
ap.add_argument("--exclude",nargs="*",default=["/proc","/sys","/dev"])
ap.add_argument("--init",action="store_true",help="Build initial baseline and exit")
args=ap.parse_args()
print(f"\n{Y}[*] Monitoring: {', '.join(args.paths)}{E}")
print(f"{Y}[*] Interval: {args.interval}s  Baseline: {args.baseline}{E}\n")

if args.init or not os.path.exists(args.baseline):
    print(f"{C}[*] Building baseline...{E}",end="",flush=True)
    bl=build_baseline(args.paths,args.exclude)
    with open(args.baseline,"w") as f: json.dump(bl,f,indent=2)
    print(f"\r{G}[+] Baseline built: {len(bl)} files → {args.baseline}{E}")
    if args.init: sys.exit(0)
else:
    with open(args.baseline) as f: bl=json.load(f)
    print(f"{G}[+] Loaded baseline: {len(bl)} files{E}\n")

changes_total=0
try:
    while True:
        cur=build_baseline(args.paths,args.exclude)
        alerts=compare(bl,cur)
        if alerts:
            for ev in alerts: alert(*ev); changes_total+=len(alerts)
        else:
            print(f"\r{G}✓{E} {datetime.datetime.now().strftime('%H:%M:%S')}  No changes ({len(cur)} files)  Total alerts: {changes_total}",end="",flush=True)
        time.sleep(args.interval)
except KeyboardInterrupt:
    print(f"\n\n{C}[*] FIM stopped. Total alerts: {changes_total}{E}")
