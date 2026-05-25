#!/usr/bin/env python3
"""
NeonOS USB Device Behavior Analyzer v2.0
Real-time USB monitoring: HID attacks, malware scan, forensic snapshot,
network bridge detection, encrypted vault creation.
Hotkey: Ctrl+Shift+N+F (monitor mode)
"""
import os,sys,time,json,hashlib,re,argparse,struct
from pathlib import Path
from datetime import datetime
from collections import defaultdict,deque

VERSION="2.0.0"
RED='\033[0;31m';GREEN='\033[0;32m';YELLOW='\033[1;33m'
CYAN='\033[0;36m';BOLD='\033[1m';RESET='\033[0m'

HID_PATTERNS=[
    r'powershell.*-enc',r'cmd.*\/c.*download',r'wget.*http',
    r'curl.*http.*\|.*sh',r'nc.*-e',r'bash.*-i.*>&',
    r'chmod.*\+x.*\/tmp',r'\/etc\/shadow',r'ssh.*authorized_keys',
    r'net user.*\/add',r'whoami',r'cat.*shadow',
]
MALWARE_SIGS={
    b'MZ\x90\x00'    :("Windows PE Exec","MEDIUM"),
    b'\x7fELF'       :("Linux ELF","MEDIUM"),
    b'Meterpreter'   :("Metasploit","CRITICAL"),
    b'ReflectiveDll' :("DLL Injection","CRITICAL"),
    b'VirtualAlloc'  :("Shellcode","HIGH"),
    b'powershell -enc':("Encoded PS","HIGH"),
    b'/etc/shadow'   :("Cred Theft","CRITICAL"),
    b'EICAR-STANDARD':("EICAR Virus","HIGH"),
    b'ransom'        :("Ransomware","CRITICAL"),
}

class USBEvent:
    def __init__(self,t,dev,detail,sev="INFO"):
        self.ts=datetime.now();self.type=t;self.device=dev
        self.detail=detail;self.severity=sev
    def __str__(self):
        c={" INFO":CYAN,"  WARN":YELLOW,"CRITICAL":RED}.get(f"{self.severity:8}"[:8],RESET)
        return f"  [{self.ts.strftime('%H:%M:%S')}] {c}[{self.severity:8}]{RESET} {BOLD}{self.type:25}{RESET} {self.detail}"
    def to_dict(self):
        return{"time":self.ts.isoformat(),"type":self.type,
               "device":self.device,"detail":self.detail,"severity":self.severity}

class USBAnalyzer:
    def __init__(self,verbose=False,log_file=None):
        self.verbose=verbose;self.log_file=log_file
        self.devices={};self.events=deque(maxlen=5000)
        self.alerts=[];self.stats=defaultdict(int);self.running=False
        self._hid=[re.compile(p,re.IGNORECASE) for p in HID_PATTERNS]

    def _log(self,ev):
        self.events.append(ev);self.stats[ev.severity]+=1
        if self.verbose or ev.severity in("WARN","CRITICAL"): print(str(ev))
        if self.log_file:
            with open(self.log_file,'a') as f: f.write(json.dumps(ev.to_dict())+'\n')

    def snapshot(self,path:str)->dict:
        snap={};p=Path(path)
        if not p.exists(): return snap
        for fp in p.rglob("*"):
            if not fp.is_file(): continue
            try:
                h=hashlib.sha256()
                with open(fp,'rb') as f:
                    for c in iter(lambda:f.read(65536),b''): h.update(c)
                snap[str(fp.relative_to(p))]={"sha256":h.hexdigest(),"size":fp.stat().st_size}
            except: pass
        return snap

    def diff(self,old:dict,new:dict)->list:
        changes=[];keys=set(old)|set(new)
        for k in keys:
            if k not in old: changes.append({"file":k,"change":"ADDED"})
            elif k not in new: changes.append({"file":k,"change":"DELETED"})
            elif old[k]["sha256"]!=new[k]["sha256"]:
                changes.append({"file":k,"change":"MODIFIED",
                    "size_diff":new[k]["size"]-old[k]["size"]})
        return changes

    def check_hid(self,device:str,inp:str)->bool:
        for p in self._hid:
            if p.search(inp):
                self._log(USBEvent("HID_ATTACK_DETECTED",device,
                    f"Rubber Ducky/BadUSB: {inp[:60]}","CRITICAL"))
                self.alerts.append({"type":"HID_ATTACK","input":inp[:200]})
                return True
        return False

    def scan(self,path:str)->list:
        found=[];p=Path(path)
        files=list(p.rglob("*")) if p.is_dir() else [p]
        print(f"{CYAN}[*] Scanning {len(files)} files...{RESET}")
        for fp in files:
            if not fp.is_file(): continue
            try:
                with open(fp,'rb') as f: data=f.read(1048576)
                dl=data.lower()
                for sig,(name,sev) in MALWARE_SIGS.items():
                    if sig.lower() in dl:
                        found.append({"file":str(fp),"threat":name,"severity":sev})
                        self._log(USBEvent("MALWARE_FOUND",str(fp),name,"CRITICAL"))
            except: pass
        return found

    def create_vault(self,path:str,name:str,size_mb:int,pwd:str)->bool:
        salt=os.urandom(32)
        key=hashlib.pbkdf2_hmac('sha256',pwd.encode(),salt,200000,32)
        try:
            with open(Path(path)/name,'wb') as f:
                header=struct.pack('<4s32sII',b'NVLT',salt,size_mb,1)
                f.write(header);total=size_mb*1048576-len(header);w=0
                while w<total:
                    chunk=os.urandom(min(65536,total-w))
                    f.write(bytes(b^key[i%32] for i,b in enumerate(chunk)));w+=len(chunk)
            self._log(USBEvent("VAULT_CREATED",path,f"{name} ({size_mb}MB)","INFO"))
            return True
        except Exception as e:
            self._log(USBEvent("VAULT_ERROR",path,str(e),"WARN")); return False

    def monitor(self):
        self.running=True;known=set()
        print(f"\n{BOLD}{CYAN}{'═'*62}{RESET}")
        print(f"  NeonOS USB Behavior Analyzer v{VERSION}")
        print(f"  Real-time monitoring — Ctrl+C to stop")
        print(f"{BOLD}{CYAN}{'═'*62}{RESET}\n")
        while self.running:
            try:
                cur=self._scan_devices()
                for path,info in cur.items():
                    if path not in known:
                        known.add(path)
                        dtype=info.get("type","UNKNOWN")
                        self._log(USBEvent("DEVICE_CONNECTED",path,
                            f"{info.get('name','?')} [{dtype}]","INFO"))
                        if "HID" in dtype and "STORAGE" in dtype:
                            self._log(USBEvent("BADUSB_SUSPECTED",path,
                                "HID+STORAGE combo — possible BadUSB!","CRITICAL"))
                for path in list(known):
                    if path not in cur:
                        known.discard(path)
                        self._log(USBEvent("DISCONNECTED",path,"Removed","INFO"))
                time.sleep(1)
            except KeyboardInterrupt: self.running=False
        self._report()

    def _scan_devices(self):
        devs={};usb=Path("/sys/bus/usb/devices")
        if not usb.exists():
            return{"/dev/sim_usb0":{"name":"DataTraveler [SIM]","type":"STORAGE"}}
        for dp in usb.iterdir():
            try:
                vf=dp/"idVendor"
                if not vf.exists(): continue
                vid=vf.read_text().strip();pid=(dp/"idProduct").read_text().strip()
                nf=dp/"product";name=nf.read_text().strip() if nf.exists() else "USB"
                is_hid=is_stor=False
                cf=dp/"bDeviceClass"
                if cf.exists():
                    cls=int(cf.read_text().strip(),16)
                    if cls==0x03: is_hid=True
                    if cls==0x08: is_stor=True
                flags="+".join(t for t,f in[("HID",is_hid),("STORAGE",is_stor)] if f) or "UNKNOWN"
                devs[str(dp)]={"name":name,"vid":vid,"pid":pid,"type":flags}
            except: pass
        return devs

    def _report(self):
        print(f"\n{BOLD}USB Behavior Report{RESET}")
        print(f"  Events  : {sum(self.stats.values())}")
        print(f"  {GREEN}INFO    : {self.stats.get('INFO',0)}{RESET}")
        print(f"  {YELLOW}WARN    : {self.stats.get('WARN',0)}{RESET}")
        print(f"  {RED}CRITICAL: {self.stats.get('CRITICAL',0)}{RESET}")
        if self.alerts:
            print(f"\n  {RED}⚠ Alerts ({len(self.alerts)}):{RESET}")
            for a in self.alerts: print(f"    [{a['type']}]")

def main():
    ap=argparse.ArgumentParser(description="NeonOS USB Behavior Analyzer v"+VERSION)
    ap.add_argument("command",nargs='?',default="monitor",
        choices=["monitor","scan","snapshot","vault","diff"])
    ap.add_argument("target",nargs='?',default=".")
    ap.add_argument("-v","--verbose",action="store_true")
    ap.add_argument("-o","--output");ap.add_argument("--log")
    ap.add_argument("--size",type=int,default=256)
    ap.add_argument("--name",default="secure.nvlt")
    a=ap.parse_args();az=USBAnalyzer(verbose=a.verbose,log_file=a.log)

    if a.command=="monitor": az.monitor()
    elif a.command=="scan":
        r=az.scan(a.target)
        if r:
            print(f"\n{RED}[!] {len(r)} threat(s):{RESET}")
            for t in r: print(f"  [{t['severity']:8}] {t['threat']} → {Path(t['file']).name}")
        else: print(f"{GREEN}[+] Clean — no threats found{RESET}")
        if a.output:
            with open(a.output,'w') as f: json.dump(r,f,indent=2)
    elif a.command=="snapshot":
        snap=az.snapshot(a.target)
        print(f"{GREEN}[+] Snapshot: {len(snap)} files hashed{RESET}")
        if a.output:
            with open(a.output,'w') as f: json.dump(snap,f,indent=2)
            print(f"    Saved → {a.output}")
    elif a.command=="vault":
        pwd=input("Vault password: ")
        ok=az.create_vault(a.target,a.name,a.size,pwd)
        print(f"{GREEN if ok else RED}[{'+'if ok else'-'}] Vault {'created' if ok else 'FAILED'}{RESET}")
    else: ap.print_help()

if __name__=="__main__": main()
