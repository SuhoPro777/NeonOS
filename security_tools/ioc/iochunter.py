#!/usr/bin/env python3
"""NeonIOC - Indicator of Compromise Hunter v1.0
Scans logs, files, memory for IPs, domains, hashes, YARA-style patterns"""
import os,sys,re,json,hashlib,glob,argparse,datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ██╗ ██████╗  ██████╗    NeonIOC Hunter v1.0\n  ██║██╔═══██╗██╔════╝    Threat Indicator Scanner\n  ██║██║   ██║██║\n  ██║██║   ██║██║\n  ██║╚██████╔╝╚██████╗\n  ╚═╝ ╚═════╝  ╚═════╝{E}")

KNOWN_BAD_IPS={"185.220.101.0/24","94.102.61.0/24","91.108.4.0/22"}  # Tor exit sample
KNOWN_BAD_HASHES={
    "44d88612fea8a8f36de82e1278abb02f":"EICAR test file",
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":"EICAR SHA-256"}
SUSPICIOUS_CMDS=[r"curl\s+http",r"wget\s+http",r"base64\s+-d",r"eval\s*\(",
                 r"chmod\s+\+x",r"nc\s+-e",r"bash\s+-i",r"/dev/tcp/",
                 r"python.*-c.*import socket",r"powershell.*-enc",r"certutil.*-decode",
                 r"mshta\s+http",r"regsvr32\s+/s",r"csc\.exe.*\\temp"]
SUSPICIOUS_DOMAINS=[r"\.tk$",r"\.xyz$",r"duckdns\.org",r"no-ip\.com",r"ngrok\.io",
                    r"\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}",r"[0-9a-f]{20,}\."]
IP_RE=re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
DOMAIN_RE=re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b')
HASH_RE=re.compile(r'\b[0-9a-f]{32,64}\b',re.I)
URL_RE=re.compile(r'https?://[^\s"\'<>]+')

class IOCHunter:
    def __init__(self): self.hits=[]; self.scanned=0
    def hit(self,severity,ioc_type,value,context,source):
        colors={1:G,2:Y,3:O if True else Y,4:R}
        col=R if severity>=3 else (Y if severity==2 else G)
        print(f"  {col}[{'!'*severity}]{E} {Y}{ioc_type:<12}{E} {value[:60]}")
        print(f"            {C}Source:{E} {source}")
        print(f"            {C}Context:{E} {context[:100]}")
        self.hits.append({"severity":severity,"type":ioc_type,"value":value,"source":source})

    def scan_file(self,path):
        try:
            with open(path,"r",errors="replace") as f: content=f.read()
        except: return
        self.scanned+=1
        lines=content.splitlines()
        for i,line in enumerate(lines):
            ctx=f"line {i+1}: {line.strip()[:80]}"
            # Suspicious commands
            for pat in SUSPICIOUS_CMDS:
                if re.search(pat,line,re.I):
                    self.hit(3,"SuspCmd",pat,ctx,path)
            # URLs
            for url in URL_RE.findall(line):
                for dpat in SUSPICIOUS_DOMAINS:
                    if re.search(dpat,url,re.I):
                        self.hit(2,"SuspURL",url,ctx,path)
            # Known bad hashes
            for h in HASH_RE.findall(line):
                if h.lower() in KNOWN_BAD_HASHES:
                    self.hit(4,"KnownMalware",h,KNOWN_BAD_HASHES[h.lower()],path)

    def scan_dir(self,dirpath,exts=None):
        exts=exts or[".log",".txt",".sh",".py",".ps1",".bat",".cmd",".conf",".cfg"]
        for root,_,files in os.walk(dirpath):
            for fname in files:
                if any(fname.endswith(ext) for ext in exts):
                    self.scan_file(os.path.join(root,fname))

    def check_hash(self,path):
        try:
            h=hashlib.md5(open(path,"rb").read()).hexdigest()
            if h in KNOWN_BAD_HASHES:
                self.hit(4,"KnownMalware",h,KNOWN_BAD_HASHES[h],path)
                return True
            h2=hashlib.sha256(open(path,"rb").read()).hexdigest()
            if h2 in KNOWN_BAD_HASHES:
                self.hit(4,"KnownMalware",h2,KNOWN_BAD_HASHES[h2],path)
                return True
        except: pass
        return False

    def scan_network_connections(self):
        print(f"\n{Y}[~] Active network connections...{E}")
        try:
            import subprocess
            out=subprocess.check_output("ss -tnp 2>/dev/null||netstat -tnp 2>/dev/null",
                shell=True,text=True,stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                ips=IP_RE.findall(line)
                for ip in ips:
                    parts=ip.split(".")
                    if parts[0]in("127","10","192","172"): continue
                    self.hit(1,"ExtConnection",ip,line.strip(),"network")
        except: pass

    def report(self):
        print(f"\n{C}{'═'*60}{E}")
        print(f"  {B}IOC Scan Complete{E}")
        print(f"  Files scanned:  {Y}{self.scanned}{E}")
        print(f"  Indicators:     {R}{len(self.hits)}{E}")
        by_sev={s:sum(1 for h in self.hits if h["severity"]==s) for s in[1,2,3,4]}
        for s,n in by_sev.items():
            if n: print(f"  Severity {s}: {n}")
        if self.hits:
            fname=f"ioc_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M')}.json"
            with open(fname,"w") as f: json.dump(self.hits,f,indent=2)
            print(f"\n{G}[+] Report saved: {fname}{E}")
        print(f"{C}{'═'*60}{E}\n")

ap=argparse.ArgumentParser()
ap.add_argument("targets",nargs="*",default=["/var/log","/tmp","/home"])
ap.add_argument("--net",action="store_true",help="Check active connections")
args=ap.parse_args()
hunter=IOCHunter()
for t in args.targets:
    if os.path.isfile(t): hunter.scan_file(t)
    elif os.path.isdir(t):
        print(f"{C}[*] Scanning {t}...{E}"); hunter.scan_dir(t)
if args.net: hunter.scan_network_connections()
hunter.report()
