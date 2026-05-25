#!/usr/bin/env python3
"""IOCScanner - Indicators of Compromise Scanner v1.0"""
import re,os,sys,json,hashlib,socket
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  IOCScanner v1.0 — Indicators of Compromise Scanner\n{E}"

# Built-in IOC samples (in production: load from threat intel feeds)
KNOWN_HASHES={"d41d8cd98f00b204e9800998ecf8427e":"Empty file (MD5)",
    "aae3f5f8b4e61ee12b90e7e7f48b7f2a":"Mirai botnet variant",
    "5f4dcc3b5aa765d61d8327deb882cf99":"Weak password hash (MD5:password)",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709":"Empty file (SHA1)"}
KNOWN_DOMAINS={"malware.com","evil.example.com","c2server.xyz","botnet-c2.net",
    "phishing-login.tk","credential-harvest.ml","download-malware.cc"}
KNOWN_IPS={"1.2.3.4","192.0.2.1","198.51.100.1","203.0.113.1"}  # RFC5737 example IPs

PATTERNS={
    "ip":re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"),
    "url":re.compile(r"https?://[^\s\"'<>]+"),
    "domain":re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|xyz|tk|ml|cc|ru|cn|info|biz)\b",re.I),
    "email":re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
    "md5":re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1":re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256":re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "btc_addr":re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
    "cve":re.compile(r"\bCVE-\d{4}-\d{4,7}\b",re.I),
    "registry":re.compile(r"HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)\\[^\s\"']+",re.I),
}

SUSPICIOUS_STRINGS=["powershell -enc","cmd /c","base64","eval(","exec(","shellcode",
    "meterpreter","mimikatz","procdump","lsass","sekurlsa","hashdump",
    "nc -e","bash -i","curl|bash","wget|sh","chmod 777","chmod +x /tmp",
    "/bin/sh -i","python -c","perl -e","ruby -e","/etc/passwd","/etc/shadow",
    "net user","reg add","schtasks","wscript","cscript","mshta","rundll32",
    "regsvr32","certutil -decode","bitsadmin /transfer"]

def extract_iocs(text):
    iocs={}
    for name,pat in PATTERNS.items():
        matches=list(set(pat.findall(text)))
        if matches: iocs[name]=matches
    susp_found=[s for s in SUSPICIOUS_STRINGS if s.lower() in text.lower()]
    if susp_found: iocs["suspicious_strings"]=susp_found
    return iocs

def check_against_feeds(iocs):
    hits=[]
    for h in iocs.get("md5",[])+iocs.get("sha1",[])+iocs.get("sha256",[]):
        if h.lower() in KNOWN_HASHES:
            hits.append({"type":"hash","value":h,"info":KNOWN_HASHES[h.lower()],"severity":"CRITICAL"})
    for domain in iocs.get("domain",[]):
        if domain.lower() in KNOWN_DOMAINS:
            hits.append({"type":"domain","value":domain,"info":"Known C2/malware domain","severity":"HIGH"})
    for ip in iocs.get("ip",[]):
        if ip in KNOWN_IPS:
            hits.append({"type":"ip","value":ip,"info":"Known malicious IP","severity":"HIGH"})
    return hits

def scan_file(path):
    try:
        with open(path,"rb") as f: raw=f.read()
        text=raw.decode("utf-8",errors="replace")
        # File hash
        md5=hashlib.md5(raw).hexdigest()
        sha256=hashlib.sha256(raw).hexdigest()
        print(f"\n{C}File: {path}{E}")
        print(f"  MD5:    {md5}")
        print(f"  SHA256: {sha256}\n")
        # Check hash
        if md5.lower() in KNOWN_HASHES:
            print(f"{R}{B}[!!!] HASH MATCH: {KNOWN_HASHES[md5.lower()]}{E}")
        iocs=extract_iocs(text)
        hits=check_against_feeds(iocs)
        if hits:
            print(f"{R}{B}[!!!] IOC FEED MATCHES:{E}")
            for h in hits: print(f"  {R}[{h['severity']}]{E} {h['type']}: {h['value']} — {h['info']}")
        print(f"{Y}[+] Extracted IOCs:{E}")
        for ioc_type,values in iocs.items():
            if ioc_type=="suspicious_strings":
                print(f"  {R}suspicious_strings:{E}")
                for v in values: print(f"    {R}• {v}{E}")
            else:
                print(f"  {C}{ioc_type}{E} ({len(values)})")
                for v in values[:5]: print(f"    {DIM}• {v}{E}")
                if len(values)>5: print(f"    {DIM}  ... and {len(values)-5} more{E}")
        return {"path":path,"md5":md5,"sha256":sha256,"iocs":iocs,"hits":hits}
    except Exception as e:
        print(f"{R}[-] Error reading {path}: {e}{E}"); return None

def scan_dir_ioc(path):
    results=[]
    for root,dirs,files in os.walk(path):
        dirs[:]=[ d for d in dirs if not d.startswith(".")]
        for f in files:
            fp=os.path.join(root,f)
            try:
                if os.path.getsize(fp)>10*1024*1024: continue  # skip >10MB
                r=scan_file(fp)
                if r: results.append(r)
            except: pass
    return results

def main():
    import argparse
    parser=argparse.ArgumentParser(description="IOCScanner")
    parser.add_argument("target",nargs="?",help="File, directory, or text to scan")
    parser.add_argument("-t","--text",help="Scan raw text string")
    parser.add_argument("-o","--output",help="JSON output file")
    args=parser.parse_args()
    print(BANNER)
    if args.text:
        iocs=extract_iocs(args.text); hits=check_against_feeds(iocs)
        print(f"{Y}IOCs found:{E}")
        for k,v in iocs.items(): print(f"  {C}{k}{E}: {v}")
        if hits:
            print(f"\n{R}{B}Feed Matches:{E}")
            for h in hits: print(f"  {R}[{h['severity']}]{E} {h['value']} — {h['info']}")
        return
    if not args.target: parser.print_help(); return
    if os.path.isdir(args.target):
        results=scan_dir_ioc(args.target)
        print(f"\n{C}[*] Scanned {len(results)} files{E}")
    elif os.path.isfile(args.target):
        results=[scan_file(args.target)]
    else:
        print(f"{R}[-] Target not found: {args.target}{E}"); return
    if args.output:
        with open(args.output,"w") as f: json.dump(results,f,indent=2,default=str)
        print(f"{G}[+] Results saved to {args.output}{E}")

if __name__=="__main__": main()
