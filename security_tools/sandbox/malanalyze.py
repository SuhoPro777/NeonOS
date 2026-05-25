#!/usr/bin/env python3
"""MalAnalyze - Static Malware Analysis Sandbox v1.0"""
import os,sys,re,hashlib,json,math,struct
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  MalAnalyze v1.0 — Static Malware Analysis Sandbox\n{E}"
risk_score=0; findings=[]

def entropy(data):
    if not data: return 0
    freq={}
    for b in data: freq[b]=freq.get(b,0)+1
    e=0
    for f in freq.values():
        p=f/len(data); e-=p*math.log2(p)
    return e

def find_strings(data, min_len=5):
    result=[]
    ascii_str=re.findall(b'[ -~]{'+str(min_len).encode()+b',}',data)
    for s in ascii_str: result.append(s.decode("ascii",errors="replace"))
    return result

def detect_packer(data):
    packers={b"UPX!":"UPX Packer",b"MPRESS":"MPRESS",b"PECompact":"PECompact",
        b"ASPack":"ASPack",b"FSG ":"FSG",b"\xeb\x06\x90\x90\x90\x90\x90\x90":"NOP sled"}
    for sig,name in packers.items():
        if sig in data: return name
    return None

SUSPICIOUS_APIS={"CreateRemoteThread":"Process injection (T1055)","VirtualAllocEx":"Remote memory alloc",
    "WriteProcessMemory":"Process memory write","ShellExecute":"Shell command execution",
    "WinExec":"Command execution","RegSetValueEx":"Registry modification",
    "CreateService":"Persistence via service","OpenProcess":"Process access",
    "SetWindowsHookEx":"Keyboard hooking (T1056)","GetAsyncKeyState":"Keylogging",
    "InternetOpen":"HTTP/Internet access","URLDownloadToFile":"File download",
    "WSAStartup":"Network initialization","connect":"TCP connection","recv":"Data receive",
    "send":"Data send","CryptEncrypt":"Encryption","CryptDecrypt":"Decryption",
    "IsDebuggerPresent":"Anti-debug detection","CheckRemoteDebuggerPresent":"Anti-debug",
    "NtQueryInformationProcess":"Anti-debug/sandbox","GetTickCount":"Timing check (anti-sandbox)"}

def analyze_file(path):
    global risk_score
    print(BANNER)
    if not os.path.exists(path): print(f"{R}[-] File not found: {path}{E}"); return

    with open(path,"rb") as f: data=f.read()

    print(f"{B}File: {C}{path}{E}")
    print(f"Size: {len(data)} bytes\n")

    # Hashes
    print(f"{Y}[+] File Hashes:{E}")
    for alg in["md5","sha1","sha256"]:
        h=hashlib.new(alg,data).hexdigest()
        print(f"  {C}{alg:<8}{E} {h}")

    # Magic bytes / file type
    print(f"\n{Y}[+] File Type:{E}")
    if data[:2]==b"MZ": print(f"  {C}Windows PE executable (MZ header){E}")
    elif data[:4]==b"\x7fELF": print(f"  {C}Linux ELF executable{E}")
    elif data[:2]==b"PK": print(f"  {C}ZIP archive / Java JAR / Office document{E}")
    elif data[:4]==b"%PDF": print(f"  {C}PDF document{E}")
    elif data[:8]==b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": print(f"  {C}Legacy MS Office (OLE2){E}")
    elif b"<?php" in data[:1000]: print(f"  {C}PHP script{E}")
    elif b"#!/" in data[:50]: print(f"  {C}Script: {data[2:data.find(chr(10).encode())].decode(errors='replace')}{E}")
    else: print(f"  {DIM}Unknown/binary{E}")

    # Entropy
    ent=entropy(data)
    print(f"\n{Y}[+] Entropy: {ent:.3f} / 8.0{E}")
    if ent>7.2:
        print(f"  {R}{B}HIGH ENTROPY — likely packed, encrypted, or compressed!{E}")
        risk_score+=30
        findings.append({"type":"high_entropy","value":f"{ent:.3f}","severity":"HIGH"})
    elif ent>6.5:
        print(f"  {Y}Elevated entropy — may be packed{E}"); risk_score+=10
    else: print(f"  {G}Normal entropy{E}")

    # Packer
    packer=detect_packer(data)
    if packer:
        print(f"\n{R}[+] Packer Detected: {packer}{E}")
        risk_score+=20; findings.append({"type":"packer","value":packer,"severity":"HIGH"})

    # Strings
    strings=find_strings(data)
    print(f"\n{Y}[+] Interesting Strings ({len(strings)} found):{E}")
    for api,desc in SUSPICIOUS_APIS.items():
        for s in strings:
            if api in s:
                print(f"  {R}[SUSPICIOUS]{E} {C}{api}{E} — {desc}")
                risk_score+=15; findings.append({"type":"suspicious_api","value":api,"desc":desc})
                break
    # Network indicators
    ip_re=re.compile(rb'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    url_re=re.compile(rb'https?://[^\x00-\x1f\x7f-\xff "]{8,}')
    dom_re=re.compile(rb'\b(?:[a-z0-9\-]+\.){2,5}(?:com|net|org|ru|cn|io)\b',re.I)
    ips=[m.group().decode() for m in ip_re.finditer(data)]
    urls=[m.group().decode(errors="replace") for m in url_re.finditer(data)]
    doms=[m.group().decode(errors="replace") for m in dom_re.finditer(data)]
    if ips:
        print(f"\n{Y}[+] IP Addresses found:{E}")
        for ip in list(set(ips))[:10]: print(f"  {C}{ip}{E}")
        risk_score+=10
    if urls:
        print(f"\n{Y}[+] URLs found:{E}")
        for u in list(set(urls))[:10]: print(f"  {C}{u}{E}")
        risk_score+=15

    # Summary
    print(f"\n{B}{C}{'═'*55}{E}")
    print(f"  Risk Score: {R+B if risk_score>=50 else Y if risk_score>=20 else G}{risk_score}/100{E}")
    if risk_score>=70: print(f"  {R}{B}VERDICT: HIGH RISK — Likely malware{E}")
    elif risk_score>=30: print(f"  {Y}VERDICT: SUSPICIOUS — Manual review needed{E}")
    else: print(f"  {G}VERDICT: LOW RISK — Appears benign{E}")
    print(f"  Findings: {len(findings)}")
    print(f"{C}{'═'*55}{E}\n")

def main():
    import argparse
    parser=argparse.ArgumentParser(description="MalAnalyze")
    parser.add_argument("file",nargs="?",help="File to analyze")
    args=parser.parse_args()
    if not args.file: print(BANNER); parser.print_help(); return
    analyze_file(args.file)

if __name__=="__main__": main()
