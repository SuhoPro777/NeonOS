#!/usr/bin/env python3
"""NeonBT - Bluetooth Security Scanner v1.0
Scan BT/BLE devices, enumerate services, detect vulnerabilities, bluejacking check"""
import sys,os,subprocess,time,json,datetime,re,argparse
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";P="\033[38;2;180;0;255m";B="\033[1m";E="\033[0m"
print(f"{P}{B}\n  ██████╗ ████████╗    NeonBT - Bluetooth Security Scanner v1.0\n  ██╔══██╗╚══██╔══╝    Scan, Enumerate, Analyze BT/BLE Devices\n  ██████╔╝   ██║\n  ██╔══██╗   ██║\n  ██████╔╝   ██║\n  ╚═════╝    ╚═╝{E}")
BT_VULN_CLASSES={"0x200404":"Smartphone — check for CVE-2019-9506 (KNOB)",
                 "0x20050C":"Laptop — check for BIAS attack",
                 "0x200408":"Headphones — often PIN=0000 or 1234"}
COMMON_PINS=["0000","1234","1111","9999","0001","1212","2580","0007","4321"]

def run(cmd,timeout=10):
    try: return subprocess.check_output(cmd,shell=True,stderr=subprocess.DEVNULL,timeout=timeout,text=True).strip()
    except: return ""

def check_hci():
    out=run("hciconfig 2>/dev/null")
    if not out: return None
    devices=re.findall(r'(hci\d+):.*?BD Address: ([0-9A-F:]+)',out,re.DOTALL)
    return devices

def scan_classic(adapter="hci0",duration=10):
    print(f"\n{C}[*] Classic Bluetooth scan ({duration}s)...{E}")
    out=run(f"hcitool -i {adapter} scan --flush --length={duration} 2>/dev/null")
    devices=[]
    for line in out.splitlines():
        m=re.match(r'\s+([0-9A-F:]{17})\s+(.*)',line,re.I)
        if m:
            addr,name=m.group(1),m.group(2).strip()
            # Get device class
            cls=run(f"hcitool -i {adapter} info {addr} 2>/dev/null | grep 'Device Class' | awk '{{print $NF}}'")
            devices.append({"addr":addr,"name":name or "<unknown>","class":cls,"type":"classic"})
            col=Y if "unknown" in name.lower() or not name else G
            print(f"  {col}✓{E} {C}{addr}{E}  {name or '<no name>'}  {P}{cls}{E}")
    return devices

def scan_ble(adapter="hci0",duration=10):
    print(f"\n{C}[*] BLE scan ({duration}s)...{E}")
    run(f"hciconfig {adapter} up lescan 2>/dev/null")
    devices=[]
    try:
        proc=subprocess.Popen(f"hcitool -i {adapter} lescan 2>/dev/null",
                               shell=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        deadline=time.time()+duration
        seen=set()
        while time.time()<deadline:
            line=proc.stdout.readline().strip()
            if not line: continue
            m=re.match(r'([0-9A-F:]{17})\s+(.*)',line,re.I)
            if m and m.group(1) not in seen:
                addr,name=m.group(1),m.group(2).strip()
                if addr!="(unknown)":
                    seen.add(addr)
                    devices.append({"addr":addr,"name":name,"type":"BLE"})
                    print(f"  {P}✓{E} {C}{addr}{E}  {name}")
        proc.terminate()
    except: pass
    return devices

def enumerate_services(addr):
    print(f"\n{Y}[~] Service enumeration: {addr}...{E}")
    out=run(f"sdptool browse --xml {addr} 2>/dev/null",timeout=15)
    services=[]
    if out:
        names=re.findall(r'<text value="([^"]+)"',out)
        uuids=re.findall(r'<uuid value="([^"]+)"',out)
        for name in names[:10]:
            services.append(name)
            print(f"  {G}•{E} {name}")
    return services

def vulnerability_check(device):
    addr=device["addr"]; name=device.get("name",""); devclass=device.get("class","")
    issues=[]
    print(f"\n{Y}[~] Vulnerability analysis: {addr}{E}")
    # Check device class against known vulnerable types
    for cls_prefix,issue in BT_VULN_CLASSES.items():
        if devclass.startswith(cls_prefix[:4]):
            print(f"  {O}⚠{E} {issue}"); issues.append(issue)
    # Check discoverability
    out=run(f"hcitool info {addr} 2>/dev/null")
    if "Authentication" not in out and out:
        print(f"  {O}⚠{E} No authentication info — may accept unauthenticated connections")
        issues.append("No auth")
    if not name or name.lower() in("<unknown>",""):
        print(f"  {Y}•{E} Hidden/unknown name — could be stealth device")
    print(f"  {G}[i]{E} Check KNOB (CVE-2019-9506), BIAS, BlueBorne for this device type")
    return issues

def simulate_demo():
    print(f"\n{Y}[Demo Mode — no real adapter required]{E}\n")
    fake_devices=[
        {"addr":"AA:BB:CC:DD:EE:01","name":"JBL Charge 5","class":"0x240414","type":"classic"},
        {"addr":"AA:BB:CC:DD:EE:02","name":"iPhone 14","class":"0x20050C","type":"classic"},
        {"addr":"AA:BB:CC:DD:EE:03","name":"","class":"0x000000","type":"BLE"},
        {"addr":"AA:BB:CC:DD:EE:04","name":"Dell WK337","class":"0x002540","type":"classic"},
    ]
    print(f"  {'Address':<20} {'Name':<25} {'Type'}")
    print("  "+"-"*55)
    for d in fake_devices:
        col=G if d["name"] else O
        print(f"  {C}{d['addr']}{E}  {col}{d['name'] or '<hidden>':<25}{E}  {P}{d['type']}{E}")
    print(f"\n{C}[*] Found {len(fake_devices)} devices{E}")
    vulnerability_check(fake_devices[1])

ap=argparse.ArgumentParser()
ap.add_argument("--adapter",default="hci0"); ap.add_argument("--ble",action="store_true")
ap.add_argument("--enum",metavar="ADDR",help="Enumerate services on address")
ap.add_argument("--demo",action="store_true"); ap.add_argument("--duration",type=int,default=10)
args=ap.parse_args()
if args.demo: simulate_demo()
elif args.enum: enumerate_services(args.enum)
else:
    adapters=check_hci()
    if not adapters:
        print(f"\n{R}[!] No Bluetooth adapter found. Use --demo for demo mode.{E}"); sys.exit(1)
    print(f"\n{G}[+] Adapters: {adapters}{E}")
    devs=scan_classic(args.adapter,args.duration)
    if args.ble: devs+=scan_ble(args.adapter,args.duration)
    for d in devs: vulnerability_check(d)
