#!/usr/bin/env python3
"""BTHunter - Bluetooth Security Scanner & Audit Tool v1.0"""
import sys,os,subprocess,json,time,threading
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  BTHunter v1.0 — Bluetooth Security Scanner & Auditor\n{E}"

BT_CLASSES={0x000100:"Computer",0x000200:"Phone",0x000300:"Network AP",
    0x000400:"Audio/Video",0x000500:"Peripheral",0x000600:"Imaging",
    0x000700:"Wearable",0x000800:"Toy",0x000900:"Health Device",0x001F00:"Miscellaneous"}

VULN_DB={"BlueBorne":{"cve":"CVE-2017-0781","desc":"Remote code execution via BT","severity":"CRITICAL"},
    "BIAS":{"cve":"CVE-2020-10135","desc":"Bluetooth Impersonation Attack","severity":"HIGH"},
    "BLESA":{"cve":"CVE-2020-9770","desc":"BLE Spoofing Attack","severity":"HIGH"},
    "BlueFrag":{"cve":"CVE-2020-0022","desc":"Android BT RCE (Android 8/9)","severity":"CRITICAL"},
    "KNOB":{"cve":"CVE-2019-9506","desc":"Key Negotiation of Bluetooth","severity":"HIGH"}}

def run(cmd,timeout=10):
    try: return subprocess.check_output(cmd,shell=True,timeout=timeout,stderr=subprocess.DEVNULL).decode().strip()
    except: return ""

def check_bt_available():
    result=run("hciconfig hci0 2>/dev/null")
    if not result:
        print(f"{Y}[i] No Bluetooth adapter found (hci0). Simulating...{E}")
        return False
    return True

def scan_classic(duration=10, show_all=True):
    """Scan for classic Bluetooth devices"""
    print(f"{C}[*] Scanning for Bluetooth devices ({duration}s)...{E}")
    devices=[]
    if not check_bt_available():
        # Simulation mode
        print(f"{DIM}[Simulation] Example devices:{E}")
        sim=[{"mac":"00:11:22:33:44:55","name":"iPhone 13","rssi":-45,"class":"Phone"},
             {"mac":"AA:BB:CC:DD:EE:FF","name":"JBL Speaker","rssi":-67,"class":"Audio/Video"},
             {"mac":"11:22:33:44:55:66","name":"Unknown Device","rssi":-80,"class":"Miscellaneous"}]
        for d in sim: print(f"  {G}[+]{E} {C}{d['mac']}{E} {d['name']:<25} RSSI:{d['rssi']} [{d['class']}]")
        return sim

    try:
        out=run(f"timeout {duration} hcitool scan 2>/dev/null",duration+2)
        for line in out.split("\n"):
            if ":" in line and len(line.strip().split("\t"))>=2:
                parts=line.strip().split("\t")
                mac=parts[0].strip(); name=parts[1].strip() if len(parts)>1 else "Unknown"
                rssi_out=run(f"hcitool rssi {mac} 2>/dev/null")
                rssi=rssi_out.split("RSSI return value:")[1].strip() if "RSSI" in rssi_out else "?"
                cls_out=run(f"hcitool info {mac} 2>/dev/null")
                dev_class="Unknown"
                for code,name_c in BT_CLASSES.items():
                    if f"{code:06x}" in cls_out.lower(): dev_class=name_c; break
                devices.append({"mac":mac,"name":name,"rssi":rssi,"class":dev_class})
                print(f"  {G}[+]{E} {C}{mac}{E} {name:<25} RSSI:{rssi} [{dev_class}]")
    except Exception as e: print(f"{R}[-] Scan error: {e}{E}")
    return devices

def scan_ble(duration=10):
    """BLE scan using hcitool lescan or bluetoothctl"""
    print(f"{C}[*] BLE scan ({duration}s)...{E}")
    devices=[]
    if not check_bt_available(): return []
    try:
        run("hciconfig hci0 up 2>/dev/null")
        out=run(f"timeout {duration} hcitool lescan 2>/dev/null",duration+2)
        for line in out.split("\n"):
            if ":" in line and len(line)>17:
                parts=line.strip().split(None,1)
                if len(parts)>=1:
                    mac=parts[0]; name=parts[1] if len(parts)>1 else "(unknown)"
                    if mac not in[d["mac"] for d in devices]:
                        devices.append({"mac":mac,"name":name,"type":"BLE"})
                        print(f"  {G}[BLE]{E} {C}{mac}{E} {name}")
    except Exception as e: print(f"{Y}[i] BLE scan: {e}{E}")
    return devices

def enumerate_services(mac):
    """Enumerate SDP services on a device"""
    print(f"\n{C}[*] Enumerating services on {mac}...{E}")
    try:
        out=run(f"sdptool browse --tree {mac} 2>/dev/null",15)
        if out:
            services=re.findall(r"Service Name: (.+)",out) if __import__("re").findall else []
            for s in services: print(f"  {G}•{E} {s}")
            return out
        else: print(f"  {DIM}No SDP response{E}")
    except Exception as e: print(f"{R}[-] {e}{E}")
    return ""

def check_vulnerabilities(device_info):
    """Check device for known BT vulnerabilities"""
    print(f"\n{Y}[+] Vulnerability Assessment:{E}")
    found=[]
    # In real tool: check device OS version, firmware, supported profiles
    for name,vuln in VULN_DB.items():
        print(f"  {Y}?{E} {C}{name}{E} ({vuln['cve']}) — {vuln['desc']}")
        print(f"    {DIM}Severity: {vuln['severity']} — Manual verification required{E}")
    return found

def bt_audit(mac):
    """Full Bluetooth security audit"""
    print(BANNER)
    print(f"{B}Target: {C}{mac}{E}\n")
    enumerate_services(mac)
    check_vulnerabilities({"mac":mac})
    print(f"\n{C}[*] Audit complete.{E}")
    print(f"{DIM}[i] For deep analysis: use Ubertooth + BTLE-Sniffer{E}")

def main():
    import argparse
    parser=argparse.ArgumentParser(description="BTHunter")
    sub=parser.add_subparsers(dest="cmd")
    sc=sub.add_parser("scan",help="Scan for BT devices"); sc.add_argument("--ble",action="store_true"); sc.add_argument("-d","--duration",type=int,default=10)
    sa=sub.add_parser("audit",help="Audit specific device"); sa.add_argument("mac")
    sub.add_parser("vulns",help="Show vulnerability database")
    args=parser.parse_args()
    print(BANNER)
    if args.cmd=="scan":
        if args.ble: scan_ble(args.duration)
        else: scan_classic(args.duration)
    elif args.cmd=="audit": bt_audit(args.mac)
    elif args.cmd=="vulns":
        print(f"{B}Bluetooth Vulnerability Database:{E}")
        for name,v in VULN_DB.items():
            col=R if v["severity"]=="CRITICAL" else Y
            print(f"  {col}[{v['severity']}]{E} {C}{name}{E} {v['cve']} — {v['desc']}")
    else: parser.print_help()

if __name__=="__main__": main()
