#!/usr/bin/env python3
"""
NeonOS Security Tools Launcher v3.0
Central menu for all 30 security tools
"""
import os, sys, subprocess

RESET  = "\033[0m"
BOLD   = "\033[1m"
CYAN   = "\033[38;5;51m"
GREEN  = "\033[38;5;82m"
YELLOW = "\033[38;5;220m"
RED    = "\033[38;5;196m"
PINK   = "\033[38;5;200m"
DIM    = "\033[38;5;244m"

BANNER = f"""
{CYAN}╔══════════════════════════════════════════════════════════════════╗
║  ███╗   ██╗███████╗ ██████╗ ███╗   ██╗ ██████╗ ███████╗          ║
║  ████╗  ██║██╔════╝██╔═══██╗████╗  ██║██╔═══██╗██╔════╝          ║
║  ██╔██╗ ██║█████╗  ██║   ██║██╔██╗ ██║██║   ██║███████╗          ║
║  ██║╚██╗██║██╔══╝  ██║   ██║██║╚██╗██║██║   ██║╚════██║          ║
║  ██║ ╚████║███████╗╚██████╔╝██║ ╚████║╚██████╔╝███████║          ║
║  ╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝          ║
║           Security Tools v3.0  |  NeonOS Phantom                  ║
╚══════════════════════════════════════════════════════════════════╝{RESET}
"""

TOOLS = {
    f"{CYAN}🔴 EXPLOITATION{RESET}": [
        ("neonxploit",  "exploit/neonxploit.py",         "Modular Exploit Framework (Metasploit-style)"),
        ("payloadgen",  "payload/payloadgen.py",          "Payload Generator & Encoder (12 types, 7 encoders)"),
        ("neonc2",      "c2/neonc2.py",                   "Command & Control Server Framework"),
    ],
    f"{GREEN}🌐 WEB TOOLS{RESET}": [
        ("sqlscan",     "web_tools/sqlscan.py",           "SQL Injection Scanner (error/boolean/time/union)"),
        ("xsshunter",   "web_tools/xsshunter.py",         "XSS Scanner (reflected/DOM/stored)"),
        ("dirfuzz",     "web_tools/dirfuzz.py",           "Directory & File Fuzzer"),
        ("subenum",     "web_tools/subenum.py",           "Subdomain Enumerator (DNS + CT logs)"),
        ("webproxy",    "proxy/webproxy.py",              "Intercepting HTTP/HTTPS Proxy (Burp-lite)"),
        ("jwtool",      "jwt/jwtool.py",                  "JWT Attack Tool (alg:none, brute, forge)"),
    ],
    f"{YELLOW}📡 NETWORK & TRAFFIC{RESET}": [
        ("portscan",    "scanner/portscan.py",            "Advanced Port Scanner"),
        ("neonsniffer", "sniffer/neonsniffer.py",         "Packet Sniffer & Protocol Analyzer"),
        ("mitm",        "mitm/mitm.py",                   "MITM Toolkit (ARP spoof + credential sniff)"),
        ("arptool",     "arp/arptool.py",                 "ARP Scanner, Spoof Detector & Monitor"),
        ("dnstool",     "dns_tools/dnstool.py",           "DNS Recon, Zone Transfer, Tunnel Detector"),
        ("netmap",      "network_tools/netmap.py",        "Network Mapper"),
    ],
    f"{PINK}🔑 PASSWORDS & CRYPTO{RESET}": [
        ("hashid",      "password/hashid.py",             "Hash Identifier & Cracker"),
        ("wordgen",     "password/wordgen.py",            "Smart Wordlist Generator"),
        ("hash_tool",   "crypto/hash_tool.py",            "Hash Tool (SHA256/512, MD5, BLAKE3)"),
    ],
    f"{RED}🔍 OSINT & RECON{RESET}": [
        ("usertrace",   "osint/usertrace.py",             "Username Search (100+ platforms)"),
        ("reconkit",    "osint/reconkit.py",              "Domain/IP Recon (WHOIS, DNS, GeoIP, SSL)"),
        ("threatintel", "threat/threatintel.py",          "Threat Intelligence Aggregator"),
        ("vulnscan",    "vulnscan/vulnscan.py",           "Vulnerability Scanner (ports + CVE hints)"),
    ],
    f"{CYAN}📶 WIRELESS{RESET}": [
        ("wifiscan",    "wireless/wifiscan.py",           "WiFi Network Scanner & Analyzer"),
        ("wifimon",     "deauth/wifi_monitor.py",         "WiFi Passive Monitor & Rogue AP Detector"),
        ("btscanner",   "bluehack/btscanner.py",          "Bluetooth Security Scanner"),
    ],
    f"{GREEN}🔬 FORENSICS & ANALYSIS{RESET}": [
        ("log_analyzer","forensics/log_analyzer.py",     "Log Analyzer & Pattern Detector"),
        ("memory_dump", "forensics/memory_dump.py",      "Memory Dump Analyzer"),
        ("binanalyze",  "reverse/binanalyze.py",         "Binary Analyzer (ELF/PE, strings, entropy)"),
        ("sandbox",     "sandbox/sandbox.py",             "Dynamic Malware Sandbox (strace + monitoring)"),
        ("stegokit",    "stego/stegokit.py",             "Steganography Kit (hide/detect/extract)"),
        ("ctftools",    "ctf/ctftools.py",                "CTF Swiss Army Knife (decode/freq/xor/magic)"),
    ],
    f"{YELLOW}🛡 DEFENSE & MONITORING{RESET}": [
        ("fim",         "fim/fim.py",                     "File Integrity Monitor (SHA-256 baseline)"),
        ("honeypot",    "honeypot/honeypot.py",           "Multi-Port Deception Honeypot"),
        ("exfildetect", "exfil/dataexfil_detector.py",   "Data Exfiltration Detector"),
        ("iochunter",   "ioc/iochunter.py",               "IOC Hunter (threats in logs/files)"),
        ("privesc",     "privesc/privesc.py",             "Linux Privilege Escalation Checker"),
    ],
}

ROOT = os.path.dirname(os.path.abspath(__file__))

def display_menu():
    print(BANNER)
    idx = 1
    tool_map = {}
    for category, tools in TOOLS.items():
        print(f"\n{category}")
        for name, path, desc in tools:
            print(f"  {DIM}[{idx:>2}]{RESET}  {GREEN}{name:<15}{RESET} {desc}")
            tool_map[idx] = (name, path)
            idx += 1
    print(f"\n  {DIM}[ 0]{RESET}  Exit\n")
    return tool_map

def run_tool(path, extra_args):
    full_path = os.path.join(ROOT, path)
    if not os.path.exists(full_path):
        print(f"{RED}[-] Tool not found: {full_path}{RESET}"); return
    cmd = [sys.executable, full_path] + extra_args
    print(f"\n{CYAN}[*] Launching: {os.path.basename(path)}{RESET}\n")
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] Interrupted{RESET}")
    except Exception as e:
        print(f"{RED}[-] Error: {e}{RESET}")

def main():
    if len(sys.argv) > 1:
        name = sys.argv[1]
        for tools in TOOLS.values():
            for n, path, _ in tools:
                if n == name:
                    run_tool(path, sys.argv[2:]); return
        print(f"{RED}[-] Tool not found: {name}{RESET}"); return

    tool_map = display_menu()
    while True:
        try:
            choice = input(f"{CYAN}neon>{RESET} ").strip()
            if not choice: continue
            if choice in ("0", "exit", "quit", "q"):
                print(f"{CYAN}[*] Exiting NeonOS Tools{RESET}"); break
            # Direct tool name
            found = False
            for tools in TOOLS.values():
                for n, path, _ in tools:
                    if n == choice:
                        run_tool(path, []); found = True; break
                if found: break
            if not found:
                try:
                    n = int(choice)
                    if n in tool_map: run_tool(tool_map[n][1], [])
                    else: print(f"{RED}[-] Invalid selection{RESET}")
                except ValueError:
                    print(f"{RED}[-] Unknown: {choice}  (type number or tool name){RESET}")
        except (KeyboardInterrupt, EOFError):
            print(); break

if __name__ == "__main__":
    main()
