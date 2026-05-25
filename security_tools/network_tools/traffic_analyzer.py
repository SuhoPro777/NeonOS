#!/usr/bin/env python3
"""
NeonOS Network Traffic Analyzer
=================================
Real-time packet capture, protocol analysis, anomaly detection.
Hotkey: Ctrl+Shift+N+T
"""
import sys, os, json, time, re, argparse, socket, struct
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter

VERSION = "1.0.0"
RED='\033[0;31m';GREEN='\033[0;32m';YELLOW='\033[1;33m'
CYAN='\033[0;36m';BOLD='\033[1m';RESET='\033[0m'

SUSPICIOUS_PORTS = {
    4444:"Metasploit",31337:"Elite/backdoor",1337:"L33t",
    9001:"Tor",6667:"IRC/botnet",1080:"SOCKS proxy",
    3128:"Squid proxy",8888:"Alt-HTTP",23:"Telnet (unencrypted)",
    21:"FTP (unencrypted)",110:"POP3 (unencrypted)",143:"IMAP (unencrypted)",
}

KNOWN_C2_PATTERNS = [
    re.compile(r'\.(onion|bit|coin)$', re.I),
    re.compile(r'^\d+\.\d+\.\d+\.\d+$'),  # Direct IP (suspicious)
    re.compile(r'[a-z0-9]{16,32}\.(com|net|org)', re.I),  # DGA-like
]

class TrafficAnalyzer:
    def __init__(self):
        self.connections = defaultdict(lambda: {"bytes":0,"pkts":0,"suspicious":False})
        self.proto_stats = Counter()
        self.port_stats  = Counter()
        self.alerts      = []
        self.start_time  = datetime.now()

    def analyze_connection(self, src_ip, dst_ip, src_port, dst_port, proto, size):
        key = f"{src_ip}:{src_port}→{dst_ip}:{dst_port}/{proto}"
        self.connections[key]["bytes"] += size
        self.connections[key]["pkts"]  += 1
        self.proto_stats[proto]        += 1
        self.port_stats[dst_port]      += 1

        # Check suspicious port
        if dst_port in SUSPICIOUS_PORTS:
            svc = SUSPICIOUS_PORTS[dst_port]
            self.connections[key]["suspicious"] = True
            self.alerts.append({
                "time"    : datetime.now().isoformat(),
                "severity": "HIGH",
                "type"    : "SUSPICIOUS_PORT",
                "detail"  : f"{src_ip} → {dst_ip}:{dst_port} ({svc})",
            })
            print(f"  {RED}[ALERT]{RESET} Suspicious port {dst_port} ({svc}): {src_ip} → {dst_ip}")

        # Large data transfer
        if self.connections[key]["bytes"] > 50 * 1024 * 1024:
            if not self.connections[key].get("large_alerted"):
                self.connections[key]["large_alerted"] = True
                self.alerts.append({
                    "time"    : datetime.now().isoformat(),
                    "severity": "MEDIUM",
                    "type"    : "LARGE_TRANSFER",
                    "detail"  : f"{key}: {self.connections[key]['bytes']//1024//1024}MB",
                })

    def simulate_capture(self, duration=10):
        """Simulate traffic capture for demo purposes"""
        import random
        sample_traffic = [
            ("192.168.1.100", "8.8.8.8",       12345, 53,   "UDP",  64),
            ("192.168.1.100", "172.217.0.1",    54321, 443,  "TCP",  1500),
            ("192.168.1.100", "192.168.1.1",    33333, 80,   "TCP",  256),
            ("10.0.0.5",      "192.168.1.100",  22,    54000,"TCP",  128),
            ("192.168.1.200", "192.168.1.100",  4444,  12345,"TCP",  512),  # Suspicious!
            ("192.168.1.100", "1.2.3.4",        45678, 31337,"TCP",  256),  # Suspicious!
        ]
        print(f"{CYAN}[*] Simulating traffic capture for {duration}s...{RESET}\n")
        for _ in range(duration):
            pkt = random.choice(sample_traffic)
            pkt = list(pkt); pkt[4] = 4 + pkt[5] * random.randint(1,100)
            self.analyze_connection(pkt[0],pkt[1],pkt[2],pkt[3],pkt[4],pkt[5])
            time.sleep(1)

    def try_live_capture(self, interface="eth0", packet_count=100):
        """Try real packet capture using raw socket (needs root)"""
        if os.geteuid() != 0:
            print(f"{YELLOW}[!] Root required for live capture. Using simulation.{RESET}")
            self.simulate_capture(5)
            return

        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            sock.bind((interface, 0))
            print(f"{GREEN}[+] Capturing on {interface}...{RESET}\n")

            for _ in range(packet_count):
                data = sock.recv(65535)
                if len(data) < 34: continue

                # Parse Ethernet header (14 bytes)
                eth_type = struct.unpack('!H', data[12:14])[0]
                if eth_type != 0x0800: continue  # IP only

                # Parse IP header
                ip_hdr  = data[14:]
                ip_ihl  = (ip_hdr[0] & 0x0F) * 4
                ip_proto= ip_hdr[9]
                src_ip  = socket.inet_ntoa(ip_hdr[12:16])
                dst_ip  = socket.inet_ntoa(ip_hdr[16:20])
                size    = struct.unpack('!H', ip_hdr[2:4])[0]

                if ip_proto in (6, 17):  # TCP/UDP
                    transport = ip_hdr[ip_ihl:]
                    src_port = struct.unpack('!H', transport[0:2])[0]
                    dst_port = struct.unpack('!H', transport[2:4])[0]
                    proto = "TCP" if ip_proto == 6 else "UDP"
                    self.analyze_connection(src_ip, dst_ip, src_port, dst_port, proto, size)
                    print(f"  {proto} {src_ip}:{src_port} → {dst_ip}:{dst_port} ({size}B)")
        except Exception as e:
            print(f"{YELLOW}[!] Capture error: {e}. Using simulation.{RESET}")
            self.simulate_capture(5)

    def print_report(self):
        elapsed = (datetime.now() - self.start_time).seconds or 1
        total_bytes = sum(c["bytes"] for c in self.connections.values())
        total_pkts  = sum(c["pkts"]  for c in self.connections.values())
        suspicious  = [k for k,v in self.connections.items() if v["suspicious"]]

        print(f"\n{BOLD}{'═'*60}{RESET}")
        print(f"  Network Traffic Analysis Report")
        print(f"{'─'*60}")
        print(f"  Duration     : {elapsed}s")
        print(f"  Connections  : {len(self.connections)}")
        print(f"  Total Bytes  : {total_bytes/1024:.1f} KB")
        print(f"  Total Packets: {total_pkts}")
        print(f"  Throughput   : {total_bytes/elapsed/1024:.1f} KB/s")
        print(f"\n  Protocol Distribution:")
        for proto, count in self.proto_stats.most_common(5):
            print(f"    {proto:8} {count:6} packets")
        print(f"\n  Top Destination Ports:")
        for port, count in self.port_stats.most_common(5):
            svc = SUSPICIOUS_PORTS.get(port,"")
            flag = f" {RED}⚠ {svc}{RESET}" if svc else ""
            print(f"    :{port:<6} {count:6} connections{flag}")
        if suspicious:
            print(f"\n  {RED}⚠ Suspicious Connections ({len(suspicious)}):{RESET}")
            for conn in suspicious[:5]: print(f"    {conn}")
        if self.alerts:
            print(f"\n  Alerts ({len(self.alerts)}):")
            for a in self.alerts[-5:]:
                print(f"    [{a['severity']}] {a['type']}: {a['detail']}")
        print()

def main():
    ap = argparse.ArgumentParser(description="NeonOS Traffic Analyzer v"+VERSION)
    ap.add_argument("-i","--interface", default="eth0")
    ap.add_argument("-c","--count",     type=int, default=50)
    ap.add_argument("--demo",           action="store_true")
    ap.add_argument("-o","--output")
    a = ap.parse_args()

    analyzer = TrafficAnalyzer()
    if a.demo:
        analyzer.simulate_capture(5)
    else:
        analyzer.try_live_capture(a.interface, a.count)
    analyzer.print_report()

    if a.output:
        with open(a.output,'w') as f:
            json.dump({"alerts":analyzer.alerts,
                       "proto_stats":dict(analyzer.proto_stats),
                       "port_stats":dict(analyzer.port_stats)},f,indent=2)
        print(f"{GREEN}[+] Report: {a.output}{RESET}")

if __name__=="__main__": main()
