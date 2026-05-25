#!/usr/bin/env python3
"""NeonOS NetViz - Network Topology Visualizer & Asset Mapper"""
import socket, subprocess, re, json, argparse, threading, time
from typing import Dict, List
from datetime import datetime

VERSION = "1.0.0"
BANNER = "\033[36m  NeonOS NetViz v{} — Network Topology Mapper\033[0m\n".format(VERSION)

class Host:
    def __init__(self, ip: str):
        self.ip = ip
        self.hostname = ""
        self.open_ports: List[int] = []
        self.os_guess = ""
        self.mac = ""
        self.vendor = ""
        self.alive = False

class NetViz:
    def __init__(self, network: str, timeout: float = 1.0, threads: int = 100):
        self.network = network
        self.timeout = timeout
        self.threads = threads
        self.hosts: Dict[str, Host] = {}
        self.lock = threading.Lock()

    def _get_base_ip(self) -> str:
        parts = self.network.split(".")
        return ".".join(parts[:3]) if len(parts) >= 3 else self.network

    def _ping(self, ip: str) -> bool:
        try:
            r = subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                                capture_output=True, timeout=2)
            return r.returncode == 0
        except:
            pass
        # Fallback: TCP port 80/443
        for port in (80, 443, 22):
            try:
                s = socket.socket()
                s.settimeout(0.3)
                if s.connect_ex((ip, port)) == 0:
                    s.close(); return True
                s.close()
            except: pass
        return False

    def _resolve(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return ""

    def _get_mac(self, ip: str) -> tuple:
        try:
            r = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=3)
            m = re.search(r"(([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})", r.stdout)
            if m:
                mac = m.group(1)
                # Basic vendor lookup from first 3 octets
                prefix = mac[:8].upper().replace(":", "")
                vendor = VENDOR_PREFIXES.get(prefix, "Unknown")
                return mac, vendor
        except: pass
        return "", ""

    def _quick_scan(self, ip: str, ports=(22,80,443,3389,8080,445,21,25)):
        open_ports = []
        for p in ports:
            try:
                s = socket.socket()
                s.settimeout(0.3)
                if s.connect_ex((ip, p)) == 0:
                    open_ports.append(p)
                s.close()
            except: pass
        return open_ports

    def _scan_host(self, ip: str):
        if not self._ping(ip): return
        host = Host(ip)
        host.alive = True
        host.hostname = self._resolve(ip)
        host.mac, host.vendor = self._get_mac(ip)
        host.open_ports = self._quick_scan(ip)
        with self.lock:
            self.hosts[ip] = host

    def discover(self):
        print(f"  [\033[36m*\033[0m] Discovering hosts on {self.network}...\n")
        base = self._get_base_ip()
        ips = [f"{base}.{i}" for i in range(1, 255)]

        sem = threading.Semaphore(self.threads)
        threads = []
        def wrapped(ip):
            with sem: self._scan_host(ip)

        for ip in ips:
            t = threading.Thread(target=wrapped, args=(ip,))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

    def visualize(self, output_file=None):
        print(BANNER)
        self.discover()

        alive = sorted(self.hosts.values(), key=lambda h: int(h.ip.split(".")[-1]))
        print(f"  {'═'*70}")
        print(f"  NETWORK MAP — {self.network}  ({len(alive)} hosts found)")
        print(f"  {'═'*70}")
        print(f"  {'IP Address':<18} {'Hostname':<28} {'Ports':<25} Vendor")
        print(f"  {'─'*18} {'─'*28} {'─'*25} {'─'*15}")

        for h in alive:
            ports_str = ", ".join(str(p) for p in h.open_ports) if h.open_ports else "—"
            hostname  = h.hostname[:26] if h.hostname else "—"
            vendor    = h.vendor[:14]   if h.vendor   else "—"
            print(f"  \033[32m{h.ip:<18}\033[0m {hostname:<28} {ports_str:<25} {vendor}")

        print(f"\n  Topology:")
        for h in alive:
            print(f"  ┌─ {h.ip} {f'({h.hostname})' if h.hostname else ''}")
            for p in h.open_ports:
                svc = {22:"SSH",80:"HTTP",443:"HTTPS",3389:"RDP",
                       8080:"HTTP-Alt",445:"SMB",21:"FTP",25:"SMTP"}.get(p, "")
                print(f"  │  └─ :{p} {svc}")
        print(f"  {'═'*70}\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"network": self.network,
                           "hosts": [vars(h) for h in alive],
                           "scan_time": datetime.now().isoformat()}, f, indent=2)
            print(f"  [\033[32m+\033[0m] Saved: {output_file}")

VENDOR_PREFIXES = {
    "000C29": "VMware", "001A11": "Google", "00155D": "Microsoft Hyper-V",
    "B827EB": "Raspberry Pi", "DC2B2A": "Apple", "F8FF0B": "Apple",
    "FCFBFB": "Cisco", "00E04C": "Realtek", "080027": "VirtualBox",
}

def main():
    parser = argparse.ArgumentParser(description="NeonOS Network Topology Mapper")
    parser.add_argument("network", help="Network to scan (e.g. 192.168.1.0)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0)
    parser.add_argument("--threads", type=int, default=100)
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    NetViz(args.network, args.timeout, args.threads).visualize(args.output)

if __name__ == "__main__":
    main()
