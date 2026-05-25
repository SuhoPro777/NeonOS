#!/usr/bin/env python3
"""NeonOS Network Mapper"""
import socket, ipaddress, json, argparse
from concurrent.futures import ThreadPoolExecutor

def check_host(ip_str):
    for port in [22,80,443,445,3389,8080,23,25]:
        try:
            sock = socket.socket()
            sock.settimeout(0.5)
            if sock.connect_ex((ip_str, port)) == 0:
                sock.close()
                try: hostname = socket.gethostbyaddr(ip_str)[0]
                except: hostname = ""
                return {"ip": ip_str, "hostname": hostname, "port": port, "up": True}
        except: pass
    return None

def main():
    parser = argparse.ArgumentParser(description="NeonOS NetMap")
    parser.add_argument("target")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()

    try:
        net = ipaddress.ip_network(args.target, strict=False)
        ips = [str(ip) for ip in net.hosts()]
    except:
        ips = [args.target]

    print(f"[*] Scanning {len(ips)} hosts...")
    with ThreadPoolExecutor(max_workers=200) as ex:
        results = list(ex.map(check_host, ips))
    hosts = [r for r in results if r]

    print(f"\n{'IP':<18} {'HOSTNAME':<30} {'PORT'}")
    print("-" * 60)
    for h in hosts:
        print(f"  {h['ip']:<16} {h.get('hostname',''):<30} {h['port']}")
    print(f"\n[+] Found {len(hosts)} live hosts")

    if args.output:
        with open(args.output,'w') as f: json.dump(hosts, f, indent=2)

if __name__ == "__main__": main()
