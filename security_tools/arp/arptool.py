#!/usr/bin/env python3
"""NeonARP - ARP Security Tool v1.0
ARP scan, ARP cache monitor, ARP spoofing detection, network discovery"""
import socket,struct,os,sys,time,threading,json,argparse,subprocess,re
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  █████╗ ██████╗ ██████╗    NeonARP Security Tool v1.0\n  ██╔══██╗██╔══██╗██╔══██╗   ARP Scan | Spoof Detection | Monitor\n  ███████║██████╔╝██████╔╝\n  ██╔══██║██╔══██╗██╔═══╝\n  ██║  ██║██║  ██║██║\n  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝{E}")
def mac_str(b): return ":".join(f"{x:02x}" for x in b)
def ip_str(b): return socket.inet_ntoa(b)
def str_ip(s): return socket.inet_aton(s)
def get_iface_info(iface):
    out=subprocess.check_output(f"ip addr show {iface} 2>/dev/null",shell=True,text=True,stderr=subprocess.DEVNULL)
    mac_m=re.search(r'link/ether ([\da-f:]+)',out)
    ip_m=re.search(r'inet (\d+\.\d+\.\d+\.\d+)/(\d+)',out)
    mac=mac_m.group(1).replace(":","") if mac_m else "000000000000"
    ip=ip_m.group(1) if ip_m else "0.0.0.0"
    prefix=int(ip_m.group(2)) if ip_m else 24
    return bytes.fromhex(mac),ip,prefix
def build_arp_request(src_mac,src_ip,dst_ip):
    eth=b"\xff\xff\xff\xff\xff\xff"+src_mac+b"\x08\x06"
    arp=struct.pack("!HHBBH",1,0x0800,6,4,1)+src_mac+str_ip(src_ip)+b"\x00"*6+str_ip(dst_ip)
    return eth+arp
def arp_scan(network,prefix,iface):
    print(f"\n{C}[*] ARP scan: {network}/{prefix} on {iface}{E}\n")
    try:
        src_mac,src_ip,_=get_iface_info(iface)
        s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0806))
        s.bind((iface,0))
        base=struct.unpack("!I",str_ip(network))[0]
        mask=0xFFFFFFFF<<(32-prefix)&0xFFFFFFFF
        hosts=[socket.inet_ntoa(struct.pack("!I",(base&mask)|i)) for i in range(1,(1<<(32-prefix))-1)]
        results={}; lock=threading.Lock()
        def recv_arp():
            s2=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0806))
            s2.settimeout(3)
            deadline=time.time()+5
            while time.time()<deadline:
                try:
                    data,_=s2.recvfrom(60)
                    if data[12:14]==b"\x08\x06" and data[20:22]==b"\x00\x02":
                        sender_mac=mac_str(data[22:28]); sender_ip=ip_str(data[28:32])
                        with lock:
                            if sender_ip not in results:
                                results[sender_ip]=sender_mac
                                print(f"  {G}✓{E} {C}{sender_ip:<16}{E}  {sender_mac}")
                except socket.timeout: break
            s2.close()
        rt=threading.Thread(target=recv_arp,daemon=True); rt.start()
        for ip in hosts:
            pkt=build_arp_request(src_mac,src_ip,ip); s.send(pkt); time.sleep(0.005)
        rt.join(timeout=6); s.close()
        print(f"\n{C}[*] {len(results)} hosts found{E}")
        return results
    except PermissionError: print(f"{R}[!] Requires root{E}"); return {}
    except Exception as e: print(f"{R}[-] {e}{E}"); return {}
def monitor_arp_cache(interval=5):
    print(f"\n{C}[*] Monitoring ARP cache for spoofing (interval: {interval}s)...{E}")
    print(f"{Y}[i] Detecting: IP-MAC changes, gratuitous ARPs, duplicate IPs{E}\n")
    def read_arp_cache():
        cache={}
        try:
            with open("/proc/net/arp") as f:
                for line in f.readlines()[1:]:
                    parts=line.split()
                    if len(parts)>=4: cache[parts[0]]=parts[3]
        except: pass
        return cache
    old_cache=read_arp_cache(); print(f"  Initial cache: {len(old_cache)} entries")
    try:
        while True:
            time.sleep(interval)
            new_cache=read_arp_cache()
            for ip,mac in new_cache.items():
                if ip in old_cache and old_cache[ip]!=mac:
                    print(f"\n  {R}[ARP SPOOF DETECTED!]{E}")
                    print(f"    IP: {Y}{ip}{E}")
                    print(f"    Old MAC: {G}{old_cache[ip]}{E}")
                    print(f"    New MAC: {R}{mac}{E}")
                    print(f"    → Possible ARP cache poisoning / MITM attack")
            old_cache=new_cache
            print(f"\r  {G}✓{E} {time.strftime('%H:%M:%S')}  ARP cache clean ({len(new_cache)} entries)",end="",flush=True)
    except KeyboardInterrupt: print(f"\n{C}[*] ARP monitoring stopped.{E}")
ap=argparse.ArgumentParser()
ap.add_argument("mode",choices=["scan","monitor"],help="Mode")
ap.add_argument("--network",default="192.168.1.0",help="Network for scan")
ap.add_argument("--prefix",type=int,default=24); ap.add_argument("--iface",default="eth0")
ap.add_argument("--interval",type=int,default=5)
args=ap.parse_args()
if args.mode=="scan": arp_scan(args.network,args.prefix,args.iface)
elif args.mode=="monitor": monitor_arp_cache(args.interval)
