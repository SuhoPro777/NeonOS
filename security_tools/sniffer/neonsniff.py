#!/usr/bin/env python3
"""NeonSniff - Advanced Network Packet Sniffer & Analyzer v1.0"""
import socket,struct,sys,os,time,threading
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";P="\033[38;2;255;0;128m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  NeonSniff v1.0 — Packet Sniffer & Protocol Analyzer\n  [NeonOS Security Tools]\n{E}"
PROTOS={1:"ICMP",6:"TCP",17:"UDP",2:"IGMP",41:"IPv6",89:"OSPF"}
stats={"total":0,"tcp":0,"udp":0,"icmp":0,"other":0}
captured=[]

def parse_eth(data):
    if len(data)<14: return None,None,data
    dst=":".join(f"{b:02x}" for b in data[:6])
    src=":".join(f"{b:02x}" for b in data[6:12])
    proto=struct.unpack("!H",data[12:14])[0]
    return dst,src,proto,data[14:]

def parse_ip(data):
    if len(data)<20: return None
    ihl=(data[0]&0xF)*4
    ttl=data[8]; proto=data[9]
    src=socket.inet_ntoa(data[12:16])
    dst=socket.inet_ntoa(data[16:20])
    return {"src":src,"dst":dst,"proto":proto,"ttl":ttl,"payload":data[ihl:]}

def parse_tcp(data):
    if len(data)<20: return None
    src=struct.unpack("!H",data[0:2])[0]; dst=struct.unpack("!H",data[2:4])[0]
    seq=struct.unpack("!I",data[4:8])[0]; flags=data[13]
    fl=[]
    if flags&0x02: fl.append("SYN")
    if flags&0x10: fl.append("ACK")
    if flags&0x01: fl.append("FIN")
    if flags&0x04: fl.append("RST")
    if flags&0x08: fl.append("PSH")
    offset=((data[12]>>4))*4
    payload=data[offset:]
    return {"sport":src,"dport":dst,"seq":seq,"flags":fl,"payload":payload}

def parse_udp(data):
    if len(data)<8: return None
    src=struct.unpack("!H",data[0:2])[0]; dst=struct.unpack("!H",data[2:4])[0]
    length=struct.unpack("!H",data[4:6])[0]
    return {"sport":src,"dport":dst,"length":length,"payload":data[8:]}

def parse_dns(data):
    if len(data)<12: return None
    tid=struct.unpack("!H",data[0:2])[0]
    flags=struct.unpack("!H",data[2:4])[0]
    qr=(flags>>15)&1; qcount=struct.unpack("!H",data[4:6])[0]
    names=[]; i=12
    for _ in range(min(qcount,5)):
        name_parts=[]
        while i<len(data) and data[i]!=0:
            if data[i]&0xC0==0xC0: i+=2; break
            l=data[i]; i+=1; name_parts.append(data[i:i+l].decode(errors="replace")); i+=l
        if i<len(data): i+=1
        if i+4<=len(data): i+=4
        names.append(".".join(name_parts))
    return {"id":tid,"qr":"Response" if qr else "Query","queries":names}

SERVICE_PORTS={80:"HTTP",443:"HTTPS",22:"SSH",21:"FTP",25:"SMTP",53:"DNS",
               110:"POP3",143:"IMAP",3306:"MySQL",5432:"PostgreSQL",
               6379:"Redis",27017:"MongoDB",8080:"HTTP-Alt",3389:"RDP",
               445:"SMB",139:"NetBIOS",23:"Telnet",69:"TFTP"}

credentials_found=[]

def check_cleartext(payload_bytes, src, dst, sport, dport):
    try:
        text=payload_bytes.decode("utf-8",errors="ignore").lower()
        if any(k in text for k in ["password","passwd","pass=","pwd=","secret","authorization: basic"]):
            cred=f"{src}:{sport} -> {dst}:{dport} | {text[:80]}"
            credentials_found.append(cred)
            print(f"\n{R}{B}  [!] CLEARTEXT CREDENTIAL DETECTED:{E}")
            print(f"  {R}{cred}{E}\n")
    except: pass

def sniff(iface="eth0", bpf_filter=None, count=0, verbose=False, show_dns=True, show_http=True):
    try:
        sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0003))
        if iface: sock.bind((iface,0))
    except PermissionError:
        print(f"{R}[-] Root required for raw socket sniffing{E}"); return
    except OSError as e:
        print(f"{R}[-] {e}{E}"); return

    print(f"{C}[*] Sniffing on {iface}... (Ctrl+C to stop){E}")
    if bpf_filter: print(f"{DIM}    Filter: {bpf_filter}{E}")
    print()

    pkt_count=0
    try:
        while True:
            raw=sock.recvfrom(65535)[0]
            if len(raw)<14: continue
            ts=datetime.now().strftime("%H:%M:%S.%f")[:-3]
            stats["total"]+=1

            # Parse Ethernet + IP
            eth_dst,eth_src,eth_type,eth_payload=parse_eth(raw)[:4]
            if eth_type!=0x0800: continue  # IP only for now
            ip=parse_ip(eth_payload)
            if not ip: continue

            proto_name=PROTOS.get(ip["proto"],f"Proto({ip['proto']})")
            color=C if ip["proto"]==6 else G if ip["proto"]==17 else Y

            if ip["proto"]==6:   # TCP
                stats["tcp"]+=1
                tcp=parse_tcp(ip["payload"])
                if not tcp: continue
                svc=SERVICE_PORTS.get(tcp["dport"],"") or SERVICE_PORTS.get(tcp["sport"],"")
                flags_str="|".join(tcp["flags"]) if tcp["flags"] else ""
                line=f"{ts} {color}TCP{E} {ip['src']}:{tcp['sport']} -> {ip['dst']}:{tcp['dport']}"
                if svc: line+=f" {DIM}[{svc}]{E}"
                if flags_str: line+=f" {Y}[{flags_str}]{E}"
                if tcp["payload"] and len(tcp["payload"])>0:
                    preview=tcp["payload"][:60].decode("utf-8",errors="replace").replace("\r","").replace("\n"," ")
                    if verbose and preview.strip(): line+=f"\n  {DIM}> {preview}{E}"
                    # HTTP detection
                    if show_http and (tcp["dport"]==80 or tcp["sport"]==80):
                        raw_txt=tcp["payload"].decode("utf-8",errors="ignore")
                        if raw_txt.startswith(("GET","POST","PUT","DELETE","HEAD","HTTP")):
                            first_line=raw_txt.split("\n")[0].strip()
                            line+=f"\n  {G}HTTP: {first_line}{E}"
                    check_cleartext(tcp["payload"],ip["src"],ip["dst"],tcp["sport"],tcp["dport"])
                print(line)

            elif ip["proto"]==17:  # UDP
                stats["udp"]+=1
                udp=parse_udp(ip["payload"])
                if not udp: continue
                svc=SERVICE_PORTS.get(udp["dport"],"") or SERVICE_PORTS.get(udp["sport"],"")
                line=f"{ts} {color}UDP{E} {ip['src']}:{udp['sport']} -> {ip['dst']}:{udp['dport']}"
                if svc: line+=f" {DIM}[{svc}]{E}"
                # DNS detection
                if show_dns and (udp["dport"]==53 or udp["sport"]==53):
                    dns=parse_dns(udp["payload"])
                    if dns and dns["queries"]:
                        line+=f"\n  {P}DNS {dns['qr']}: {', '.join(dns['queries'])}{E}"
                print(line)

            elif ip["proto"]==1:  # ICMP
                stats["icmp"]+=1
                icmp_type=ip["payload"][0] if ip["payload"] else 0
                itype={0:"Echo Reply",8:"Echo Request",3:"Dest Unreachable",11:"TTL Exceeded"}.get(icmp_type,"ICMP")
                print(f"{ts} {Y}ICMP{E} {ip['src']} -> {ip['dst']} [{itype}]")
            else:
                stats["other"]+=1
                if verbose: print(f"{ts} {DIM}{proto_name}{E} {ip['src']} -> {ip['dst']}")

            pkt_count+=1
            captured.append({"ts":ts,"src":ip["src"],"dst":ip["dst"],"proto":proto_name})
            if count and pkt_count>=count: break

    except KeyboardInterrupt:
        print(f"\n{C}[*] Capture stopped.{E}")
        print_stats()
    finally:
        sock.close()

def print_stats():
    print(f"\n{B}{C}  ─── Capture Statistics ───{E}")
    print(f"  Total: {stats['total']}  TCP: {G}{stats['tcp']}{E}  UDP: {C}{stats['udp']}{E}  ICMP: {Y}{stats['icmp']}{E}  Other: {stats['other']}")
    if credentials_found:
        print(f"\n{R}{B}  [!] Cleartext credentials detected: {len(credentials_found)}{E}")
        for c in credentials_found: print(f"    {R}{c}{E}")
    print()

def list_ifaces():
    print(f"\n{B}Network Interfaces:{E}")
    try:
        for line in open("/proc/net/dev"):
            if ":" in line:
                iface=line.split(":")[0].strip()
                print(f"  {C}{iface}{E}")
    except: print("  (could not read /proc/net/dev)")

def main():
    import argparse
    print(BANNER)
    parser=argparse.ArgumentParser(description="NeonSniff - Packet Sniffer")
    parser.add_argument("-i","--iface",default="eth0",help="Interface to sniff")
    parser.add_argument("-c","--count",type=int,default=0,help="Packet count (0=infinite)")
    parser.add_argument("-v","--verbose",action="store_true",help="Verbose mode")
    parser.add_argument("--no-dns",action="store_true",help="Hide DNS queries")
    parser.add_argument("--no-http",action="store_true",help="Hide HTTP traffic")
    parser.add_argument("-l","--list",action="store_true",help="List interfaces")
    args=parser.parse_args()
    if args.list: list_ifaces(); return
    sniff(args.iface,count=args.count,verbose=args.verbose,
          show_dns=not args.no_dns,show_http=not args.no_http)

if __name__=="__main__": main()
