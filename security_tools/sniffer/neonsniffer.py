#!/usr/bin/env python3
"""NeonSniffer - Advanced Packet Sniffer & Analyzer for NeonOS
Features: live capture, protocol decode, hex dump, filter, save PCAP"""
import socket,struct,sys,os,time,datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";P="\033[38;2;180;0;255m";B="\033[1m";E="\033[0m"
BANNER=f"""{C}{B}
  ███╗  ██╗███████╗ ██████╗ ███╗  ██╗███████╗███╗  ██╗██╗███████╗███████╗███████╗██████╗
  ████╗ ██║██╔════╝██╔═══██╗████╗ ██║██╔════╝████╗ ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗
  ██╔██╗██║█████╗  ██║   ██║██╔██╗██║███████╗██╔██╗██║██║█████╗  █████╗  █████╗  ██████╔╝
  ██║╚████║██╔══╝  ██║   ██║██║╚████║╚════██║██║╚████║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗
  ██║ ╚███║███████╗╚██████╔╝██║ ╚███║███████║██║ ╚███║██║██║     ██║     ███████╗██║  ██║
  ╚═╝  ╚══╝╚══════╝ ╚═════╝ ╚═╝  ╚══╝╚══════╝╚═╝  ╚══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝
  NeonOS Packet Sniffer & Analyzer v1.0{E}"""

PROTO_MAP={1:"ICMP",6:"TCP",17:"UDP",2:"IGMP",41:"IPv6",89:"OSPF",132:"SCTP"}
WELL_KNOWN={20:"FTP-data",21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",
            67:"DHCP",68:"DHCP",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",
            445:"SMB",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",
            8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB"}

def mac_fmt(raw):
    return ":".join(f"{b:02x}" for b in raw)

def parse_eth(data):
    dst=mac_fmt(data[:6]); src=mac_fmt(data[6:12])
    etype=struct.unpack("!H",data[12:14])[0]
    return dst,src,etype,data[14:]

def parse_ip(data):
    ihl=(data[0]&0xF)*4; ttl=data[8]; proto=data[9]
    src=socket.inet_ntoa(data[12:16]); dst=socket.inet_ntoa(data[16:20])
    return src,dst,proto,ttl,data[ihl:]

def parse_tcp(data):
    sport,dport=struct.unpack("!HH",data[:4])
    seq,ack=struct.unpack("!II",data[4:12])
    off=(data[12]>>4)*4; flags=data[13]
    flag_str=""
    for bit,name in [(0x01,"FIN"),(0x02,"SYN"),(0x04,"RST"),(0x08,"PSH"),(0x10,"ACK"),(0x20,"URG")]:
        if flags&bit: flag_str+=name+"+"
    return sport,dport,seq,ack,flag_str.rstrip("+"),data[off:]

def parse_udp(data):
    sport,dport,length=struct.unpack("!HHH",data[:6])
    return sport,dport,length,data[8:]

def parse_icmp(data):
    t,code=data[0],data[1]
    types={0:"Echo Reply",3:"Unreachable",5:"Redirect",8:"Echo Request",11:"TTL Exceeded"}
    return t,code,types.get(t,f"Type {t}")

def hex_dump(data,limit=64):
    lines=[]; data=data[:limit]
    for i in range(0,len(data),16):
        chunk=data[i:i+16]
        hex_part=" ".join(f"{b:02x}" for b in chunk)
        asc_part="".join(chr(b) if 32<=b<127 else "." for b in chunk)
        lines.append(f"    {Y}{i:04x}{E}  {hex_part:<48}  {G}{asc_part}{E}")
    return "\n".join(lines)

def color_proto(proto):
    colors={6:C,17:G,1:Y,17:P}
    return colors.get(proto,E)+PROTO_MAP.get(proto,str(proto))+E

class NeonSniffer:
    def __init__(self):
        self.packets=[]; self.stats={"total":0,"tcp":0,"udp":0,"icmp":0,"other":0}
        self.filter_host=None; self.filter_port=None; self.verbose=False
        self.save_file=None; self.pcap_packets=[]

    def write_pcap_global_header(self,f):
        # PCAP global header
        f.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,65535,1))

    def write_pcap_packet(self,f,ts,data):
        ts_sec=int(ts); ts_usec=int((ts-ts_sec)*1e6)
        f.write(struct.pack("<IIII",ts_sec,ts_usec,len(data),len(data)))
        f.write(data)

    def print_packet(self,num,ts,src_ip,dst_ip,proto,sport,dport,flags,payload,raw):
        t=datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:15]
        proto_name=PROTO_MAP.get(proto,str(proto))
        sport_s=f"{WELL_KNOWN.get(sport,sport)}" if sport else ""
        dport_s=f"{WELL_KNOWN.get(dport,dport)}" if dport else ""
        flag_s=f" [{G}{flags}{E}]" if flags else ""
        print(f"  {Y}{num:>5}{E} {C}{t}{E}  {G}{src_ip}:{sport_s}{E} → {R}{dst_ip}:{dport_s}{E}  "
              f"{color_proto(proto)}{flag_s}  {len(payload)} bytes")
        if self.verbose and payload:
            print(hex_dump(payload))

    def sniff(self,iface=None,count=0,bpf_host=None,bpf_port=None,verbose=False,outfile=None):
        self.verbose=verbose; self.filter_host=bpf_host; self.filter_port=bpf_port
        print(BANNER)
        if os.geteuid()!=0:
            print(f"\n{R}[!] Raw socket requires root. Run with sudo.{E}\n"); return
        try:
            s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0003))
            if iface: s.bind((iface,0))
        except PermissionError:
            print(f"{R}[!] Permission denied — need root{E}"); return
        except Exception as ex:
            print(f"{R}[!] {ex}{E}"); return

        pcap_f=None
        if outfile:
            pcap_f=open(outfile,"wb"); self.write_pcap_global_header(pcap_f)
            print(f"{G}[+] Saving to {outfile}{E}")

        print(f"\n{C}[*] Sniffing on {iface or 'all interfaces'}...  Ctrl+C to stop{E}\n")
        print(f"  {'No':>5} {'Time':<15} {'Source':<22} {'Destination':<22} {'Proto':<8} {'Size'}")
        print("  "+"-"*85)

        n=0
        try:
            while count==0 or n<count:
                raw,_=s.recvfrom(65535); ts=time.time()
                n+=1; self.stats["total"]+=1
                try:
                    _dst,_src,etype,ip_data=parse_eth(raw)
                    if etype!=0x0800: continue  # IP only
                    src_ip,dst_ip,proto,ttl,trans=parse_ip(ip_data)
                    # Apply filters
                    if bpf_host and bpf_host not in(src_ip,dst_ip): continue
                    sport=dport=0; flags=""; payload=trans
                    if proto==6:
                        self.stats["tcp"]+=1
                        sport,dport,seq,ack,flags,payload=parse_tcp(trans)
                    elif proto==17:
                        self.stats["udp"]+=1
                        sport,dport,_,payload=parse_udp(trans)
                    elif proto==1:
                        self.stats["icmp"]+=1; t,code,desc=parse_icmp(trans)
                        flags=desc
                    else:
                        self.stats["other"]+=1
                    if bpf_port and bpf_port not in(sport,dport): continue
                    self.print_packet(n,ts,src_ip,dst_ip,proto,sport,dport,flags,payload,raw)
                    if pcap_f: self.write_pcap_packet(pcap_f,ts,raw)
                except: pass
        except KeyboardInterrupt:
            print(f"\n\n{C}[*] Capture stopped.{E}")
        finally:
            s.close()
            if pcap_f: pcap_f.close()
        self.print_stats()

    def print_stats(self):
        st=self.stats
        print(f"\n{B}{'─'*50}{E}")
        print(f"  Packets: {Y}{st['total']}{E}  TCP:{G}{st['tcp']}{E}  UDP:{C}{st['udp']}{E}  ICMP:{Y}{st['icmp']}{E}  Other:{st['other']}")

def main():
    import argparse
    ap=argparse.ArgumentParser(description="NeonSniffer - Packet Analyzer")
    ap.add_argument("-i","--iface",default=None,help="Interface (default: all)")
    ap.add_argument("-c","--count",type=int,default=0,help="Packet count (0=unlimited)")
    ap.add_argument("-H","--host",default=None,help="Filter by host IP")
    ap.add_argument("-p","--port",type=int,default=None,help="Filter by port")
    ap.add_argument("-v","--verbose",action="store_true",help="Show hex dump")
    ap.add_argument("-w","--write",default=None,help="Save to PCAP file")
    args=ap.parse_args()
    NeonSniffer().sniff(args.iface,args.count,args.host,args.port,args.verbose,args.write)

if __name__=="__main__": main()
