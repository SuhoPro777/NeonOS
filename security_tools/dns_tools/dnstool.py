#!/usr/bin/env python3
"""NeonDNS - DNS Recon, Zone Transfer, Tunneling Detector v1.0"""
import socket,struct,sys,os,random,time,json,threading
from concurrent.futures import ThreadPoolExecutor
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";P="\033[38;2;180;0;255m";B="\033[1m";E="\033[0m"

RTYPES={"A":1,"NS":2,"CNAME":5,"SOA":6,"MX":15,"TXT":16,"AAAA":28,"SRV":33,"ANY":255}
COMMON_SUBS=["www","mail","ftp","smtp","pop","ns1","ns2","ns3","api","vpn","cdn","dev",
             "test","staging","admin","portal","remote","blog","shop","app","git","ci",
             "jenkins","jira","confluence","gitlab","docker","k8s","cloud","backup","db",
             "database","mysql","redis","mongo","elastic","kibana","grafana","prometheus"]

def build_query(name,qtype=1,qid=None):
    qid=qid or random.randint(1,65535)
    header=struct.pack("!HHHHHH",qid,0x0100,1,0,0,0)
    qname=b"".join(struct.pack("B",len(p))+p.encode() for p in name.split("."))+b"\x00"
    return header+qname+struct.pack("!HH",qtype,1),qid

def parse_name(data,offset):
    parts=[]; jumped=False; jump_offset=None
    while offset<len(data):
        length=data[offset]
        if length==0: offset+=1; break
        elif(length&0xC0)==0xC0:
            if not jumped: jump_offset=offset+2
            offset=((length&0x3F)<<8)|data[offset+1]; jumped=True
        else:
            offset+=1; parts.append(data[offset:offset+length].decode(errors="replace")); offset+=length
    return ".".join(parts),(jump_offset if jumped else offset)

def send_dns(name,qtype="A",server="8.8.8.8",port=53,timeout=3):
    qtype_num=RTYPES.get(qtype,1)
    pkt,qid=build_query(name,qtype_num)
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt,(server,port))
        resp,_=s.recvfrom(4096)
        return parse_response(resp,qid,qtype)
    except: return []
    finally: s.close()

def parse_response(data,qid,qtype):
    results=[]
    if len(data)<12: return results
    rid,flags,qdcount,ancount,nscount,arcount=struct.unpack("!HHHHHH",data[:12])
    if rid!=qid: return results
    offset=12
    # Skip questions
    for _ in range(qdcount):
        _,offset=parse_name(data,offset); offset+=4
    # Parse answers
    for _ in range(ancount):
        _,offset=parse_name(data,offset)
        if offset+10>len(data): break
        rtype,rclass,ttl,rdlen=struct.unpack("!HHiH",data[offset:offset+10]); offset+=10
        rdata=data[offset:offset+rdlen]; offset+=rdlen
        if rtype==1 and len(rdata)==4:
            results.append(("A",socket.inet_ntoa(rdata)))
        elif rtype==28 and len(rdata)==16:
            results.append(("AAAA",socket.inet_ntop(socket.AF_INET6,rdata)))
        elif rtype in(2,5,6,15):
            name,_=parse_name(data,offset-rdlen)
            label={2:"NS",5:"CNAME",6:"SOA",15:"MX"}.get(rtype,str(rtype))
            results.append((label,name))
        elif rtype==16:
            try: results.append(("TXT",rdata[1:].decode(errors="replace")))
            except: pass
    return results

class NeonDNS:
    def __init__(self,domain,server="8.8.8.8"):
        self.domain=domain; self.server=server; self.found=[]

    def full_recon(self):
        print(f"\n{C}{B}[*] DNS Recon: {self.domain}  (server: {self.server}){E}\n")
        for qtype in["A","AAAA","NS","MX","TXT","SOA","CNAME"]:
            results=send_dns(self.domain,qtype,self.server)
            if results:
                print(f"  {Y}{qtype:<8}{E}",end="")
                for rtype,val in results:
                    print(f"  {G}{val}{E}",end="")
                    self.found.append({"type":qtype,"value":val})
                print()

    def subdomain_enum(self,wordlist=None):
        subs=wordlist or COMMON_SUBS
        print(f"\n{C}[*] Subdomain enumeration ({len(subs)} subdomains)...{E}")
        lock=threading.Lock(); found=[]
        def check(sub):
            fqdn=f"{sub}.{self.domain}"
            results=send_dns(fqdn,"A",self.server,timeout=1)
            if results:
                ips=[v for t,v in results if t=="A"]
                with lock:
                    found.append((fqdn,ips))
                    print(f"  {G}✓{E} {Y}{fqdn:<40}{E} {', '.join(ips)}")
        with ThreadPoolExecutor(max_workers=50) as ex:
            list(ex.map(check,subs))
        print(f"\n{C}[*] Found {len(found)} subdomains{E}")
        return found

    def zone_transfer(self):
        print(f"\n{Y}[~] Attempting zone transfer (AXFR)...{E}")
        ns_records=send_dns(self.domain,"NS",self.server)
        nameservers=[v for t,v in ns_records if t=="NS"]
        if not nameservers:
            print(f"  {R}[-] No NS records found{E}"); return
        for ns in nameservers:
            print(f"  Trying NS: {C}{ns}{E} ...",end=" ")
            try:
                ns_ip=socket.gethostbyname(ns)
                s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                s.settimeout(5); s.connect((ns_ip,53))
                pkt,qid=build_query(self.domain,252)  # AXFR=252
                s.send(struct.pack("!H",len(pkt))+pkt)
                data=b""
                s.settimeout(3)
                try:
                    while True:
                        chunk=s.recv(4096)
                        if not chunk: break
                        data+=chunk
                except: pass
                s.close()
                if len(data)>20:
                    print(f"{R}VULNERABLE! Zone transfer succeeded ({len(data)} bytes){E}")
                else: print(f"{G}Refused{E}")
            except Exception as ex: print(f"{Y}Error: {ex}{E}")

    def detect_tunneling(self,queries):
        """Detect DNS tunneling patterns in a list of query names"""
        print(f"\n{Y}[~] DNS Tunneling Detection...{E}")
        suspicious=[]
        for q in queries:
            labels=q.split(".")
            avg_len=sum(len(l) for l in labels)/max(len(labels),1)
            entropy=len(set(q.lower()))/max(len(q),1)
            reasons=[]
            if avg_len>20: reasons.append(f"Long labels (avg {avg_len:.1f})")
            if entropy>0.7: reasons.append(f"High entropy ({entropy:.2f})")
            if len(q)>100: reasons.append(f"Very long FQDN ({len(q)} chars)")
            if reasons:
                suspicious.append((q,reasons))
                print(f"  {R}⚠{E} {q[:60]}")
                for r in reasons: print(f"    → {r}")
        if not suspicious: print(f"  {G}No tunneling patterns detected{E}")

def main():
    import argparse
    ap=argparse.ArgumentParser(description="NeonDNS - DNS Security Tool")
    ap.add_argument("domain",help="Target domain")
    ap.add_argument("--server",default="8.8.8.8",help="DNS server")
    ap.add_argument("--sub",action="store_true",help="Subdomain enumeration")
    ap.add_argument("--axfr",action="store_true",help="Zone transfer attempt")
    ap.add_argument("--all",action="store_true",help="Full recon")
    args=ap.parse_args()
    nd=NeonDNS(args.domain,args.server)
    print(f"{C}{B}NeonDNS v1.0  |  NeonOS DNS Security Tool{E}")
    nd.full_recon()
    if args.sub or args.all: nd.subdomain_enum()
    if args.axfr or args.all: nd.zone_transfer()
if __name__=="__main__": main()
