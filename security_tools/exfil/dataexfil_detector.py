#!/usr/bin/env python3
"""NeonExfilDetector - Data Exfiltration Detection v1.0
Monitors outbound traffic patterns for exfil: large uploads, DNS tunneling, beaconing"""
import os,sys,time,json,re,datetime,collections,threading,argparse
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ███████╗██╗  ██╗███████╗██╗██╗         ██████╗ ███████╗████████╗\n  ██╔════╝╚██╗██╔╝██╔════╝██║██║         ██╔══██╗██╔════╝╚══██╔══╝\n  █████╗   ╚███╔╝ █████╗  ██║██║         ██║  ██║█████╗     ██║\n  ██╔══╝   ██╔██╗ ██╔══╝  ██║██║         ██║  ██║██╔══╝     ██║\n  ███████╗██╔╝ ██╗██║     ██║███████╗    ██████╔╝███████╗   ██║\n  ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝    ╚═════╝ ╚══════╝   ╚═╝\n  NeonExfil Detector v1.0{E}")
BEACONING_THRESHOLD_SEC=5.0; LARGE_UPLOAD_BYTES=1024*1024; DNS_TUNNEL_LEN=60
class ExfilDetector:
    def __init__(self):
        self.connections=collections.defaultdict(list)
        self.dns_queries=collections.defaultdict(list)
        self.alerts=[]; self.lock=threading.Lock()
    def alert(self,severity,atype,detail):
        col={1:Y,2:O,3:R}.get(severity,C)
        ts=datetime.datetime.now().strftime("%H:%M:%S")
        print(f"  {col}[ALERT-{severity}]{E} {ts}  {Y}{atype}{E}: {detail[:100]}")
        self.alerts.append({"time":ts,"severity":severity,"type":atype,"detail":detail})
    def analyze_connection(self,src_ip,dst_ip,dst_port,bytes_sent,proto):
        with self.lock:
            key=(src_ip,dst_ip,dst_port)
            now=time.time()
            self.connections[key].append({"t":now,"bytes":bytes_sent})
            # Large upload detection
            recent=[c for c in self.connections[key] if now-c["t"]<3600]
            total=sum(c["bytes"] for c in recent)
            if total>LARGE_UPLOAD_BYTES:
                self.alert(2,"LARGE_UPLOAD",f"{src_ip}→{dst_ip}:{dst_port} {total//1024}KB in 1h")
            # Beaconing detection (regular intervals)
            if len(recent)>=5:
                intervals=[recent[i+1]["t"]-recent[i]["t"] for i in range(len(recent)-1)]
                avg_interval=sum(intervals)/len(intervals)
                variance=sum((x-avg_interval)**2 for x in intervals)/len(intervals)
                if variance<BEACONING_THRESHOLD_SEC and avg_interval<300:
                    self.alert(3,"BEACONING",f"{src_ip}→{dst_ip}:{dst_port} interval={avg_interval:.1f}s variance={variance:.2f}")
            # Unusual ports
            unusual_ports=[4444,8888,1337,31337,12345,54321,6666,7777,9999]
            if dst_port in unusual_ports:
                self.alert(2,"UNUSUAL_PORT",f"{src_ip}→{dst_ip}:{dst_port} (known C2 port)")
    def analyze_dns(self,query_name):
        with self.lock:
            labels=query_name.split(".")
            longest=max(len(l) for l in labels) if labels else 0
            entropy=len(set(query_name.lower()))/max(len(query_name),1)
            # DNS tunneling heuristics
            issues=[]
            if longest>DNS_TUNNEL_LEN: issues.append(f"Very long label ({longest} chars)")
            if entropy>0.72: issues.append(f"High entropy ({entropy:.2f})")
            if len(query_name)>120: issues.append(f"Long FQDN ({len(query_name)})")
            if re.search(r'^[0-9a-f]{20,}\.',query_name,re.I): issues.append("Hex-encoded subdomain")
            if re.search(r'^[A-Za-z0-9+/]{30,}',query_name): issues.append("Possible base64 subdomain")
            if issues:
                self.alert(3,"DNS_TUNNEL",f"{query_name[:60]}: {', '.join(issues)}")
                return True
            return False
    def monitor_connections_live(self,iface="eth0"):
        """Monitor via /proc/net/tcp for connection analysis"""
        print(f"{C}[*] Monitoring connections via /proc/net...{E}")
        seen=set()
        while True:
            try:
                with open("/proc/net/tcp") as f: tcp_data=f.readlines()
                with open("/proc/net/tcp6") as f: tcp6_data=f.readlines()
                for line in tcp_data[1:]+tcp6_data[1:]:
                    parts=line.split()
                    if len(parts)<4: continue
                    state=parts[3]
                    if state!="01": continue  # 01=ESTABLISHED
                    local=parts[1]; remote=parts[2]
                    def parse_addr(a):
                        if ":" not in a: return "?","0"
                        h,p=a.split(":")
                        try:
                            ip=".".join(str(int(h[i:i+2],16)) for i in range(6,-1,-2) if i+2<=len(h))
                            port=str(int(p,16))
                            return ip,port
                        except: return "?","0"
                    src_ip,src_port=parse_addr(local)
                    dst_ip,dst_port=parse_addr(remote)
                    conn_key=f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
                    if conn_key not in seen:
                        seen.add(conn_key)
                        if not dst_ip.startswith(("127","10","192.168","172.")):
                            self.analyze_connection(src_ip,dst_ip,int(dst_port),0,"TCP")
            except: pass
            time.sleep(5)
    def simulate_demo(self):
        """Demo mode: simulate detections"""
        print(f"\n{Y}[Demo Mode] Simulating exfil patterns...{E}\n")
        test_cases=[
            ("192.168.1.10","198.51.100.1",4444,512000,"TCP"),
            ("192.168.1.10","8.8.8.8",80,100,"TCP"),
        ]
        for _ in range(7):
            self.analyze_connection("192.168.1.10","198.51.100.1",443,1000,"TCP")
            time.sleep(0.1)
        dns_tests=["aGVsbG8gd29ybGQ.evil.com","QWxhZGRpbjpvcGVuIHNlc2FtZQ.tunnel.net","x"*65+".data.com","normal.google.com"]
        for d in dns_tests: self.analyze_dns(d)
        for args in test_cases: self.analyze_connection(*args)
ap=argparse.ArgumentParser()
ap.add_argument("--live",action="store_true",help="Live monitoring mode")
ap.add_argument("--demo",action="store_true",help="Demo mode")
ap.add_argument("--iface",default="eth0")
args=ap.parse_args()
det=ExfilDetector()
if args.demo: det.simulate_demo()
elif args.live:
    try: det.monitor_connections_live(args.iface)
    except KeyboardInterrupt: print(f"\n{C}[*] Stopped. {len(det.alerts)} alerts.{E}")
else: ap.print_help()
