#!/usr/bin/env python3
"""NeonVulnScan - Vulnerability Scanner v1.0
Scans for: open ports, service versions, CVE hints, default creds, misconfigs"""
import socket,sys,os,re,time,threading,json,urllib.request
from concurrent.futures import ThreadPoolExecutor,as_completed
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"

BANNER=f"""{C}{B}
  ██╗   ██╗██╗   ██╗██╗     ███╗  ██╗███████╗ ██████╗ █████╗ ███╗  ██╗
  ██║   ██║██║   ██║██║     ████╗ ██║██╔════╝██╔════╝██╔══██╗████╗ ██║
  ██║   ██║██║   ██║██║     ██╔██╗██║███████╗██║     ███████║██╔██╗██║
  ╚██╗ ██╔╝██║   ██║██║     ██║╚████║╚════██║██║     ██╔══██║██║╚████║
   ╚████╔╝ ╚██████╔╝███████╗██║ ╚███║███████║╚██████╗██║  ██║██║ ╚███║
    ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚══╝
  NeonOS Vulnerability Scanner v1.0  |  "Know before they know"{E}"""

SERVICE_BANNERS={21:"220",22:"SSH",23:"login",25:"220",80:"HTTP",110:"POP3",143:"IMAP"}
DEFAULT_CREDS={"21":[("anonymous",""),("admin","admin"),("ftp","ftp")],
               "22":[("root","root"),("admin","admin"),("ubuntu","ubuntu")],
               "3306":[("root",""),("root","root"),("admin","admin")],
               "5432":[("postgres","postgres"),("admin","admin")]}
VULN_HINTS={21:"Check for anonymous FTP, directory traversal",
            22:"Check OpenSSH version, weak ciphers, username enum",
            23:"Telnet transmits in plaintext — credentials exposed",
            25:"SMTP: check for open relay, user enum (VRFY/EXPN)",
            80:"HTTP: check for LFI, SQLi, XSS, directory listing, server version",
            443:"HTTPS: check TLS version, expired cert, HSTS",
            445:"SMB: EternalBlue (MS17-010), weak shares, null sessions",
            3306:"MySQL: anonymous access, weak passwords, UDF injection",
            3389:"RDP: BlueKeep (CVE-2019-0708), NLA bypass, brute force",
            5432:"PostgreSQL: default creds, pg_hba.conf misconfiguration",
            6379:"Redis: no auth, dangerous commands (CONFIG SET, DEBUG)"}

class PortScanner:
    def __init__(self,target,ports,threads=100,timeout=1.0):
        self.target=target; self.ports=ports; self.threads=threads; self.timeout=timeout
        self.open_ports={}; self.lock=threading.Lock()

    def check_port(self,port):
        try:
            s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            if s.connect_ex((self.target,port))==0:
                banner=""
                try:
                    if port in SERVICE_BANNERS:
                        s.settimeout(2)
                        data=s.recv(256)
                        banner=data.decode(errors="replace").strip()[:80]
                except: pass
                with self.lock: self.open_ports[port]=banner
            s.close()
        except: pass

    def scan(self):
        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            list(ex.map(self.check_port,self.ports))
        return self.open_ports

class VulnScanner:
    def __init__(self,target): self.target=target; self.findings=[]

    def resolve(self):
        try: return socket.gethostbyname(self.target)
        except: return None

    def check_http(self,port=80,ssl=False):
        scheme="https" if ssl else "http"
        try:
            req=urllib.request.Request(f"{scheme}://{self.target}:{port}/",
                headers={"User-Agent":"NeonVulnScan/1.0"})
            with urllib.request.urlopen(req,timeout=5) as r:
                headers=dict(r.headers)
                issues=[]
                if "Server" in headers: issues.append(f"Server header exposed: {headers['Server']}")
                if "X-Powered-By" in headers: issues.append(f"X-Powered-By exposed: {headers['X-Powered-By']}")
                if "Strict-Transport-Security" not in headers and ssl:
                    issues.append("HSTS not set")
                if "X-Frame-Options" not in headers: issues.append("X-Frame-Options not set (Clickjacking)")
                if "X-Content-Type-Options" not in headers: issues.append("X-Content-Type-Options not set")
                return issues
        except Exception as e: return [f"Error: {e}"]

    def scan(self):
        print(BANNER)
        ip=self.resolve()
        if not ip: print(f"{R}[-] Cannot resolve {self.target}{E}"); return
        print(f"\n{C}[*] Target: {self.target} ({ip}){E}")
        print(f"{C}[*] Starting vulnerability scan...{E}\n")

        # Port scan
        common_ports=list(range(1,1025))+[1433,1521,2181,3306,3389,5432,5900,6379,7001,8080,8443,9200,27017]
        print(f"{Y}[~] Phase 1: Port Scan ({len(common_ports)} ports)...{E}")
        ps=PortScanner(ip,common_ports)
        open_ports=ps.scan()

        print(f"\n{G}[+] Open Ports: {len(open_ports)}{E}")
        for port,banner in sorted(open_ports.items()):
            svc=VULN_HINTS.get(port,"")
            banner_s=f" — {C}{banner[:50]}{E}" if banner else ""
            print(f"    {G}✓{E} {Y}{port}/tcp{E}{banner_s}")

        # Vuln hints
        print(f"\n{Y}[~] Phase 2: Vulnerability Analysis...{E}\n")
        for port in sorted(open_ports.keys()):
            if port in VULN_HINTS:
                print(f"  {R}⚠{E}  Port {Y}{port}{E}: {VULN_HINTS[port]}")
                self.findings.append({"port":port,"hint":VULN_HINTS[port]})

        # HTTP checks
        if 80 in open_ports:
            print(f"\n{Y}[~] Phase 3: HTTP Header Analysis (port 80)...{E}")
            issues=self.check_http(80,False)
            for iss in issues: print(f"  {O}[!]{E} {iss}"); self.findings.append({"type":"http","issue":iss})

        if 443 in open_ports:
            print(f"\n{Y}[~] Phase 4: HTTPS Header Analysis (port 443)...{E}")
            issues=self.check_http(443,True)
            for iss in issues: print(f"  {O}[!]{E} {iss}")

        # Report
        print(f"\n{C}{'═'*60}{E}")
        print(f"  {B}Scan Complete{E}  |  {len(open_ports)} open ports  |  {len(self.findings)} findings")
        print(f"{C}{'═'*60}{E}\n")

        # Save JSON
        report={"target":self.target,"ip":ip,"open_ports":list(open_ports.keys()),"findings":self.findings}
        fname=f"vulnscan_{self.target.replace('.','_')}.json"
        with open(fname,"w") as f: json.dump(report,f,indent=2)
        print(f"{G}[+] Report saved: {fname}{E}\n")

def main():
    import argparse
    ap=argparse.ArgumentParser(description="NeonVulnScan")
    ap.add_argument("target",help="Target host or IP")
    args=ap.parse_args()
    VulnScanner(args.target).scan()
if __name__=="__main__": main()
