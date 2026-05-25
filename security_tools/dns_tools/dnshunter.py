#!/usr/bin/env python3
"""DNSHunter - DNS Recon, Enumeration & Zone Transfer Tool v1.0"""
import socket,sys,subprocess,threading,queue,json,time
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  DNSHunter v1.0 — DNS Reconnaissance & Enumeration\n{E}"

RECORD_TYPES=["A","AAAA","MX","NS","TXT","SOA","CNAME","SRV","PTR","CAA","DMARC","SPF"]
COMMON_SUBS=["www","mail","smtp","pop","imap","ftp","vpn","api","dev","staging","beta",
             "test","admin","portal","dashboard","app","blog","shop","store","cdn","static",
             "media","img","images","assets","files","upload","download","remote","office",
             "intranet","internal","corp","m","mobile","wap","secure","login","auth","sso",
             "ldap","exchange","autodiscover","webmail","cpanel","whm","plesk","ns1","ns2"]

def dns_query(domain, record_type="A"):
    """Query DNS record using system resolver"""
    results=[]
    try:
        if record_type=="A":
            answers=socket.getaddrinfo(domain,None,socket.AF_INET)
            results=[a[4][0] for a in answers]
        elif record_type=="AAAA":
            answers=socket.getaddrinfo(domain,None,socket.AF_INET6)
            results=[a[4][0] for a in answers]
        else:
            # Fall back to dig/host
            out=subprocess.check_output(["dig","+short",record_type,domain],
                timeout=5,stderr=subprocess.DEVNULL).decode().strip()
            results=[l for l in out.split("\n") if l]
    except subprocess.CalledProcessError: pass
    except FileNotFoundError: # dig not available
        try:
            out=subprocess.check_output(["host","-t",record_type,domain],
                timeout=5,stderr=subprocess.DEVNULL).decode()
            results=[out]
        except: pass
    except Exception: pass
    return results

def zone_transfer(domain, nameserver):
    """Attempt DNS zone transfer (AXFR)"""
    print(f"{C}[*] Attempting zone transfer: {domain} via {nameserver}{E}")
    try:
        out=subprocess.check_output(["dig","AXFR",domain,f"@{nameserver}"],
            timeout=10,stderr=subprocess.DEVNULL).decode()
        if "Transfer failed" in out or not out.strip():
            print(f"{Y}[i] Zone transfer refused by {nameserver}{E}")
            return []
        records=[l for l in out.split("\n") if l and not l.startswith(";")]
        if records:
            print(f"{G}[+] Zone transfer SUCCESS! {len(records)} records:{E}")
            for r in records[:50]: print(f"  {r}")
        return records
    except FileNotFoundError:
        print(f"{Y}[i] 'dig' not installed — cannot attempt zone transfer{E}"); return []
    except Exception as e:
        print(f"{R}[-] Zone transfer failed: {e}{E}"); return []

def subdomain_enum(domain, wordlist=None, threads=50):
    """Brute-force subdomain enumeration"""
    subs=wordlist or COMMON_SUBS
    found=[]; q=queue.Queue()
    for s in subs: q.put(s)
    lock=threading.Lock()

    def worker():
        while not q.empty():
            try: sub=q.get_nowait()
            except: break
            fqdn=f"{sub}.{domain}"
            ips=dns_query(fqdn,"A")
            if ips:
                with lock:
                    found.append({"sub":fqdn,"ips":ips})
                    print(f"  {G}[+]{E} {C}{fqdn:<45}{E} {', '.join(ips)}")
            q.task_done()

    workers=[threading.Thread(target=worker,daemon=True) for _ in range(min(threads,len(subs)))]
    for w in workers: w.start()
    q.join()
    return found

def reverse_dns(ip):
    """Reverse DNS lookup"""
    try:
        host=socket.gethostbyaddr(ip)[0]
        return host
    except: return None

def full_recon(domain):
    print(BANNER)
    print(f"{B}{C}  ─── DNS Reconnaissance: {domain} ───{E}\n")

    # Standard records
    print(f"{Y}[+] DNS Records:{E}")
    for rtype in RECORD_TYPES:
        results=dns_query(domain,rtype)
        if results:
            for r in results:
                print(f"  {C}{rtype:<8}{E} {r}")

    # Nameservers
    ns_servers=dns_query(domain,"NS")
    print(f"\n{Y}[+] Attempting zone transfers...{E}")
    for ns in ns_servers:
        ns_ip=dns_query(ns.rstrip("."),"A")
        target=ns_ip[0] if ns_ip else ns.rstrip(".")
        zone_transfer(domain,target)

    # Subdomain enum
    print(f"\n{Y}[+] Subdomain enumeration ({len(COMMON_SUBS)} probes)...{E}")
    found=subdomain_enum(domain)

    # Summary
    print(f"\n{C}{'═'*55}{E}")
    print(f"  Subdomains found: {G}{len(found)}{E}")
    print(f"  Nameservers:      {G}{len(ns_servers)}{E}")
    print(f"{C}{'═'*55}{E}\n")

def main():
    import argparse
    parser=argparse.ArgumentParser(description="DNSHunter")
    parser.add_argument("domain",nargs="?",help="Target domain")
    parser.add_argument("-s","--sub",action="store_true",help="Subdomain enum only")
    parser.add_argument("-z","--zone",help="Zone transfer (specify NS)")
    parser.add_argument("-r","--reverse",help="Reverse lookup for IP")
    parser.add_argument("-w","--wordlist",help="Custom subdomain wordlist file")
    args=parser.parse_args()
    if not args.domain and not args.reverse: print(BANNER); parser.print_help(); return
    if args.reverse:
        print(BANNER); host=reverse_dns(args.reverse)
        print(f"  {args.reverse} -> {G}{host or 'no PTR record'}{E}"); return
    custom_subs=None
    if args.wordlist:
        with open(args.wordlist) as f: custom_subs=[l.strip() for l in f if l.strip()]
    if args.zone: zone_transfer(args.domain,args.zone)
    elif args.sub:
        print(BANNER); print(f"{C}[*] Subdomain enum: {args.domain}{E}\n")
        subdomain_enum(args.domain,custom_subs)
    else: full_recon(args.domain)

if __name__=="__main__": main()
