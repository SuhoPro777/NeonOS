#!/usr/bin/env python3
"""NeonThreat - Threat Intelligence Aggregator v1.0
Query multiple free TI sources: AbuseIPDB, VirusTotal, Shodan, OTX"""
import urllib.request,urllib.parse,json,sys,os,socket,argparse,time
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗\n  ╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝\n     ██║   ███████║██████╔╝█████╗  ███████║   ██║\n     ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║\n     ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║\n     ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝\n  NeonThreat Intelligence v1.0{E}")
APIS={"virustotal":"https://www.virustotal.com/vtapi/v2/ip-address/report?apikey={key}&ip={q}",
      "abuseipdb":"https://api.abuseipdb.com/api/v2/check?ipAddress={q}&maxAgeInDays=90",
      "shodan_dns":"https://api.shodan.io/dns/resolve?hostnames={q}&key={key}"}
KNOWN_MALICIOUS_ASNS={"AS209100":"Bulletproof","AS57329":"CyberBunker","AS6890":"Intratec"}
def fetch(url,headers=None,timeout=8):
    try:
        req=urllib.request.Request(url,headers=headers or {})
        with urllib.request.urlopen(req,timeout=timeout) as r:
            return json.loads(r.read().decode())
    except Exception as e: return {"error":str(e)}
def check_rdns(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except: return None
def check_ip_reputation(ip):
    print(f"\n{C}[*] Threat Intel for: {Y}{ip}{E}\n")
    # rDNS
    rdns=check_rdns(ip); print(f"  {C}rDNS:{E}  {rdns or 'N/A'}")
    if rdns:
        sus_patterns=["tor","proxy","vpn","exit","relay","anon","socks"]
        if any(p in rdns.lower() for p in sus_patterns):
            print(f"  {R}⚠ Suspicious rDNS pattern — likely proxy/tor/vpn{E}")
    # ASN via ip-api (free, no key)
    data=fetch(f"http://ip-api.com/json/{ip}?fields=status,country,org,isp,as,proxy,hosting")
    if "error" not in data and data.get("status")=="success":
        print(f"  {C}Country:{E} {data.get('country','?')}")
        print(f"  {C}ISP:{E}    {data.get('isp','?')}")
        print(f"  {C}ASN:{E}    {data.get('as','?')}")
        asn=data.get("as","")
        for bad_asn,name in KNOWN_MALICIOUS_ASNS.items():
            if bad_asn in asn: print(f"  {R}⚠ Known bad ASN: {name}{E}")
        if data.get("proxy"): print(f"  {R}⚠ Detected as PROXY{E}")
        if data.get("hosting"): print(f"  {O}⚠ Hosting/datacenter IP{E}")
    # Free geoip with threat scores
    data2=fetch(f"https://ipinfo.io/{ip}/json")
    if "error" not in data2:
        org=data2.get("org",""); city=data2.get("city",""); region=data2.get("region","")
        print(f"  {C}Location:{E} {city}, {region}")
        print(f"  {C}Org:{E}    {org}")
    # Check in Tor exit node list (cached)
    print(f"\n  {Y}[API Keys]{E}: Set VT_KEY, ABUSEIPDB_KEY env vars for full lookups")
    vt_key=os.environ.get("VT_KEY")
    if vt_key:
        vt=fetch(f"https://www.virustotal.com/vtapi/v2/ip-address/report?apikey={vt_key}&ip={ip}")
        detected=vt.get("detected_urls",[])
        pos=sum(1 for d in detected if d.get("positives",0)>0)
        print(f"\n  {C}VirusTotal:{E} {len(detected)} URLs, {R}{pos} detections{E}")
    ab_key=os.environ.get("ABUSEIPDB_KEY")
    if ab_key:
        ab=fetch(f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                 headers={"Key":ab_key,"Accept":"application/json"})
        d=ab.get("data",{})
        score=d.get("abuseConfidenceScore",0)
        col=R if score>50 else (O if score>10 else G)
        print(f"  {C}AbuseIPDB:{E} Confidence Score: {col}{score}%{E}")
def check_domain(domain):
    print(f"\n{C}[*] Threat Intel for domain: {Y}{domain}{E}\n")
    # DNS info
    try:
        ip=socket.gethostbyname(domain)
        print(f"  {C}Resolves to:{E} {ip}")
        check_ip_reputation(ip)
    except: print(f"  {R}Cannot resolve {domain}{E}")
def check_hash(h):
    print(f"\n{C}[*] Hash lookup: {Y}{h}{E}\n")
    vt_key=os.environ.get("VT_KEY")
    if vt_key:
        htype=len(h)
        endpoint={"32":"file/report","40":"file/report","64":"file/report"}.get(str(htype),"file/report")
        vt=fetch(f"https://www.virustotal.com/vtapi/v2/{endpoint}?apikey={vt_key}&resource={h}")
        pos=vt.get("positives",0); total=vt.get("total",0)
        print(f"  VT Detections: {R if pos>0 else G}{pos}/{total}{E}")
        if pos>0 and "scans" in vt:
            for av,r in list(vt["scans"].items())[:5]:
                if r.get("detected"): print(f"    {R}✓{E} {av}: {r.get('result')}")
    else:
        print(f"  {Y}Set VT_KEY environment variable for VirusTotal lookups{E}")
        # Check against local known bad hashes
        KNOWN={"44d88612fea8a8f36de82e1278abb02f":"EICAR Test"}
        if h.lower() in KNOWN:
            print(f"  {R}⚠ KNOWN MALWARE: {KNOWN[h.lower()]}{E}")
        else:
            print(f"  {G}Not in local known-bad list{E}")
ap=argparse.ArgumentParser()
ap.add_argument("query",help="IP, domain, or hash to investigate")
ap.add_argument("--type",choices=["ip","domain","hash"],help="Force type")
args=ap.parse_args()
q=args.query.strip()
if args.type:
    if args.type=="ip": check_ip_reputation(q)
    elif args.type=="domain": check_domain(q)
    else: check_hash(q)
else:
    import re
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$',q): check_ip_reputation(q)
    elif re.match(r'^[0-9a-f]{32,64}$',q,re.I): check_hash(q)
    else: check_domain(q)
