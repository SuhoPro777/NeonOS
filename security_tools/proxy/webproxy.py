#!/usr/bin/env python3
"""NeonProxy - Intercepting HTTP/HTTPS Proxy v1.0
Intercept, log, modify HTTP/HTTPS requests — educational Burp-lite"""
import socket,threading,ssl,re,datetime,json,sys,os,base64
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ██████╗ ██████╗  ██████╗ ██╗  ██╗██╗   ██╗\n  ██╔══██╗██╔══██╗██╔═══██╗╚██╗██╔╝╚██╗ ██╔╝\n  ██████╔╝██████╔╝██║   ██║ ╚███╔╝  ╚████╔╝\n  ██╔═══╝ ██╔══██╗██║   ██║ ██╔██╗   ╚██╔╝\n  ██║     ██║  ██║╚██████╔╝██╔╝ ██╗   ██║\n  ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝\n  NeonProxy Intercepting Proxy v1.0{E}")
LOG_FILE="proxy_requests.json"; log_lock=threading.Lock(); req_count=0
INJECTIONS=[]  # List of (pattern,replacement) tuples for response modification

def log_request(method,url,headers,body,response_code=None):
    global req_count; req_count+=1
    entry={"id":req_count,"time":datetime.datetime.now().isoformat(),
           "method":method,"url":url[:200],
           "headers":{k:v for k,v in headers.items() if k.lower() in
                     ("host","user-agent","cookie","authorization","content-type","referer")},
           "body_len":len(body) if body else 0,"status":response_code}
    # Flag interesting requests
    flags=[]
    if "authorization" in {k.lower():v for k,v in headers.items()}:
        flags.append("HAS_AUTH")
    if "cookie" in {k.lower():v for k,v in headers.items()}:
        flags.append("HAS_COOKIE")
    if body and any(kw in body.lower() for kw in["password=","passwd=","pass=","pwd="]):
        flags.append("CREDS_IN_BODY")
    if flags: entry["flags"]=flags
    col=R if "CREDS" in str(flags) else (Y if flags else G)
    print(f"  {col}[{req_count:>4}]{E} {method:<7} {Y}{url[:60]}{E}"
          +(f"  {R}{' '.join(flags)}{E}" if flags else ""))
    with log_lock:
        with open(LOG_FILE,"a") as f: f.write(json.dumps(entry)+"\n")

def parse_request_headers(data):
    try:
        header_end=data.find(b"\r\n\r\n")
        header_section=data[:header_end].decode(errors="replace") if header_end>0 else data[:500].decode(errors="replace")
        lines=header_section.split("\r\n")
        if not lines: return {},{},""
        req_line=lines[0]; headers={}
        for line in lines[1:]:
            if ":" in line:
                k,_,v=line.partition(":")
                headers[k.strip()]=v.strip()
        body=data[header_end+4:] if header_end>0 else b""
        return req_line,headers,body.decode(errors="replace")
    except: return "","",""

def forward(src,dst,size=8192):
    try:
        while True:
            data=src.recv(size)
            if not data: break
            dst.sendall(data)
    except: pass

def handle_client(conn,addr):
    try:
        data=conn.recv(65536)
        if not data: return
        req_line,headers,body=parse_request_headers(data)
        parts=req_line.split(" ")
        if len(parts)<2: return
        method=parts[0]; url=parts[1]
        host=headers.get("Host","")
        if method=="CONNECT":
            # HTTPS tunnel
            conn.send(b"HTTP/1.1 200 Connection established\r\n\r\n")
            target_host,_,target_port=host.partition(":")
            target_port=int(target_port) if target_port else 443
            log_request("CONNECT",f"https://{host}",headers,None)
            try:
                remote=socket.create_connection((target_host,target_port),timeout=10)
                t1=threading.Thread(target=forward,args=(conn,remote),daemon=True); t1.start()
                forward(remote,conn)
            except Exception as e: pass
        else:
            # HTTP
            if not host:
                m=re.match(r'https?://([^/]+)',url)
                if m: host=m.group(1)
            target_host=host.split(":")[0]
            target_port=int(host.split(":")[1]) if ":" in host else 80
            try:
                remote=socket.create_connection((target_host,target_port),timeout=10)
                remote.sendall(data)
                resp=b""
                remote.settimeout(5)
                try:
                    while True:
                        chunk=remote.recv(8192)
                        if not chunk: break
                        resp+=chunk
                except: pass
                remote.close()
                status_line=resp.split(b"\r\n")[0].decode(errors="replace")
                status_code=int(status_line.split(" ")[1]) if len(status_line.split(" "))>1 else 0
                log_request(method,url,headers,body,status_code)
                conn.sendall(resp)
            except Exception as ex: pass
    except Exception as ex: pass
    finally:
        try: conn.close()
        except: pass

def start_proxy(host="127.0.0.1",port=8888):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind((host,port)); srv.listen(100)
    print(f"\n{G}[+] Proxy listening on {host}:{port}{E}")
    print(f"{Y}[*] Configure browser proxy: {host}:{port}{E}")
    print(f"{Y}[*] Logging to: {LOG_FILE}{E}\n")
    print(f"  {'ID':>5}  {'Method':<7} URL")
    print("  "+"-"*65)
    try:
        while True:
            conn,addr=srv.accept()
            threading.Thread(target=handle_client,args=(conn,addr),daemon=True).start()
    except KeyboardInterrupt:
        print(f"\n{C}[*] Proxy stopped. {req_count} requests logged.{E}")

import argparse
ap=argparse.ArgumentParser()
ap.add_argument("--host",default="127.0.0.1")
ap.add_argument("-p","--port",type=int,default=8888)
args=ap.parse_args()
start_proxy(args.host,args.port)
