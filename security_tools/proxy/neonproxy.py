#!/usr/bin/env python3
"""NeonProxy - HTTP/HTTPS Intercepting Proxy v1.0 (like Burp Lite)"""
import socket,threading,sys,ssl,re,base64,json
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{C}{B}\n  NeonProxy v1.0 — HTTP/S Intercepting Proxy\n  [Configure browser proxy: 127.0.0.1:8888]\n{E}"

history=[]; intercept_mode=False; lock=threading.Lock()

def parse_headers(raw):
    lines=raw.split(b"\r\n"); hdrs={}
    for line in lines[1:]:
        if b":" in line:
            k,v=line.split(b":",1); hdrs[k.decode().lower().strip()]=v.decode().strip()
    return hdrs

def log_request(method,host,path,status,size,body_preview=""):
    ts=datetime.now().strftime("%H:%M:%S")
    with lock:
        entry={"ts":ts,"method":method,"host":host,"path":path,"status":status,"size":size}
        history.append(entry)
        col=G if str(status).startswith("2") else Y if str(status).startswith("3") else R
        print(f"  {DIM}{ts}{E} {C}{method:<6}{E} {host}{path[:40]} {col}{status}{E} {DIM}{size}B{E}")
        if body_preview: print(f"    {DIM}{body_preview[:60]}{E}")

def handle_client(client_sock,client_addr):
    try:
        req=b""
        client_sock.settimeout(10)
        try:
            while True:
                chunk=client_sock.recv(4096)
                if not chunk: break
                req+=chunk
                if b"\r\n\r\n" in req: break
        except: pass
        if not req: return
        first_line=req.split(b"\r\n")[0].decode(errors="replace")
        parts=first_line.split()
        if len(parts)<3: return
        method,url,proto=parts[0],parts[1],parts[2]

        # HTTPS CONNECT tunnel
        if method=="CONNECT":
            host_port=url.split(":")
            host=host_port[0]; port=int(host_port[1]) if len(host_port)>1 else 443
            client_sock.send(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            # Tunnel the connection
            try:
                remote=socket.socket(); remote.settimeout(10); remote.connect((host,port))
                def tunnel(src,dst):
                    try:
                        while True:
                            data=src.recv(4096)
                            if not data: break
                            dst.send(data)
                    except: pass
                t1=threading.Thread(target=tunnel,args=(client_sock,remote),daemon=True)
                t2=threading.Thread(target=tunnel,args=(remote,client_sock),daemon=True)
                t1.start(); t2.start(); t1.join(); t2.join()
            except: pass
            finally:
                try: remote.close()
                except: pass
            return

        # HTTP proxy
        if url.startswith("http://"):
            url_parts=url[7:]; slash=url_parts.find("/")
            if slash==-1: host_str=url_parts; path="/"
            else: host_str=url_parts[:slash]; path=url_parts[slash:]
            host_parts=host_str.split(":")
            host=host_parts[0]; port=int(host_parts[1]) if len(host_parts)>1 else 80
        else:
            host=req.split(b"\r\n")[1].split(b":")[1].strip().decode() if len(req.split(b"\r\n"))>1 else ""; port=80; path=url

        headers=parse_headers(req)
        body_start=req.find(b"\r\n\r\n")+4; body=req[body_start:]

        # Check for credentials/sensitive data in body
        if body and method in("POST","PUT"):
            body_str=body.decode(errors="replace").lower()
            if any(k in body_str for k in["password","passwd","token","secret","api_key"]):
                with lock: print(f"\n{R}{B}[CREDENTIAL INTERCEPTED]{E}")
                print(f"  Host: {host}  Method: {method}")
                print(f"  Body: {body[:100].decode(errors='replace')}\n")

        # Forward request
        try:
            remote=socket.socket(); remote.settimeout(10); remote.connect((host,port))
            # Rebuild request
            new_req=f"{method} {path} HTTP/1.1\r\n".encode()
            for line in req.split(b"\r\n")[1:]:
                if line.lower().startswith(b"proxy-"): continue
                new_req+=line+b"\r\n"
            remote.send(new_req)
            # Get response
            resp=b""
            try:
                while True:
                    chunk=remote.recv(4096)
                    if not chunk: break
                    resp+=chunk
            except: pass
            # Parse status
            status=0
            if resp:
                sl=resp.split(b"\r\n")[0].decode(errors="replace").split()
                if len(sl)>=2:
                    try: status=int(sl[1])
                    except: pass
            client_sock.send(resp)
            log_request(method,host,path,status,len(resp))
        except Exception as e:
            err=f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(str(e))}\r\n\r\n{e}".encode()
            try: client_sock.send(err)
            except: pass
        finally:
            try: remote.close()
            except: pass
    except: pass
    finally:
        try: client_sock.close()
        except: pass

def show_history(n=20):
    print(f"\n{B}Last {min(n,len(history))} requests:{E}")
    for e in history[-n:]:
        print(f"  {DIM}{e['ts']}{E} {C}{e['method']:<6}{E} {e['host']}{e['path'][:40]}")

def start_proxy(host="127.0.0.1",port=8888):
    print(BANNER)
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind((host,port)); srv.listen(100)
    print(f"{G}[+] Proxy listening on {host}:{port}{E}")
    print(f"{Y}[i] Set browser proxy to {host}:{port}{E}")
    print(f"{DIM}Commands: history, exit{E}\n")
    t=threading.Thread(target=lambda: _accept_loop(srv),daemon=True); t.start()
    try:
        while True:
            cmd=input(f"{C}proxy{E}> ").strip().lower()
            if cmd in("exit","quit"): break
            elif cmd.startswith("history"): show_history()
            elif cmd=="clear": history.clear(); print(f"{G}History cleared{E}")
    except(KeyboardInterrupt,EOFError): pass
    print(f"{C}[*] Proxy stopped. {len(history)} requests captured.{E}")

def _accept_loop(srv):
    while True:
        try:
            conn,addr=srv.accept()
            threading.Thread(target=handle_client,args=(conn,addr),daemon=True).start()
        except: break

def main():
    import argparse
    parser=argparse.ArgumentParser(description="NeonProxy")
    parser.add_argument("--host",default="127.0.0.1"); parser.add_argument("--port",type=int,default=8888)
    args=parser.parse_args(); start_proxy(args.host,args.port)

if __name__=="__main__": main()
