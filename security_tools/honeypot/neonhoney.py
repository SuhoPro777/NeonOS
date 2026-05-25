#!/usr/bin/env python3
"""NeonHoney - Multi-Protocol Honeypot v1.0"""
import socket,threading,sys,json,os
from datetime import datetime
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m";DIM="\033[38;2;100;100;120m"
BANNER=f"{Y}{B}\n  NeonHoney v1.0 — Multi-Protocol Honeypot\n{E}"
log_entries=[]; lock=threading.Lock()

def log_event(proto, src_ip, src_port, data=""):
    ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry={"time":ts,"proto":proto,"src":src_ip,"port":src_port,"data":data[:200]}
    with lock:
        log_entries.append(entry)
        print(f"\n{R}{B}[ALERT]{E} {ts} {Y}{proto}{E} {src_ip}:{src_port}")
        if data: print(f"  {DIM}{data[:100]}{E}")

def fake_ssh_server(port=2222):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    try:
        srv.bind(("0.0.0.0",port)); srv.listen(10)
        print(f"{G}[+] SSH honeypot on port {port}{E}")
    except OSError as e: print(f"{R}[-] SSH port {port}: {e}{E}"); return
    while True:
        try:
            conn,addr=srv.accept()
            threading.Thread(target=handle_ssh,args=(conn,addr),daemon=True).start()
        except: break

def handle_ssh(conn,addr):
    try:
        conn.send(b"SSH-2.0-OpenSSH_7.4p1 Ubuntu-10\r\n")
        data=b""
        conn.settimeout(10)
        try:
            while True:
                chunk=conn.recv(1024)
                if not chunk: break
                data+=chunk
        except: pass
        log_event("SSH",addr[0],addr[1],data.hex() if data else "(handshake)")
    finally: conn.close()

def fake_http_server(port=8080):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    try:
        srv.bind(("0.0.0.0",port)); srv.listen(10)
        print(f"{G}[+] HTTP honeypot on port {port}{E}")
    except OSError as e: print(f"{R}[-] HTTP port {port}: {e}{E}"); return
    while True:
        try:
            conn,addr=srv.accept()
            threading.Thread(target=handle_http,args=(conn,addr),daemon=True).start()
        except: break

def handle_http(conn,addr):
    try:
        conn.settimeout(5); req=b""
        try:
            while True:
                chunk=conn.recv(4096)
                if not chunk or b"\r\n\r\n" in req: break
                req+=chunk
        except: pass
        req_str=req.decode(errors="replace")
        log_event("HTTP",addr[0],addr[1],req_str[:200])
        # Send fake admin panel
        body=b"""<html><head><title>Admin Panel</title></head><body>
<h2>Admin Login</h2><form><input name=user placeholder=Username>
<input type=password name=pass placeholder=Password>
<button>Login</button></form></body></html>"""
        resp=f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nServer: Apache/2.4.41\r\n\r\n".encode()+body
        conn.send(resp)
    finally: conn.close()

def fake_ftp_server(port=2121):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    try:
        srv.bind(("0.0.0.0",port)); srv.listen(10)
        print(f"{G}[+] FTP honeypot on port {port}{E}")
    except OSError as e: print(f"{R}[-] FTP port {port}: {e}{E}"); return
    while True:
        try:
            conn,addr=srv.accept()
            threading.Thread(target=handle_ftp,args=(conn,addr),daemon=True).start()
        except: break

def handle_ftp(conn,addr):
    try:
        conn.send(b"220 FTP Server Ready\r\n"); captured=[]
        conn.settimeout(30)
        while True:
            try:
                line=b""
                while not line.endswith(b"\n"):
                    c=conn.recv(1); 
                    if not c: raise ConnectionError
                    line+=c
                line=line.decode(errors="replace").strip()
                captured.append(line)
                if line.upper().startswith("USER"): conn.send(b"331 Password required\r\n")
                elif line.upper().startswith("PASS"):
                    log_event("FTP",addr[0],addr[1]," | ".join(captured))
                    conn.send(b"530 Login incorrect\r\n"); break
                elif line.upper()=="QUIT": conn.send(b"221 Goodbye\r\n"); break
                else: conn.send(b"502 Command not implemented\r\n")
            except: break
    finally: conn.close()

def fake_telnet_server(port=2323):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    try:
        srv.bind(("0.0.0.0",port)); srv.listen(10)
        print(f"{G}[+] Telnet honeypot on port {port}{E}")
    except OSError as e: print(f"{R}[-] Telnet port {port}: {e}{E}"); return
    while True:
        try:
            conn,addr=srv.accept()
            threading.Thread(target=handle_telnet,args=(conn,addr),daemon=True).start()
        except: break

def handle_telnet(conn,addr):
    try:
        conn.send(b"\r\nLogin: "); user=b""
        conn.settimeout(10)
        try:
            while not user.endswith(b"\n"): user+=conn.recv(1)
            conn.send(b"Password: "); pw=b""
            while not pw.endswith(b"\n"): pw+=conn.recv(1)
        except: pass
        captured=f"user={user.decode(errors='replace').strip()} pass={pw.decode(errors='replace').strip()}"
        log_event("Telnet",addr[0],addr[1],captured)
        conn.send(b"\r\nLogin incorrect\r\n")
    finally: conn.close()

def save_logs(path="honeypot_log.json"):
    with lock:
        with open(path,"w") as f: json.dump(log_entries,f,indent=2)
    print(f"{G}[+] Saved {len(log_entries)} events to {path}{E}")

def main():
    import argparse
    parser=argparse.ArgumentParser(description="NeonHoney")
    parser.add_argument("--ssh-port",type=int,default=2222)
    parser.add_argument("--http-port",type=int,default=8888)
    parser.add_argument("--ftp-port",type=int,default=2121)
    parser.add_argument("--telnet-port",type=int,default=2323)
    parser.add_argument("--log",default="honeypot_log.json")
    args=parser.parse_args()
    print(BANNER)
    for fn,port in[(fake_ssh_server,args.ssh_port),(fake_http_server,args.http_port),
                   (fake_ftp_server,args.ftp_port),(fake_telnet_server,args.telnet_port)]:
        threading.Thread(target=fn,args=(port,),daemon=True).start()
    print(f"\n{C}[*] All honeypots running. Ctrl+C to stop & save log.{E}\n")
    try:
        while True:
            import time; time.sleep(5)
    except KeyboardInterrupt:
        print(f"\n{C}[*] Stopping...{E}")
        save_logs(args.log)

if __name__=="__main__": main()
