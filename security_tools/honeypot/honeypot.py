#!/usr/bin/env python3
"""NeonHoneypot - Multi-Port Deception Honeypot v1.0
Fake SSH, HTTP, FTP, Telnet services that log attacker activity"""
import socket,threading,time,json,os,datetime,sys,logging
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";B="\033[1m";E="\033[0m"
LOG_FILE="honeypot_events.json"; events=[]; lock=threading.Lock()

def log_event(service,ip,port,data):
    ev={"time":datetime.datetime.now().isoformat(),"service":service,"attacker_ip":ip,
        "attacker_port":port,"data":data[:500] if isinstance(data,str) else str(data)[:500]}
    with lock:
        events.append(ev)
        with open(LOG_FILE,"a") as f: f.write(json.dumps(ev)+"\n")
    print(f"  {R}[{service}]{E} {Y}{ip}:{port}{E} → {G}{str(data)[:80]}{E}")

def fake_ssh(ip,port=2222):
    """Fake SSH server — log banner grabs and auth attempts"""
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind((ip,port)); srv.listen(10)
    print(f"{G}[+] SSH honeypot on :{port}{E}")
    while True:
        try:
            conn,addr=srv.accept()
            def handle(conn,addr):
                try:
                    conn.settimeout(10)
                    conn.send(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
                    data=conn.recv(256)
                    log_event("SSH",addr[0],addr[1],data.hex())
                    # Send fake key exchange init
                    conn.send(b"\x00"*100)
                    time.sleep(2)
                except: pass
                finally: conn.close()
            threading.Thread(target=handle,args=(conn,addr),daemon=True).start()
        except: time.sleep(0.1)

def fake_http(ip,port=8080):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind((ip,port)); srv.listen(20)
    print(f"{G}[+] HTTP honeypot on :{port}{E}")
    RESP=b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\nContent-Type: text/html\r\n\r\n<html><body><h1>Admin Panel</h1><form action='/login' method='post'><input name='user'><input name='pass' type='password'><button>Login</button></form></body></html>"
    while True:
        try:
            conn,addr=srv.accept()
            def handle(conn,addr):
                try:
                    conn.settimeout(5); req=conn.recv(4096).decode(errors="replace")
                    log_event("HTTP",addr[0],addr[1],req[:300])
                    conn.send(RESP)
                except: pass
                finally: conn.close()
            threading.Thread(target=handle,args=(conn,addr),daemon=True).start()
        except: time.sleep(0.1)

def fake_ftp(ip,port=21):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind((ip,port)); srv.listen(10)
    print(f"{G}[+] FTP honeypot on :{port}{E}")
    while True:
        try:
            conn,addr=srv.accept()
            def handle(conn,addr):
                try:
                    conn.settimeout(15)
                    conn.send(b"220 ProFTPD 1.3.7 Server ready\r\n")
                    creds={}
                    for _ in range(5):
                        cmd=conn.recv(256).decode(errors="replace").strip()
                        if not cmd: break
                        log_event("FTP",addr[0],addr[1],cmd)
                        if cmd.upper().startswith("USER"):
                            creds["user"]=cmd[5:]; conn.send(b"331 Password required\r\n")
                        elif cmd.upper().startswith("PASS"):
                            creds["pass"]=cmd[5:]; log_event("FTP-CRED",addr[0],addr[1],str(creds))
                            conn.send(b"530 Login incorrect\r\n")
                        elif cmd.upper()=="QUIT":
                            conn.send(b"221 Goodbye.\r\n"); break
                        else: conn.send(b"530 Not logged in\r\n")
                except: pass
                finally: conn.close()
            threading.Thread(target=handle,args=(conn,addr),daemon=True).start()
        except: time.sleep(0.1)

def fake_telnet(ip,port=23):
    srv=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind((ip,port)); srv.listen(10)
    print(f"{G}[+] Telnet honeypot on :{port}{E}")
    while True:
        try:
            conn,addr=srv.accept()
            def handle(conn,addr):
                try:
                    conn.settimeout(15)
                    conn.send(b"\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x01Ubuntu 20.04 LTS\r\nlogin: ")
                    user=conn.recv(64).decode(errors="replace").strip()
                    conn.send(b"Password: ")
                    pw=conn.recv(64).decode(errors="replace").strip()
                    log_event("TELNET",addr[0],addr[1],f"user={user} pass={pw}")
                    conn.send(b"Login incorrect\r\n")
                except: pass
                finally: conn.close()
            threading.Thread(target=handle,args=(conn,addr),daemon=True).start()
        except: time.sleep(0.1)

def stats():
    while True:
        time.sleep(30)
        with lock:
            from collections import Counter
            ips=Counter(e["attacker_ip"] for e in events)
            svcs=Counter(e["service"] for e in events)
            print(f"\n{C}[Honeypot Stats]{E} Total: {Y}{len(events)}{E}  "
                  f"IPs: {len(ips)}  Top: {ips.most_common(3)}")

import argparse
ap=argparse.ArgumentParser()
ap.add_argument("--bind",default="0.0.0.0"); ap.add_argument("--ssh-port",type=int,default=2222)
ap.add_argument("--http-port",type=int,default=8080); ap.add_argument("--ftp-port",type=int,default=2121)
ap.add_argument("--telnet-port",type=int,default=2323)
args=ap.parse_args()
print(f"{C}{B}\n  NeonHoneypot v1.0  |  Deception Defense Platform{E}\n")
for fn,port in[(fake_ssh,args.ssh_port),(fake_http,args.http_port),(fake_ftp,args.ftp_port),(fake_telnet,args.telnet_port)]:
    t=threading.Thread(target=fn,args=(args.bind,port),daemon=True); t.start()
threading.Thread(target=stats,daemon=True).start()
print(f"\n{Y}[*] All honeypots active. Logging to {LOG_FILE}. Ctrl+C to stop.{E}\n")
try:
    while True: time.sleep(1)
except KeyboardInterrupt:
    print(f"\n{C}[*] Honeypot stopped. {len(events)} events logged to {LOG_FILE}{E}")
