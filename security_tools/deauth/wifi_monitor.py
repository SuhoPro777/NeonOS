#!/usr/bin/env python3
"""NeonWiFiMon - WiFi Network Monitor & Audit Tool v1.0
Passive WiFi monitoring: beacon frames, client tracking, rogue AP detection
NOTE: Requires monitor mode interface. Educational/authorized use only."""
import sys,os,struct,socket,time,json,datetime,threading,argparse,collections
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";R="\033[38;2;255;50;50m"
Y="\033[38;2;255;255;0m";O="\033[38;2;255;140;0m";B="\033[1m";E="\033[0m"
print(f"{C}{B}\n  ██╗    ██╗██╗███████╗██╗    ███╗   ███╗ ██████╗ ███╗\n  ██║    ██║██║██╔════╝██║    ████╗ ████║██╔═══██╗████╗\n  ██║ █╗ ██║██║█████╗  ██║    ██╔████╔██║██║   ██║██╔██╗\n  ██║███╗██║██║██╔══╝  ██║    ██║╚██╔╝██║██║   ██║██║╚██╗\n  ╚███╔███╔╝██║██║     ██║    ██║ ╚═╝ ██║╚██████╔╝██║ ╚██╗\n   ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝    ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚══╝\n  NeonWiFiMon - Passive WiFi Auditor v1.0{E}")

def mac_str(b): return ":".join(f"{x:02x}" for x in b)
def set_monitor(iface):
    os.system(f"ip link set {iface} down 2>/dev/null")
    os.system(f"iw dev {iface} set type monitor 2>/dev/null")
    os.system(f"ip link set {iface} up 2>/dev/null")

class WifiMonitor:
    def __init__(self,iface,whitelist=None):
        self.iface=iface; self.aps={}; self.clients={}
        self.whitelist=whitelist or []; self.alerts=[]; self.lock=threading.Lock()
        self.deauth_count=collections.defaultdict(int)

    def parse_beacon(self,frame):
        """Parse 802.11 beacon frame"""
        try:
            if len(frame)<36: return None
            # Radiotap header length
            rt_len=struct.unpack("<H",frame[2:4])[0]
            mgmt=frame[rt_len:]
            if len(mgmt)<24: return None
            fc=struct.unpack("<H",mgmt[0:2])[0]
            ftype=(fc>>2)&0x3f
            if ftype!=8: return None  # 8=beacon
            bssid=mac_str(mgmt[16:22])
            # Parse fixed params + tagged params
            tagged=mgmt[36:]
            ssid=""
            security="Open"
            channel=0
            i=0
            while i<len(tagged)-1:
                tag_id=tagged[i]; tag_len=tagged[i+1]
                tag_data=tagged[i+2:i+2+tag_len]
                if tag_id==0: # SSID
                    try: ssid=tag_data.decode(errors="replace")
                    except: ssid="<hidden>"
                elif tag_id==3: channel=tag_data[0] if tag_data else 0  # DS channel
                elif tag_id==48: security="WPA2"  # RSN
                elif tag_id==221 and tag_data[:4]==b"\x00\x50\xf2\x01": security="WPA"
                i+=2+tag_len
            signal=-70  # Would come from radiotap in real impl
            return {"bssid":bssid,"ssid":ssid or "<hidden>","channel":channel,"security":security}
        except: return None

    def parse_deauth(self,frame):
        """Detect deauthentication frames (attack indicator)"""
        try:
            rt_len=struct.unpack("<H",frame[2:4])[0]
            mgmt=frame[rt_len:]
            fc=struct.unpack("<H",mgmt[0:2])[0]
            ftype=(fc>>2)&0x3f
            if ftype==12:  # deauth
                dst=mac_str(mgmt[4:10]); src=mac_str(mgmt[10:16])
                reason=struct.unpack("<H",mgmt[24:26])[0] if len(mgmt)>=26 else 0
                return {"type":"deauth","src":src,"dst":dst,"reason":reason}
        except: pass
        return None

    def sniff(self,duration=60):
        if os.geteuid()!=0:
            print(f"{R}[!] Monitor mode requires root{E}"); return
        print(f"\n{C}[*] Monitor on {self.iface} | Duration: {duration}s{E}")
        print(f"{Y}[!] Only use on networks you own or have permission to audit!{E}\n")
        print(f"  {'BSSID':<20} {'SSID':<30} {'Ch':<4} {'Security':<8}")
        print("  "+"-"*65)
        try:
            s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0003))
            s.bind((self.iface,0)); s.settimeout(1)
            start=time.time()
            while time.time()-start<duration:
                try:
                    frame,_=s.recvfrom(65535)
                    beacon=self.parse_beacon(frame)
                    if beacon:
                        bssid=beacon["bssid"]
                        with self.lock:
                            if bssid not in self.aps:
                                self.aps[bssid]=beacon
                                col=G if beacon["security"]!="Open" else O
                                print(f"  {col}{bssid:<20}{E} {beacon['ssid']:<30} {beacon['channel']:<4} {col}{beacon['security']}{E}")
                                if beacon["security"]=="Open":
                                    self.alerts.append({"type":"OPEN_AP","bssid":bssid,"ssid":beacon["ssid"]})
                                if self.whitelist and beacon["ssid"] not in self.whitelist:
                                    self.alerts.append({"type":"UNKNOWN_AP","bssid":bssid,"ssid":beacon["ssid"]})
                    deauth=self.parse_deauth(frame)
                    if deauth:
                        with self.lock:
                            self.deauth_count[deauth["src"]]+=1
                            if self.deauth_count[deauth["src"]]>5:
                                print(f"\n  {R}[DEAUTH STORM]{E} {deauth['src']} → {deauth['dst']} (reason {deauth['reason']})")
                                self.alerts.append({**deauth,"count":self.deauth_count[deauth["src"]]})
                except socket.timeout: pass
        except Exception as e: print(f"{R}[-] {e}{E}")
        self.print_summary()

    def print_summary(self):
        print(f"\n{C}{'═'*55}{E}")
        print(f"  APs detected: {Y}{len(self.aps)}{E}")
        open_aps=sum(1 for a in self.aps.values() if a["security"]=="Open")
        if open_aps: print(f"  {O}Open APs: {open_aps} (possible risk){E}")
        if self.alerts: print(f"  {R}Security alerts: {len(self.alerts)}{E}")
        if self.aps:
            fname=f"wifi_scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M')}.json"
            with open(fname,"w") as f:
                json.dump({"aps":list(self.aps.values()),"alerts":self.alerts},f,indent=2)
            print(f"  Report: {G}{fname}{E}")
        print(f"{C}{'═'*55}{E}\n")

ap=argparse.ArgumentParser()
ap.add_argument("-i","--iface",default="wlan0mon",help="Monitor mode interface (e.g. wlan0mon)")
ap.add_argument("-t","--time",type=int,default=60,help="Capture duration seconds")
ap.add_argument("--whitelist",nargs="*",default=[],help="Known-good SSIDs")
ap.add_argument("--set-monitor",action="store_true",help="Enable monitor mode first")
args=ap.parse_args()
if args.set_monitor: set_monitor(args.iface)
WifiMonitor(args.iface,args.whitelist).sniff(args.time)
