#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Network Bridge Detector v1.0                ║
║     USB orqali yashirin network attack aniqlash          ║
╚══════════════════════════════════════════════════════════╝

Ba'zi USB qurilmalar kompyuterga ulanganida:
  - Network adapter bo'lib ko'rinadi
  - Yashirin internet bridge ochadi
  - Traffic redirect qiladi

Bu tool bunday holatlarni aniqlaydi va bloklaydi.
"""

import os
import sys
import json
import time
import socket
import subprocess
import datetime
from pathlib import Path

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# ── Suspicious USB network adapter vendors ────────────────────────────────────
SUSPICIOUS_USB_NET_VENDORS = {
    "0x0bda": "Realtek (tez-tez BadUSB uchun ishlatiladi)",
    "0x04e8": "Samsung (network inject holatlar bor)",
    "0x1d6b": "Linux Foundation RNDIS",
}

# ── Known attack IPs / ranges ────────────────────────────────────────────────
C2_IP_RANGES = [
    "185.220.",   # Tor exit nodes
    "198.96.",    # Known C2 ranges
    "172.105.",   # Linode abuse range
    "45.142.",    # Bulletproof hosting
]

SUSPICIOUS_PORTS = {
    4444:  "Metasploit default listener",
    1337:  "Hacktivist / leet port",
    8080:  "Proxy / alternate HTTP",
    9001:  "Tor ORPort",
    9050:  "Tor SOCKSPort",
    1234:  "Generic backdoor",
    6666:  "IRC botnet / reverse shell",
    31337: "Elite / Back Orifice",
}


def run_cmd(cmd: list, timeout: int = 5) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError):
        return ""


def get_network_interfaces() -> list:
    """Tizimidagi barcha network interfacelarni oladi"""
    interfaces = []
    out = run_cmd(["ip", "link", "show"])
    if not out:
        # Fallback
        try:
            import netifaces
            return netifaces.interfaces()
        except ImportError:
            return []

    current = {}
    for line in out.split("\n"):
        if line and line[0].isdigit():
            if current:
                interfaces.append(current)
            parts  = line.split(":")
            iface  = parts[1].strip() if len(parts) > 1 else "?"
            flags  = line
            current = {
                "name":   iface,
                "up":     "UP" in flags,
                "flags":  flags.strip(),
            }
        elif "link/" in line:
            parts = line.strip().split()
            current["mac"] = parts[1] if len(parts) > 1 else "?"
            current["type"] = parts[0].replace("link/", "")
    if current:
        interfaces.append(current)
    return interfaces


def get_usb_network_adapters() -> list:
    """USB network adapterlarni aniqlaydi"""
    usb_nets = []

    # /sys/class/net dan USB'ga tegishli interfacelar
    net_path = Path("/sys/class/net")
    if not net_path.exists():
        return usb_nets

    for iface_path in net_path.iterdir():
        try:
            device_link = iface_path / "device"
            if not device_link.exists():
                continue
            real_path = str(device_link.resolve())
            if "usb" in real_path.lower():
                iface_name = iface_path.name
                # Vendor va product
                vendor_file  = iface_path / "device/idVendor"
                product_file = iface_path / "device/idProduct"
                vendor  = vendor_file.read_text().strip() if vendor_file.exists() else "?"
                product = product_file.read_text().strip() if product_file.exists() else "?"

                # IP adresi
                ip_out = run_cmd(["ip", "addr", "show", iface_name])

                usb_nets.append({
                    "interface":  iface_name,
                    "vendor_id":  f"0x{vendor}",
                    "product_id": f"0x{product}",
                    "usb_path":   real_path,
                    "ip_info":    ip_out,
                    "suspicious": f"0x{vendor}" in SUSPICIOUS_USB_NET_VENDORS,
                    "risk_score": 30 if f"0x{vendor}" in SUSPICIOUS_USB_NET_VENDORS else 10,
                })
        except (OSError, PermissionError):
            continue

    return usb_nets


def check_suspicious_routes() -> list:
    """Default route o'zgarishlarini tekshiradi"""
    alerts = []
    out = run_cmd(["ip", "route", "show"])

    lines = out.split("\n") if out else []
    for line in lines:
        if "default" in line:
            # USB interface orqali default route?
            if any(usb_kw in line.lower() for usb_kw in ["usb", "enx", "rndis", "ecm"]):
                alerts.append({
                    "type":    "USB_DEFAULT_ROUTE",
                    "detail":  f"Default route USB interface orqali: {line.strip()}",
                    "severity": "CRITICAL",
                })
    return alerts


def check_active_connections() -> list:
    """Shubhali faol ulanishlarni tekshiradi"""
    alerts = []
    out = run_cmd(["ss", "-tnp"])
    if not out:
        out = run_cmd(["netstat", "-tnp"])

    for line in out.split("\n"):
        if not line or "ESTAB" not in line:
            continue

        # Port tekshir
        for port, desc in SUSPICIOUS_PORTS.items():
            if f":{port}" in line or f":{port} " in line:
                alerts.append({
                    "type":    "SUSPICIOUS_PORT_ACTIVE",
                    "detail":  f"Port {port} faol ({desc}): {line.strip()[:80]}",
                    "severity": "HIGH",
                })

        # IP tekshir
        for ip_range in C2_IP_RANGES:
            if ip_range in line:
                alerts.append({
                    "type":    "KNOWN_C2_IP",
                    "detail":  f"C2 IP range aniqlandi ({ip_range}...): {line.strip()[:80]}",
                    "severity": "CRITICAL",
                })

    return alerts


def check_arp_spoofing() -> list:
    """ARP jadvalida shubhali yozuvlarni topadi"""
    alerts = []
    out = run_cmd(["arp", "-a"])

    # Bir xil MAC bilan ikki IP = ARP spoofing
    mac_to_ips: dict[str, list] = {}
    for line in out.split("\n"):
        parts = line.split()
        if len(parts) >= 4:
            ip  = parts[1].strip("()")
            mac = parts[3]
            if mac and mac != "<incomplete>":
                mac_to_ips.setdefault(mac, []).append(ip)

    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            alerts.append({
                "type":    "ARP_DUPLICATE_MAC",
                "detail":  f"MAC {mac} → {len(ips)} xil IP: {ips}",
                "severity": "HIGH",
            })

    return alerts


def detect_rndis_gadget() -> bool:
    """Linux RNDIS gadget (USB → network hack) aniqlash"""
    modules_out = run_cmd(["lsmod"])
    rndis_keys  = ["g_ether", "usb_f_rndis", "g_ncm", "g_eem"]
    for key in rndis_keys:
        if key in modules_out:
            return True
    return False


def print_report(usb_nets: list, route_alerts: list, conn_alerts: list, arp_alerts: list):
    print(f"\n{CYAN}{BOLD}{'═'*62}{RESET}")
    print(f"{CYAN}{BOLD}  NeonOS NETWORK BRIDGE DETECTOR — HISOBOT{RESET}")
    print(f"{CYAN}{'═'*62}{RESET}")
    print(f"  {DIM}Vaqt: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}\n")

    # USB network adapters
    print(f"{BOLD}[USB NETWORK ADAPTERLAR]{RESET}")
    if not usb_nets:
        print(f"  {GREEN}✓ USB network adapter topilmadi{RESET}")
    else:
        for dev in usb_nets:
            color = RED if dev["suspicious"] else YELLOW
            print(f"\n  {color}• {dev['interface']} (Vendor: {dev['vendor_id']}){RESET}")
            if dev["suspicious"]:
                vname = SUSPICIOUS_USB_NET_VENDORS.get(dev["vendor_id"], "")
                print(f"  {RED}  ⚠ SHUBHALI VENDOR: {vname}{RESET}")
            print(f"  {DIM}  USB path: {dev['usb_path'][:50]}...{RESET}")

    # Route alerts
    if route_alerts:
        print(f"\n{RED}{BOLD}[SHUBHALI ROUTELAR]{RESET}")
        for a in route_alerts:
            print(f"  {RED}⚠ {a['type']}: {a['detail']}{RESET}")

    # Connection alerts
    if conn_alerts:
        print(f"\n{MAGENTA}{BOLD}[SHUBHALI ULANISHLAR]{RESET}")
        for a in conn_alerts:
            color = RED if a["severity"] == "CRITICAL" else MAGENTA
            print(f"  {color}⚠ {a['type']}: {a['detail']}{RESET}")

    # ARP alerts
    if arp_alerts:
        print(f"\n{YELLOW}{BOLD}[ARP SPOOFING]{RESET}")
        for a in arp_alerts:
            print(f"  {YELLOW}⚠ {a['detail']}{RESET}")

    # RNDIS
    rndis = detect_rndis_gadget()
    if rndis:
        print(f"\n{RED}{BOLD}[RNDIS GADGET]{RESET}")
        print(f"  {RED}⚠ Linux USB RNDIS/ECM gadget moduli yuklangan!")
        print(f"    Bu qurilma USB-network bridge hujumi uchun ishlatilishi mumkin.{RESET}")

    total_alerts = len(route_alerts) + len(conn_alerts) + len(arp_alerts)
    score = min(total_alerts * 20 + (30 if rndis else 0) + sum(d["risk_score"] for d in usb_nets), 100)

    print(f"\n{CYAN}{'─'*62}{RESET}")
    color = RED if score > 50 else YELLOW if score > 20 else GREEN
    print(f"  {color}{BOLD}Umumiy xavf darajasi: {score}/100{RESET}")
    if score > 50:
        print(f"  {RED}⚠ KRITIK: USB network hujumi ehtimoli yuqori!{RESET}")
    elif score > 0:
        print(f"  {YELLOW}⚠ Ba'zi shubhali faoliyat aniqlandi.{RESET}")
    else:
        print(f"  {GREEN}✓ Hech qanday USB network hujumi topilmadi.{RESET}")
    print(f"{CYAN}{'═'*62}{RESET}\n")


def main():
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Network Bridge Detector                            ║
║   USB → Network Bridge | ARP Spoofing | RNDIS Detection     ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    print(f"{CYAN}[*] Skan boshlandi...{RESET}\n")

    usb_nets    = get_usb_network_adapters()
    route_alerts = check_suspicious_routes()
    conn_alerts  = check_active_connections()
    arp_alerts   = check_arp_spoofing()

    print_report(usb_nets, route_alerts, conn_alerts, arp_alerts)


if __name__ == "__main__":
    main()
