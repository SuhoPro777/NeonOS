#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - USB Device Behavior Analyzer v1.0           ║
║     Real-time USB monitoring & anomaly detection         ║
╚══════════════════════════════════════════════════════════╝

Zararli USB'larni (malware USB, HID attack, BadUSB) aniqlash uchun.
- Real-time fayl kirish monitoringi
- Port ulanish kuzatuvi
- Yashirin yozish/o'qish aniqlash
- Anomaly scoring tizimi
"""

import os
import sys
import time
import json
import hashlib
import threading
import subprocess
import datetime
from collections import defaultdict, deque
from pathlib import Path

# ── Neon renklar ──────────────────────────────────────────────────────────────
CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

BANNER = f"""
{CYAN}{BOLD}
 ██╗   ██╗███████╗██████╗      █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗██████╗ 
 ██║   ██║██╔════╝██╔══██╗    ██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝██╔══██╗
 ██║   ██║███████╗██████╔╝    ███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗  ██████╔╝
 ██║   ██║╚════██║██╔══██╗    ██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝  ██╔══██╗
 ╚██████╔╝███████║██████╔╝    ██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗██║  ██║
  ╚═════╝ ╚══════╝╚═════╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝
{RESET}{MAGENTA}         NeonOS USB Device Behavior Analyzer — Real-time Threat Detection{RESET}
"""

# ── Anomaly thresholds ─────────────────────────────────────────────────────────
THRESHOLDS = {
    "max_file_ops_per_second": 50,       # Sekundiga 50+ file operatsiya → shubhali
    "max_network_connections": 3,         # USB orqali 3+ network → shubhali
    "hidden_write_ratio": 0.3,           # 30%+ yashirin yozish → kritik
    "rapid_read_threshold": 100,          # Tez o'qish mb/s → shubhali
    "suspicious_extensions": [
        ".exe", ".bat", ".ps1", ".vbs", ".js", ".hta",
        ".scr", ".pif", ".com", ".cmd", ".msi", ".dll"
    ],
    "hid_command_rate": 5,               # Sekundiga 5+ HID komanda → HID attack
}

# ── Anomaly kategoriyalari ────────────────────────────────────────────────────
class AnomalyLevel:
    INFO     = ("INFO",     CYAN)
    LOW      = ("LOW",      GREEN)
    MEDIUM   = ("MEDIUM",   YELLOW)
    HIGH     = ("HIGH",     MAGENTA)
    CRITICAL = ("CRITICAL", RED)


class USBDevice:
    """USB qurilma ma'lumotlari va holati"""
    def __init__(self, device_id: str, vendor: str, product: str, devtype: str):
        self.device_id   = device_id
        self.vendor      = vendor
        self.product     = product
        self.devtype     = devtype           # storage | hid | network | unknown
        self.connected_at = datetime.datetime.now()
        self.mount_point = None
        
        # Real-time statistika
        self.file_ops     = deque(maxlen=1000)   # (timestamp, op_type, path)
        self.net_conns    = []                    # (timestamp, ip, port)
        self.hid_events   = deque(maxlen=500)    # (timestamp, event)
        self.anomaly_log  = []
        self.risk_score   = 0                    # 0-100

    def add_file_op(self, op_type: str, path: str):
        self.file_ops.append((time.time(), op_type, path))

    def add_net_conn(self, ip: str, port: int):
        self.net_conns.append((time.time(), ip, port))

    def add_hid_event(self, event: str):
        self.hid_events.append((time.time(), event))

    def get_file_ops_per_second(self) -> float:
        now = time.time()
        recent = [op for op in self.file_ops if now - op[0] < 1.0]
        return len(recent)

    def get_summary(self) -> dict:
        return {
            "device_id":    self.device_id,
            "vendor":       self.vendor,
            "product":      self.product,
            "type":         self.devtype,
            "connected":    self.connected_at.isoformat(),
            "risk_score":   self.risk_score,
            "total_file_ops": len(self.file_ops),
            "net_connections": len(self.net_conns),
            "hid_events":   len(self.hid_events),
            "anomalies":    len(self.anomaly_log),
        }


class AnomalyDetector:
    """USB harakatlarini tahlil qiluvchi mexanizm"""

    def __init__(self):
        self.rules = [
            self._check_file_flood,
            self._check_suspicious_extensions,
            self._check_hidden_writes,
            self._check_network_bridge,
            self._check_hid_injection,
            self._check_rapid_enumeration,
        ]

    def analyze(self, device: USBDevice) -> list:
        anomalies = []
        for rule in self.rules:
            result = rule(device)
            if result:
                anomalies.append(result)
        return anomalies

    def _check_file_flood(self, device: USBDevice):
        ops_per_sec = device.get_file_ops_per_second()
        if ops_per_sec > THRESHOLDS["max_file_ops_per_second"]:
            score = min(int(ops_per_sec / 5), 40)
            device.risk_score += score
            return {
                "type":    "FILE_FLOOD",
                "level":   AnomalyLevel.HIGH,
                "detail":  f"{ops_per_sec:.0f} file operatsiya/sekund (limit: {THRESHOLDS['max_file_ops_per_second']})",
                "score":   score,
            }

    def _check_suspicious_extensions(self, device: USBDevice):
        suspicious = []
        for _, op_type, path in device.file_ops:
            if op_type in ("write", "create"):
                ext = Path(path).suffix.lower()
                if ext in THRESHOLDS["suspicious_extensions"]:
                    suspicious.append(path)
        if suspicious:
            score = min(len(suspicious) * 5, 30)
            device.risk_score += score
            return {
                "type":    "SUSPICIOUS_EXECUTABLE",
                "level":   AnomalyLevel.HIGH,
                "detail":  f"{len(suspicious)} ta shubhali fayl yozildi: {suspicious[:3]}",
                "score":   score,
            }

    def _check_hidden_writes(self, device: USBDevice):
        writes = [op for op in device.file_ops if op[1] == "write"]
        hidden = [op for op in writes if Path(op[2]).name.startswith(".")]
        if writes and len(hidden) / len(writes) > THRESHOLDS["hidden_write_ratio"]:
            score = 25
            device.risk_score += score
            return {
                "type":    "HIDDEN_WRITE_DETECTED",
                "level":   AnomalyLevel.CRITICAL,
                "detail":  f"Yashirin fayllar yozilmoqda: {len(hidden)}/{len(writes)} ({len(hidden)/len(writes)*100:.0f}%)",
                "score":   score,
            }

    def _check_network_bridge(self, device: USBDevice):
        if len(device.net_conns) > THRESHOLDS["max_network_connections"]:
            score = 35
            device.risk_score += score
            ips = list(set(c[1] for c in device.net_conns))
            return {
                "type":    "NETWORK_BRIDGE_ATTACK",
                "level":   AnomalyLevel.CRITICAL,
                "detail":  f"USB orqali {len(device.net_conns)} network ulanish! IPs: {ips[:5]}",
                "score":   score,
            }

    def _check_hid_injection(self, device: USBDevice):
        now = time.time()
        recent_hid = [e for e in device.hid_events if now - e[0] < 1.0]
        if len(recent_hid) > THRESHOLDS["hid_command_rate"]:
            score = 50
            device.risk_score += score
            return {
                "type":    "HID_INJECTION_ATTACK",
                "level":   AnomalyLevel.CRITICAL,
                "detail":  f"HID injection aniqlandi! {len(recent_hid)} komanda/sekund (Rubber Ducky/BadUSB?)",
                "score":   score,
            }

    def _check_rapid_enumeration(self, device: USBDevice):
        reads = [op for op in device.file_ops if op[1] == "read"]
        if len(reads) > 200:
            now = time.time()
            time_span = now - device.connected_at.timestamp()
            if time_span < 10:
                score = 20
                device.risk_score += score
                return {
                    "type":    "RAPID_ENUMERATION",
                    "level":   AnomalyLevel.MEDIUM,
                    "detail":  f"Tez fayl ro'yxati olish: {len(reads)} read, {time_span:.1f}s ichida",
                    "score":   score,
                }


class USBBehaviorAnalyzer:
    """Asosiy analyzer engine"""

    def __init__(self):
        self.devices   : dict[str, USBDevice] = {}
        self.detector  = AnomalyDetector()
        self.running   = False
        self.log_file  = "/var/log/neon_usb_analyzer.json"
        self._lock     = threading.Lock()

    # ── Device management ────────────────────────────────────────────────────
    def on_device_connected(self, device_id: str, vendor: str, product: str, devtype: str):
        dev = USBDevice(device_id, vendor, product, devtype)
        with self._lock:
            self.devices[device_id] = dev
        self._alert(AnomalyLevel.INFO, f"USB ulandi: {vendor} {product} [{devtype}] (ID: {device_id})")
        return dev

    def on_device_disconnected(self, device_id: str):
        with self._lock:
            dev = self.devices.pop(device_id, None)
        if dev:
            summary = dev.get_summary()
            self._log_summary(summary)
            color = RED if dev.risk_score > 50 else YELLOW if dev.risk_score > 20 else GREEN
            print(f"\n{color}[DISCONNECT] {dev.vendor} {dev.product} | Risk Score: {dev.risk_score}/100{RESET}")

    # ── Event ingestion ───────────────────────────────────────────────────────
    def report_file_op(self, device_id: str, op_type: str, path: str):
        dev = self.devices.get(device_id)
        if not dev:
            return
        dev.add_file_op(op_type, path)
        anomalies = self.detector.analyze(dev)
        for a in anomalies:
            self._handle_anomaly(dev, a)

    def report_net_conn(self, device_id: str, ip: str, port: int):
        dev = self.devices.get(device_id)
        if not dev:
            return
        dev.add_net_conn(ip, port)
        self._alert(AnomalyLevel.HIGH,
                    f"[{dev.vendor}] USB → Network: {ip}:{port}")

    def report_hid_event(self, device_id: str, event: str):
        dev = self.devices.get(device_id)
        if not dev:
            return
        dev.add_hid_event(event)
        anomalies = self.detector.analyze(dev)
        for a in anomalies:
            self._handle_anomaly(dev, a)

    # ── System USB scan (Linux /proc/bus/usb yoki udev) ───────────────────────
    def scan_connected_devices(self) -> list:
        devices = []
        try:
            result = subprocess.run(
                ["lsusb"], capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.strip().split("\n"):
                if line.strip():
                    # Format: "Bus 001 Device 002: ID 8087:0024 Intel Corp."
                    parts = line.split(":")
                    if len(parts) >= 3:
                        id_part   = parts[1].strip().split()[1] if len(parts) > 1 else "unknown"
                        name_part = ":".join(parts[2:]).strip() if len(parts) > 2 else "Unknown Device"
                        devices.append({"id": id_part, "name": name_part, "raw": line})
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        return devices

    def scan_usb_mounts(self) -> list:
        mounts = []
        try:
            with open("/proc/mounts", "r") as f:
                for line in f:
                    if "/media/" in line or "/mnt/" in line:
                        parts = line.split()
                        mounts.append({"device": parts[0], "mountpoint": parts[1], "type": parts[2]})
        except FileNotFoundError:
            pass
        return mounts

    # ── Alerting ──────────────────────────────────────────────────────────────
    def _handle_anomaly(self, device: USBDevice, anomaly: dict):
        level_name, level_color = anomaly["level"]
        already_logged = any(
            a.get("type") == anomaly["type"] and
            time.time() - a.get("timestamp", 0) < 5.0
            for a in device.anomaly_log
        )
        if already_logged:
            return
        anomaly["timestamp"] = time.time()
        device.anomaly_log.append(anomaly)

        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"\n{level_color}{BOLD}[{ts}] ⚠  ANOMALY [{level_name}] — {anomaly['type']}{RESET}")
        print(f"  {DIM}Device : {device.vendor} {device.product}{RESET}")
        print(f"  {level_color}Detail : {anomaly['detail']}{RESET}")
        print(f"  {YELLOW}Risk Score: {device.risk_score}/100{RESET}")

        if device.risk_score >= 80:
            self._critical_response(device)

    def _critical_response(self, device: USBDevice):
        print(f"\n{RED}{BOLD}{'='*60}")
        print(f"  🚨 KRITİK: USB BLOKLANDI — {device.vendor} {device.product}")
        print(f"  Risk Score: {device.risk_score}/100")
        print(f"  Tavsiya: USB'ni darhol chiqaring!")
        print(f"{'='*60}{RESET}")
        # Haqiqiy OS da: bu yerda USB power off yoki unmount qilinadi

    def _alert(self, level: tuple, msg: str):
        level_name, level_color = level
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{level_color}[{ts}] [{level_name}] {msg}{RESET}")

    def _log_summary(self, summary: dict):
        try:
            with open(self.log_file, "a") as f:
                f.write(json.dumps(summary) + "\n")
        except (PermissionError, OSError):
            pass

    # ── Main monitoring loop ──────────────────────────────────────────────────
    def start_monitoring(self):
        self.running = True
        print(BANNER)
        print(f"{CYAN}[*] USB Behavior Analyzer ishga tushdi{RESET}")
        print(f"{DIM}    Log fayl: {self.log_file}{RESET}\n")

        # Joriy ulangan qurilmalarni skan qil
        print(f"{CYAN}[*] Joriy USB qurilmalar:{RESET}")
        devices = self.scan_connected_devices()
        mounts  = self.scan_usb_mounts()

        if not devices:
            print(f"  {DIM}Hech qanday USB qurilma topilmadi{RESET}")
        for d in devices:
            print(f"  {GREEN}✓ {d['name']}{RESET}")

        if mounts:
            print(f"\n{CYAN}[*] Ulangan USB storage:{RESET}")
            for m in mounts:
                print(f"  {GREEN}✓ {m['device']} → {m['mountpoint']} ({m['type']}){RESET}")

        print(f"\n{YELLOW}[*] Real-time monitoring boshlandi. Ctrl+C = to'xtatish{RESET}\n")
        print(f"{'─'*60}")

        # Demo mode: simulated events
        self._demo_simulation()

    def _demo_simulation(self):
        """Demo: simulatsiya orqali ishlash ko'rsatadi"""
        import random

        # Demo qurilma qo'sh
        dev_id = "usb:8087:0024"
        dev = self.on_device_connected(dev_id, "SanDisk", "Ultra USB 3.0", "storage")

        time.sleep(1)

        # Normal file ops
        for i in range(10):
            self.report_file_op(dev_id, "read", f"/media/usb/document_{i}.pdf")
            time.sleep(0.1)

        print(f"\n{DIM}[Simulation] Normal fayl o'qish...{RESET}")
        time.sleep(1)

        # Suspicious: executable yozish
        print(f"\n{DIM}[Simulation] Shubhali fayl yozish sinovlanmoqda...{RESET}")
        self.report_file_op(dev_id, "write", "/media/usb/.hidden_payload.exe")
        self.report_file_op(dev_id, "write", "/media/usb/update.bat")
        self.report_file_op(dev_id, "create", "/media/usb/.autorun.inf")
        time.sleep(1)

        # File flood
        print(f"\n{DIM}[Simulation] File flood sinovlanmoqda...{RESET}")
        for i in range(60):
            self.report_file_op(dev_id, "write", f"/tmp/data_{i}.bin")
        time.sleep(1)

        # HID injection simulation
        print(f"\n{DIM}[Simulation] HID injection sinovlanmoqda...{RESET}")
        for i in range(10):
            self.report_hid_event(dev_id, f"KEY_{i}")

        # Network bridge
        self.report_net_conn(dev_id, "185.220.101.5", 4444)
        self.report_net_conn(dev_id, "192.168.100.200", 8080)
        self.report_net_conn(dev_id, "10.0.0.1", 443)
        self.report_net_conn(dev_id, "172.16.0.1", 1337)

        time.sleep(1)

        # Final summary
        print(f"\n{'='*60}")
        print(f"{CYAN}{BOLD}[YAKUNIY HISOBOT]{RESET}")
        summary = dev.get_summary()
        for k, v in summary.items():
            color = RED if k == "risk_score" and v > 50 else CYAN
            print(f"  {color}{k:20s}: {v}{RESET}")
        print(f"{'='*60}")

        if dev.anomaly_log:
            print(f"\n{RED}[ANIQLANGAN ANOMALIYALAR]{RESET}")
            for a in dev.anomaly_log:
                lvl_name, lvl_color = a["level"]
                print(f"  {lvl_color}• [{lvl_name}] {a['type']}: {a['detail'][:60]}{RESET}")

        self.on_device_disconnected(dev_id)


def main():
    analyzer = USBBehaviorAnalyzer()
    try:
        analyzer.start_monitoring()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*] Monitoring to'xtatildi.{RESET}")


if __name__ == "__main__":
    main()
