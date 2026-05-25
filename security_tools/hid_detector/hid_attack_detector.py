#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Malicious HID Simulator Detector v1.0       ║
║     Rubber Ducky, BadUSB, HID attack aniqlash            ║
╚══════════════════════════════════════════════════════════╝

USB klaviatura/mouse ni tekshiradi:
  - Avtomatik komanda yuboryaptimi?
  - Insondan tez yozyaptimi?
  - Suspicious keystroke patterns?
  - Rubber Ducky / O.MG Cable signatures?
"""

import os
import sys
import time
import json
import datetime
import threading
from collections import deque
from pathlib import Path

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# ── HID Attack Signatures ─────────────────────────────────────────────────────
HID_ATTACK_PATTERNS = {
    "RUBBER_DUCKY_SPEED": {
        "desc":      "Inson qila olmaydi tezlikda terilmoqda",
        "threshold": 1000,   # chars/minute dan oshsa → shubhali
        "severity":  "CRITICAL",
    },
    "POWERSHELL_LAUNCH": {
        "sequence": ["WIN", "r", "ENTER", "p", "o", "w", "e", "r", "s", "h", "e", "l", "l"],
        "desc":      "PowerShell ochish ketma-ketligi",
        "severity":  "HIGH",
    },
    "CMD_LAUNCH": {
        "sequence": ["WIN", "r", "ENTER", "c", "m", "d"],
        "desc":      "CMD ochish ketma-ketligi",
        "severity":  "HIGH",
    },
    "UAC_BYPASS": {
        "desc":      "UAC bypass tugma ketma-ketligi",
        "sequence":  ["ALT", "y"],
        "severity":  "CRITICAL",
    },
    "RAPID_MODIFIER": {
        "desc":      "Tez modifier tugmalar (CTRL+ALT+SHIFT kombinalari)",
        "threshold": 10,     # 1 soniyada 10+ modifier
        "severity":  "HIGH",
    },
}

# Insoniy typing: 30-80 chars/minute normal, 400+ shubhali
HUMAN_MAX_CPM = 400   # chars per minute
ATTACK_MIN_CPM = 1000

# ── Device fingerprint ────────────────────────────────────────────────────────
KNOWN_ATTACK_VENDORS = {
    "0x1d50": "OpenMoko / Flipper Zero USB",
    "0x1209": "pid.codes (hacker devices)",
    "0x16c0": "Van Ooijen Technische Informatica (Rubber Ducky vendor)",
}

KNOWN_LEGIT_VENDORS = {
    "0x046d": "Logitech",
    "0x045e": "Microsoft",
    "0x05ac": "Apple",
    "0x04f2": "Chicony",
    "0x413c": "Dell",
    "0x03f0": "HP",
    "0x17ef": "Lenovo",
}


class HIDDevice:
    """HID qurilma kuzatuvi"""
    def __init__(self, device_id: str, vendor_id: str, product: str):
        self.device_id   = device_id
        self.vendor_id   = vendor_id
        self.product     = product
        self.connected   = datetime.datetime.now()

        self.keystroke_times = deque(maxlen=1000)
        self.key_sequence    = deque(maxlen=100)
        self.modifier_times  = deque(maxlen=50)

        self.anomalies   = []
        self.risk_score  = 0
        self.blocked     = False

    def record_keystroke(self, key: str):
        now = time.time()
        self.keystroke_times.append(now)
        self.key_sequence.append(key)
        if key in ("CTRL", "ALT", "SHIFT", "WIN", "META"):
            self.modifier_times.append(now)

    def get_cpm(self, window_seconds: float = 10.0) -> float:
        """Chars per minute (so'nggi N soniyada)"""
        now    = time.time()
        cutoff = now - window_seconds
        recent = sum(1 for t in self.keystroke_times if t > cutoff)
        return (recent / window_seconds) * 60.0

    def get_modifier_rate(self, window: float = 1.0) -> int:
        now    = time.time()
        cutoff = now - window
        return sum(1 for t in self.modifier_times if t > cutoff)


class HIDDetector:
    """HID attack detection engine"""

    def __init__(self):
        self.devices : dict[str, HIDDevice] = {}
        self.running  = False

    def register_device(self, device_id: str, vendor_id: str, product: str) -> HIDDevice:
        dev = HIDDevice(device_id, vendor_id, product)
        self.devices[device_id] = dev

        # Vendor tekshir
        vendor_name = KNOWN_ATTACK_VENDORS.get(vendor_id)
        if vendor_name:
            self._alert("CRITICAL", f"SHUBHALI VENDOR: {vendor_name} ({vendor_id})")
            dev.risk_score += 40

        legit = KNOWN_LEGIT_VENDORS.get(vendor_id, "")
        if legit:
            self._alert("INFO", f"Taniqli HID qurilma: {legit} ({product})")
        else:
            self._alert("LOW", f"Noma'lum vendor: {vendor_id} — {product}")
            dev.risk_score += 10

        return dev

    def process_keystroke(self, device_id: str, key: str):
        dev = self.devices.get(device_id)
        if not dev or dev.blocked:
            return

        dev.record_keystroke(key)
        self._analyze(dev)

    def _analyze(self, dev: HIDDevice):
        # ── Speed check ──────────────────────────────────────────────────────
        cpm = dev.get_cpm()
        if cpm > ATTACK_MIN_CPM:
            self._add_anomaly(dev, "RUBBER_DUCKY_SPEED",
                              f"Typing tezligi: {cpm:.0f} CPM (insoniy max: {HUMAN_MAX_CPM})",
                              "CRITICAL", 50)

        elif cpm > HUMAN_MAX_CPM:
            self._add_anomaly(dev, "SUPERHUMAN_TYPING",
                              f"Typing tezligi: {cpm:.0f} CPM — shubhali",
                              "HIGH", 25)

        # ── Modifier flood ────────────────────────────────────────────────────
        mod_rate = dev.get_modifier_rate()
        if mod_rate > HID_ATTACK_PATTERNS["RAPID_MODIFIER"]["threshold"]:
            self._add_anomaly(dev, "RAPID_MODIFIER",
                              f"{mod_rate} modifier/soniya",
                              "HIGH", 20)

        # ── Sequence matching ─────────────────────────────────────────────────
        seq = list(dev.key_sequence)
        seq_str = " ".join(seq[-20:])

        for pat_name, pat in HID_ATTACK_PATTERNS.items():
            if "sequence" not in pat:
                continue
            pattern_str = " ".join(pat["sequence"])
            if pattern_str in seq_str:
                self._add_anomaly(dev, pat_name, pat["desc"],
                                  pat["severity"],
                                  {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10}.get(pat["severity"], 5))

        # ── Auto block on critical ────────────────────────────────────────────
        if dev.risk_score >= 70 and not dev.blocked:
            self._block_device(dev)

    def _add_anomaly(self, dev: HIDDevice, name: str, detail: str, severity: str, score: int):
        # Tekroran qo'shmaslik
        if any(a["name"] == name for a in dev.anomalies[-5:]):
            return
        dev.anomalies.append({
            "name":     name,
            "detail":   detail,
            "severity": severity,
            "ts":       time.time(),
        })
        dev.risk_score = min(dev.risk_score + score, 100)

        colors = {"CRITICAL": RED, "HIGH": MAGENTA, "MEDIUM": YELLOW, "LOW": CYAN}
        color  = colors.get(severity, RESET)
        ts     = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"\n{color}{BOLD}[{ts}] ⚠ HID [{severity}] {name}{RESET}")
        print(f"  {DIM}Device: {dev.vendor_id} — {dev.product}{RESET}")
        print(f"  {color}{detail}{RESET}")
        print(f"  {YELLOW}Risk Score: {dev.risk_score}/100{RESET}")

    def _block_device(self, dev: HIDDevice):
        dev.blocked = True
        print(f"\n{RED}{BOLD}{'!'*60}")
        print(f"  🚨 HID QURILMA BLOKLANDI!")
        print(f"  Device  : {dev.vendor_id} — {dev.product}")
        print(f"  Risk    : {dev.risk_score}/100")
        print(f"  Sabab   : Avtomatik klaviatura injeksiyasi")
        print(f"  Tavsiya : USB'ni darhol chiqaring!")
        print(f"{'!'*60}{RESET}")

    def _alert(self, level: str, msg: str):
        colors = {"CRITICAL": RED, "HIGH": MAGENTA, "MEDIUM": YELLOW,
                  "LOW": CYAN, "INFO": GREEN}
        color  = colors.get(level, RESET)
        ts     = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{color}[{ts}] [{level}] {msg}{RESET}")

    def scan_system_hid_devices(self) -> list:
        """Linux /sys/bus/usb/devices dan HID qurilmalarni topadi"""
        hid_devices = []
        usb_path = Path("/sys/bus/usb/devices")
        if not usb_path.exists():
            return hid_devices

        for dev_dir in usb_path.iterdir():
            vendor_file  = dev_dir / "idVendor"
            product_file = dev_dir / "idProduct"
            name_file    = dev_dir / "product"
            class_file   = dev_dir / "bDeviceClass"

            if not vendor_file.exists():
                continue
            try:
                vendor  = vendor_file.read_text().strip()
                product = product_file.read_text().strip() if product_file.exists() else "?"
                name    = name_file.read_text().strip() if name_file.exists() else "Unknown"
                cls     = class_file.read_text().strip() if class_file.exists() else "?"

                # HID class = 0x03
                if cls == "00":
                    for subdir in dev_dir.iterdir():
                        bclass = subdir / "bInterfaceClass"
                        if bclass.exists() and bclass.read_text().strip() == "03":
                            hid_devices.append({
                                "vendor":  f"0x{vendor}",
                                "product": f"0x{product}",
                                "name":    name,
                                "path":    str(dev_dir),
                            })
                            break
            except (OSError, PermissionError):
                continue

        return hid_devices

    def demo_run(self):
        """Demo simulatsiya"""
        print(f"\n{CYAN}[*] HID qurilmalarni skanlanmoqda...{RESET}")

        # System scan
        hid_devs = self.scan_system_hid_devices()
        if hid_devs:
            print(f"\n{CYAN}[HID Qurilmalar topildi]{RESET}")
            for d in hid_devs:
                print(f"  {GREEN}• {d['name']} ({d['vendor']}:{d['product']}){RESET}")
        else:
            print(f"  {DIM}(Haqiqiy HID device skani simulatsiya rejimida){RESET}")

        print(f"\n{YELLOW}[*] Attack simulatsiyasi boshlanmoqda...{RESET}\n")
        time.sleep(1)

        # Legit device
        dev_id = "hid:046d:c31c"
        dev = self.register_device(dev_id, "0x046d", "Logitech K380 Keyboard")
        time.sleep(0.5)

        # Normal typing (60 WPM ~ 300 CPM)
        print(f"\n{DIM}[Sim] Normal yozuv sinovlanmoqda...{RESET}")
        for ch in "hello world this is normal typing":
            dev.record_keystroke(ch)
            time.sleep(0.08)

        time.sleep(0.5)

        # Now simulate Rubber Ducky (very fast)
        atk_id = "hid:16c0:0486"
        atk_dev = self.register_device(atk_id, "0x16c0", "Rubber Ducky HID Emulator")
        time.sleep(0.3)

        print(f"\n{DIM}[Sim] Rubber Ducky attack sinovlanmoqda...{RESET}")

        # Lightning fast keystrokes
        sequence = ["WIN", "r", "ENTER"] + list("powershell -ExecutionPolicy Bypass -enc BASE64PAYLOAD") + ["ENTER"]
        for key in sequence:
            self.process_keystroke(atk_id, key)
            time.sleep(0.005)  # 5ms = 12000 CPM!

        time.sleep(1)

        print(f"\n{CYAN}{'─'*55}{RESET}")
        print(f"{CYAN}{BOLD}[YAKUNIY HISOBOT]{RESET}")
        for d_id, d in self.devices.items():
            color = RED if d.blocked else YELLOW if d.risk_score > 30 else GREEN
            status = "BLOKLANDI" if d.blocked else "KUZATUVDA"
            print(f"\n  {color}• {d.product}{RESET}")
            print(f"    {DIM}Vendor : {d.vendor_id}{RESET}")
            print(f"    {color}Risk   : {d.risk_score}/100 [{status}]{RESET}")
            if d.anomalies:
                for a in d.anomalies:
                    print(f"    {YELLOW}⚠ {a['name']}: {a['detail'][:50]}{RESET}")


def main():
    print(f"""
{RED}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Malicious HID Simulator Detector                   ║
║   Rubber Ducky | BadUSB | HID Injection Protection          ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    detector = HIDDetector()
    try:
        detector.demo_run()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*] To'xtatildi.{RESET}")


if __name__ == "__main__":
    main()
