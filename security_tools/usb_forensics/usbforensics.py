#!/usr/bin/env python3
"""
NeonOS USBForensics - USB Device Forensics & History Analyzer
Parses system logs and udev rules to find USB device history, detect badUSB
"""

import os, re, json, subprocess, argparse
from datetime import datetime
from typing import List, Dict

VERSION = "1.0.0"

BANNER = r"""
 _   _ ___ ___   ___
| | | / __| _ ) | __|__ _ _ _ ___ _ _  __(_)__ ___
| |_| \__ \ _ \ | _/ _ \ '_/ -_) ' \(_-< / (_-<_-<
 \___/|___/___/ |_|\___/_| \___|_||_/__/_\___/__/__/
  NeonOS USBForensics v{} — USB Device History Analyzer
""".format(VERSION)

# Log sources
LOG_PATHS = [
    "/var/log/syslog", "/var/log/kern.log",
    "/var/log/messages", "/var/log/dmesg",
]

USB_PATTERNS = {
    "device_connected":  re.compile(r"usb.*: new.*USB device.*id (\S+)"),
    "storage_attached":  re.compile(r"sd[a-z]: sd[a-z]\d?.*\[sda\]"),
    "usb_id":            re.compile(r"idVendor=([0-9a-f]{4}).*idProduct=([0-9a-f]{4})"),
    "manufacturer":      re.compile(r"Manufacturer: (.+)"),
    "product":           re.compile(r"Product: (.+)"),
    "serial":            re.compile(r"SerialNumber: (.+)"),
    "disconnect":        re.compile(r"USB disconnect.*device number (\d+)"),
    "keyboard_hid":      re.compile(r"input: .*USB.*Keyboard"),
    "mass_storage":      re.compile(r"usb-storage: device found at (\d+)"),
}

# Known BadUSB VendorIDs
BADUSB_VENDORS = {"1d6b", "2341", "0483", "03eb", "16c0"}

class USBEvent:
    def __init__(self, timestamp: str, event_type: str, detail: str,
                 vendor_id: str = "", product_id: str = "", suspicious: bool = False):
        self.timestamp = timestamp
        self.event_type = event_type
        self.detail = detail
        self.vendor_id = vendor_id
        self.product_id = product_id
        self.suspicious = suspicious

class USBForensics:
    def __init__(self):
        self.events: List[USBEvent] = []
        self.devices: Dict = {}

    def parse_logs(self):
        for path in LOG_PATHS:
            if not os.path.exists(path): continue
            print(f"  [\033[36m*\033[0m] Parsing: {path}")
            try:
                with open(path, errors="ignore") as f:
                    for line in f:
                        self._parse_line(line)
            except PermissionError:
                print(f"       [!] Permission denied")

    def _parse_line(self, line: str):
        line = line.strip()
        ts_m = re.match(r"(\w{3}\s+\d+\s+\d+:\d+:\d+)", line)
        ts = ts_m.group(1) if ts_m else "unknown"

        # USB ID detection
        vid_m = re.search(r"idVendor=([0-9a-f]{4}).*idProduct=([0-9a-f]{4})", line, re.IGNORECASE)
        if vid_m:
            vid, pid = vid_m.group(1), vid_m.group(2)
            suspicious = vid.lower() in BADUSB_VENDORS
            detail = f"VendorID={vid} ProductID={pid}"
            if suspicious: detail += " [KNOWN BADUSB VENDOR]"
            ev = USBEvent(ts, "USB_DEVICE", detail, vid, pid, suspicious)
            self.events.append(ev)
            self.devices[f"{vid}:{pid}"] = {"vendor": vid, "product": pid, "first_seen": ts}

        # Keyboard HID
        if USB_PATTERNS["keyboard_hid"].search(line):
            self.events.append(USBEvent(ts, "USB_KEYBOARD", "USB keyboard/HID device attached", suspicious=True))

        # Mass storage
        if USB_PATTERNS["mass_storage"].search(line):
            self.events.append(USBEvent(ts, "USB_STORAGE", "USB mass storage device attached"))

        # Disconnect
        dc_m = USB_PATTERNS["disconnect"].search(line)
        if dc_m:
            self.events.append(USBEvent(ts, "USB_DISCONNECT", f"Device #{dc_m.group(1)} disconnected"))

    def check_udev_history(self):
        """Parse /etc/udev/rules.d for persistent USB rules"""
        udev_path = "/etc/udev/rules.d"
        if not os.path.exists(udev_path): return
        for fname in os.listdir(udev_path):
            fpath = os.path.join(udev_path, fname)
            try:
                with open(fpath) as f:
                    content = f.read()
                if "SUBSYSTEM==\"usb\"" in content or "ATTRS{idVendor}" in content:
                    vids = re.findall(r'ATTRS\{idVendor\}=="([0-9a-f]{4})"', content)
                    for vid in vids:
                        suspicious = vid.lower() in BADUSB_VENDORS
                        self.events.append(USBEvent(
                            "udev", "UDEV_RULE", f"udev rule in {fname}: VendorID={vid}",
                            vid, "", suspicious
                        ))
            except Exception:
                pass

    def report(self, output_file=None):
        colors = {"USB_KEYBOARD": "\033[33m", "USB_DEVICE": "\033[36m",
                  "USB_STORAGE": "\033[32m", "USB_DISCONNECT": "\033[37m",
                  "UDEV_RULE": "\033[34m"}
        reset = "\033[0m"
        red = "\033[91m"

        print(f"\n  {'═'*65}")
        print(f"  USB FORENSICS REPORT")
        print(f"  {'═'*65}")
        print(f"  Total events : {len(self.events)}")
        print(f"  Unique devices: {len(self.devices)}")

        suspicious = [e for e in self.events if e.suspicious]
        if suspicious:
            print(f"\n  {red}[!] SUSPICIOUS EVENTS ({len(suspicious)}):{reset}")
            for ev in suspicious:
                print(f"    {red}[SUSPECT]\033[0m [{ev.timestamp}] {ev.event_type}: {ev.detail}")

        print(f"\n  All USB Events ({len(self.events)}):")
        for ev in self.events[-50:]:  # Last 50
            c = colors.get(ev.event_type, "")
            flag = f" {red}★{reset}" if ev.suspicious else ""
            print(f"    [{ev.timestamp}] {c}{ev.event_type}\033[0m: {ev.detail}{flag}")

        print(f"\n  Known Devices:")
        for dev_id, info in self.devices.items():
            susp = dev_id.split(":")[0].lower() in BADUSB_VENDORS
            c = red if susp else "\033[32m"
            print(f"    {c}{dev_id}\033[0m  first seen: {info['first_seen']}")
        print(f"  {'═'*65}\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"events": [vars(e) for e in self.events],
                           "devices": self.devices,
                           "scan_time": datetime.now().isoformat()}, f, indent=2)
            print(f"  [\033[32m+\033[0m] Saved: {output_file}")

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS USB Forensics Analyzer")
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    uf = USBForensics()
    uf.parse_logs()
    uf.check_udev_history()
    uf.report(args.output)

if __name__ == "__main__":
    main()
