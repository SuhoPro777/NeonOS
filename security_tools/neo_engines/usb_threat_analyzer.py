#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   USB Threat Analyzer v2.0  —  NeonOS                ║
║   Device fingerprint | HID attack | Auto scan       ║
╚══════════════════════════════════════════════════════╝
"""
import os, sys, json, re, time, subprocess, hashlib
from datetime import datetime
from typing import Dict, List, Optional

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "2.0.0"

HID_ATTACK_PATTERNS = [
    (r"powershell.*-enc",           "CRITICAL", "Encoded PowerShell (rubber ducky pattern)"),
    (r"cmd.*\/c.*download",         "CRITICAL", "CMD download execution"),
    (r"wget.*http.*\|.*sh",         "CRITICAL", "Wget pipe to shell"),
    (r"curl.*http.*\|.*bash",       "CRITICAL", "Curl pipe to bash"),
    (r"net user.*\/add",            "HIGH",     "Add Windows user (privilege escalation)"),
    (r"useradd|adduser.*-m",        "HIGH",     "Add Linux user"),
    (r"chmod.*\+s",                 "HIGH",     "SUID bit set (privilege escalation)"),
    (r"nc\s+.*\s+-e",               "CRITICAL", "Netcat reverse shell"),
    (r"bash.*-i.*>&",               "CRITICAL", "Bash reverse shell"),
    (r"base64.*-d",                 "HIGH",     "Base64 decode — payload obfuscation"),
    (r"\/etc\/shadow",              "CRITICAL", "Shadow file access attempt"),
    (r"ssh.*authorized_keys",       "HIGH",     "SSH key injection"),
    (r"crontab.*-e",                "HIGH",     "Cron persistence"),
    (r"regsvr32|regasm|msbuild",    "HIGH",     "LOLBin abuse (Windows)"),
    (r"wmic.*process.*create",      "HIGH",     "WMI process creation"),
    (r"xterm.*-display|xdotool",    "MEDIUM",   "X11 automation (potential HID sim)"),
    (r"xte\s|xdotool\s",            "HIGH",     "X input automation — HID emulation"),
    (r"uinput|/dev/uinput",         "HIGH",     "uinput access — virtual HID creation"),
]

MALWARE_SIGNATURES = {
    b"MZ\x90\x00":          ("Windows PE Executable", "MEDIUM"),
    b"\x7fELF":             ("Linux ELF Binary",      "MEDIUM"),
    b"Meterpreter":         ("Metasploit Meterpreter","CRITICAL"),
    b"ReflectiveDll":       ("Reflective DLL Inject", "CRITICAL"),
    b"VirtualAlloc":        ("Shellcode Pattern",     "HIGH"),
    b"powershell -enc":     ("Encoded PowerShell",    "HIGH"),
    b"/etc/shadow":         ("Credential Theft Code", "CRITICAL"),
    b"nc -e /bin/":         ("Netcat Backdoor",       "CRITICAL"),
    b"bash -i >&":          ("Reverse Shell Code",    "CRITICAL"),
    b"wget http":           ("Downloader Code",       "MEDIUM"),
}


def run(cmd: str, timeout: int = 10) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.DEVNULL
        ).decode().strip()
    except Exception:
        return ""


def list_usb_devices() -> List[Dict]:
    """List connected USB devices via lsusb."""
    devices = []
    raw = run("lsusb")
    for line in raw.split("\n"):
        m = re.match(r"Bus (\d+) Device (\d+): ID ([0-9a-f:]+) (.+)", line)
        if m:
            devices.append({
                "bus": m.group(1), "device": m.group(2),
                "id": m.group(3), "name": m.group(4),
            })
    return devices


def get_usb_mounts() -> List[str]:
    """Find mounted removable media."""
    mounts = []
    for line in run("mount").split("\n"):
        if any(kw in line for kw in ["/media/", "/mnt/", "/run/media/"]):
            parts = line.split()
            if len(parts) >= 3:
                mounts.append(parts[2])
    return mounts


def fingerprint_device(device: Dict) -> Dict:
    """Classify device type from USB ID and name."""
    name_lower = device["name"].lower()
    vid, pid = device["id"].split(":") if ":" in device["id"] else ("", "")

    dtype = "storage"
    risk = "LOW"
    notes = []

    # HID devices get extra scrutiny
    if any(kw in name_lower for kw in ["keyboard", "hid", "input", "rubber"]):
        dtype = "HID/Keyboard"
        risk = "MEDIUM"
        notes.append("Keyboard-class device — potential rubber ducky")

    if any(kw in name_lower for kw in ["usb 2.0", "flash", "disk", "storage", "card"]):
        dtype = "Mass Storage"

    if any(kw in name_lower for kw in ["hub"]):
        dtype = "USB Hub"
        notes.append("Hub may hide additional devices")

    if any(kw in name_lower for kw in ["network", "ethernet", "wifi", "wlan", "rndis"]):
        dtype = "Network Adapter"
        risk = "MEDIUM"
        notes.append("Network adapter — potential MITM / network bridge")

    # Known bad VIDs (simplified)
    bad_vids = {"1d6b": "Linux Foundation (check for BadUSB)",
                "1209": "InterBiometrics (common in DIY HID attack tools)"}
    if vid in bad_vids:
        risk = "HIGH"
        notes.append(f"Flagged VID: {bad_vids[vid]}")

    device["type"] = dtype
    device["risk"] = risk
    device["notes"] = notes
    return device


def scan_files_for_threats(mount_path: str) -> List[Dict]:
    """Scan mounted USB for malware signatures and suspicious scripts."""
    findings = []
    if not os.path.isdir(mount_path):
        return findings

    for root, _, files in os.walk(mount_path):
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                # Binary signature scan
                with open(fpath, "rb") as f:
                    header = f.read(512)
                for sig, (sig_name, severity) in MALWARE_SIGNATURES.items():
                    if sig in header:
                        findings.append({
                            "type": "malware_sig", "severity": severity,
                            "file": fpath, "detail": sig_name,
                        })
                        break

                # Text script analysis
                if any(fpath.endswith(ext) for ext in
                       [".sh",".ps1",".bat",".cmd",".py",".rb",".pl",".js",".vbs",".hta"]):
                    with open(fpath, "r", errors="ignore") as f:
                        content = f.read(8192)
                    for pattern, severity, desc in HID_ATTACK_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            findings.append({
                                "type": "suspicious_script", "severity": severity,
                                "file": fpath, "detail": desc, "pattern": pattern,
                            })

            except Exception:
                pass

    return findings


def severity_color(sev: str) -> str:
    return {
        "CRITICAL": R + B, "HIGH": R, "MEDIUM": Y, "LOW": G
    }.get(sev, DIM)


def analyze_usb(mount_path: Optional[str] = None):
    print(f"\n{M}{B}USB Threat Analyzer v{VERSION} — NeonOS{RST}")
    print(f"{'─'*58}")

    # Device list
    devices = list_usb_devices()
    print(f"\n{C}Connected USB Devices:{RST}")
    if devices:
        for d in devices:
            fp = fingerprint_device(d)
            rc = severity_color(fp["risk"])
            print(f"  {rc}[{fp['risk']}]{RST}  {B}{fp['name'][:45]}{RST}  "
                  f"{DIM}id={fp['id']} type={fp['type']}{RST}")
            for note in fp["notes"]:
                print(f"    {Y}→ {note}{RST}")
    else:
        print(f"  {DIM}No USB devices found (or need root for lsusb){RST}")

    # Mount scan
    mounts = get_usb_mounts() if not mount_path else [mount_path]
    if mounts:
        print(f"\n{C}Scanning mounted USB storage:{RST}")
        for mp in mounts:
            print(f"\n  Mount: {C}{mp}{RST}")
            findings = scan_files_for_threats(mp)
            if findings:
                print(f"  {R}{B}⚠ {len(findings)} threat(s) found:{RST}")
                for f in findings:
                    col = severity_color(f["severity"])
                    print(f"    {col}[{f['severity']}]{RST}  {f['detail']}")
                    print(f"    {DIM}  → {f['file']}{RST}")
            else:
                print(f"  {G}✔ Clean — no threats detected{RST}")
    else:
        print(f"\n{DIM}No USB storage mounted. Insert a device to scan.{RST}")


def monitor(interval: float = 5.0):
    """Watch for new USB insertions."""
    print(f"\n{M}{B}USB Threat Analyzer — Monitor Mode{RST}")
    print(f"{DIM}Watching for USB events every {interval}s  (Ctrl+C to stop){RST}\n")

    prev_devices = set(d["id"] for d in list_usb_devices())
    prev_mounts  = set(get_usb_mounts())

    try:
        while True:
            time.sleep(interval)
            curr_devices = set(d["id"] for d in list_usb_devices())
            curr_mounts  = set(get_usb_mounts())

            new_devices = curr_devices - prev_devices
            if new_devices:
                for did in new_devices:
                    print(f"\n{Y}[{datetime.now():%H:%M:%S}] NEW USB DEVICE: {did}{RST}")
                    analyze_usb()

            new_mounts = curr_mounts - prev_mounts
            if new_mounts:
                for mp in new_mounts:
                    print(f"\n{Y}[{datetime.now():%H:%M:%S}] NEW MOUNT: {mp}{RST}")
                    findings = scan_files_for_threats(mp)
                    if findings:
                        print(f"{R}⚠ THREATS FOUND on {mp}!{RST}")
                        for f in findings:
                            col = severity_color(f["severity"])
                            print(f"  {col}[{f['severity']}]{RST} {f['detail']}  {DIM}{f['file']}{RST}")
                    else:
                        print(f"{G}✔ {mp} — clean{RST}")

            prev_devices = curr_devices
            prev_mounts  = curr_mounts

    except KeyboardInterrupt:
        print(f"\n{G}Monitor stopped.{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="USB Threat Analyzer — NeonOS")
    parser.add_argument("--scan", metavar="PATH", help="Scan a specific mount path")
    parser.add_argument("--monitor", action="store_true", help="Monitor for USB insertions")
    parser.add_argument("--interval", type=float, default=5.0)
    args = parser.parse_args()

    if args.monitor:
        monitor(args.interval)
    else:
        analyze_usb(args.scan)


if __name__ == "__main__":
    main()
