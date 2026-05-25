#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║          NeonOS NEO Security Suite v1.0                          ║
║          15 Next-Gen Security Engines + PRO Hotkey System        ║
╚══════════════════════════════════════════════════════════════════╝

  Trigger: Ctrl+Alt+N   (PRO Hotkey Panel)
  Or run:  python3 neo_suite.py

─────────────────────────────────────────────────────────────────
 REPLACEMENT ENGINES (upgraded Kali tools)
─────────────────────────────────────────────────────────────────
  [1]  NeoNetScanner          — Nmap replacement + risk scoring
  [2]  LiveTraffic Inspector  — Wireshark + behavior + spy detect
  [3]  Exploit Sim Engine     — Metasploit safe simulation
  [4]  Web Risk Analyzer      — Burp Suite + phishing AI
  [5]  Smart Password Auditor — John/Hashcat → strength prediction
  [6]  Hash Integrity Guard   — Real-time file hash + ransomware alert
  [7]  File Behavior Tracker  — File access + process attribution
  [8]  USB Threat Analyzer    — HID attack + device fingerprint
  [9]  Sandbox Execution Lab  — App in virtual OS clone
  [10] System Audit Timeline  — Forensic OS event history

─────────────────────────────────────────────────────────────────
 BRAND NEW ENGINES (innovative, not in Kali)
─────────────────────────────────────────────────────────────────
  [11] Digital Process DNA    — Per-process behavioral fingerprint
  [12] Security Decision Eng  — Block/Allow/Sandbox policy engine
  [13] Attack Prediction Core — Pre-attack pattern recognition
  [14] Live Threat Universe   — Real-time visual threat map
  [15] Self-Healing Assistant — OS auto-repair + infected rollback

─────────────────────────────────────────────────────────────────
 PRO HOTKEY SYSTEM
─────────────────────────────────────────────────────────────────
  [H]  PRO Hotkey Panel   (Ctrl+Alt+N equivalent)

─────────────────────────────────────────────────────────────────
"""

import os, sys, subprocess
from pathlib import Path

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"

BASE = Path(__file__).parent

ENGINES = {
    "1":  ("NeoNetScanner",           "neo_engines/neo_net_scanner.py",            "--help"),
    "2":  ("LiveTraffic Inspector",   "neo_engines/live_traffic_inspector.py",     "--help"),
    "3":  ("Exploit Sim Engine",      "neo_engines/exploit_sim_engine.py",         "--help"),
    "4":  ("Web Risk Analyzer",       "neo_engines/web_risk_analyzer.py",          "--help"),
    "5":  ("Smart Password Auditor",  "neo_engines/smart_password_auditor.py",     "--help"),
    "6":  ("Hash Integrity Guard",    "neo_engines/hash_integrity_guard.py",       "--help"),
    "7":  ("File Behavior Tracker",   "neo_engines/file_behavior_tracker.py",      "--help"),
    "8":  ("USB Threat Analyzer",     "neo_engines/usb_threat_analyzer.py",        "--help"),
    "9":  ("Sandbox Execution Lab",   "neo_engines/sandbox_exec_lab.py",           "--help"),
    "10": ("System Audit Timeline",   "neo_engines/system_audit_timeline.py",      "--help"),
    "11": ("Digital Process DNA",     "neo_engines/digital_process_dna.py",        "--help"),
    "12": ("Security Decision Eng",   "neo_engines/security_decision_engine.py",   "--help"),
    "13": ("Attack Prediction Core",  "neo_engines/attack_prediction_core.py",     "--help"),
    "14": ("Live Threat Universe",    "neo_engines/live_threat_universe_map.py",   "--help"),
    "15": ("Self-Healing Assistant",  "neo_engines/self_healing_kernel_assistant.py", "--help"),
    "H":  ("PRO Hotkey Panel",        "pro_hotkeys/neon_pro_hotkeys.py",           ""),
}

GROUPS = {
    "Replacement Engines": ["1","2","3","4","5","6","7","8","9","10"],
    "New Engines":         ["11","12","13","14","15"],
    "PRO Hotkeys":         ["H"],
}

QUICK_LAUNCH = {
    # key: (engine_key, extra_args)
    "scan":      ("1",  "127.0.0.1"),
    "traffic":   ("2",  ""),
    "password":  ("5",  "--show"),
    "hashes":    ("6",  "--scan ."),
    "timeline":  ("10", ""),
    "dna":       ("11", "--scan"),
    "predict":   ("13", "--scan"),
    "map":       ("14", ""),
    "heal":      ("15", "--heal --dry-run"),
    "hotkeys":   ("H",  ""),
}


def banner():
    print(f"""
{M}{B}╔══════════════════════════════════════════════════════════════╗
║           NeonOS NEO Security Suite v1.0                     ║
║           15 Next-Gen Engines + PRO Hotkey System            ║
╚══════════════════════════════════════════════════════════════╝{RST}
""")


def show_menu():
    banner()
    for group, keys in GROUPS.items():
        print(f"  {C}{B}{group}{RST}")
        for k in keys:
            name, script, _ = ENGINES[k]
            path = BASE / script
            exists = "✔" if path.exists() else "✘"
            col = G if path.exists() else R
            print(f"    {col}[{k:>2}]{RST}  {name}")
        print()

    print(f"  {DIM}Quick launch: scan | traffic | password | hashes | timeline")
    print(f"                dna | predict | map | heal | hotkeys{RST}")
    print(f"  {DIM}[Q] Quit{RST}\n")


def launch(key: str, extra_args: str = ""):
    if key not in ENGINES:
        print(f"{R}Unknown engine: {key}{RST}")
        return

    name, script, default_args = ENGINES[key]
    path = BASE / script

    if not path.exists():
        print(f"{R}Script not found: {path}{RST}")
        return

    args = extra_args if extra_args else default_args
    cmd = [sys.executable, str(path)] + (args.split() if args else [])

    print(f"\n{M}Launching: {name}{RST}")
    print(f"{DIM}  {' '.join(cmd)}{RST}\n")

    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print(f"\n{Y}Interrupted.{RST}")
    except Exception as e:
        print(f"{R}Launch error: {e}{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="NeonOS NEO Security Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("engine", nargs="?",
                        help="Engine number (1-15), name, or quick-launch key")
    parser.add_argument("args", nargs="*", help="Arguments to pass to the engine")
    args = parser.parse_args()

    if args.engine:
        key = args.engine.upper()
        extra = " ".join(args.args)

        # Quick launch
        if key.lower() in QUICK_LAUNCH:
            eng_key, default_extra = QUICK_LAUNCH[key.lower()]
            launch(eng_key, extra or default_extra)
        else:
            launch(key, extra)
        return

    # Interactive menu
    show_menu()
    while True:
        try:
            choice = input(f"  {C}neo-suite> {RST}").strip()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{DIM}Goodbye.{RST}")
            break

        if not choice:
            continue
        if choice.lower() in ("q", "quit", "exit"):
            break

        # Quick launch words
        if choice.lower() in QUICK_LAUNCH:
            eng_key, extra = QUICK_LAUNCH[choice.lower()]
            launch(eng_key, extra)
        else:
            parts = choice.split(None, 1)
            key   = parts[0].upper()
            extra = parts[1] if len(parts) > 1 else ""
            launch(key, extra)

        print()
        show_menu()


if __name__ == "__main__":
    main()
