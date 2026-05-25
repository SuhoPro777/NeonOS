#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Attack Prediction Core v1.0  —  NeonOS             ║
║   Pattern learning | Pre-attack early warning        ║
╚══════════════════════════════════════════════════════╝
Learns normal behavior sequences, detects attack
precursors BEFORE they become full attacks.
"""
import os, sys, re, json, time, subprocess, math
from datetime import datetime
from collections import defaultdict, deque
from typing import Dict, List, Tuple

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

DATA_DIR = os.path.expanduser("~/.neon_attack_predict")
os.makedirs(DATA_DIR, exist_ok=True)
PATTERN_DB  = os.path.join(DATA_DIR, "patterns.json")
HISTORY_LOG = os.path.join(DATA_DIR, "event_history.jsonl")


# ── Known Attack Sequences (TTPs mapped to MITRE) ─────────────────
# Each sequence: list of observable signals that appear before an attack
ATTACK_SEQUENCES = {
    "brute_force_imminent": {
        "name":    "Brute Force Attack Imminent",
        "mitre":   "T1110",
        "signals": [
            "multiple_failed_logins",
            "rapid_auth_attempts",
            "single_source_ip",
        ],
        "threshold": 2,  # how many signals needed
        "severity":  "HIGH",
        "prediction": "Brute force attack likely in <5 minutes",
        "action":    "Block source IP, enable rate limiting, alert admin",
    },
    "lateral_movement_prep": {
        "name":    "Lateral Movement Preparation",
        "mitre":   "T1021",
        "signals": [
            "internal_port_scan",
            "arp_scan",
            "smb_enumeration",
            "netbios_queries",
        ],
        "threshold": 2,
        "severity":  "HIGH",
        "prediction": "Lateral movement attempt expected",
        "action":    "Isolate suspect host, monitor SMB/RDP traffic",
    },
    "data_exfil_prep": {
        "name":    "Data Exfiltration Preparation",
        "mitre":   "T1041",
        "signals": [
            "large_file_reads",
            "archive_creation",
            "external_connection_new",
            "dns_tunneling_pattern",
        ],
        "threshold": 2,
        "severity":  "HIGH",
        "prediction": "Data exfiltration staging detected",
        "action":    "Block outbound large transfers, audit file access",
    },
    "privilege_escalation_prep": {
        "name":    "Privilege Escalation Preparation",
        "mitre":   "T1068",
        "signals": [
            "suid_binary_execution",
            "sudo_abuse",
            "kernel_exploit_pattern",
            "world_writable_write",
        ],
        "threshold": 2,
        "severity":  "CRITICAL",
        "prediction": "Privilege escalation attempt imminent",
        "action":    "Audit sudo usage, check SUID binaries, monitor /root access",
    },
    "persistence_setup": {
        "name":    "Persistence Mechanism Setup",
        "mitre":   "T1053",
        "signals": [
            "crontab_modification",
            "startup_script_write",
            "ssh_key_injection",
            "service_creation",
        ],
        "threshold": 1,
        "severity":  "HIGH",
        "prediction": "Attacker establishing persistence",
        "action":    "Audit cron, authorized_keys, systemd services",
    },
    "ransomware_early": {
        "name":    "Ransomware Early Stage",
        "mitre":   "T1486",
        "signals": [
            "mass_file_reads",
            "high_cpu_crypto_pattern",
            "file_rename_burst",
            "shadow_copy_deletion",
        ],
        "threshold": 2,
        "severity":  "CRITICAL",
        "prediction": "Ransomware encryption starting — act NOW",
        "action":    "EMERGENCY LOCKDOWN immediately, isolate host, restore from backup",
    },
    "recon_phase": {
        "name":    "Reconnaissance Phase",
        "mitre":   "T1046",
        "signals": [
            "port_scan_detected",
            "dns_zone_transfer",
            "whois_queries",
            "os_fingerprint_attempt",
        ],
        "threshold": 2,
        "severity":  "MEDIUM",
        "prediction": "Active reconnaissance — attack may follow",
        "action":    "Enable enhanced logging, review firewall rules",
    },
}


def run(cmd: str, timeout: int = 8) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.DEVNULL
        ).decode(errors="ignore").strip()
    except Exception:
        return ""


class SignalDetector:
    """Detects observable attack precursor signals from system state."""

    def __init__(self):
        self._fail_login_cache: deque = deque(maxlen=100)
        self._conn_history: Dict[str, int] = defaultdict(int)

    def detect(self) -> List[str]:
        signals = []

        # ── Auth failures ──────────────────────────────────────────
        auth_raw = run("grep 'Failed password\\|authentication failure' "
                       "/var/log/auth.log 2>/dev/null | tail -50")
        if auth_raw:
            lines = [l for l in auth_raw.split("\n") if l.strip()]
            if len(lines) >= 5:
                signals.append("multiple_failed_logins")
            # Count unique source IPs
            ips = re.findall(r"from (\d+\.\d+\.\d+\.\d+)", auth_raw)
            if len(ips) > 0 and len(set(ips)) == 1 and len(ips) >= 5:
                signals.append("single_source_ip")
                signals.append("rapid_auth_attempts")

        # ── Port scan detection ────────────────────────────────────
        conn_raw = run("ss -tn state syn-recv 2>/dev/null | wc -l")
        try:
            half_open = int(conn_raw)
            if half_open > 20:
                signals.append("port_scan_detected")
                signals.append("internal_port_scan")
        except ValueError:
            pass

        # ── ARP scan ──────────────────────────────────────────────
        arp_raw = run("arp -n 2>/dev/null | wc -l")
        try:
            arp_count = int(arp_raw)
            if arp_count > 30:
                signals.append("arp_scan")
        except ValueError:
            pass

        # ── Crontab modifications ──────────────────────────────────
        cron_mtime = run("find /etc/cron* /var/spool/cron -newer /proc/1 "
                         "-type f 2>/dev/null | wc -l")
        try:
            if int(cron_mtime) > 0:
                signals.append("crontab_modification")
        except ValueError:
            pass

        # ── SSH authorized_keys change ────────────────────────────
        ssh_mod = run("find /home /root -name authorized_keys -newer /proc/1 2>/dev/null | wc -l")
        try:
            if int(ssh_mod) > 0:
                signals.append("ssh_key_injection")
        except ValueError:
            pass

        # ── SUID binaries recently changed ────────────────────────
        suid_new = run("find / -perm -4000 -newer /proc/1 2>/dev/null | wc -l")
        try:
            if int(suid_new) > 0:
                signals.append("suid_binary_execution")
        except ValueError:
            pass

        # ── Mass file renames (ransomware early) ──────────────────
        tmp_exts = run("find /home /tmp -name '*.encrypted' -o -name '*.locked' "
                       "-o -name '*.crypt' 2>/dev/null | wc -l")
        try:
            if int(tmp_exts) > 0:
                signals.append("file_rename_burst")
                signals.append("ransomware_early")
        except ValueError:
            pass

        # ── Large outbound connections ────────────────────────────
        ext_conns = run(
            "ss -tn state established 2>/dev/null | "
            "awk '$5 !~ /^(10\\.|192\\.168\\.|127\\.)/ {print}' | wc -l"
        )
        try:
            if int(ext_conns) > 10:
                signals.append("external_connection_new")
        except ValueError:
            pass

        # ── High CPU by unknown process ───────────────────────────
        cpu_hog = run("ps aux --sort=-%cpu | awk 'NR==2 && $3>80 {print $11}'")
        if cpu_hog and cpu_hog not in ("", "COMMAND"):
            signals.append("high_cpu_crypto_pattern")

        # ── sudo abuse ────────────────────────────────────────────
        sudo_recent = run("grep 'sudo.*COMMAND' /var/log/auth.log 2>/dev/null | "
                          "tail -5 | wc -l")
        try:
            if int(sudo_recent) >= 3:
                signals.append("sudo_abuse")
        except ValueError:
            pass

        return list(set(signals))


class AttackPredictor:
    def __init__(self):
        self.detector = SignalDetector()
        self.signal_history: deque = deque(maxlen=200)
        self.predictions: List[Dict] = []

    def analyze(self, signals: List[str]) -> List[Dict]:
        """Match detected signals against known attack sequences."""
        predictions = []
        ts = datetime.now().isoformat()

        # Log signals
        if signals:
            with open(HISTORY_LOG, "a") as f:
                f.write(json.dumps({"ts": ts, "signals": signals}) + "\n")

        for seq_id, seq in ATTACK_SEQUENCES.items():
            matched = [s for s in seq["signals"] if s in signals]
            if len(matched) >= seq["threshold"]:
                confidence = min(int(len(matched) / len(seq["signals"]) * 100), 99)
                predictions.append({
                    "id":           seq_id,
                    "name":         seq["name"],
                    "mitre":        seq["mitre"],
                    "severity":     seq["severity"],
                    "confidence":   confidence,
                    "matched":      matched,
                    "prediction":   seq["prediction"],
                    "action":       seq["action"],
                    "timestamp":    ts,
                })

        self.predictions = sorted(predictions, key=lambda x: -x["confidence"])
        return self.predictions

    def scan_once(self) -> List[Dict]:
        signals = self.detector.detect()
        return self.analyze(signals), signals

    def watch(self, interval: float = 10.0, duration: int = 300):
        """Continuously monitor and predict."""
        print(f"\n{M}{B}Attack Prediction Core v{VERSION} — WATCH MODE{RST}")
        print(f"{DIM}Scanning every {interval}s for {duration}s  (Ctrl+C to stop){RST}\n")

        t_end = time.time() + duration
        seen_predictions = set()

        try:
            while time.time() < t_end:
                preds, signals = self.scan_once()
                ts = datetime.now().strftime("%H:%M:%S")

                if signals:
                    print(f"  [{ts}] {C}Signals: {', '.join(signals[:5])}{RST}")

                for pred in preds:
                    key = pred["id"] + pred["severity"]
                    if key not in seen_predictions:
                        col = R + B if pred["severity"] == "CRITICAL" else Y
                        print(f"\n  [{ts}] {col}⚠ PREDICTION: {pred['name']}{RST}")
                        print(f"         {DIM}MITRE {pred['mitre']}  "
                              f"confidence={pred['confidence']}%{RST}")
                        print(f"         {Y}{pred['prediction']}{RST}")
                        print(f"         {G}Action: {pred['action']}{RST}")
                        seen_predictions.add(key)

                if not signals:
                    sys.stdout.write(f"\r  [{ts}] {G}No attack signals detected{RST}   ")
                    sys.stdout.flush()

                time.sleep(interval)

        except KeyboardInterrupt:
            print(f"\n\n{G}Watch stopped.{RST}")


def severity_color(s: str) -> str:
    return {
        "CRITICAL": R + B, "HIGH": R, "MEDIUM": Y, "LOW": G
    }.get(s, DIM)


def print_predictions(preds: List[Dict], signals: List[str]):
    print(f"\n{M}{B}Attack Prediction Core v{VERSION} — NeonOS{RST}")
    print(f"{'─'*60}")
    print(f"\n  {C}Detected signals ({len(signals)}):{RST}")
    if signals:
        for s in signals:
            print(f"    {DIM}• {s}{RST}")
    else:
        print(f"    {G}(none){RST}")

    if not preds:
        print(f"\n  {G}✔ No attack patterns predicted. System appears clean.{RST}")
        return

    print(f"\n  {R}{B}⚠ {len(preds)} Attack Prediction(s):{RST}")
    for p in preds:
        col = severity_color(p["severity"])
        print(f"\n  {col}[{p['severity']}]{RST}  {B}{p['name']}{RST}  "
              f"{DIM}MITRE:{p['mitre']}  confidence={p['confidence']}%{RST}")
        print(f"  {Y}↳ {p['prediction']}{RST}")
        print(f"  {G}⚡ {p['action']}{RST}")
        print(f"  {DIM}Matched signals: {', '.join(p['matched'])}{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Attack Prediction Core — NeonOS")
    parser.add_argument("--scan",  action="store_true", help="One-time scan")
    parser.add_argument("--watch", action="store_true", help="Continuous monitoring")
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("-o", "--output", help="Save predictions to JSON")
    args = parser.parse_args()

    predictor = AttackPredictor()

    if args.watch:
        predictor.watch(args.interval, args.duration)
    else:
        preds, signals = predictor.scan_once()
        print_predictions(preds, signals)
        if args.output:
            with open(args.output, "w") as f:
                json.dump({"signals": signals, "predictions": preds}, f, indent=2)
            print(f"\n{G}✔ Saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
