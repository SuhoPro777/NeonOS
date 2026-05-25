#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Anomaly Prediction Engine v1.0              ║
║     AI security prediction — hujumdan oldin ogohlantirish║
╚══════════════════════════════════════════════════════════╝

Loglarni o'qiydi, pattern o'rganadi va hujum bo'lishidan
OLDIN ogohlantiradi.

Metodlar:
  - Statistical baseline modeling
  - Time-series anomaly detection
  - Behavior pattern correlation
  - Attack chain recognition
  - Risk scoring & prediction
"""

import os
import re
import sys
import math
import json
import time
import datetime
import statistics
from pathlib import Path
from collections import defaultdict, Counter, deque
from dataclasses import dataclass, field
from typing import Optional

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# ── Log parsers ───────────────────────────────────────────────────────────────
LOG_PATTERNS = {
    "ssh_failed": re.compile(
        r"Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)"
    ),
    "ssh_success": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from ([\d.]+)"
    ),
    "sudo_attempt": re.compile(
        r"sudo:\s+(\S+) : .*COMMAND=(.+)"
    ),
    "new_user": re.compile(
        r"new user: name=(\S+)"
    ),
    "cron_job": re.compile(
        r"\((\S+)\) CMD \((.+)\)"
    ),
    "kernel_error": re.compile(
        r"kernel: \[.+\] (.+)"
    ),
    "web_404": re.compile(
        r'"(?:GET|POST|PUT|DELETE) (.+) HTTP[^"]*" 404'
    ),
    "web_500": re.compile(
        r'"(?:GET|POST|PUT|DELETE) (.+) HTTP[^"]*" 5\d\d'
    ),
    "port_scan": re.compile(
        r"SRC=([\d.]+).*DPT=(\d+)"
    ),
}

# ── Attack chain templates ────────────────────────────────────────────────────
ATTACK_CHAINS = {
    "BRUTE_FORCE_TO_COMPROMISE": {
        "steps": ["ssh_failed", "ssh_failed", "ssh_failed", "ssh_success"],
        "window": 300,    # 5 daqiqa ichida
        "severity": "CRITICAL",
        "desc": "SSH brute force → muvaffaqiyatli kirish zanjiri",
    },
    "RECON_TO_EXPLOIT": {
        "steps": ["web_404", "web_404", "web_404", "web_500"],
        "window": 60,
        "severity": "HIGH",
        "desc": "Web fuzzing → exploit attempt zanjiri",
    },
    "PRIVILEGE_ESCALATION": {
        "steps": ["ssh_success", "sudo_attempt", "new_user"],
        "window": 600,
        "severity": "CRITICAL",
        "desc": "Login → sudo → yangi foydalanuvchi zanjiri (privesc)",
    },
}


@dataclass
class LogEvent:
    """Tahlil qilingan log hodisasi"""
    timestamp: float
    event_type: str
    source_ip:  str = ""
    user:       str = ""
    detail:     str = ""
    raw:        str = ""


@dataclass
class BaselineModel:
    """Kutilayotgan normal faoliyat modeli"""
    event_type:   str
    hourly_counts: list = field(default_factory=lambda: [0]*24)  # Har soat uchun
    mean:          float = 0.0
    std_dev:       float = 0.0
    samples:       int   = 0

    def update(self, count: float):
        self.samples += 1
        # Welford online mean/variance
        old_mean = self.mean
        self.mean += (count - self.mean) / self.samples
        if self.samples > 1:
            m2 = (self.std_dev ** 2) * (self.samples - 2)
            m2 += (count - old_mean) * (count - self.mean)
            self.std_dev = math.sqrt(m2 / (self.samples - 1))

    def is_anomalous(self, count: float, sigma: float = 2.5) -> bool:
        """Berilgan miqdor normaldan sezilarli farq qiladimi?"""
        if self.samples < 5:
            return False
        if self.std_dev == 0:
            return count > self.mean * 1.5
        z_score = (count - self.mean) / self.std_dev
        return abs(z_score) > sigma


class AnomalyPredictor:
    """Anomaliya bashorat qiluvchi engine"""

    def __init__(self):
        self.events:    deque = deque(maxlen=100000)
        self.baselines: dict[str, BaselineModel] = {}
        self.predictions: list = []
        self.ip_profiles: dict[str, dict] = defaultdict(lambda: {
            "events": deque(maxlen=500),
            "fail_count": 0,
            "success_count": 0,
            "risk_score": 0,
            "first_seen": time.time(),
            "last_seen":  time.time(),
        })

    # ── Log parsing ───────────────────────────────────────────────────────────
    def parse_log_line(self, line: str, timestamp: Optional[float] = None) -> Optional[LogEvent]:
        ts = timestamp or time.time()
        for event_type, pattern in LOG_PATTERNS.items():
            m = pattern.search(line)
            if m:
                groups = m.groups()
                return LogEvent(
                    timestamp  = ts,
                    event_type = event_type,
                    source_ip  = groups[1] if len(groups) > 1 and self._is_ip(groups[1]) else
                                 groups[0] if len(groups) > 0 and self._is_ip(groups[0]) else "",
                    user       = groups[0] if len(groups) > 0 and not self._is_ip(groups[0]) else "",
                    detail     = " ".join(str(g) for g in groups),
                    raw        = line.strip(),
                )
        return None

    def _is_ip(self, s: str) -> bool:
        parts = s.split(".")
        if len(parts) != 4:
            return False
        return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

    def ingest_event(self, event: LogEvent):
        """Hodisani qabul qiladi va tahlil qiladi"""
        self.events.append(event)

        # IP profili yangilash
        if event.source_ip:
            profile = self.ip_profiles[event.source_ip]
            profile["events"].append(event)
            profile["last_seen"] = event.timestamp
            if "fail" in event.event_type:
                profile["fail_count"] += 1
            elif "success" in event.event_type:
                profile["success_count"] += 1

        # Real-time anomaly check
        self._check_rate_anomaly(event)
        self._check_ip_behavior(event.source_ip)
        self._check_attack_chains(event)

    def _check_rate_anomaly(self, event: LogEvent):
        """Event tezligi normaldan oshib ketdimi?"""
        now = time.time()
        window = 60  # 1 daqiqa
        recent = sum(
            1 for e in list(self.events)[-1000:]
            if e.event_type == event.event_type and now - e.timestamp < window
        )

        baseline = self.baselines.get(event.event_type)
        if not baseline:
            self.baselines[event.event_type] = BaselineModel(event.event_type)
            return

        baseline.update(recent)
        if baseline.is_anomalous(recent):
            mean = baseline.mean
            self._raise_prediction(
                "RATE_ANOMALY",
                f"[{event.event_type}] Noodatiy tezlik: {recent}/min "
                f"(o'rtacha: {mean:.1f}/min)",
                "MEDIUM",
                event.source_ip,
                score=25,
            )

    def _check_ip_behavior(self, ip: str):
        """IP xatti-harakatini tahlil qiladi"""
        if not ip:
            return
        profile = self.ip_profiles[ip]
        fail_count    = profile["fail_count"]
        success_count = profile["success_count"]

        # Brute force pattern
        if fail_count >= 5 and success_count == 0:
            self._raise_prediction(
                "BRUTE_FORCE_IMMINENT",
                f"IP {ip}: {fail_count} ta muvaffaqiyatsiz urinish — "
                f"brute force bo'layotgan bo'lishi mumkin",
                "HIGH",
                ip,
                score=40,
            )
            profile["risk_score"] = min(profile["risk_score"] + 10, 100)

        # Successful after failures
        if fail_count > 3 and success_count > 0:
            self._raise_prediction(
                "POSSIBLE_COMPROMISE",
                f"IP {ip}: {fail_count} muvaffaqiyatsizlikdan so'ng kirdi — "
                f"ehtimol buzilish yuz berdi",
                "CRITICAL",
                ip,
                score=80,
            )

    def _check_attack_chains(self, new_event: LogEvent):
        """Attack chain aniqlash"""
        now = time.time()

        for chain_name, chain in ATTACK_CHAINS.items():
            steps   = chain["steps"]
            window  = chain["window"]
            severity = chain["severity"]

            # So'nggi eventlardan chain qidirish
            recent_events = [e for e in list(self.events)[-200:]
                             if now - e.timestamp < window]
            recent_types  = [e.event_type for e in recent_events]

            # Ketma-ket steps bor-yo'qligini tekshir
            matched = self._find_sequence(recent_types, steps)
            if matched:
                self._raise_prediction(
                    chain_name,
                    chain["desc"],
                    severity,
                    new_event.source_ip,
                    score={"CRITICAL": 75, "HIGH": 50, "MEDIUM": 25}.get(severity, 25),
                )

    def _find_sequence(self, haystack: list, needle: list) -> bool:
        """Haystack ichida needle ketma-ketligini qidiradi"""
        h_idx = 0
        n_idx = 0
        while h_idx < len(haystack) and n_idx < len(needle):
            if haystack[h_idx] == needle[n_idx]:
                n_idx += 1
            h_idx += 1
        return n_idx == len(needle)

    def _raise_prediction(self, name: str, detail: str, severity: str,
                           ip: str = "", score: int = 0):
        """Bashorat ogohlantirishini chiqaradi"""
        # Takroriy ogohlantirishni oldini olish (30 soniya ichida)
        now = time.time()
        recent_same = [p for p in self.predictions[-20:]
                       if p.get("name") == name and now - p.get("ts", 0) < 30]
        if recent_same:
            return

        pred = {
            "name":     name,
            "detail":   detail,
            "severity": severity,
            "ip":       ip,
            "score":    score,
            "ts":       now,
            "time":     datetime.datetime.now().strftime("%H:%M:%S"),
        }
        self.predictions.append(pred)

        colors = {"CRITICAL": RED, "HIGH": MAGENTA, "MEDIUM": YELLOW, "LOW": CYAN}
        color  = colors.get(severity, RESET)

        print(f"\n{color}{BOLD}[{pred['time']}] 🔮 PREDICTION [{severity}] {name}{RESET}")
        if ip:
            print(f"  {DIM}IP: {ip}{RESET}")
        print(f"  {color}{detail}{RESET}")
        print(f"  {YELLOW}Xavf ball: {score}/100{RESET}")

    # ── Log file reading ──────────────────────────────────────────────────────
    def analyze_log_file(self, filepath: str) -> int:
        """Log faylini o'qiydi va tahlil qiladi"""
        count = 0
        try:
            with open(filepath, "r", errors="replace") as f:
                for line in f:
                    event = self.parse_log_line(line)
                    if event:
                        self.ingest_event(event)
                        count += 1
        except (OSError, PermissionError) as e:
            neon_print(f"Log o'qib bo'lmadi: {filepath}: {e}", RED)
        return count

    def print_summary(self):
        """Umumiy tahlil natijasi"""
        print(f"\n{CYAN}{BOLD}{'═'*62}{RESET}")
        print(f"{CYAN}{BOLD}  🔮 ANOMALY PREDICTION ENGINE — XULOSA{RESET}")
        print(f"{CYAN}{'═'*62}{RESET}")
        print(f"  {DIM}Jami hodisalar  : {len(self.events)}{RESET}")
        print(f"  {DIM}Jami bashoratlar: {len(self.predictions)}{RESET}")
        print(f"  {DIM}Kuzatilgan IPlar: {len(self.ip_profiles)}{RESET}")

        # Top risky IPs
        risky_ips = sorted(
            [(ip, p["fail_count"], p["risk_score"])
             for ip, p in self.ip_profiles.items()],
            key=lambda x: -x[2]
        )[:5]

        if risky_ips:
            print(f"\n  {BOLD}[ENG XAVFLI IPlar]{RESET}")
            for ip, fails, score in risky_ips:
                color = RED if score > 50 else YELLOW
                print(f"  {color}• {ip:<20} {fails} fail | risk: {score}/100{RESET}")

        # Recent predictions
        recent_preds = sorted(self.predictions, key=lambda x: -x["score"])[:5]
        if recent_preds:
            print(f"\n  {BOLD}[ENG YUQORI XAVFLI BASHORATLAR]{RESET}")
            for p in recent_preds:
                colors = {"CRITICAL": RED, "HIGH": MAGENTA, "MEDIUM": YELLOW}
                c = colors.get(p["severity"], CYAN)
                print(f"  {c}• [{p['severity']}] {p['name']}: {p['detail'][:50]}{RESET}")

        print(f"{CYAN}{'═'*62}{RESET}")


def neon_print(msg: str, color: str = CYAN):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{color}[{ts}] {msg}{RESET}")


def main():
    print(f"""
{MAGENTA}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Anomaly Prediction Engine                          ║
║   Log analiz | Pattern korrelatsiya | Attack chain detect   ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    predictor = AnomalyPredictor()

    # Mavjud log fayllarini tekshir
    log_files = [
        "/var/log/auth.log",
        "/var/log/syslog",
        "/var/log/nginx/access.log",
        "/var/log/apache2/access.log",
        "/var/log/kern.log",
    ]

    analyzed = 0
    for lf in log_files:
        if os.path.exists(lf):
            neon_print(f"Log tahlil qilinmoqda: {lf}", CYAN)
            count = predictor.analyze_log_file(lf)
            neon_print(f"  {count} hodisa topildi", DIM + CYAN)
            analyzed += count
        else:
            neon_print(f"Log topilmadi: {lf}", DIM)

    # Simulation agar haqiqiy log yo'q bo'lsa
    if analyzed == 0:
        neon_print("Simulatsiya rejimi (log fayllar topilmadi)...", YELLOW)
        now = time.time()

        # Simulate brute force
        for i in range(8):
            event = LogEvent(
                timestamp  = now - (8-i)*10,
                event_type = "ssh_failed",
                source_ip  = "185.220.101.5",
                user       = "root",
                detail     = f"Failed password attempt {i+1}",
                raw        = f"Failed password for root from 185.220.101.5 port {22000+i}",
            )
            predictor.ingest_event(event)

        # Successful login after failures (compromise!)
        event = LogEvent(
            timestamp  = now - 5,
            event_type = "ssh_success",
            source_ip  = "185.220.101.5",
            user       = "root",
            detail     = "Accepted password",
            raw        = "Accepted password for root from 185.220.101.5",
        )
        predictor.ingest_event(event)

        # Sudo attempt
        event = LogEvent(
            timestamp  = now - 2,
            event_type = "sudo_attempt",
            source_ip  = "",
            user       = "root",
            detail     = "sudo su - newadmin",
            raw        = "sudo: root : COMMAND=/usr/sbin/adduser backdoor",
        )
        predictor.ingest_event(event)

        # New user creation
        event = LogEvent(
            timestamp  = now - 1,
            event_type = "new_user",
            source_ip  = "",
            user       = "backdoor",
            detail     = "new user backdoor created",
            raw        = "new user: name=backdoor",
        )
        predictor.ingest_event(event)

    predictor.print_summary()


if __name__ == "__main__":
    main()
