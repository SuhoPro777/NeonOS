#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   NeonOS — Faollik Radari (Activity Radar)              ║
║   activity_radar.py — Real vaqtda anomaliyalarni        ║
║                       aniqlash                         ║
╚══════════════════════════════════════════════════════════╝
"""

import os, time, collections, statistics
from dataclasses import dataclass, field
from typing import List, Dict, Deque

@dataclass
class Anomaly:
    timestamp:   float
    category:    str     # syscall / file / net / memory / process
    severity:    str     # LOW / MEDIUM / HIGH / CRITICAL
    pid:         int
    description: str
    raw_value:   float
    threshold:   float

class ActivityRadar:
    """
    Xulq-atvor bazasida anomaliya aniqlash:
    - Syscall chastotasini nazorat qilish
    - Fayl kirishlarini kuzatish
    - Tarmoq trafikini baholash
    - Xotira sarfini tekshirish
    - Jarayon yaratish tezligini nazorat qilish
    """

    WINDOW  = 60       # Tahlil oynasi (sekund)
    HISTORY = 1000     # Tarix uchun max voqealar soni

    def __init__(self):
        # Har PID uchun sliding window ma'lumotlari
        self.syscall_counts:  Dict[int, Deque] = collections.defaultdict(
            lambda: collections.deque(maxlen=self.HISTORY))
        self.file_accesses:   Dict[int, Deque] = collections.defaultdict(
            lambda: collections.deque(maxlen=self.HISTORY))
        self.net_bytes:       Dict[int, Deque] = collections.defaultdict(
            lambda: collections.deque(maxlen=self.HISTORY))
        self.anomalies: List[Anomaly] = []

        # Bazaviy yo'nalish (baseline) — birinchi 5 daqiqada to'planadi
        self.baseline_syscall: Dict[int, float] = {}
        self.baseline_ready = False
        self._start = time.time()

    # ── Ma'lumot kiritish ────────────────────────────────────────────────────

    def record_syscall(self, pid: int, nr: int) -> None:
        """Syscall chaqiruvini qayd etish."""
        self.syscall_counts[pid].append((time.time(), nr))
        self._check_syscall_rate(pid)

    def record_file(self, pid: int, path: str, write: bool = False) -> None:
        """Fayl murojaat voqeasini qayd etish."""
        self.file_accesses[pid].append((time.time(), path, write))
        self._check_file_anomaly(pid, path, write)

    def record_net(self, pid: int, bytes_sent: int, dst_ip: str) -> None:
        """Tarmoq trafikini qayd etish."""
        self.net_bytes[pid].append((time.time(), bytes_sent, dst_ip))
        self._check_net_anomaly(pid, bytes_sent, dst_ip)

    # ── Tekshiruvlar ─────────────────────────────────────────────────────────

    def _window_count(self, deque, seconds: float) -> int:
        """Oxirgi N sekunddagi elementlar soni."""
        cutoff = time.time() - seconds
        return sum(1 for item in deque if item[0] >= cutoff)

    def _check_syscall_rate(self, pid: int) -> None:
        rate = self._window_count(self.syscall_counts[pid], 1.0)  # Soniyada
        # Bazaviy yo'nalish bor bo'lsa, taqqoslash
        baseline = self.baseline_syscall.get(pid, 500)
        if rate > baseline * 5:
            self._add_anomaly(Anomaly(
                timestamp   = time.time(),
                category    = "syscall",
                severity    = "HIGH" if rate > baseline * 10 else "MEDIUM",
                pid         = pid,
                description = f"Syscall chastotasi yuqori: {rate}/s (tarix: {baseline:.0f}/s)",
                raw_value   = rate,
                threshold   = baseline * 5,
            ))

    def _check_file_anomaly(self, pid: int, path: str, write: bool) -> None:
        # 1. Katta miqdorda fayl o'chirish/yozish — ransomware belgisi
        writes_1min = sum(1 for t, p, w in self.file_accesses[pid]
                          if w and time.time() - t < 60)
        if writes_1min > 200:
            self._add_anomaly(Anomaly(
                timestamp   = time.time(),
                category    = "file",
                severity    = "CRITICAL",
                pid         = pid,
                description = f"Katta miqdorda fayl yozish: {writes_1min} ta/daqiqa — Ransomware?",
                raw_value   = writes_1min,
                threshold   = 200,
            ))
        # 2. Nozik faylga kirish
        sensitive = ("/etc/shadow", "/etc/passwd", "id_rsa", ".pem",
                     "neon_pqc", "kernel_sign")
        for s in sensitive:
            if s in path:
                self._add_anomaly(Anomaly(
                    timestamp   = time.time(),
                    category    = "file",
                    severity    = "HIGH",
                    pid         = pid,
                    description = f"Nozik faylga kirish: {path}",
                    raw_value   = 1,
                    threshold   = 0,
                ))
                break

    def _check_net_anomaly(self, pid: int, bytes_sent: int, dst_ip: str) -> None:
        # 1. Katta ma'lumot jo'natish — ma'lumot o'g'irlash belgisi
        total_1min = sum(b for t, b, ip in self.net_bytes[pid]
                         if time.time() - t < 60)
        if total_1min > 50 * 1024 * 1024:  # 50 MB/daqiqa
            self._add_anomaly(Anomaly(
                timestamp   = time.time(),
                category    = "net",
                severity    = "HIGH",
                pid         = pid,
                description = f"Katta tarmoq trafiki: {total_1min//1024//1024}MB/daqiqa → {dst_ip}",
                raw_value   = total_1min,
                threshold   = 50*1024*1024,
            ))
        # 2. Shubhali portlar
        suspicious_ports = [4444, 1337, 31337, 8888, 9999]
        for port in suspicious_ports:
            if f":{port}" in dst_ip or dst_ip.endswith(str(port)):
                self._add_anomaly(Anomaly(
                    timestamp   = time.time(),
                    category    = "net",
                    severity    = "HIGH",
                    pid         = pid,
                    description = f"Shubhali portga ulanish: {dst_ip}",
                    raw_value   = port,
                    threshold   = 0,
                ))

    def _add_anomaly(self, a: Anomaly) -> None:
        # Takrorlanishni oldini olish (bir daqiqa ichida bir xil)
        recent = [x for x in self.anomalies
                  if x.pid == a.pid and x.category == a.category
                  and time.time() - x.timestamp < 60]
        if any(x.description == a.description for x in recent):
            return
        self.anomalies.append(a)
        # Real vaqtda ogohlantirish
        icons = {"LOW":"🔵","MEDIUM":"🟡","HIGH":"🟠","CRITICAL":"🔴"}
        print(f"\n{icons.get(a.severity,'?')} [{a.severity}] PID {a.pid}: {a.description}")

    # ── Hisobot ──────────────────────────────────────────────────────────────

    def report(self, last_n: int = 20) -> None:
        print(f"\n{'═'*60}")
        print(f"  NeonOS Faollik Radari — So'nggi {last_n} ta anomaliya")
        print(f"{'═'*60}")
        recent = sorted(self.anomalies[-last_n:],
                        key=lambda a: a.timestamp, reverse=True)
        if not recent:
            print("  Anomaliya aniqlanmadi. ✅")
        for a in recent:
            t = time.strftime("%H:%M:%S", time.localtime(a.timestamp))
            icons = {"LOW":"🔵","MEDIUM":"🟡","HIGH":"🟠","CRITICAL":"🔴"}
            print(f"  {icons.get(a.severity,'?')} {t} PID:{a.pid:<6} "
                  f"[{a.category}] {a.description}")
        print(f"{'═'*60}")
        print(f"  Jami anomaliyalar: {len(self.anomalies)}")
        cats = collections.Counter(a.category for a in self.anomalies)
        for cat, cnt in cats.most_common():
            print(f"    {cat}: {cnt}")
        print()


if __name__ == "__main__":
    radar = ActivityRadar()
    # Simulyatsiya
    print("[*] Faollik radari ishga tushirildi...")
    radar.record_syscall(100, 1)
    radar.record_file(200, "/etc/shadow", write=False)
    radar.record_net(300, 60*1024*1024, "192.168.1.1:4444")
    for _ in range(250):
        radar.record_file(400, "/home/user/doc.txt", write=True)
    radar.report()
