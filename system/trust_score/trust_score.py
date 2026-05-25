#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   NeonOS — Ishonch Balli Tizimi (Trust Score)           ║
║   trust_score.py — Jarayon va foydalanuvchi xavfini     ║
║                    real vaqtda baholash                 ║
╚══════════════════════════════════════════════════════════╝
"""

import os, time, hashlib, json
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import IntEnum

class TrustLevel(IntEnum):
    UNTRUSTED   = 0
    LOW         = 25
    MEDIUM      = 50
    HIGH        = 75
    SYSTEM      = 100

@dataclass
class TrustEvent:
    timestamp:  float
    event_type: str   # syscall_anomaly, file_access, net_conn, auth_ok, auth_fail
    severity:   int   # 1-10
    detail:     str
    delta:      int   # ball o'zgarishi

@dataclass
class TrustEntity:
    pid:        int
    name:       str
    uid:        int
    score:      int = 50          # 0-100, boshlang'ich qiymat
    events:     List[TrustEvent] = field(default_factory=list)
    pqc_auth:   bool = False      # Dilithium token tasdiqlangan
    started_at: float = field(default_factory=time.time)

    @property
    def level(self) -> TrustLevel:
        if self.score >= 90: return TrustLevel.SYSTEM
        if self.score >= 70: return TrustLevel.HIGH
        if self.score >= 45: return TrustLevel.MEDIUM
        if self.score >= 20: return TrustLevel.LOW
        return TrustLevel.UNTRUSTED

class TrustScoreEngine:
    """
    Xulq-atvorga asoslangan ishonch balli tizimi.
    Har bir jarayon/foydalanuvchi uchun dinamik ball hisoblanadi.
    """

    # Voqea turlari va ballar
    EVENTS = {
        # Ijobiy voqealar (+ball)
        "pqc_auth_ok":       +20,
        "known_binary":      +10,
        "signed_code":       +15,
        "normal_syscalls":   + 5,
        "auth_success":      +10,
        # Salbiy voqealar (-ball)
        "auth_failure":      -15,
        "ptrace_detected":   -30,
        "rootkit_indicator": -50,
        "privesc_attempt":   -40,
        "suspicious_net":    -20,
        "hidden_file":       -25,
        "syscall_anomaly":   -10,
        "mass_file_access":  -15,
        "entropy_anomaly":   -20,
    }

    def __init__(self):
        self.entities: Dict[int, TrustEntity] = {}
        self.global_events: List[TrustEvent] = []

    def register(self, pid: int, name: str, uid: int,
                 pqc_auth: bool = False) -> TrustEntity:
        """Yangi jarayon/entitetni ro'yxatga olish."""
        base_score = 50
        if uid == 0:        base_score = 70   # Root — yuqoriroq boshlang'ich
        if pqc_auth:        base_score += 20  # PQC token bor
        if uid == 0 and not pqc_auth:
            base_score = 55  # Root lekin PQC yo'q — ehtiyotkor

        ent = TrustEntity(pid=pid, name=name, uid=uid,
                          score=min(100, base_score), pqc_auth=pqc_auth)
        self.entities[pid] = ent
        return ent

    def apply_event(self, pid: int, event_type: str,
                    detail: str = "", custom_delta: int = None) -> int:
        """Voqeani qo'llash va yangi ballni qaytarish."""
        ent = self.entities.get(pid)
        if not ent:
            return -1

        delta = custom_delta if custom_delta is not None \
                else self.EVENTS.get(event_type, 0)

        # Ball chegaralar
        ent.score = max(0, min(100, ent.score + delta))

        evt = TrustEvent(
            timestamp  = time.time(),
            event_type = event_type,
            severity   = max(1, min(10, abs(delta) // 5 + 1)),
            detail     = detail,
            delta      = delta,
        )
        ent.events.append(evt)
        self.global_events.append(evt)

        # Kritik ball — lockdown chaqirish
        if ent.score <= 10:
            self._trigger_lockdown(ent)

        return ent.score

    def get_score(self, pid: int) -> Optional[int]:
        ent = self.entities.get(pid)
        return ent.score if ent else None

    def get_level(self, pid: int) -> Optional[TrustLevel]:
        ent = self.entities.get(pid)
        return ent.level if ent else None

    def _trigger_lockdown(self, ent: TrustEntity) -> None:
        """Ball 10 dan past bo'lsa — lockdown yoki kill."""
        print(f"\n🔴 TRUST ALERT: PID {ent.pid} ({ent.name}) bali kritik: {ent.score}")
        print(f"   Oxirgi voqealar:")
        for ev in ent.events[-3:]:
            print(f"   [{ev.event_type}] {ev.detail} ({ev.delta:+d})")
        print(f"   → Jarayon to'xtatilishi kerak (SIGKILL)")

    def report(self, pid: int = None) -> None:
        """Hisobot chiqarish."""
        icons = {
            TrustLevel.SYSTEM: "🟢",
            TrustLevel.HIGH:   "🔵",
            TrustLevel.MEDIUM: "🟡",
            TrustLevel.LOW:    "🟠",
            TrustLevel.UNTRUSTED: "🔴",
        }
        entities = ([self.entities[pid]] if pid and pid in self.entities
                    else list(self.entities.values()))
        print(f"\n{'═'*55}")
        print(f"  NeonOS Trust Score Hisoboti")
        print(f"{'═'*55}")
        print(f"  {'PID':<7} {'Nom':<20} {'Ball':<6} {'Daraja':<12} {'PQC'}")
        print(f"  {'───':<7} {'───':<20} {'────':<6} {'──────':<12} {'───'}")
        for ent in sorted(entities, key=lambda e: e.score):
            icon = icons.get(ent.level, "?")
            pqc  = "✓" if ent.pqc_auth else "✗"
            print(f"  {ent.pid:<7} {ent.name:<20} {ent.score:<6} "
                  f"{icon} {ent.level.name:<10} {pqc}")
        print(f"{'═'*55}\n")

    def export_json(self, filepath: str) -> None:
        data = []
        for ent in self.entities.values():
            data.append({
                "pid": ent.pid, "name": ent.name, "uid": ent.uid,
                "score": ent.score, "level": ent.level.name,
                "pqc_auth": ent.pqc_auth,
                "events_count": len(ent.events),
            })
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)


# Namuna ishlatish
if __name__ == "__main__":
    engine = TrustScoreEngine()

    # Jarayonlarni ro'yxatga olish
    engine.register(1,    "init",       uid=0, pqc_auth=True)
    engine.register(100,  "nsh",        uid=1000)
    engine.register(200,  "unknown_proc", uid=999)
    engine.register(300,  "kernel_task", uid=0, pqc_auth=True)

    # Voqealar simulyatsiyasi
    engine.apply_event(1,   "pqc_auth_ok",    "Kernel imzo tasdiqlandi")
    engine.apply_event(100, "normal_syscalls", "Oddiy shell buyruqlari")
    engine.apply_event(200, "ptrace_detected", "ptrace() chaqiruvi aniqlandi")
    engine.apply_event(200, "suspicious_net",  "Port 4444 ga ulanish urinishi")
    engine.apply_event(200, "privesc_attempt", "SUID binary orqali root olish")
    engine.apply_event(300, "signed_code",     "PQC Dilithium imzo OK")

    engine.report()
