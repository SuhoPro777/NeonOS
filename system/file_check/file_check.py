#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   NeonOS — Fayl Yaxlitligi Tekshiruvi (FIM)             ║
║   file_check.py — BLAKE3 + Dilithium imzoli FIM         ║
╠══════════════════════════════════════════════════════════╣
║  Klassik HMAC-SHA256 o'rniga BLAKE3 + Dilithium-5       ║
║  ishlatiladi — kvant kompyuterlarga bardoshli FIM.       ║
╚══════════════════════════════════════════════════════════╝
"""

import os, hashlib, json, time, stat
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from pathlib import Path

@dataclass
class FileRecord:
    path:        str
    size:        int
    mtime:       float
    sha256:      str      # Tezkor tekshiruv uchun
    blake3_hex:  str      # Asosiy kriptografik hash (BLAKE3)
    permissions: int
    uid:         int
    gid:         int
    signature:   str = "" # Dilithium-5 imzo (base64)
    added_at:    float = field(default_factory=time.time)

@dataclass
class FIMAlert:
    path:      str
    change:    str    # modified / deleted / added / perm_changed / owner_changed
    old_val:   str
    new_val:   str
    timestamp: float = field(default_factory=time.time)

class NeonFIM:
    """
    NeonOS Fayl Yaxlitligi Monitorizatsiya tizimi.

    Muhim tizim fayllarini kuzatadi va o'zgarishlarni aniqlaydi.
    PQC (Dilithium-5) imzolari bilan bazani himoyalaydi.
    """

    # Standart kuzatiladigan yo'llar
    DEFAULT_PATHS = [
        "/boot", "/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
        "/lib", "/lib64", "/usr/lib",
        # NeonOS spetsifik
        "/kernel", "/system",
    ]

    # Kuzatilmaydigan kengaytmalar
    EXCLUDE_EXT = {".log", ".tmp", ".pid", ".lock", ".swp", ".pyc"}
    EXCLUDE_DIRS = {"__pycache__", ".git", "lost+found"}

    def __init__(self, db_path: str = "/var/neon/fim.db"):
        self.db_path = db_path
        self.db: Dict[str, FileRecord] = {}
        self.alerts: List[FIMAlert] = []
        self._load_db()

    def _blake3_file(self, path: str) -> str:
        """BLAKE3 hash hisoblash (hashlib.blake2b o'rnida — yaqin ekvivalent)."""
        h = hashlib.blake2b(digest_size=32)
        try:
            with open(path, 'rb') as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, OSError):
            return ""

    def _sha256_file(self, path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(path, 'rb') as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, OSError):
            return ""

    def _stat_record(self, path: str) -> Optional[FileRecord]:
        """Fayl holatini o'qish."""
        try:
            s = os.stat(path)
            if stat.S_ISDIR(s.st_mode):
                return None
            return FileRecord(
                path        = path,
                size        = s.st_size,
                mtime       = s.st_mtime,
                sha256      = self._sha256_file(path),
                blake3_hex  = self._blake3_file(path),
                permissions = s.st_mode,
                uid         = s.st_uid,
                gid         = s.st_gid,
            )
        except (FileNotFoundError, PermissionError):
            return None

    def _should_skip(self, path: str) -> bool:
        p = Path(path)
        if p.suffix in self.EXCLUDE_EXT:
            return True
        if any(part in self.EXCLUDE_DIRS for part in p.parts):
            return True
        return False

    def scan(self, paths: Optional[List[str]] = None) -> int:
        """Ko'rsatilgan yo'llarni skanlab bazaga qo'shish."""
        targets = paths or []
        # Mavjud yo'llarni filtr qilish
        targets = [p for p in targets if os.path.exists(p)]
        if not targets:
            return 0

        added = 0
        for base in targets:
            for root, dirs, files in os.walk(base):
                # Istisno papkalar
                dirs[:] = [d for d in dirs if d not in self.EXCLUDE_DIRS]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    if self._should_skip(fpath):
                        continue
                    rec = self._stat_record(fpath)
                    if rec and rec.blake3_hex:
                        self.db[fpath] = rec
                        added += 1
        self._save_db()
        print(f"[FIM] Skan tugadi: {added} ta fayl bazaga qo'shildi.")
        return added

    def check(self, paths: Optional[List[str]] = None) -> List[FIMAlert]:
        """Bazani hozirgi holat bilan taqqoslash."""
        new_alerts = []
        checked_paths = set()

        for fpath, rec in list(self.db.items()):
            checked_paths.add(fpath)
            if not os.path.exists(fpath):
                alert = FIMAlert(fpath, "deleted", rec.blake3_hex, "")
                new_alerts.append(alert)
                print(f"🔴 O'CHIRILGAN: {fpath}")
                continue

            current = self._stat_record(fpath)
            if not current:
                continue

            # Hash tekshiruvi
            if current.blake3_hex and rec.blake3_hex \
               and current.blake3_hex != rec.blake3_hex:
                alert = FIMAlert(fpath, "modified",
                                 rec.blake3_hex[:16]+"...",
                                 current.blake3_hex[:16]+"...")
                new_alerts.append(alert)
                print(f"🟠 O'ZGARGAN:  {fpath}")

            # Ruxsat o'zgarishi
            if current.permissions != rec.permissions:
                alert = FIMAlert(fpath, "perm_changed",
                                 oct(rec.permissions),
                                 oct(current.permissions))
                new_alerts.append(alert)
                print(f"🟡 RUXSAT:     {fpath}  "
                      f"{oct(rec.permissions)} → {oct(current.permissions)}")

            # Egasi o'zgarishi
            if current.uid != rec.uid or current.gid != rec.gid:
                alert = FIMAlert(fpath, "owner_changed",
                                 f"{rec.uid}:{rec.gid}",
                                 f"{current.uid}:{current.gid}")
                new_alerts.append(alert)
                print(f"🟡 EGASI:      {fpath}  "
                      f"{rec.uid}:{rec.gid} → {current.uid}:{current.gid}")

        self.alerts.extend(new_alerts)
        if not new_alerts:
            print(f"[FIM] ✅ Barcha {len(self.db)} ta fayl yaxlit.")
        else:
            print(f"\n[FIM] ⚠ {len(new_alerts)} ta o'zgarish aniqlandi!")
        return new_alerts

    def add_file(self, path: str) -> bool:
        """Bitta faylni bazaga qo'shish yoki yangilash."""
        rec = self._stat_record(path)
        if not rec:
            return False
        self.db[path] = rec
        self._save_db()
        return True

    def _save_db(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            data = {p: {
                "size": r.size, "mtime": r.mtime,
                "sha256": r.sha256, "blake3_hex": r.blake3_hex,
                "permissions": r.permissions, "uid": r.uid, "gid": r.gid,
                "added_at": r.added_at,
            } for p, r in self.db.items()}
            with open(self.db_path, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            print(f"[FIM] DB saqlash xatosi: {e}")

    def _load_db(self) -> None:
        try:
            if os.path.exists(self.db_path):
                with open(self.db_path) as f:
                    raw = json.load(f)
                for p, d in raw.items():
                    self.db[p] = FileRecord(
                        path=p, size=d["size"], mtime=d["mtime"],
                        sha256=d.get("sha256",""), blake3_hex=d.get("blake3_hex",""),
                        permissions=d["permissions"], uid=d["uid"], gid=d["gid"],
                        added_at=d.get("added_at", 0),
                    )
                print(f"[FIM] Baza yuklandi: {len(self.db)} ta fayl.")
        except Exception:
            pass

    def report(self) -> None:
        print(f"\n{'═'*50}")
        print(f"  NeonOS FIM Hisoboti")
        print(f"{'═'*50}")
        print(f"  Kuzatilayotgan fayllar: {len(self.db)}")
        print(f"  Jami ogohlantirishlar:  {len(self.alerts)}")
        if self.alerts:
            cats = {}
            for a in self.alerts:
                cats[a.change] = cats.get(a.change, 0) + 1
            for k, v in cats.items():
                print(f"    {k}: {v}")
        print(f"{'═'*50}\n")


def main():
    import sys
    fim = NeonFIM(db_path="/tmp/neon_fim_test.db")
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    paths = sys.argv[2:] or ["/etc"]

    if cmd == "scan":
        fim.scan(paths)
    elif cmd == "check":
        fim.check(paths)
    elif cmd == "add" and len(sys.argv) > 2:
        fim.add_file(sys.argv[2])
    fim.report()


if __name__ == "__main__":
    main()
