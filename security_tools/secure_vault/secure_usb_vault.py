#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Secure USB Vault v1.0                       ║
║     USB ichida shifrlangan zona | Parol | Auto-lock      ║
╚══════════════════════════════════════════════════════════╝

VeraCrypt-ga o'xshaydi, lekin USBga maxsus:
  - AES-256-GCM shifrlash
  - PBKDF2 kalitni chiqarish
  - Avtomatik qulflash (idle timeout)
  - Shifrlangan konteyner fayl
  - Mount/unmount interfeysi
"""

import os
import sys
import json
import time
import base64
import struct
import hashlib
import getpass
import secrets
import datetime
import argparse
from pathlib import Path
from typing import Optional

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

# ── Kriptografiya konstantlari ────────────────────────────────────────────────
VAULT_MAGIC    = b"NEONVLT1"      # 8 bytes — fayl identifikatori
PBKDF2_ITERS   = 600_000          # OWASP 2024 tavsiya
PBKDF2_ALGO    = "sha256"
SALT_SIZE      = 32               # bytes
KEY_SIZE       = 32               # AES-256 = 32 bytes
IV_SIZE        = 12               # GCM IV
TAG_SIZE       = 16               # GCM authentication tag
HEADER_SIZE    = 128              # bytes (magic + salt + iv + tag + metadata)
DEFAULT_VAULT_SIZE_MB = 100

# Auto-lock timeout (soniya)
AUTO_LOCK_TIMEOUT = 300           # 5 daqiqa

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


def neon_print(msg, color=CYAN):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{color}[{ts}] {msg}{RESET}")


def derive_key(password: str, salt: bytes) -> bytes:
    """PBKDF2 yordamida paroldan kalit chiqaradi"""
    if HAS_CRYPTO:
        from cryptography.hazmat.backends import default_backend
        kdf = PBKDF2HMAC(
            algorithm = hashes.SHA256(),
            length    = KEY_SIZE,
            salt      = salt,
            iterations = PBKDF2_ITERS,
            backend   = default_backend(),
        )
        return kdf.derive(password.encode("utf-8"))
    else:
        # Fallback: hashlib PBKDF2
        return hashlib.pbkdf2_hmac(
            PBKDF2_ALGO,
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERS,
            dklen=KEY_SIZE
        )


def encrypt_data(key: bytes, plaintext: bytes) -> tuple:
    """AES-256-GCM bilan shifrlaydi. Returns: (iv, ciphertext+tag)"""
    iv = secrets.token_bytes(IV_SIZE)
    if HAS_CRYPTO:
        aesgcm = AESGCM(key)
        ct_and_tag = aesgcm.encrypt(iv, plaintext, None)
        return iv, ct_and_tag
    else:
        # Fallback: XOR stream (DEMO ONLY — haqiqiy emas)
        neon_print("OGOHLANTIRISH: cryptography moduli topilmadi. Demo shifrlash!", YELLOW)
        key_stream = hashlib.sha256(key + iv).digest() * (len(plaintext) // 32 + 1)
        ct = bytes(a ^ b for a, b in zip(plaintext, key_stream))
        tag = hashlib.sha256(key + ct).digest()[:TAG_SIZE]
        return iv, ct + tag


def decrypt_data(key: bytes, iv: bytes, ct_and_tag: bytes) -> Optional[bytes]:
    """AES-256-GCM bilan shifr ochadi"""
    if HAS_CRYPTO:
        try:
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(iv, ct_and_tag, None)
        except Exception:
            return None
    else:
        # Fallback demo
        if len(ct_and_tag) < TAG_SIZE:
            return None
        ct  = ct_and_tag[:-TAG_SIZE]
        key_stream = hashlib.sha256(key + iv).digest() * (len(ct) // 32 + 1)
        return bytes(a ^ b for a, b in zip(ct, key_stream))


class VaultHeader:
    """Vault fayl sarlavhasi"""
    def __init__(self):
        self.magic       = VAULT_MAGIC
        self.version     = 1
        self.salt        = b""
        self.iv          = b""
        self.size_mb     = DEFAULT_VAULT_SIZE_MB
        self.created_at  = datetime.datetime.now().isoformat()
        self.label       = "NeonVault"

    def to_bytes(self) -> bytes:
        meta = json.dumps({
            "version":    self.version,
            "size_mb":    self.size_mb,
            "created_at": self.created_at,
            "label":      self.label,
        }).encode()
        # magic(8) + salt(32) + iv(12) + meta_len(4) + meta
        buf  = self.magic
        buf += self.salt
        buf += self.iv
        buf += struct.pack("<I", len(meta))
        buf += meta
        # Pad to HEADER_SIZE
        if len(buf) < HEADER_SIZE:
            buf += b"\x00" * (HEADER_SIZE - len(buf))
        return buf[:HEADER_SIZE]

    @classmethod
    def from_bytes(cls, data: bytes) -> Optional["VaultHeader"]:
        if len(data) < HEADER_SIZE:
            return None
        if data[:8] != VAULT_MAGIC:
            return None
        h           = cls()
        h.salt      = data[8:40]
        h.iv        = data[40:52]
        meta_len    = struct.unpack_from("<I", data, 52)[0]
        meta_end    = 56 + meta_len
        if meta_end > HEADER_SIZE:
            return None
        try:
            meta        = json.loads(data[56:meta_end])
            h.version   = meta.get("version", 1)
            h.size_mb   = meta.get("size_mb", DEFAULT_VAULT_SIZE_MB)
            h.created_at = meta.get("created_at", "")
            h.label     = meta.get("label", "NeonVault")
        except json.JSONDecodeError:
            return None
        return h


class SecureVault:
    """USB Secure Vault asosiy sinfi"""

    def __init__(self, vault_path: str):
        self.vault_path  = vault_path
        self.is_open     = False
        self._key        = None
        self._header     = None
        self._last_access = 0
        self._lock_timer  = None
        self._mount_path  = None

    # ── Vault yaratish ─────────────────────────────────────────────────────
    def create(self, password: str, size_mb: int = DEFAULT_VAULT_SIZE_MB,
               label: str = "NeonVault") -> bool:
        """Yangi vault yaratadi"""
        if os.path.exists(self.vault_path):
            neon_print(f"Vault allaqachon mavjud: {self.vault_path}", YELLOW)
            return False

        neon_print(f"Vault yaratilmoqda: {self.vault_path} ({size_mb} MB)...", CYAN)

        # Kalit chiqarish
        salt = secrets.token_bytes(SALT_SIZE)
        neon_print("PBKDF2 kalit chiqarilmoqda (biroz vaqt ketadi)...", DIM)
        key  = derive_key(password, salt)

        # Dastlabki ma'lumotlar (bo'sh vault)
        vault_data = {
            "files":   {},
            "version": 1,
        }
        plaintext = json.dumps(vault_data).encode()

        # Shifrlash
        iv, ct = encrypt_data(key, plaintext)

        # Header
        header        = VaultHeader()
        header.salt   = salt
        header.iv     = iv
        header.size_mb = size_mb
        header.label  = label

        # Yozish
        try:
            with open(self.vault_path, "wb") as f:
                f.write(header.to_bytes())
                f.write(ct)

            # Minimal to'ldirish (real vault to'liq allocated bo'lardi)
            neon_print(f"✓ Vault yaratildi: {self.vault_path}", GREEN)
            neon_print(f"  Shifrlash: AES-256-GCM", DIM)
            neon_print(f"  KDF: PBKDF2-SHA256 ({PBKDF2_ITERS:,} iteratsiya)", DIM)
            neon_print(f"  Salt: {salt.hex()[:20]}...", DIM)
            return True
        except OSError as e:
            neon_print(f"Yaratish xatosi: {e}", RED)
            return False

    # ── Vault ochish ──────────────────────────────────────────────────────
    def open(self, password: str) -> bool:
        """Vault ochadi (autentifikatsiya + mount)"""
        if not os.path.exists(self.vault_path):
            neon_print(f"Vault topilmadi: {self.vault_path}", RED)
            return False

        try:
            with open(self.vault_path, "rb") as f:
                header_bytes = f.read(HEADER_SIZE)
                ct           = f.read()
        except OSError as e:
            neon_print(f"O'qib bo'lmadi: {e}", RED)
            return False

        # Header parse
        header = VaultHeader.from_bytes(header_bytes)
        if not header:
            neon_print("Noto'g'ri vault fayl yoki buzilgan!", RED)
            return False

        # Kalit chiqarish
        neon_print("Autentifikatsiya...", DIM)
        key = derive_key(password, header.salt)

        # Shifr ochish
        plaintext = decrypt_data(key, header.iv, ct)
        if plaintext is None:
            neon_print("Noto'g'ri parol yoki buzilgan vault!", RED)
            return False

        try:
            vault_data = json.loads(plaintext)
        except json.JSONDecodeError:
            neon_print("Vault ma'lumotlari buzilgan!", RED)
            return False

        self._key         = key
        self._header      = header
        self._vault_data  = vault_data
        self.is_open      = True
        self._last_access = time.time()

        neon_print(f"✓ Vault ochildi: {header.label}", GREEN)
        neon_print(f"  Yaratilgan: {header.created_at}", DIM)
        neon_print(f"  Fayllar: {len(vault_data.get('files', {}))}", DIM)

        # Auto-lock timer
        self._start_auto_lock()
        return True

    # ── Vault qulflash ────────────────────────────────────────────────────
    def lock(self, reason: str = "Foydalanuvchi"):
        """Vault qulflaydi — kalitni xotiradan o'chiradi"""
        if not self.is_open:
            return
        # Kalitni xotiradan o'chirish (zeroing)
        if self._key:
            self._key = bytes(len(self._key))
        self._key       = None
        self._vault_data = None
        self.is_open    = False
        if self._lock_timer:
            self._lock_timer.cancel()
        neon_print(f"🔒 Vault qulflandi ({reason})", YELLOW)

    def _start_auto_lock(self):
        """Auto-lock timerni ishga tushiradi"""
        import threading
        if self._lock_timer:
            self._lock_timer.cancel()
        self._lock_timer = threading.Timer(
            AUTO_LOCK_TIMEOUT, self.lock, args=["Auto-lock (idle timeout)"]
        )
        self._lock_timer.daemon = True
        self._lock_timer.start()

    def _touch(self):
        """Har faoliyatda auto-lock timerni yangilaydi"""
        self._last_access = time.time()
        self._start_auto_lock()

    # ── Fayl operatsiyalari ───────────────────────────────────────────────
    def add_file(self, local_path: str, vault_name: str = None) -> bool:
        """Vaultga fayl qo'shadi (shifrlaydi)"""
        if not self.is_open:
            neon_print("Vault yopiq!", RED)
            return False
        if not os.path.exists(local_path):
            neon_print(f"Fayl topilmadi: {local_path}", RED)
            return False

        vault_name = vault_name or os.path.basename(local_path)
        try:
            with open(local_path, "rb") as f:
                data = f.read()
        except OSError as e:
            neon_print(f"O'qib bo'lmadi: {e}", RED)
            return False

        # Har fayl uchun alohida IV
        file_iv, file_ct = encrypt_data(self._key, data)

        self._vault_data["files"][vault_name] = {
            "size":       len(data),
            "iv":         base64.b64encode(file_iv).decode(),
            "ciphertext": base64.b64encode(file_ct).decode(),
            "added_at":   datetime.datetime.now().isoformat(),
        }
        self._save()
        self._touch()
        neon_print(f"✓ Qo'shildi: {vault_name} ({len(data):,} bytes)", GREEN)
        return True

    def extract_file(self, vault_name: str, dest_path: str) -> bool:
        """Vaultdan fayl chiqaradi (shifr ochadi)"""
        if not self.is_open:
            neon_print("Vault yopiq!", RED)
            return False
        files = self._vault_data.get("files", {})
        if vault_name not in files:
            neon_print(f"Fayl topilmadi: {vault_name}", RED)
            return False

        entry = files[vault_name]
        iv    = base64.b64decode(entry["iv"])
        ct    = base64.b64decode(entry["ciphertext"])
        data  = decrypt_data(self._key, iv, ct)
        if data is None:
            neon_print("Shifr ochib bo'lmadi!", RED)
            return False

        try:
            with open(dest_path, "wb") as f:
                f.write(data)
            self._touch()
            neon_print(f"✓ Chiqarildi: {vault_name} → {dest_path}", GREEN)
            return True
        except OSError as e:
            neon_print(f"Yozib bo'lmadi: {e}", RED)
            return False

    def list_files(self) -> list:
        """Vaultdagi fayllar ro'yxati"""
        if not self.is_open:
            return []
        return [
            {"name": k, "size": v["size"], "added_at": v["added_at"]}
            for k, v in self._vault_data.get("files", {}).items()
        ]

    def delete_file(self, vault_name: str) -> bool:
        """Vaultdan fayl o'chiradi"""
        if not self.is_open:
            return False
        files = self._vault_data.get("files", {})
        if vault_name not in files:
            neon_print(f"Fayl topilmadi: {vault_name}", RED)
            return False
        del files[vault_name]
        self._save()
        self._touch()
        neon_print(f"✓ O'chirildi: {vault_name}", GREEN)
        return True

    def change_password(self, old_password: str, new_password: str) -> bool:
        """Parolni o'zgartiradi (re-encrypt)"""
        if not self.is_open:
            neon_print("Vault yopiq!", RED)
            return False

        # Yangi salt + kalit
        new_salt = secrets.token_bytes(SALT_SIZE)
        neon_print("Yangi kalit chiqarilmoqda...", DIM)
        new_key  = derive_key(new_password, new_salt)

        # Hamma fayllarni yangi kalit bilan qayta shifrlash
        for fname, entry in self._vault_data.get("files", {}).items():
            iv  = base64.b64decode(entry["iv"])
            ct  = base64.b64decode(entry["ciphertext"])
            pt  = decrypt_data(self._key, iv, ct)
            if pt is None:
                neon_print(f"Fayl qayta shifrlanmadi: {fname}", RED)
                continue
            new_iv, new_ct = encrypt_data(new_key, pt)
            entry["iv"]         = base64.b64encode(new_iv).decode()
            entry["ciphertext"] = base64.b64encode(new_ct).decode()

        self._key = new_key
        self._header.salt = new_salt
        self._save()
        neon_print("✓ Parol o'zgartirildi", GREEN)
        return True

    def _save(self):
        """Vault o'zgarishlarini diskka yozadi"""
        if not self.is_open or not self._key:
            return
        plaintext = json.dumps(self._vault_data).encode()
        iv, ct    = encrypt_data(self._key, plaintext)
        self._header.iv = iv
        try:
            with open(self.vault_path, "wb") as f:
                f.write(self._header.to_bytes())
                f.write(ct)
        except OSError as e:
            neon_print(f"Saqlash xatosi: {e}", RED)

    def info(self):
        """Vault haqida ma'lumot"""
        if not os.path.exists(self.vault_path):
            neon_print("Vault topilmadi", RED)
            return
        size_bytes = os.path.getsize(self.vault_path)
        with open(self.vault_path, "rb") as f:
            header_bytes = f.read(HEADER_SIZE)
        header = VaultHeader.from_bytes(header_bytes)
        if not header:
            neon_print("Noto'g'ri vault", RED)
            return

        print(f"\n{CYAN}{BOLD}{'═'*50}{RESET}")
        print(f"{CYAN}{BOLD}  🔐 NEON SECURE VAULT INFO{RESET}")
        print(f"{CYAN}{'═'*50}{RESET}")
        print(f"  {DIM}Fayl      : {self.vault_path}{RESET}")
        print(f"  {DIM}Label     : {header.label}{RESET}")
        print(f"  {DIM}Hajmi     : {size_bytes:,} bytes{RESET}")
        print(f"  {DIM}Yaratilgan: {header.created_at}{RESET}")
        print(f"  {DIM}Shifrlash : AES-256-GCM{RESET}")
        print(f"  {DIM}KDF       : PBKDF2-SHA256 ({PBKDF2_ITERS:,} iter){RESET}")
        status = f"{GREEN}OCHIQ{RESET}" if self.is_open else f"{YELLOW}YOPIQ{RESET}"
        print(f"  Holat     : {status}")
        if self.is_open:
            files = self.list_files()
            print(f"  Fayllar   : {len(files)}")
        print(f"{CYAN}{'═'*50}{RESET}\n")


def interactive_menu():
    """Interaktiv vault menyu"""
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Secure USB Vault                                   ║
║   AES-256-GCM | PBKDF2 | Auto-lock                         ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    vault_path = input(f"{CYAN}Vault fayl yo'li (default: ./neon.vault): {RESET}").strip()
    if not vault_path:
        vault_path = "./neon.vault"

    vault = SecureVault(vault_path)

    while True:
        print(f"\n{CYAN}[MENU]{RESET}")
        print(f"  {GREEN}1{RESET}. Yangi vault yaratish")
        print(f"  {CYAN}2{RESET}. Vault ochish")
        print(f"  {YELLOW}3{RESET}. Vault qulflash")
        print(f"  {CYAN}4{RESET}. Fayl qo'shish")
        print(f"  {CYAN}5{RESET}. Fayl chiqarish")
        print(f"  {CYAN}6{RESET}. Fayllar ro'yxati")
        print(f"  {RED}7{RESET}. Fayl o'chirish")
        print(f"  {MAGENTA}8{RESET}. Parol o'zgartirish")
        print(f"  {DIM}9{RESET}. Vault ma'lumoti")
        print(f"  {RED}0{RESET}. Chiqish")

        choice = input(f"\n{MAGENTA}> {RESET}").strip()

        if choice == "1":
            pwd = getpass.getpass(f"{CYAN}Yangi parol: {RESET}")
            pwd2 = getpass.getpass(f"{CYAN}Tasdiqlang: {RESET}")
            if pwd != pwd2:
                neon_print("Parollar mos kelmadi!", RED)
                continue
            label = input(f"{CYAN}Label (ixtiyoriy): {RESET}").strip() or "NeonVault"
            size  = input(f"{CYAN}Hajm MB (default 100): {RESET}").strip()
            size  = int(size) if size.isdigit() else 100
            vault.create(pwd, size, label)

        elif choice == "2":
            pwd = getpass.getpass(f"{CYAN}Parol: {RESET}")
            vault.open(pwd)

        elif choice == "3":
            vault.lock("Foydalanuvchi so'rovi")

        elif choice == "4":
            if not vault.is_open:
                neon_print("Avval vault oching!", YELLOW)
                continue
            local = input(f"{CYAN}Fayl yo'li: {RESET}").strip()
            name  = input(f"{CYAN}Vault ichidagi nom (ixtiyoriy): {RESET}").strip() or None
            vault.add_file(local, name)

        elif choice == "5":
            if not vault.is_open:
                neon_print("Avval vault oching!", YELLOW)
                continue
            name = input(f"{CYAN}Vault fayl nomi: {RESET}").strip()
            dest = input(f"{CYAN}Saqlash yo'li: {RESET}").strip()
            vault.extract_file(name, dest)

        elif choice == "6":
            if not vault.is_open:
                neon_print("Avval vault oching!", YELLOW)
                continue
            files = vault.list_files()
            if not files:
                neon_print("Vault bo'sh", DIM)
            for f in files:
                print(f"  {GREEN}• {f['name']:<30}{RESET} {DIM}{f['size']:>10,} bytes  {f['added_at']}{RESET}")

        elif choice == "7":
            if not vault.is_open:
                neon_print("Avval vault oching!", YELLOW)
                continue
            name = input(f"{CYAN}O'chirish uchun fayl nomi: {RESET}").strip()
            vault.delete_file(name)

        elif choice == "8":
            if not vault.is_open:
                neon_print("Avval vault oching!", YELLOW)
                continue
            old = getpass.getpass(f"{CYAN}Joriy parol: {RESET}")
            new = getpass.getpass(f"{CYAN}Yangi parol: {RESET}")
            new2 = getpass.getpass(f"{CYAN}Tasdiqlang: {RESET}")
            if new != new2:
                neon_print("Parollar mos kelmadi!", RED)
                continue
            vault.change_password(old, new)

        elif choice == "9":
            vault.info()

        elif choice == "0":
            if vault.is_open:
                vault.lock("Dasturdan chiqish")
            print(f"{CYAN}Xayr!{RESET}")
            break


if __name__ == "__main__":
    interactive_menu()
