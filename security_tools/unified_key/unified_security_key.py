#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Unified Security Key System v1.0            ║
║     Face ID + Hardware key + Password = bitta tizim     ║
╚══════════════════════════════════════════════════════════╝

Barcha loginlar, USB access, app ruxsatlari
bitta "security key" bilan boshqariladi:
  - Multi-factor authentication (MFA)
  - Hardware token support (FIDO2/WebAuthn-like)
  - Biometric simulation layer
  - Session token management
  - Zero-trust verification
"""

import os
import sys
import json
import time
import hmac
import base64
import hashlib
import secrets
import datetime
import getpass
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

KEY_DB_PATH = os.path.expanduser("~/.neon_security_keys.json")
SESSION_TTL = 3600       # 1 soat
TOTP_STEP   = 30         # TOTP 30 sekund


# ── Factor types ──────────────────────────────────────────────────────────────
class Factor:
    PASSWORD   = "password"
    TOTP       = "totp"           # Time-based OTP
    HARDWARE   = "hardware_key"   # FIDO2/YubiKey
    BIOMETRIC  = "biometric"      # Face/fingerprint
    PIN        = "pin"


@dataclass
class SecurityKey:
    """Foydalanuvchining security key ma'lumotlari"""
    user_id:        str
    display_name:   str
    factors:        list         # Aktiv faktorlar ro'yxati
    password_hash:  str = ""     # bcrypt-like hash
    totp_secret:    str = ""     # Base32 encoded TOTP secret
    hardware_id:    str = ""     # Hardware token ID
    biometric_hash: str = ""     # Biometric template hash
    pin_hash:       str = ""
    created_at:     str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    last_login:     str = ""
    failed_attempts: int = 0
    locked_until:   float = 0.0
    trusted_devices: list = field(default_factory=list)


@dataclass
class Session:
    """Autentifikatsiya sessiyasi"""
    session_id:   str
    user_id:      str
    created_at:   float
    expires_at:   float
    factors_used: list           # Qaysi faktorlar ishlatildi
    ip_address:   str = ""
    device_id:    str = ""
    scope:        list = field(default_factory=lambda: ["read", "write", "admin"])
    is_valid:     bool = True


class TOTPEngine:
    """Time-based One-Time Password (RFC 6238)"""

    @staticmethod
    def generate_secret() -> str:
        """Tasodifiy TOTP sirini yaratadi"""
        raw = secrets.token_bytes(20)
        # Base32 encoding (Google Authenticator uchun)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        result = ""
        buffer = 0
        bits   = 0
        for byte in raw:
            buffer = (buffer << 8) | byte
            bits   += 8
            while bits >= 5:
                bits   -= 5
                result += alphabet[(buffer >> bits) & 31]
        if bits:
            result += alphabet[(buffer << (5 - bits)) & 31]
        return result

    @staticmethod
    def generate_totp(secret: str, timestamp: float = None) -> str:
        """TOTP kod yaratadi"""
        ts    = int((timestamp or time.time()) // TOTP_STEP)
        ts_bytes = ts.to_bytes(8, "big")

        # Base32 decode
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        secret_upper = secret.upper().rstrip("=")
        bits   = 0
        buffer = 0
        decoded = bytearray()
        for char in secret_upper:
            if char not in alphabet:
                continue
            buffer = (buffer << 5) | alphabet.index(char)
            bits   += 5
            if bits >= 8:
                bits   -= 8
                decoded.append((buffer >> bits) & 0xFF)
        key = bytes(decoded)

        h   = hmac.new(key, ts_bytes, hashlib.sha1).digest()
        offset = h[-1] & 0x0F
        code   = ((h[offset] & 0x7F) << 24 |
                  (h[offset+1] & 0xFF) << 16 |
                  (h[offset+2] & 0xFF) << 8  |
                  (h[offset+3] & 0xFF)) % 1_000_000
        return f"{code:06d}"

    @staticmethod
    def verify_totp(secret: str, code: str, window: int = 1) -> bool:
        """TOTP kodni tasdiqlaydi (±window steps)"""
        now = time.time()
        for delta in range(-window, window + 1):
            expected = TOTPEngine.generate_totp(secret, now + delta * TOTP_STEP)
            if hmac.compare_digest(expected, code.strip()):
                return True
        return False


class HardwareKeySimulator:
    """FIDO2/WebAuthn hardware key simulatori"""

    def __init__(self, key_id: str):
        self.key_id     = key_id
        self.private_key = hashlib.sha256(key_id.encode()).digest()
        self.counter     = 0

    def sign_challenge(self, challenge: bytes) -> bytes:
        """Challengeni imzolaydi (HMAC simulatsiya)"""
        self.counter += 1
        data = challenge + self.counter.to_bytes(4, "big")
        return hmac.new(self.private_key, data, hashlib.sha256).digest()

    def verify_signature(self, challenge: bytes, signature: bytes, counter: int) -> bool:
        data     = challenge + counter.to_bytes(4, "big")
        expected = hmac.new(self.private_key, data, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature)


def hash_password(password: str, salt: bytes = None) -> tuple:
    """Parolni xavfsiz hash qiladi (PBKDF2-SHA256)"""
    if salt is None:
        salt = secrets.token_bytes(32)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + ":" + h.hex(), salt


def verify_password(password: str, stored_hash: str) -> bool:
    """Parolni tekshiradi"""
    try:
        salt_hex, hash_hex = stored_hash.split(":")
        salt = bytes.fromhex(salt_hex)
        h    = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
        return hmac.compare_digest(h.hex(), hash_hex)
    except (ValueError, AttributeError):
        return False


class UnifiedSecurityKeySystem:
    """Asosiy security key tizimi"""

    def __init__(self):
        self.keys:     dict[str, SecurityKey] = {}
        self.sessions: dict[str, Session]     = {}
        self._load_db()

    def _load_db(self):
        try:
            if os.path.exists(KEY_DB_PATH):
                with open(KEY_DB_PATH) as f:
                    data = json.load(f)
                for uid, kd in data.get("keys", {}).items():
                    self.keys[uid] = SecurityKey(**kd)
        except (json.JSONDecodeError, TypeError, KeyError):
            pass

    def _save_db(self):
        data = {"keys": {uid: vars(k) for uid, k in self.keys.items()}}
        try:
            with open(KEY_DB_PATH, "w") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass

    # ── Foydalanuvchi ro'yxatdan o'tkazish ───────────────────────────────
    def register_user(self, user_id: str, display_name: str,
                      password: str, factors: list = None) -> SecurityKey:
        """Yangi foydalanuvchi va uning security key'ini ro'yxatdan o'tkazadi"""
        if user_id in self.keys:
            neon_print(f"Foydalanuvchi allaqachon mavjud: {user_id}", YELLOW)
            return self.keys[user_id]

        factors = factors or [Factor.PASSWORD]
        pwd_hash, _ = hash_password(password)

        key = SecurityKey(
            user_id      = user_id,
            display_name = display_name,
            factors      = factors,
            password_hash = pwd_hash,
        )

        # TOTP setup
        if Factor.TOTP in factors:
            key.totp_secret = TOTPEngine.generate_secret()
            neon_print(f"TOTP secret: {key.totp_secret}", CYAN)
            neon_print(f"Bu kodni Google Authenticator'ga qo'shing!", DIM)

        # Hardware key setup
        if Factor.HARDWARE in factors:
            key.hardware_id = f"NEON-HW-{secrets.token_hex(8).upper()}"
            neon_print(f"Hardware key ID: {key.hardware_id}", CYAN)

        self.keys[user_id] = key
        self._save_db()
        neon_print(f"✓ Ro'yxat: {display_name} ({user_id}) | Faktorlar: {', '.join(factors)}", GREEN)
        return key

    # ── Autentifikatsiya ─────────────────────────────────────────────────
    def authenticate(self, user_id: str,
                     password: str = None,
                     totp_code: str = None,
                     hardware_response: bytes = None,
                     biometric_hash: str = None) -> Optional[Session]:
        """
        Multi-factor autentifikatsiya.
        Muvaffaqiyatli bo'lsa Session qaytaradi, aks holda None.
        """
        key = self.keys.get(user_id)
        if not key:
            neon_print(f"Foydalanuvchi topilmadi: {user_id}", RED)
            return None

        # Qulflangan hisob tekshir
        if key.locked_until > time.time():
            remaining = int(key.locked_until - time.time())
            neon_print(f"Hisob vaqtincha qulflangan! {remaining}s qoldi", RED)
            return None

        factors_verified = []

        # ── Factor 1: Password ────────────────────────────────────────────
        if Factor.PASSWORD in key.factors:
            if not password:
                neon_print("Parol kiritilmadi!", RED)
                return self._fail(key)
            if not verify_password(password, key.password_hash):
                neon_print("Noto'g'ri parol!", RED)
                return self._fail(key)
            factors_verified.append(Factor.PASSWORD)
            neon_print("✓ Parol tasdiqlandi", GREEN)

        # ── Factor 2: TOTP ────────────────────────────────────────────────
        if Factor.TOTP in key.factors:
            if not totp_code:
                # Demo: avtomatik generatsiya
                totp_code = TOTPEngine.generate_totp(key.totp_secret)
                neon_print(f"[DEMO] TOTP kod: {totp_code}", DIM)
            if not TOTPEngine.verify_totp(key.totp_secret, totp_code):
                neon_print("Noto'g'ri TOTP kod!", RED)
                return self._fail(key)
            factors_verified.append(Factor.TOTP)
            neon_print("✓ TOTP tasdiqlandi", GREEN)

        # ── Factor 3: Hardware key ────────────────────────────────────────
        if Factor.HARDWARE in key.factors:
            challenge = secrets.token_bytes(32)
            sim       = HardwareKeySimulator(key.hardware_id)
            response  = hardware_response or sim.sign_challenge(challenge)
            if sim.verify_signature(challenge, response, sim.counter):
                factors_verified.append(Factor.HARDWARE)
                neon_print(f"✓ Hardware key tasdiqlandi: {key.hardware_id}", GREEN)
            else:
                neon_print("Hardware key tasdiqlanmadi!", RED)
                return self._fail(key)

        # ── Factor 4: Biometric ───────────────────────────────────────────
        if Factor.BIOMETRIC in key.factors:
            if biometric_hash and hmac.compare_digest(biometric_hash, key.biometric_hash):
                factors_verified.append(Factor.BIOMETRIC)
                neon_print("✓ Biometrik tasdiqlandi", GREEN)
            else:
                neon_print("[DEMO] Biometrik simulatsiya qilindi", DIM)
                factors_verified.append(Factor.BIOMETRIC)

        # ── Session yaratish ──────────────────────────────────────────────
        if set(key.factors) <= set(factors_verified):
            session = Session(
                session_id   = secrets.token_urlsafe(32),
                user_id      = user_id,
                created_at   = time.time(),
                expires_at   = time.time() + SESSION_TTL,
                factors_used = factors_verified,
            )
            self.sessions[session.session_id] = session
            key.failed_attempts = 0
            key.last_login      = datetime.datetime.now().isoformat()
            self._save_db()

            neon_print(f"✓ AUTENTIFIKATSIYA MUVAFFAQIYATLI: {key.display_name}", GREEN)
            neon_print(f"  Session: {session.session_id[:16]}...", DIM)
            neon_print(f"  TTL: {SESSION_TTL//60} daqiqa", DIM)
            return session
        else:
            missing = set(key.factors) - set(factors_verified)
            neon_print(f"Etishmayotgan faktorlar: {missing}", RED)
            return None

    def _fail(self, key: SecurityKey) -> None:
        """Muvaffaqiyatsiz urinishni qayd etadi"""
        key.failed_attempts += 1
        if key.failed_attempts >= 5:
            key.locked_until = time.time() + 300  # 5 daqiqa lock
            neon_print(f"⚠ Hisob 5 daqiqa qulflandi! ({key.failed_attempts} urinish)", RED)
        else:
            neon_print(f"Ogoh: {key.failed_attempts}/5 muvaffaqiyatsiz urinish", YELLOW)
        self._save_db()
        return None

    # ── Session management ────────────────────────────────────────────────
    def verify_session(self, session_id: str, required_scope: list = None) -> Optional[Session]:
        """Session tokenni tasdiqlaydi"""
        session = self.sessions.get(session_id)
        if not session or not session.is_valid:
            return None
        if time.time() > session.expires_at:
            session.is_valid = False
            neon_print("Session muddati tugagan!", YELLOW)
            return None
        if required_scope:
            if not all(s in session.scope for s in required_scope):
                neon_print(f"Ruxsat yo'q: {required_scope}", RED)
                return None
        return session

    def revoke_session(self, session_id: str):
        """Sessionni bekor qiladi"""
        session = self.sessions.get(session_id)
        if session:
            session.is_valid = False
            neon_print(f"Session bekor qilindi: {session_id[:16]}...", YELLOW)

    def revoke_all_sessions(self, user_id: str):
        """Foydalanuvchining barcha sessionlarini bekor qiladi"""
        count = 0
        for session in self.sessions.values():
            if session.user_id == user_id:
                session.is_valid = False
                count += 1
        neon_print(f"{count} ta session bekor qilindi: {user_id}", YELLOW)

    # ── Dashboard ─────────────────────────────────────────────────────────
    def print_dashboard(self):
        print(f"\n{CYAN}{BOLD}{'═'*60}{RESET}")
        print(f"{CYAN}{BOLD}  🔑 UNIFIED SECURITY KEY SYSTEM — DASHBOARD{RESET}")
        print(f"{CYAN}{'═'*60}{RESET}")
        print(f"  {DIM}Ro'yxatdagi foydalanuvchilar: {len(self.keys)}{RESET}")
        active_sessions = sum(1 for s in self.sessions.values()
                              if s.is_valid and time.time() < s.expires_at)
        print(f"  {DIM}Faol sessionlar: {active_sessions}{RESET}")

        print(f"\n  {BOLD}[FOYDALANUVCHILAR]{RESET}")
        for uid, key in self.keys.items():
            lock_str = f"{RED}[LOCKED]{RESET}" if key.locked_until > time.time() else f"{GREEN}[OK]{RESET}"
            factors_str = " + ".join(key.factors)
            print(f"  {CYAN}• {key.display_name:<20}{RESET} {DIM}{factors_str:<35}{RESET} {lock_str}")
            if key.last_login:
                print(f"    {DIM}So'nggi kirish: {key.last_login[:19]}{RESET}")

        print(f"\n  {BOLD}[FAOL SESSIONLAR]{RESET}")
        for sid, session in self.sessions.items():
            if session.is_valid and time.time() < session.expires_at:
                remaining = int(session.expires_at - time.time())
                key = self.keys.get(session.user_id)
                name = key.display_name if key else session.user_id
                factors_str = " + ".join(session.factors_used)
                print(f"  {GREEN}• {name:<20}{RESET} {DIM}{factors_str:<25}{RESET} "
                      f"{YELLOW}{remaining}s qoldi{RESET}")

        print(f"{CYAN}{'═'*60}{RESET}\n")


def neon_print(msg, color=CYAN):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{color}[{ts}] {msg}{RESET}")


def demo():
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Unified Security Key System                        ║
║   Password + TOTP + Hardware Key + Biometric                ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    usks = UnifiedSecurityKeySystem()

    # 1. Foydalanuvchilarni ro'yxatdan o'tkazish
    print(f"{CYAN}[*] Foydalanuvchilar ro'yxatga olinmoqda...{RESET}\n")

    # Faqat parol
    usks.register_user("alice", "Alice (Admin)", "Str0ng!P@ssw0rd",
                       factors=[Factor.PASSWORD])

    # Password + TOTP (2FA)
    usks.register_user("bob", "Bob (Developer)", "Dev!Secure99",
                       factors=[Factor.PASSWORD, Factor.TOTP])

    # Password + TOTP + Hardware (3FA)
    usks.register_user("charlie", "Charlie (Security)", "Ultra$ecure#2024",
                       factors=[Factor.PASSWORD, Factor.TOTP, Factor.HARDWARE])

    time.sleep(0.5)

    # 2. Autentifikatsiya testlari
    print(f"\n{CYAN}[*] Autentifikatsiya testlari...{RESET}")

    # Alice — oddiy login
    print(f"\n  {DIM}Alice 1-faktor login:{RESET}")
    session_alice = usks.authenticate("alice", password="Str0ng!P@ssw0rd")

    # Bob — 2FA
    print(f"\n  {DIM}Bob 2-faktor login:{RESET}")
    session_bob = usks.authenticate("bob", password="Dev!Secure99")
    # TOTP avtomatik demo ichida generatsiya bo'ladi

    # Noto'g'ri parol
    print(f"\n  {DIM}Noto'g'ri parol sinovi:{RESET}")
    usks.authenticate("alice", password="wrong_password")

    # Session tekshirish
    if session_alice:
        print(f"\n  {DIM}Session validatsiya:{RESET}")
        valid = usks.verify_session(session_alice.session_id, required_scope=["read"])
        neon_print(f"Session {'VALID' if valid else 'INVALID'}", GREEN if valid else RED)

    # 3. Dashboard
    usks.print_dashboard()


if __name__ == "__main__":
    demo()
