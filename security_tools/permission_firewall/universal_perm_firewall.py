#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Universal Permission Firewall v1.0          ║
║     File | Camera | Microphone | USB | Process comms     ║
╚══════════════════════════════════════════════════════════╝

Oddiy firewall faqat networkni bloklaydi.
Bu esa HAMMASINI boshqaradi:
  - Fayl kirish ruxsatlari
  - Kamera ishlatish
  - Mikrofon ishlatish
  - USB ulash/o'qish
  - Jarayonlar orasidagi aloqa
  - Network
"""

import os
import sys
import json
import time
import datetime
import threading
from enum import Enum
from dataclasses import dataclass, field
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


class ResourceType(Enum):
    NETWORK    = "network"
    FILE       = "file"
    CAMERA     = "camera"
    MICROPHONE = "microphone"
    USB        = "usb"
    IPC        = "ipc"            # Inter-process communication
    DISPLAY    = "display"
    CLIPBOARD  = "clipboard"
    LOCATION   = "location"
    BLUETOOTH  = "bluetooth"


class PermissionAction(Enum):
    ALLOW   = "allow"
    DENY    = "deny"
    PROMPT  = "prompt"    # Foydalanuvchidan so'rasih
    LOG     = "log"       # Allow but log


@dataclass
class Permission:
    """Ruxsat qoidasi"""
    app_name:     str
    resource:     ResourceType
    action:       PermissionAction
    conditions:   dict = field(default_factory=dict)  # e.g. {"path_prefix": "/home"}
    expires_at:   Optional[float] = None
    granted_by:   str = "system"
    created_at:   float = field(default_factory=time.time)
    access_count: int = 0

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at

    def matches(self, app: str, resource: ResourceType, detail: dict = None) -> bool:
        if self.app_name != app and self.app_name != "*":
            return False
        if self.resource != resource:
            return False
        if self.is_expired():
            return False
        # Condition check
        if detail and self.conditions:
            if "path_prefix" in self.conditions:
                path = detail.get("path", "")
                if not path.startswith(self.conditions["path_prefix"]):
                    return False
            if "domain" in self.conditions:
                domain = detail.get("domain", "")
                if self.conditions["domain"] not in domain:
                    return False
        return True


@dataclass
class AccessRequest:
    """Ruxsat so'rovi"""
    timestamp: float
    app_name:  str
    pid:       int
    resource:  ResourceType
    detail:    dict
    granted:   Optional[bool] = None
    user_prompted: bool = False


class PermissionFirewall:
    """Universal ruxsat boshqaruvi"""

    def __init__(self):
        self.permissions: list[Permission] = []
        self.access_log:  list[AccessRequest] = []
        self.pending_prompts: dict[str, AccessRequest] = {}
        self._lock = threading.Lock()
        self.policy_file = os.path.expanduser("~/.neon_permissions.json")
        self._prompt_callback = None  # UI callback

        # Default policies
        self._load_defaults()
        self._load_policy_file()

    def _load_defaults(self):
        """Standart qoidalar"""
        defaults = [
            # System processes: ko'p narsaga ruxsat
            Permission("systemd",   ResourceType.FILE,      PermissionAction.ALLOW),
            Permission("systemd",   ResourceType.NETWORK,   PermissionAction.ALLOW),
            Permission("kernel",    ResourceType.FILE,      PermissionAction.ALLOW),
            # Known safe apps: network ruxsat
            Permission("firefox",   ResourceType.NETWORK,   PermissionAction.ALLOW),
            Permission("chrome",    ResourceType.NETWORK,   PermissionAction.ALLOW),
            # Sensitive resources: default prompt
            Permission("*",         ResourceType.CAMERA,    PermissionAction.PROMPT),
            Permission("*",         ResourceType.MICROPHONE,PermissionAction.PROMPT),
            Permission("*",         ResourceType.USB,       PermissionAction.PROMPT),
            Permission("*",         ResourceType.LOCATION,  PermissionAction.PROMPT),
            Permission("*",         ResourceType.BLUETOOTH, PermissionAction.PROMPT),
            # Clipboard: log
            Permission("*",         ResourceType.CLIPBOARD, PermissionAction.LOG),
            # Unknown app → deny camera/mic by default
            Permission("unknown",   ResourceType.CAMERA,    PermissionAction.DENY),
            Permission("unknown",   ResourceType.MICROPHONE,PermissionAction.DENY),
        ]
        self.permissions.extend(defaults)

    def _load_policy_file(self):
        """Saqlangan qoidalarni yuklaydi"""
        try:
            if os.path.exists(self.policy_file):
                with open(self.policy_file) as f:
                    data = json.load(f)
                for item in data.get("permissions", []):
                    perm = Permission(
                        app_name   = item["app"],
                        resource   = ResourceType(item["resource"]),
                        action     = PermissionAction(item["action"]),
                        conditions = item.get("conditions", {}),
                        expires_at = item.get("expires_at"),
                        granted_by = item.get("granted_by", "user"),
                    )
                    self.permissions.insert(0, perm)  # User rules take priority
        except (json.JSONDecodeError, KeyError, ValueError):
            pass

    def save_policy(self):
        """Foydalanuvchi qoidalarini saqlaydi"""
        user_perms = [p for p in self.permissions if p.granted_by == "user"]
        data = {"permissions": [
            {
                "app":      p.app_name,
                "resource": p.resource.value,
                "action":   p.action.value,
                "conditions": p.conditions,
                "expires_at": p.expires_at,
                "granted_by": p.granted_by,
            }
            for p in user_perms
        ]}
        try:
            with open(self.policy_file, "w") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass

    def check_access(self, app_name: str, pid: int,
                     resource: ResourceType, detail: dict = None) -> PermissionAction:
        """
        Ruxsat tekshiradi.
        Returns: PermissionAction (ALLOW, DENY, PROMPT, LOG)
        """
        with self._lock:
            req = AccessRequest(
                timestamp = time.time(),
                app_name  = app_name,
                pid       = pid,
                resource  = resource,
                detail    = detail or {},
            )

            # Qoidalarni tekshir (priority: first match wins)
            for perm in self.permissions:
                if perm.matches(app_name, resource, detail):
                    perm.access_count += 1
                    req.granted = (perm.action == PermissionAction.ALLOW or
                                   perm.action == PermissionAction.LOG)

                    if perm.action == PermissionAction.PROMPT:
                        result = self._handle_prompt(app_name, resource, detail)
                        req.granted = result
                        req.user_prompted = True
                        perm_action = PermissionAction.ALLOW if result else PermissionAction.DENY
                    else:
                        perm_action = perm.action

                    self._log_access(req, perm_action)
                    return perm_action

            # Default: DENY (whitelist model)
            req.granted = False
            self._log_access(req, PermissionAction.DENY)
            return PermissionAction.DENY

    def _handle_prompt(self, app: str, resource: ResourceType, detail: dict) -> bool:
        """Foydalanuvchidan ruxsat so'raydi"""
        if self._prompt_callback:
            return self._prompt_callback(app, resource, detail)

        # CLI fallback
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        detail_str = json.dumps(detail, ensure_ascii=False)[:60] if detail else ""
        print(f"\n{YELLOW}[{ts}] 🔐 RUXSAT SO'ROVI{RESET}")
        print(f"  Ilova   : {BOLD}{app}{RESET}")
        print(f"  Resurs  : {MAGENTA}{resource.value.upper()}{RESET}")
        if detail_str:
            print(f"  Tafsilot: {DIM}{detail_str}{RESET}")

        while True:
            choice = input(f"  {GREEN}Ruxsat berasizmi? (ha/yo'q/har_doim/hech_qachon): {RESET}").strip().lower()
            if choice in ("ha", "h", "y", "yes"):
                return True
            elif choice in ("yo'q", "yo", "n", "no"):
                return False
            elif choice in ("har_doim", "always", "a"):
                self.grant_permission(app, resource, permanent=True)
                return True
            elif choice in ("hech_qachon", "never"):
                self.deny_permission(app, resource, permanent=True)
                return False

    def _log_access(self, req: AccessRequest, action: PermissionAction):
        """Kirish logga yozadi"""
        self.access_log.append(req)
        # Keep last 10000
        if len(self.access_log) > 10000:
            self.access_log = self.access_log[-10000:]

        colors = {
            PermissionAction.ALLOW: GREEN,
            PermissionAction.DENY:  RED,
            PermissionAction.LOG:   DIM,
            PermissionAction.PROMPT: YELLOW,
        }
        color  = colors.get(action, RESET)
        symbol = {"ALLOW": "✓", "DENY": "✗", "LOG": "→", "PROMPT": "?"}.get(action.value, "•")
        ts = datetime.datetime.now().strftime("%H:%M:%S")

        if action == PermissionAction.DENY:
            print(f"{color}[{ts}] {symbol} [{action.value}] {req.app_name} → "
                  f"{req.resource.value.upper()}{RESET}")

    def grant_permission(self, app: str, resource: ResourceType,
                         permanent: bool = False, conditions: dict = None,
                         duration_seconds: int = None):
        """Ruxsat beradi"""
        expires_at = None
        if duration_seconds:
            expires_at = time.time() + duration_seconds
        elif not permanent:
            expires_at = time.time() + 3600  # 1 soat

        perm = Permission(
            app_name   = app,
            resource   = resource,
            action     = PermissionAction.ALLOW,
            conditions = conditions or {},
            expires_at = expires_at,
            granted_by = "user",
        )
        with self._lock:
            self.permissions.insert(0, perm)
        self.save_policy()
        neon_print(f"Ruxsat berildi: {app} → {resource.value} "
                   f"({'doimiy' if permanent else 'vaqtinchalik'})", GREEN)

    def deny_permission(self, app: str, resource: ResourceType, permanent: bool = False):
        """Ruxsat rad etadi"""
        expires_at = None if permanent else time.time() + 3600
        perm = Permission(
            app_name   = app,
            resource   = resource,
            action     = PermissionAction.DENY,
            expires_at = expires_at,
            granted_by = "user",
        )
        with self._lock:
            self.permissions.insert(0, perm)
        self.save_policy()
        neon_print(f"Ruxsat rad etildi: {app} → {resource.value}", RED)

    def revoke_permission(self, app: str, resource: ResourceType):
        """Ruxsatni bekor qiladi"""
        with self._lock:
            self.permissions = [
                p for p in self.permissions
                if not (p.app_name == app and p.resource == resource and p.granted_by == "user")
            ]
        self.save_policy()
        neon_print(f"Ruxsat bekor qilindi: {app} → {resource.value}", YELLOW)

    def print_dashboard(self):
        """Ruxsatlar paneli"""
        print(f"\n{CYAN}{BOLD}{'═'*65}{RESET}")
        print(f"{CYAN}{BOLD}  🔒 UNIVERSAL PERMISSION FIREWALL — DASHBOARD{RESET}")
        print(f"{CYAN}{'═'*65}{RESET}")

        # Statistics
        total   = len(self.access_log)
        allowed = sum(1 for r in self.access_log if r.granted)
        denied  = total - allowed

        print(f"\n  {DIM}Jami so'rovlar : {total}{RESET}")
        print(f"  {GREEN}Ruxsat berildi : {allowed}{RESET}")
        print(f"  {RED}Rad etildi     : {denied}{RESET}")
        print(f"  {DIM}Qoidalar soni  : {len(self.permissions)}{RESET}")

        # Active rules
        print(f"\n  {BOLD}[FAOL QOIDALAR]{RESET}")
        shown = set()
        for p in self.permissions:
            key = f"{p.app_name}:{p.resource.value}"
            if key in shown:
                continue
            shown.add(key)
            if p.is_expired():
                continue
            action_color = {
                PermissionAction.ALLOW:  GREEN,
                PermissionAction.DENY:   RED,
                PermissionAction.PROMPT: YELLOW,
                PermissionAction.LOG:    DIM,
            }.get(p.action, RESET)
            expires = ""
            if p.expires_at:
                remaining = max(0, p.expires_at - time.time())
                expires = f" ({int(remaining)}s qoldi)"
            print(f"  {DIM}{p.app_name:<20}{RESET} {CYAN}{p.resource.value:<15}{RESET} "
                  f"{action_color}{p.action.value}{RESET}{DIM}{expires}{RESET}")

        # Recent denials
        recent_denials = [r for r in self.access_log[-50:] if not r.granted]
        if recent_denials:
            print(f"\n  {BOLD}[SO'NGGI RAD ETISHLAR]{RESET}")
            for r in recent_denials[-5:]:
                ts = datetime.datetime.fromtimestamp(r.timestamp).strftime("%H:%M:%S")
                print(f"  {RED}✗ [{ts}] {r.app_name} → {r.resource.value}{RESET}")

        print(f"{CYAN}{'═'*65}{RESET}\n")


def neon_print(msg: str, color: str = CYAN):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{color}[{ts}] {msg}{RESET}")


def demo():
    """Universal Permission Firewall demosi"""
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Universal Permission Firewall                      ║
║   File | Network | Camera | Mic | USB | IPC | Location      ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    fw = PermissionFirewall()

    # Simulate access requests
    test_cases = [
        ("firefox",   100, ResourceType.NETWORK,    {"domain": "google.com"}),
        ("firefox",   100, ResourceType.CAMERA,     {}),
        ("telegram",  200, ResourceType.MICROPHONE, {}),
        ("telegram",  200, ResourceType.NETWORK,    {"domain": "telegram.org"}),
        ("unknown_app", 999, ResourceType.CAMERA,   {}),
        ("unknown_app", 999, ResourceType.MICROPHONE, {}),
        ("chrome",    300, ResourceType.CLIPBOARD,  {}),
        ("python3",   400, ResourceType.FILE,       {"path": "/etc/shadow"}),
        ("malware",   666, ResourceType.USB,        {"device": "usb:unknown"}),
    ]

    print(f"{CYAN}[*] Access so'rovlari sinovlanmoqda...{RESET}\n")
    for app, pid, resource, detail in test_cases:
        action = fw.check_access(app, pid, resource, detail)
        color  = GREEN if action == PermissionAction.ALLOW else RED if action == PermissionAction.DENY else YELLOW
        ts     = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"  {color}[{action.value.upper():<6}]{RESET} {DIM}{app:<20}{RESET} "
              f"{CYAN}{resource.value}{RESET}")

    fw.print_dashboard()


if __name__ == "__main__":
    demo()
