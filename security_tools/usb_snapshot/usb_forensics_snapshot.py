#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - USB Forensics Snapshot Tool v1.0            ║
║     Avtomatik snapshot, MD5/SHA256 hashing, diff         ║
╚══════════════════════════════════════════════════════════╝

USB ulanganida:
  1. Fayl strukturasi snapshot oladi
  2. Har bir fayl MD5 + SHA256 bilan hash qilinadi
  3. Keyingi snapshot bilan solishtiradi
  4. O'zgargan/yangi/o'chirilgan fayllarni ko'rsatadi
"""

import os
import sys
import json
import time
import hashlib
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

SNAPSHOT_DIR = os.path.expanduser("~/.neon_usb_snapshots")
os.makedirs(SNAPSHOT_DIR, exist_ok=True)


def neon_print(msg: str, color: str = CYAN):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{color}[{ts}] {msg}{RESET}")


def compute_file_hash(filepath: str) -> dict:
    """Fayl uchun MD5 va SHA256 hisoblaydi"""
    md5    = hashlib.md5()
    sha256 = hashlib.sha256()
    size   = 0
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk)
                sha256.update(chunk)
                size += len(chunk)
        return {
            "md5":    md5.hexdigest(),
            "sha256": sha256.hexdigest(),
            "size":   size,
        }
    except (PermissionError, OSError, IsADirectoryError):
        return {"md5": "ERROR", "sha256": "ERROR", "size": 0}


def take_snapshot(path: str, label: str = "") -> dict:
    """
    Berilgan yo'l bo'yicha to'liq fayl snapshot oladi.
    Returns: snapshot dict
    """
    base_path = Path(path)
    if not base_path.exists():
        print(f"{RED}[ERROR] Yo'l topilmadi: {path}{RESET}")
        return {}

    snapshot = {
        "label":       label or path,
        "path":        str(base_path.resolve()),
        "timestamp":   datetime.datetime.now().isoformat(),
        "files":       {},
        "directories": [],
        "total_files": 0,
        "total_size":  0,
    }

    neon_print(f"Snapshot boshlandi: {path}", CYAN)
    file_count = 0

    for root, dirs, files in os.walk(path):
        # Direktoriyalar
        rel_root = os.path.relpath(root, path)
        snapshot["directories"].append(rel_root)

        for fname in files:
            full_path = os.path.join(root, fname)
            rel_path  = os.path.relpath(full_path, path)

            try:
                stat = os.stat(full_path)
                hashes = compute_file_hash(full_path)
                snapshot["files"][rel_path] = {
                    **hashes,
                    "mtime":    stat.st_mtime,
                    "ctime":    stat.st_ctime,
                    "mode":     oct(stat.st_mode),
                    "inode":    stat.st_ino,
                }
                snapshot["total_size"] += hashes["size"]
                file_count += 1
                if file_count % 50 == 0:
                    print(f"  {DIM}... {file_count} fayl skan qilindi{RESET}", end="\r")
            except (PermissionError, OSError):
                snapshot["files"][rel_path] = {"md5": "PERM_DENIED", "sha256": "PERM_DENIED", "size": 0}

    snapshot["total_files"] = file_count
    neon_print(
        f"Snapshot yakunlandi: {file_count} fayl | {snapshot['total_size']:,} bytes",
        GREEN
    )
    return snapshot


def save_snapshot(snapshot: dict, device_id: str) -> str:
    """Snapshot ni diskka saqlaydi"""
    ts       = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{SNAPSHOT_DIR}/{device_id.replace(':', '_')}_{ts}.json"
    with open(filename, "w") as f:
        json.dump(snapshot, f, indent=2)
    neon_print(f"Snapshot saqlandi: {filename}", DIM + CYAN)
    return filename


def load_snapshot(filepath: str) -> Optional[dict]:
    """Saqlangan snapshot ni yuklaydi"""
    try:
        with open(filepath, "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"{RED}[ERROR] Snapshot yuklanmadi: {e}{RESET}")
        return None


def list_snapshots(device_id: str = "") -> list:
    """Saqlangan snapshotlar ro'yxati"""
    snapshots = []
    for fname in sorted(os.listdir(SNAPSHOT_DIR)):
        if fname.endswith(".json"):
            if not device_id or device_id.replace(":", "_") in fname:
                full = os.path.join(SNAPSHOT_DIR, fname)
                snapshots.append(full)
    return snapshots


def compare_snapshots(old: dict, new: dict) -> dict:
    """
    Ikki snapshot ni solishtiradi.
    Qaytaradi: added, removed, modified, unchanged counts va details
    """
    old_files = old.get("files", {})
    new_files = new.get("files", {})

    old_keys = set(old_files.keys())
    new_keys = set(new_files.keys())

    added   = new_keys - old_keys
    removed = old_keys - new_keys
    common  = old_keys & new_keys

    modified   = {}
    unchanged  = []

    for path in common:
        o = old_files[path]
        n = new_files[path]
        changes = []
        if o.get("sha256") != n.get("sha256"):
            changes.append(f"sha256: {o.get('sha256','?')[:12]}... → {n.get('sha256','?')[:12]}...")
        if o.get("size") != n.get("size"):
            delta = n.get("size", 0) - o.get("size", 0)
            changes.append(f"size: {o.get('size',0):,} → {n.get('size',0):,} ({delta:+,} bytes)")
        if o.get("mtime") != n.get("mtime"):
            changes.append("mtime o'zgargan")
        if changes:
            modified[path] = changes
        else:
            unchanged.append(path)

    return {
        "old_snapshot":   old.get("timestamp"),
        "new_snapshot":   new.get("timestamp"),
        "added":          list(added),
        "removed":        list(removed),
        "modified":       modified,
        "unchanged_count": len(unchanged),
        "summary": {
            "added_count":    len(added),
            "removed_count":  len(removed),
            "modified_count": len(modified),
            "unchanged":      len(unchanged),
        }
    }


def print_diff(diff: dict):
    """Diff natijasini renkli chiqaradi"""
    s = diff["summary"]
    print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"{BOLD}{CYAN}  USB FORENSICS SNAPSHOT TAQQOSLOV{RESET}")
    print(f"{CYAN}{'═'*60}{RESET}")
    print(f"  {DIM}Eski: {diff['old_snapshot']}{RESET}")
    print(f"  {DIM}Yangi: {diff['new_snapshot']}{RESET}")
    print()

    # Summary
    print(f"  {GREEN}✚ Yangi fayllar  : {s['added_count']}{RESET}")
    print(f"  {RED}✖ O'chirilgan    : {s['removed_count']}{RESET}")
    print(f"  {YELLOW}✎ O'zgargan      : {s['modified_count']}{RESET}")
    print(f"  {DIM}✓ O'zgarmagan    : {s['unchanged']}{RESET}")
    print()

    if diff["added"]:
        print(f"{GREEN}{BOLD}[YANGI FAYLLAR]{RESET}")
        for f in diff["added"][:20]:
            print(f"  {GREEN}+ {f}{RESET}")
        if len(diff["added"]) > 20:
            print(f"  {DIM}... va yana {len(diff['added'])-20} ta{RESET}")

    if diff["removed"]:
        print(f"\n{RED}{BOLD}[O'CHIRILGAN FAYLLAR]{RESET}")
        for f in diff["removed"][:20]:
            print(f"  {RED}- {f}{RESET}")
        if len(diff["removed"]) > 20:
            print(f"  {DIM}... va yana {len(diff['removed'])-20} ta{RESET}")

    if diff["modified"]:
        print(f"\n{YELLOW}{BOLD}[O'ZGARGAN FAYLLAR]{RESET}")
        for path, changes in list(diff["modified"].items())[:20]:
            print(f"  {YELLOW}~ {path}{RESET}")
            for ch in changes:
                print(f"    {DIM}└ {ch}{RESET}")

    # Xavf baholash
    score = 0
    if s["added_count"] > 10:   score += 20
    if s["removed_count"] > 5:  score += 15
    if s["modified_count"] > 0: score += 10 * min(s["modified_count"], 5)

    print(f"\n{CYAN}{'─'*60}{RESET}")
    color = RED if score > 50 else YELLOW if score > 20 else GREEN
    print(f"  {color}{BOLD}Xavf darajasi: {score}/100{RESET}")
    if score > 50:
        print(f"  {RED}⚠ Jiddiy o'zgarishlar aniqlandi! Tekshirilsin.{RESET}")
    elif score > 20:
        print(f"  {YELLOW}⚠ Ba'zi o'zgarishlar bor. Diqqat talab etiladi.{RESET}")
    else:
        print(f"  {GREEN}✓ Katta xavf yo'q.{RESET}")
    print(f"{CYAN}{'═'*60}{RESET}")


def interactive_mode():
    """Interaktiv USB forensics menu"""
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════╗
║      NeonOS USB Forensics Snapshot Tool                  ║
║      Forensik tahlil — Hash — Diff Engine                ║
╚══════════════════════════════════════════════════════════╝{RESET}
""")
    while True:
        print(f"\n{CYAN}[MENU]{RESET}")
        print(f"  {GREEN}1{RESET}. Yangi snapshot olish")
        print(f"  {YELLOW}2{RESET}. Snapshotlarni taqqoslash")
        print(f"  {CYAN}3{RESET}. Saqlangan snapshotlar ro'yxati")
        print(f"  {RED}0{RESET}. Chiqish")
        choice = input(f"\n{MAGENTA}> {RESET}").strip()

        if choice == "1":
            path = input(f"{CYAN}Yo'l (masalan /media/usb): {RESET}").strip()
            if not path:
                path = "/media/usb"
            label = input(f"{CYAN}Label (ixtiyoriy): {RESET}").strip()
            dev_id = input(f"{CYAN}Device ID (masalan usb:8087:0024): {RESET}").strip()
            if not dev_id:
                dev_id = "usb_device"
            snap = take_snapshot(path, label)
            if snap:
                fname = save_snapshot(snap, dev_id)
                print(f"{GREEN}✓ Snapshot saqlandi: {fname}{RESET}")

        elif choice == "2":
            snaps = list_snapshots()
            if len(snaps) < 2:
                print(f"{YELLOW}Kamida 2 ta snapshot kerak{RESET}")
                continue
            print(f"{CYAN}Snapshotlar:{RESET}")
            for i, s in enumerate(snaps):
                print(f"  {i+1}. {os.path.basename(s)}")
            try:
                a = int(input(f"{CYAN}Eski snapshot raqami: {RESET}")) - 1
                b = int(input(f"{CYAN}Yangi snapshot raqami: {RESET}")) - 1
                old = load_snapshot(snaps[a])
                new = load_snapshot(snaps[b])
                if old and new:
                    diff = compare_snapshots(old, new)
                    print_diff(diff)
            except (ValueError, IndexError):
                print(f"{RED}Noto'g'ri raqam{RESET}")

        elif choice == "3":
            snaps = list_snapshots()
            if not snaps:
                print(f"{DIM}Hech qanday snapshot yo'q{RESET}")
            for s in snaps:
                size = os.path.getsize(s) // 1024
                print(f"  {GREEN}{os.path.basename(s)}{RESET} {DIM}({size} KB){RESET}")

        elif choice == "0":
            print(f"{CYAN}Chiqildi.{RESET}")
            break


def main():
    parser = argparse.ArgumentParser(
        description="NeonOS USB Forensics Snapshot Tool"
    )
    parser.add_argument("--snapshot", metavar="PATH", help="Snapshot ol")
    parser.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"), help="Solishtir")
    parser.add_argument("--list",    action="store_true", help="Ro'yxat")
    parser.add_argument("--label",   default="", help="Snapshot labeli")
    parser.add_argument("--device",  default="usb_device", help="Device ID")
    args = parser.parse_args()

    if args.list:
        snaps = list_snapshots()
        for s in snaps:
            print(s)
    elif args.snapshot:
        snap = take_snapshot(args.snapshot, args.label)
        if snap:
            save_snapshot(snap, args.device)
    elif args.compare:
        old = load_snapshot(args.compare[0])
        new = load_snapshot(args.compare[1])
        if old and new:
            diff = compare_snapshots(old, new)
            print_diff(diff)
    else:
        interactive_mode()


if __name__ == "__main__":
    main()
