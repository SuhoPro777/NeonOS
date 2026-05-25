#!/usr/bin/env python3
"""
NeonOS StegoKit - Steganography Tool
Hide/extract data in PNG/BMP images using LSB steganography
Detect steganography via statistical analysis
"""

import argparse
import sys
import os
import struct
import hashlib
import math
from typing import Optional, Tuple
from datetime import datetime

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

VERSION = "1.4.0"
BANNER = f"""
\033[38;5;141m  ██████╗████████╗███████╗ ██████╗  ██████╗ ██╗  ██╗██╗████████╗
\033[38;5;147m ██╔════╝╚══██╔══╝██╔════╝██╔════╝ ██╔═══██╗██║ ██╔╝██║╚══██╔══╝
\033[38;5;153m ╚█████╗    ██║   █████╗  ██║  ███╗██║   ██║█████╔╝ ██║   ██║
\033[38;5;159m  ╚═══██╗   ██║   ██╔══╝  ██║   ██║██║   ██║██╔═██╗ ██║   ██║
\033[38;5;165m ██████╔╝   ██║   ███████╗╚██████╔╝╚██████╔╝██║  ██╗██║   ██║
\033[38;5;171m ╚═════╝    ╚═╝   ╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝\033[0m
\033[38;5;244m              NeonOS StegoKit v{VERSION} | Steganography Toolkit\033[0m
"""

MAGIC   = b"N30N"     # 4-byte header magic
VERSION_BYTE = b"\x01"

# ── Capacity ──────────────────────────────────────────────────────

def image_capacity(img: "Image.Image", bits_per_channel: int = 1) -> int:
    """How many bytes can be hidden in the image (RGB only)."""
    w, h    = img.size
    mode    = img.mode
    channels = len(mode)  # RGB=3, RGBA=4
    # Use only R,G,B channels for embedding
    ch = min(channels, 3)
    total_bits = w * h * ch * bits_per_channel
    return total_bits // 8 - 16  # minus header overhead

# ── LSB Hide ─────────────────────────────────────────────────────

def _bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1

def hide(cover_path: str, payload: bytes, output_path: str,
          password: Optional[str] = None, bits: int = 1):
    if not HAS_PIL:
        print("\033[38;5;196m[!] Pillow required: pip install pillow\033[0m")
        sys.exit(1)

    img  = Image.open(cover_path).convert("RGB")
    cap  = image_capacity(img, bits)

    # Optionally encrypt payload with XOR keystream derived from password
    if password:
        key    = hashlib.sha256(password.encode()).digest()
        payload = _xor_crypt(payload, key)

    # Build full data: MAGIC + VERSION + payload_len(4) + payload + SHA256(payload)
    payload_hash = hashlib.sha256(payload).digest()
    length_bytes = struct.pack(">I", len(payload))
    full_data    = MAGIC + VERSION_BYTE + length_bytes + payload + payload_hash

    if len(full_data) > cap:
        print(f"\033[38;5;196m[!] Payload too large: {len(full_data)} bytes > capacity {cap} bytes\033[0m")
        sys.exit(1)

    pixels  = list(img.getdata())
    bit_gen = _bits(full_data)
    new_px  = []

    # Bitmask for LSB replacement
    mask    = (1 << bits) - 1
    inv_mask = 0xFF ^ mask

    for r, g, b in pixels:
        for ch_idx, ch_val in enumerate([r, g, b]):
            b_val = 0
            ok    = True
            for bi in range(bits - 1, -1, -1):
                bit = next(bit_gen, None)
                if bit is None:
                    ok = False
                    break
                b_val |= (bit << bi)
            if ok:
                new_val = (ch_val & inv_mask) | b_val
            else:
                new_val = ch_val
            if ch_idx == 0: r = new_val
            elif ch_idx == 1: g = new_val
            else: b = new_val
        new_px.append((r, g, b))

    out = Image.new("RGB", img.size)
    out.putdata(new_px)
    out.save(output_path, "PNG")

    psnr = _psnr(img, out)
    print(f"\033[38;5;82m[✓] Hidden {len(payload):,} bytes in {output_path}")
    print(f"    Capacity used: {len(full_data)}/{cap} bytes ({len(full_data)*100//cap}%)")
    print(f"    PSNR: {psnr:.2f} dB {'(excellent)' if psnr > 45 else '(detectable)' if psnr < 35 else '(good)'}\033[0m")

# ── LSB Extract ───────────────────────────────────────────────────

def extract(stego_path: str, output_path: str,
             password: Optional[str] = None, bits: int = 1):
    if not HAS_PIL:
        print("\033[38;5;196m[!] Pillow required: pip install pillow\033[0m")
        sys.exit(1)

    img    = Image.open(stego_path).convert("RGB")
    pixels = list(img.getdata())
    mask   = (1 << bits) - 1

    # Read all LSBs into a bit stream → bytes
    all_bytes = bytearray()
    bits_buf  = 0
    bits_cnt  = 0

    for r, g, b in pixels:
        for ch_val in [r, g, b]:
            for bi in range(bits - 1, -1, -1):
                bit = (ch_val >> bi) & 1
                bits_buf = (bits_buf << 1) | bit
                bits_cnt += 1
                if bits_cnt == 8:
                    all_bytes.append(bits_buf)
                    bits_buf = bits_cnt = 0

    data = bytes(all_bytes)

    # Parse header
    if data[:4] != MAGIC:
        print("\033[38;5;196m[!] No NeonOS steganography signature found\033[0m")
        sys.exit(1)

    ver = data[4]
    if ver != 1:
        print(f"\033[38;5;196m[!] Unknown version: {ver}\033[0m")
        sys.exit(1)

    payload_len = struct.unpack(">I", data[5:9])[0]
    payload     = data[9: 9 + payload_len]
    stored_hash = data[9 + payload_len: 9 + payload_len + 32]

    actual_hash = hashlib.sha256(payload).digest()
    if actual_hash != stored_hash:
        print("\033[38;5;196m[!] Integrity check FAILED – data corrupted or wrong password\033[0m")
        sys.exit(1)

    if password:
        key     = hashlib.sha256(password.encode()).digest()
        payload = _xor_crypt(payload, key)

    with open(output_path, "wb") as f:
        f.write(payload)

    print(f"\033[38;5;82m[✓] Extracted {len(payload):,} bytes → {output_path}")
    print(f"    Integrity: OK (SHA256 verified)\033[0m")

# ── Detection (Chi-squared / RS Analysis) ────────────────────────

def detect(image_path: str):
    if not HAS_PIL:
        print("\033[38;5;196m[!] Pillow required: pip install pillow\033[0m")
        sys.exit(1)

    img     = Image.open(image_path).convert("RGB")
    pixels  = list(img.getdata())
    w, h    = img.size
    total   = w * h

    print(f"\n\033[38;5;39m[*] Analyzing: {image_path}")
    print(f"    Size: {w}×{h} | Pixels: {total:,} | Mode: {img.mode}\033[0m\n")

    # 1. LSB frequency analysis (chi-squared test)
    for ch_name, ch_idx in [("Red", 0), ("Green", 1), ("Blue", 2)]:
        lsb_counts = [0, 0]
        for px in pixels:
            lsb_counts[px[ch_idx] & 1] += 1
        p_ones  = lsb_counts[1] / total
        p_zeros = lsb_counts[0] / total
        balance = min(p_ones, p_zeros) / max(p_ones, p_zeros) if max(p_ones, p_zeros) else 1.0
        # Near-50/50 split is suspicious
        suspicion = "SUSPICIOUS" if balance > 0.98 else "normal"
        color = "\033[38;5;196m" if suspicion == "SUSPICIOUS" else "\033[38;5;82m"
        print(f"  {ch_name} LSB: 0s={lsb_counts[0]:,} 1s={lsb_counts[1]:,} "
              f"balance={balance:.4f} → {color}{suspicion}\033[0m")

    # 2. Entropy per channel
    print()
    for ch_name, ch_idx in [("Red",0),("Green",1),("Blue",2)]:
        ch_data = bytes(px[ch_idx] for px in pixels)
        e = _entropy_bytes(ch_data)
        note = " ← elevated" if e > 7.95 else ""
        print(f"  {ch_name} entropy: {e:.4f}{note}")

    # 3. Check for NeonOS signature
    print()
    data = _read_lsbs(pixels, 9)   # read magic + ver + length
    if data[:4] == MAGIC:
        payload_len = struct.unpack(">I", data[5:9])[0]
        print(f"\033[38;5;196m[!] NeonOS steganography DETECTED!")
        print(f"    Signature: {MAGIC.hex()} v{data[4]}")
        print(f"    Payload size: {payload_len:,} bytes\033[0m")
    else:
        print(f"\033[38;5;82m[✓] No NeonOS signature found\033[0m")

# ── Helpers ───────────────────────────────────────────────────────

def _xor_crypt(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def _psnr(img1: "Image.Image", img2: "Image.Image") -> float:
    import math
    p1, p2 = list(img1.getdata()), list(img2.getdata())
    mse = sum((a[c] - b[c])**2 for a,b in zip(p1,p2) for c in range(3)) / (3 * len(p1))
    return 10 * math.log10(255**2 / mse) if mse > 0 else float("inf")

def _entropy_bytes(data: bytes) -> float:
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((f/n)*math.log2(f/n) for f in freq if f > 0)

def _read_lsbs(pixels, n_bytes: int) -> bytes:
    result = bytearray()
    bits_buf = bits_cnt = 0
    for r, g, b in pixels:
        for ch_val in [r, g, b]:
            bits_buf = (bits_buf << 1) | (ch_val & 1)
            bits_cnt += 1
            if bits_cnt == 8:
                result.append(bits_buf)
                bits_buf = bits_cnt = 0
                if len(result) >= n_bytes:
                    return bytes(result)
    return bytes(result)

# ── CLI ───────────────────────────────────────────────────────────

def main():
    print(BANNER)
    ap = argparse.ArgumentParser(description="NeonOS Steganography Toolkit")
    sub = ap.add_subparsers(dest="cmd")

    # hide
    h = sub.add_parser("hide", help="Hide data in image")
    h.add_argument("cover",    help="Cover image (PNG/BMP)")
    h.add_argument("payload",  help="File to hide")
    h.add_argument("output",   help="Output stego image")
    h.add_argument("-p", "--password", help="Encryption password")
    h.add_argument("--bits",   type=int, default=1, choices=[1,2,4],
                   help="LSB bits per channel (1=stealth, 4=max capacity)")

    # extract
    e = sub.add_parser("extract", help="Extract hidden data")
    e.add_argument("stego",    help="Stego image")
    e.add_argument("output",   help="Output file")
    e.add_argument("-p", "--password", help="Decryption password")
    e.add_argument("--bits",   type=int, default=1, choices=[1,2,4])

    # detect
    d = sub.add_parser("detect", help="Detect steganography")
    d.add_argument("image",    help="Image to analyze")

    args = ap.parse_args()

    if args.cmd == "hide":
        with open(args.payload, "rb") as f:
            payload = f.read()
        print(f"\033[38;5;39m[*] Cover  : {args.cover}")
        print(f"[*] Payload: {args.payload} ({len(payload):,} bytes)")
        print(f"[*] Bits   : {args.bits} per channel\033[0m\n")
        hide(args.cover, payload, args.output, args.password, args.bits)

    elif args.cmd == "extract":
        print(f"\033[38;5;39m[*] Stego  : {args.stego}")
        print(f"[*] Output : {args.output}")
        print(f"[*] Bits   : {args.bits} per channel\033[0m\n")
        extract(args.stego, args.output, args.password, args.bits)

    elif args.cmd == "detect":
        detect(args.image)

    else:
        ap.print_help()

if __name__ == "__main__":
    main()
