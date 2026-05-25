#!/usr/bin/env python3
"""
NeonOS PacketForge - Custom Packet Builder & Network Testing Tool
Build, send, and analyze raw network packets (TCP/UDP/ICMP/ARP)
"""

import socket
import struct
import random
import sys
import time
import argparse
from typing import Optional, Tuple

VERSION = "1.0.0"
BANNER = r"""
 ___         _        _   ___
| _ \__ _ __| |_____| |_| __| ___  _ _ __ _ ___
|  _/ _` / _| / / -_)  _| _| / _ \| '_/ _` / -_)
|_| \__,_\__|_\_\___|\__|_|  \___/|_| \__, \___|
                                       |___/
  NeonOS PacketForge v{} — Raw Packet Crafter
""".format(VERSION)

def checksum(data: bytes) -> int:
    if len(data) % 2 != 0:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        w = (data[i] << 8) + data[i+1]
        s += w
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def build_ip_header(src: str, dst: str, proto: int = socket.IPPROTO_TCP,
                    ttl: int = 64, payload_len: int = 0) -> bytes:
    ver_ihl    = (4 << 4) | 5
    tos        = 0
    total_len  = 20 + payload_len
    ident      = random.randint(0, 65535)
    flags_frag = 0x4000  # DF
    proto_byte = proto
    chksum     = 0
    src_ip     = socket.inet_aton(src)
    dst_ip     = socket.inet_aton(dst)

    header = struct.pack("!BBHHHBBH4s4s",
                          ver_ihl, tos, total_len, ident,
                          flags_frag, ttl, proto_byte, chksum,
                          src_ip, dst_ip)
    chksum = checksum(header)
    header = struct.pack("!BBHHHBBH4s4s",
                          ver_ihl, tos, total_len, ident,
                          flags_frag, ttl, proto_byte, chksum,
                          src_ip, dst_ip)
    return header

def build_tcp_header(src_port: int, dst_port: int, seq: int = 0, ack: int = 0,
                     flags: int = 0x002, window: int = 65535) -> bytes:
    # flags: SYN=0x002, ACK=0x010, FIN=0x001, RST=0x004, SYN+ACK=0x012
    data_offset = (5 << 4)
    chksum = 0
    urg = 0
    return struct.pack("!HHIIHHHH",
                       src_port, dst_port, seq, ack,
                       data_offset | flags, window, chksum, urg)

def build_udp_header(src_port: int, dst_port: int, payload: bytes = b"") -> bytes:
    length = 8 + len(payload)
    chksum = 0
    return struct.pack("!HHHH", src_port, dst_port, length, chksum)

def build_icmp_echo(seq: int = 1, payload: bytes = b"NeonOS") -> bytes:
    icmp_type = 8  # Echo request
    code = 0
    chksum = 0
    ident = random.randint(0, 65535)
    header = struct.pack("!BBHHH", icmp_type, code, chksum, ident, seq)
    chksum = checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, code, chksum, ident, seq) + payload

def build_arp_request(src_mac: str, src_ip: str, dst_ip: str) -> bytes:
    # Ethernet frame
    ff_mac = bytes.fromhex("ffffffffffff")
    src_mac_b = bytes.fromhex(src_mac.replace(":", ""))
    eth_type = struct.pack("!H", 0x0806)  # ARP
    eth_frame = ff_mac + src_mac_b + eth_type

    # ARP
    hw_type = struct.pack("!H", 1)
    proto_type = struct.pack("!H", 0x0800)
    hw_size = struct.pack("!B", 6)
    proto_size = struct.pack("!B", 4)
    opcode = struct.pack("!H", 1)  # request
    dst_mac_b = bytes.fromhex("000000000000")
    arp = (hw_type + proto_type + hw_size + proto_size + opcode +
           src_mac_b + socket.inet_aton(src_ip) +
           dst_mac_b + socket.inet_aton(dst_ip))
    return eth_frame + arp

class PacketForge:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def tcp_syn_flood(self, target: str, port: int, count: int = 10):
        """Send TCP SYN packets (for testing rate limiting / IDS)"""
        print(f"  [\033[36m*\033[0m] Sending {count} SYN packets → {target}:{port}")
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        except PermissionError:
            print("  [!] Raw socket requires root (sudo)")
            return

        sent = 0
        for _ in range(count):
            src_ip   = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
            src_port = random.randint(1024, 65535)
            tcp_hdr  = build_tcp_header(src_port, port, seq=random.randint(0, 2**32-1))
            ip_hdr   = build_ip_header(src_ip, target, socket.IPPROTO_TCP, payload_len=len(tcp_hdr))
            packet   = ip_hdr + tcp_hdr
            try:
                s.sendto(packet, (target, 0))
                sent += 1
                if self.verbose:
                    print(f"    → SYN {src_ip}:{src_port} → {target}:{port}")
            except Exception as e:
                print(f"    [!] Send error: {e}")
            time.sleep(0.01)
        s.close()
        print(f"  [\033[32m+\033[0m] Sent {sent}/{count} packets")

    def icmp_ping_sweep(self, network: str, timeout: float = 1.0):
        """ICMP ping sweep on subnet"""
        parts = network.split(".")
        if len(parts) != 4: print("  [!] Invalid network"); return
        base = ".".join(parts[:3])
        print(f"  [\033[36m*\033[0m] Pinging {base}.1-254...")
        alive = []
        try:
            raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            raw.settimeout(timeout)
        except PermissionError:
            print("  [!] Requires root"); return

        for i in range(1, 255):
            target = f"{base}.{i}"
            pkt = build_icmp_echo(seq=i)
            try:
                raw.sendto(pkt, (target, 0))
            except: pass

        # Collect replies
        deadline = time.time() + timeout * 2
        while time.time() < deadline:
            try:
                data, addr = raw.recvfrom(1024)
                if addr[0] not in alive:
                    alive.append(addr[0])
            except socket.timeout:
                break
            except: break
        raw.close()

        print(f"\n  Alive hosts ({len(alive)}):")
        for ip in sorted(alive, key=lambda x: int(x.split(".")[-1])):
            print(f"    \033[32m[+]\033[0m {ip}")

    def udp_probe(self, target: str, ports: list, payload: bytes = b"NeonOS probe"):
        """Send UDP probes"""
        print(f"  [\033[36m*\033[0m] UDP probe → {target} ports: {ports}")
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        except PermissionError:
            print("  [!] Requires root"); return

        for port in ports:
            src_port = random.randint(1024, 65535)
            udp_hdr  = build_udp_header(src_port, port, payload)
            ip_hdr   = build_ip_header(
                socket.gethostbyname(socket.gethostname()),
                target, socket.IPPROTO_UDP,
                payload_len=len(udp_hdr) + len(payload)
            )
            packet = ip_hdr + udp_hdr + payload
            try:
                s.sendto(packet, (target, 0))
                print(f"    → UDP:{port}")
            except Exception as e:
                print(f"    [!] {e}")
        s.close()


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS PacketForge — Raw Packet Crafter")
    sub = parser.add_subparsers(dest="cmd")

    p_syn  = sub.add_parser("syn",  help="TCP SYN flood test")
    p_syn.add_argument("target"); p_syn.add_argument("port", type=int)
    p_syn.add_argument("-n", "--count", type=int, default=10)
    p_syn.add_argument("-v", "--verbose", action="store_true")

    p_ping = sub.add_parser("ping", help="ICMP ping sweep")
    p_ping.add_argument("network", help="e.g. 192.168.1.0")

    p_udp  = sub.add_parser("udp",  help="UDP probe")
    p_udp.add_argument("target")
    p_udp.add_argument("-p", "--ports", nargs="+", type=int, default=[53, 67, 161])

    args = parser.parse_args()
    forge = PacketForge(verbose=getattr(args, "verbose", False))

    if   args.cmd == "syn":  forge.tcp_syn_flood(args.target, args.port, args.count)
    elif args.cmd == "ping": forge.icmp_ping_sweep(args.network)
    elif args.cmd == "udp":  forge.udp_probe(args.target, args.ports)
    else: parser.print_help()


if __name__ == "__main__":
    main()
