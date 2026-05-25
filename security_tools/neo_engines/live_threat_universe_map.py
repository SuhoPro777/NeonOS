#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Live Threat Universe Map v1.0  —  NeonOS           ║
║   Visual threat map | Process nodes | Network flow   ║
╚══════════════════════════════════════════════════════╝
Terminal-based real-time visual threat map.
Processes shown as nodes, colored by risk level.
Network flows displayed as connections between nodes.
"""
import os, sys, re, time, subprocess, math, json
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Tuple, Optional

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
BG_DARK = "\033[40m"
VERSION = "1.0.0"

# Risk colors for nodes
RISK_COLORS = {
    "critical": "\033[91m\033[1m",  # bright red bold
    "high":     "\033[91m",          # red
    "medium":   "\033[93m",          # yellow
    "low":      "\033[92m",          # green
    "clean":    "\033[96m",          # cyan
    "system":   "\033[90m",          # dark gray
}

DANGEROUS_PROCS = {
    "nc", "ncat", "netcat", "meterpreter", "mimikatz",
    "socat", "cryptominer", "xmrig", "stratum",
}
SUSPICIOUS_PROCS = {
    "nmap", "masscan", "hydra", "john", "hashcat",
    "aircrack", "ettercap", "tcpdump", "wireshark", "tshark",
}


def run(cmd: str, timeout: int = 8) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.DEVNULL
        ).decode(errors="ignore").strip()
    except Exception:
        return ""


def get_terminal_size() -> Tuple[int, int]:
    try:
        cols = int(run("tput cols"))
        rows = int(run("tput lines"))
        return cols, rows
    except Exception:
        return 120, 40


class ProcessNode:
    def __init__(self, pid: int, name: str, cpu: float, mem: float,
                 user: str, cmdline: str):
        self.pid     = pid
        self.name    = name
        self.cpu     = cpu
        self.mem     = mem
        self.user    = user
        self.cmdline = cmdline
        self.risk    = "clean"
        self.connections: List[str] = []
        self._assess_risk()

    def _assess_risk(self):
        n = self.name.lower()
        if n in DANGEROUS_PROCS:
            self.risk = "critical"
        elif n in SUSPICIOUS_PROCS:
            self.risk = "high"
        elif self.cpu > 80:
            self.risk = "medium"
        elif self.user == "root" and n not in {"systemd","sshd","cron","kernel"}:
            self.risk = "medium"
        elif self.user in ("root", "daemon"):
            self.risk = "system"
        else:
            self.risk = "clean"

        # Check cmdline for suspicious patterns
        cmd_lower = self.cmdline.lower()
        if any(p in cmd_lower for p in ["nc -e","bash -i >&","base64 -d","wget|sh","curl|bash"]):
            self.risk = "critical"
        elif any(p in cmd_lower for p in ["/tmp/","/dev/shm/","python -c","perl -e"]):
            if self.risk in ("clean","system"):
                self.risk = "medium"


class NetworkFlow:
    def __init__(self, src: str, dst: str, port: int, proto: str = "TCP"):
        self.src   = src
        self.dst   = dst
        self.port  = port
        self.proto = proto
        self.risk  = "clean"
        self._assess()

    def _assess(self):
        bad_ports  = {4444, 1337, 31337, 12345, 9999, 6666}
        risky_ports= {23, 161, 512, 513, 514, 135, 139, 445}
        if self.port in bad_ports:
            self.risk = "critical"
        elif self.port in risky_ports:
            self.risk = "high"
        elif not self.dst.startswith(("10.","192.168.","127.")):
            self.risk = "medium"
        else:
            self.risk = "clean"


def collect_processes() -> List[ProcessNode]:
    nodes = []
    raw = run("ps aux --no-headers --sort=-%cpu | head -30")
    for line in raw.split("\n"):
        parts = line.split(None, 10)
        if len(parts) < 11:
            continue
        try:
            node = ProcessNode(
                pid     = int(parts[1]),
                name    = parts[10].split()[0].split("/")[-1][:15],
                cpu     = float(parts[2]),
                mem     = float(parts[3]),
                user    = parts[0],
                cmdline = parts[10][:80],
            )
            nodes.append(node)
        except (ValueError, IndexError):
            pass
    return nodes


def collect_flows() -> List[NetworkFlow]:
    flows = []
    raw = run("ss -tn state established 2>/dev/null | head -30")
    for line in raw.split("\n")[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        src  = parts[3]
        dst  = parts[4]
        # Extract port from dst
        m = re.search(r":(\d+)$", dst)
        if m:
            try:
                port = int(m.group(1))
                dst_ip = dst[:dst.rfind(":")]
                flows.append(NetworkFlow(src, dst_ip, port))
            except ValueError:
                pass
    return flows


def risk_symbol(risk: str) -> str:
    return {
        "critical": "◉",
        "high":     "●",
        "medium":   "○",
        "low":      "·",
        "clean":    "·",
        "system":   "□",
    }.get(risk, "?")


def render_map(nodes: List[ProcessNode], flows: List[NetworkFlow],
               width: int = 100, height: int = 30):
    """Render ASCII threat map to terminal."""
    # Clear + header
    os.system("clear")
    ts = datetime.now().strftime("%H:%M:%S")
    title = f"  {M}{B}NeonOS Live Threat Universe Map v{VERSION}{RST}  {DIM}[{ts}]{RST}"
    print(title)

    # Legend
    legend = "  "
    for risk, col in RISK_COLORS.items():
        sym = risk_symbol(risk)
        legend += f"{col}{sym} {risk}{RST}  "
    print(legend)
    print(f"  {DIM}{'─'*70}{RST}\n")

    # ── Threat summary bar ────────────────────────────────────────
    counts = defaultdict(int)
    for n in nodes:
        counts[n.risk] += 1

    summary = f"  Processes: {C}{len(nodes)}{RST}  "
    for risk in ("critical","high","medium","clean","system"):
        if counts[risk]:
            col = RISK_COLORS[risk]
            summary += f"{col}{risk}:{counts[risk]}{RST}  "
    print(summary)

    ext_flows = [f for f in flows if f.risk in ("critical","high","medium")]
    print(f"  Connections: {C}{len(flows)}{RST}  "
          f"{R}suspicious:{len(ext_flows)}{RST}\n")

    # ── Node grid ─────────────────────────────────────────────────
    # Sort: critical first, then by CPU
    nodes_sorted = sorted(nodes,
        key=lambda n: ({"critical":0,"high":1,"medium":2,"clean":3,"system":4}.get(n.risk,5), -n.cpu))

    col_width = 32
    cols_per_row = max(1, (width - 4) // col_width)
    print(f"  {C}{'PROCESS NODES':<{col_width*cols_per_row}}{RST}")
    print(f"  {DIM}{'─'*min(col_width*cols_per_row, width-4)}{RST}")

    row_buf = []
    for i, node in enumerate(nodes_sorted[:24]):  # max 24 nodes
        col  = RISK_COLORS.get(node.risk, DIM)
        sym  = risk_symbol(node.risk)
        name = node.name[:12]
        info = f"cpu={node.cpu:.0f}% uid={'root' if node.user=='root' else 'usr'}"
        cell = f"{col}{sym} {B}{name:<12}{RST}{DIM} {info}{RST}"
        row_buf.append(cell)

        if len(row_buf) == cols_per_row or i == len(nodes_sorted) - 1:
            print("  " + "   ".join(row_buf))
            row_buf = []

    # ── Network Flow Section ──────────────────────────────────────
    print(f"\n  {C}NETWORK FLOWS{RST}")
    print(f"  {DIM}{'─'*50}{RST}")

    if not flows:
        print(f"  {DIM}(no established connections){RST}")
    else:
        for f in sorted(flows, key=lambda x: {"critical":0,"high":1,"medium":2,"clean":3}.get(x.risk,3))[:15]:
            col = RISK_COLORS.get(f.risk, DIM)
            arrow = f"{col}──▶{RST}"
            ext_flag = f"  {R}[EXTERNAL]{RST}" if not f.dst.startswith(("10.","192.168.","127.")) else ""
            print(f"  {col}{risk_symbol(f.risk)}{RST}  "
                  f"{DIM}{f.src:<22}{RST} {arrow} "
                  f"{C}{f.dst:<20}{RST} :{f.port:<6}{ext_flag}")

    # ── Alert box ─────────────────────────────────────────────────
    critical_nodes = [n for n in nodes if n.risk == "critical"]
    critical_flows = [f for f in flows if f.risk == "critical"]

    if critical_nodes or critical_flows:
        print(f"\n  {R}{B}╔═══════════════════════ THREAT ALERT ══════════════════╗{RST}")
        for n in critical_nodes:
            print(f"  {R}{B}║{RST}  {R}CRITICAL PROCESS: {n.name} (PID {n.pid}){RST}")
            print(f"  {R}{B}║{RST}  {DIM}{n.cmdline[:60]}{RST}")
        for f in critical_flows:
            print(f"  {R}{B}║{RST}  {R}CRITICAL FLOW → {f.dst}:{f.port}{RST}")
        print(f"  {R}{B}╚═══════════════════════════════════════════════════════╝{RST}")

    print(f"\n  {DIM}Refreshing every 3s — Ctrl+C to stop{RST}")


def live(interval: float = 3.0):
    """Live map refresh loop."""
    width, height = get_terminal_size()
    print(f"{M}Starting Live Threat Universe Map…{RST}")
    time.sleep(0.5)
    try:
        while True:
            nodes = collect_processes()
            flows = collect_flows()
            render_map(nodes, flows, width, height)
            time.sleep(interval)
    except KeyboardInterrupt:
        os.system("clear")
        print(f"{G}Map stopped.{RST}")


def snapshot_json(output: str):
    """Save a snapshot of the current threat map as JSON."""
    nodes = collect_processes()
    flows = collect_flows()
    data = {
        "timestamp": datetime.now().isoformat(),
        "nodes": [
            {"pid": n.pid, "name": n.name, "cpu": n.cpu,
             "mem": n.mem, "user": n.user, "risk": n.risk}
            for n in nodes
        ],
        "flows": [
            {"src": f.src, "dst": f.dst, "port": f.port, "risk": f.risk}
            for f in flows
        ],
        "summary": {
            "total_processes": len(nodes),
            "critical": sum(1 for n in nodes if n.risk == "critical"),
            "high": sum(1 for n in nodes if n.risk == "high"),
            "medium": sum(1 for n in nodes if n.risk == "medium"),
        }
    }
    with open(output, "w") as f:
        json.dump(data, f, indent=2)
    print(f"{G}✔ Snapshot saved → {output}{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Live Threat Universe Map — NeonOS")
    parser.add_argument("--live",     action="store_true", help="Real-time map mode")
    parser.add_argument("--interval", type=float, default=3.0)
    parser.add_argument("--snapshot", metavar="FILE", help="Save JSON snapshot")
    args = parser.parse_args()

    if args.snapshot:
        snapshot_json(args.snapshot)
    elif args.live:
        live(args.interval)
    else:
        # One-shot render
        width, height = get_terminal_size()
        nodes = collect_processes()
        flows = collect_flows()
        render_map(nodes, flows, width, height)


if __name__ == "__main__":
    main()
