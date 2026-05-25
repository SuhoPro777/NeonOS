#!/usr/bin/env python3
"""NeonOS Firewalker - Firewall Rule Analyzer & ACL Tester"""
import subprocess, re, sys, json, argparse
from typing import List, Dict
from datetime import datetime

VERSION = "1.0.0"
BANNER = "\033[36m  NeonOS Firewalker v{} — Firewall Rule Analyzer\033[0m\n".format(VERSION)

class FirewallRule:
    def __init__(self, chain, action, proto, src, dst, dport, sport, iface):
        self.chain=chain; self.action=action; self.proto=proto
        self.src=src; self.dst=dst; self.dport=dport
        self.sport=sport; self.iface=iface

class Firewalker:
    def __init__(self):
        self.rules: List[FirewallRule] = []
        self.findings: List[Dict] = []

    def _add(self, sev, title, detail):
        self.findings.append({"severity": sev, "title": title, "detail": detail})

    def _run(self, cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return r.returncode, r.stdout
        except Exception as e:
            return 1, str(e)

    def parse_iptables(self) -> List[Dict]:
        rc, out = self._run(["iptables", "-L", "-n", "-v", "--line-numbers"])
        if rc != 0:
            print(f"  [!] iptables access denied. Try sudo.")
            return []

        rules = []
        current_chain = ""
        for line in out.splitlines():
            m_chain = re.match(r"Chain (\S+)", line)
            if m_chain:
                current_chain = m_chain.group(1)
                continue
            # Parse rule line
            parts = line.split()
            if len(parts) >= 4 and parts[0].isdigit():
                action = parts[2] if len(parts) > 2 else "?"
                proto  = parts[3] if len(parts) > 3 else "all"
                rules.append({
                    "chain": current_chain, "action": action,
                    "proto": proto, "raw": line.strip()
                })
        return rules

    def analyze_iptables_rules(self, rules: List[Dict]):
        """Check for risky iptables rules"""
        # Default policies
        rc, out = self._run(["iptables", "-L", "-n"])
        if rc == 0:
            for chain in ["INPUT", "FORWARD", "OUTPUT"]:
                m = re.search(rf"Chain {chain} \(policy (\w+)\)", out)
                if m:
                    policy = m.group(1)
                    if chain == "INPUT" and policy == "ACCEPT":
                        self._add("CRITICAL", f"INPUT default policy: ACCEPT",
                                   "All inbound traffic accepted by default — set DROP")
                    if chain == "FORWARD" and policy == "ACCEPT":
                        self._add("HIGH", f"FORWARD default policy: ACCEPT",
                                   "All forwarded traffic accepted — risky on routers")

        # ACCEPT all rules
        for r in rules:
            if r["action"] == "ACCEPT" and r["proto"] == "all":
                self._add("HIGH", f"ACCEPT all rule in {r['chain']}",
                           f"Rule allows all traffic: {r['raw'][:60]}")

        # No logging
        has_log = any(r["action"] == "LOG" for r in rules)
        if not has_log:
            self._add("MEDIUM", "No LOG rules in iptables",
                       "Firewall events are not being logged")

        # Check for port 0
        for r in rules:
            if ":0 " in r["raw"] or "dpt:0" in r["raw"]:
                self._add("MEDIUM", "Rule referencing port 0",
                           f"Suspicious rule: {r['raw'][:60]}")

    def check_open_ports(self):
        """Compare open ports with firewall rules"""
        rc, out = self._run(["ss", "-tlnp"])
        if rc != 0:
            rc, out = self._run(["netstat", "-tlnp"])
        if rc != 0: return

        print(f"  Listening services:")
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4:
                addr = parts[3] if "State" not in parts[0] else parts[3]
                if "0.0.0.0:" in addr or ":::":
                    port = addr.split(":")[-1]
                    print(f"    \033[33m[LISTEN]\033[0m {addr}")
                    try:
                        p = int(port)
                        if p in (23, 512, 513, 514):
                            self._add("CRITICAL", f"Insecure service on port {p}",
                                       "Legacy cleartext protocol exposed")
                    except: pass

    def audit(self, output_file=None):
        print(BANNER)
        print(f"  [\033[36m*\033[0m] Analyzing firewall rules...\n")

        rules = self.parse_iptables()
        if rules:
            self.analyze_iptables_rules(rules)
            print(f"  iptables rules parsed: {len(rules)}")

        print()
        self.check_open_ports()

        # nftables
        rc, out = self._run(["nft", "list", "ruleset"])
        if rc == 0 and out.strip():
            print(f"\n  nftables ruleset detected ({len(out.splitlines())} lines)")
            if "accept" in out and "policy" not in out:
                self._add("MEDIUM", "nftables: no default drop policy", "Check nftables policy")

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"
        print(f"\n  {'═'*65}")
        print(f"  FIREWALL AUDIT REPORT")
        print(f"  {'═'*65}")
        if not self.findings:
            print("  \033[92m[✓] No major firewall issues found.\033[0m")
        else:
            for f in self.findings:
                c = colors.get(f["severity"], "")
                print(f"\n  {c}[{f['severity']}]\033[0m {f['title']}")
                print(f"    {f['detail']}")
        print(f"\n  Total: {len(self.findings)} findings\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"findings": self.findings, "rules": rules,
                           "scan_time": datetime.now().isoformat()}, f, indent=2)

def main():
    parser = argparse.ArgumentParser(description="NeonOS Firewall Rule Analyzer")
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    Firewalker().audit(args.output)

if __name__ == "__main__":
    main()
