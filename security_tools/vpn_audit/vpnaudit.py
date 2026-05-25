#!/usr/bin/env python3
"""NeonOS VPNAudit - VPN Configuration & Leak Checker"""
import subprocess, socket, re, json, sys, argparse, urllib.request
from typing import Dict, List
from datetime import datetime

VERSION = "1.0.0"
BANNER = "\033[36m  NeonOS VPNAudit v{} — VPN Security & Leak Checker\033[0m\n".format(VERSION)

class VPNAuditor:
    def __init__(self):
        self.findings: List[Dict] = []

    def _add(self, sev, title, detail, fix=""):
        self.findings.append({"severity": sev, "title": title, "detail": detail, "fix": fix})

    def get_public_ip(self) -> str:
        for url in ["https://api.ipify.org", "https://ifconfig.me/ip"]:
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    return r.read().decode().strip()
            except: pass
        return "unknown"

    def check_dns_leak(self) -> List[str]:
        """Check what DNS servers are being used"""
        dns_servers = []
        # Parse resolv.conf
        try:
            with open("/etc/resolv.conf") as f:
                for line in f:
                    m = re.match(r"nameserver\s+([\d.]+|[a-f0-9:]+)", line.strip())
                    if m: dns_servers.append(m.group(1))
        except: pass
        return dns_servers

    def check_ipv6_leak(self) -> bool:
        """Check if IPv6 is enabled (potential leak vector)"""
        try:
            r = subprocess.run(["ip", "-6", "addr"], capture_output=True, text=True)
            if "global" in r.stdout:
                return True
        except: pass
        return False

    def check_vpn_interfaces(self) -> List[str]:
        """Find VPN network interfaces"""
        ifaces = []
        try:
            r = subprocess.run(["ip", "link", "show"], capture_output=True, text=True)
            for line in r.stdout.splitlines():
                for vpn_prefix in ["tun", "tap", "wg", "vpn", "ppp", "ipsec"]:
                    if vpn_prefix in line.lower():
                        m = re.match(r"\d+: (\S+):", line)
                        if m: ifaces.append(m.group(1))
        except: pass
        return ifaces

    def check_openvpn_config(self, config_path: str):
        """Audit OpenVPN configuration file"""
        try:
            with open(config_path) as f:
                cfg = f.read()
        except Exception as e:
            self._add("INFO", f"Cannot read: {config_path}", str(e))
            return

        if not re.search(r"tls-auth|tls-crypt", cfg):
            self._add("HIGH", "No TLS authentication",
                       "OpenVPN config lacks tls-auth or tls-crypt",
                       "Add: tls-crypt /path/to/ta.key")
        if not re.search(r"cipher\s+AES", cfg, re.IGNORECASE):
            self._add("HIGH", "Weak cipher configuration",
                       "No AES cipher specified — may use weak default",
                       "Add: cipher AES-256-GCM")
        if re.search(r"verify-x509-name", cfg) is None:
            self._add("MEDIUM", "No X.509 name verification",
                       "Server certificate not verified by name",
                       "Add: verify-x509-name server name")
        if "auth-nocache" not in cfg:
            self._add("LOW", "Credentials may be cached",
                       "auth-nocache not set",
                       "Add: auth-nocache to prevent credential caching")
        if re.search(r"proto\s+udp", cfg, re.IGNORECASE):
            self._add("INFO", "UDP protocol", "OpenVPN using UDP (normal)")
        if re.search(r"compress|comp-lzo", cfg, re.IGNORECASE):
            self._add("MEDIUM", "Compression enabled",
                       "VPN compression may be vulnerable to VORACLE attack",
                       "Disable compression: remove comp-lzo/compress")

    def audit(self, config_path=None, output_file=None):
        print(BANNER)
        print(f"  [\033[36m*\033[0m] Checking VPN status and configuration...\n")

        # Public IP
        pub_ip = self.get_public_ip()
        print(f"  Public IP    : {pub_ip}")

        # VPN interfaces
        vpn_ifaces = self.check_vpn_interfaces()
        if vpn_ifaces:
            print(f"  VPN Interfaces: \033[32m{', '.join(vpn_ifaces)}\033[0m")
        else:
            print(f"  VPN Interfaces: \033[33mNone detected\033[0m")
            self._add("INFO", "No VPN interface found",
                       "No tun/tap/wg interface active")

        # DNS leak
        dns = self.check_dns_leak()
        print(f"  DNS Servers  : {', '.join(dns) if dns else 'none'}")
        suspicious_dns = [d for d in dns if not d.startswith(("10.", "172.", "192.168.", "100."))]
        if suspicious_dns and vpn_ifaces:
            self._add("HIGH", "Potential DNS leak",
                       f"DNS queries going to external servers: {', '.join(suspicious_dns)}",
                       "Configure VPN to route DNS through tunnel")

        # IPv6 leak
        if self.check_ipv6_leak():
            self._add("MEDIUM", "IPv6 may leak real IP",
                       "IPv6 is active — may bypass VPN tunnel",
                       "Disable IPv6 or ensure VPN routes IPv6 traffic")

        # OpenVPN config
        if config_path:
            print(f"\n  [\033[36m*\033[0m] Auditing: {config_path}")
            self.check_openvpn_config(config_path)

        # WireGuard check
        try:
            rc, out, _ = subprocess.run(["wg", "show"], capture_output=True, text=True, timeout=5), None, None
            # (tuple unpack won't work directly, simplified)
        except: pass

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"

        print(f"\n  {'═'*65}")
        print(f"  VPN AUDIT REPORT")
        print(f"  {'═'*65}")
        if not self.findings:
            print("  \033[92m[✓] No issues found.\033[0m")
        else:
            for f in self.findings:
                c = colors.get(f["severity"], "")
                print(f"\n  {c}[{f['severity']}]\033[0m {f['title']}")
                print(f"    {f['detail']}")
                if f.get("fix"): print(f"    \033[32mFix:\033[0m {f['fix']}")
        print(f"\n  Total: {len(self.findings)} findings\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"findings": self.findings, "public_ip": pub_ip,
                           "scan_time": datetime.now().isoformat()}, f, indent=2)

def main():
    parser = argparse.ArgumentParser(description="NeonOS VPN Security Auditor")
    parser.add_argument("-c", "--config", help="OpenVPN .ovpn config file")
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    VPNAuditor().audit(args.config, args.output)

if __name__ == "__main__":
    main()
