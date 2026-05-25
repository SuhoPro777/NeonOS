#!/usr/bin/env python3
"""
NeonOS ContainerAudit - Docker & Container Security Auditor
Checks Docker daemon config, image vulnerabilities, container runtime settings
"""

import subprocess
import json
import os
import sys
import argparse
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
  ___         _        _                      _ _ _   
 / __|___ _ _| |_ __ _(_)_ _  ___ _ _  /\  _  _ __| (_)_ __ 
| (__/ _ \ ' \  _/ _` | | ' \/ -_) '_| /  \| || / _` | | |  _|
 \___\___/_||_\__\__,_|_|_||_\___|_|  /_/\_\_,_\__,_|_|_|   
  NeonOS ContainerAudit v{} — Docker Security Auditor
""".format(VERSION)

class ContainerAuditor:
    def __init__(self):
        self.findings: List[Dict] = []

    def _add(self, sev: str, title: str, detail: str, recommendation: str = ""):
        self.findings.append({"severity": sev, "title": title,
                               "detail": detail, "recommendation": recommendation})

    def _run(self, cmd: List[str]) -> tuple:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            return r.returncode, r.stdout.strip(), r.stderr.strip()
        except FileNotFoundError:
            return 127, "", "command not found"
        except Exception as e:
            return 1, "", str(e)

    def check_docker_available(self) -> bool:
        rc, _, _ = self._run(["docker", "version"])
        return rc == 0

    def audit_daemon_config(self):
        config_path = "/etc/docker/daemon.json"
        if not os.path.exists(config_path):
            self._add("MEDIUM", "No daemon.json found",
                       "Docker daemon configuration file missing",
                       "Create /etc/docker/daemon.json with security hardening")
            return

        try:
            with open(config_path) as f:
                cfg = json.load(f)
        except Exception as e:
            self._add("LOW", "Cannot parse daemon.json", str(e))
            return

        if not cfg.get("no-new-privileges"):
            self._add("HIGH", "no-new-privileges not set",
                       "Containers can gain new privileges via setuid",
                       'Add "no-new-privileges": true to daemon.json')

        if not cfg.get("userns-remap"):
            self._add("HIGH", "User namespace remapping disabled",
                       "Containers run as root on host if userns-remap not set",
                       'Add "userns-remap": "default" to daemon.json')

        if not cfg.get("seccomp-profile") and not cfg.get("default-seccomp-profile"):
            self._add("MEDIUM", "No custom seccomp profile",
                       "Default seccomp profile in use",
                       "Consider a restrictive seccomp profile")

        log_driver = cfg.get("log-driver", "json-file")
        if log_driver == "none":
            self._add("HIGH", "Logging disabled",
                       "log-driver is 'none' — container activity not logged",
                       "Set log-driver to json-file, syslog, or journald")

        if cfg.get("tls") is False or not cfg.get("tlsverify"):
            self._add("CRITICAL", "Docker daemon TLS not enforced",
                       "Docker API accessible without mutual TLS",
                       "Enable tlsverify with client certificates")

    def audit_containers(self):
        rc, out, _ = self._run(["docker", "ps", "--format",
                                  "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}"])
        if rc != 0 or not out: return

        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 4: continue
            cid, name, image, status = parts

            # Inspect container
            rc2, inspect_out, _ = self._run(["docker", "inspect", cid])
            if rc2 != 0: continue
            try:
                data = json.loads(inspect_out)[0]
            except Exception:
                continue

            host_cfg = data.get("HostConfig", {})
            cfg      = data.get("Config", {})

            # Privileged
            if host_cfg.get("Privileged"):
                self._add("CRITICAL", f"Privileged container: {name}",
                           f"Container {cid[:12]} runs in privileged mode — full host access",
                           "Remove --privileged flag unless absolutely necessary")

            # Root user
            user = cfg.get("User", "")
            if not user or user in ("0", "root"):
                self._add("HIGH", f"Container runs as root: {name}",
                           f"Container {cid[:12]} has no USER set",
                           "Set USER in Dockerfile to a non-root user")

            # Host network
            if host_cfg.get("NetworkMode") == "host":
                self._add("HIGH", f"Host network: {name}",
                           f"Container {cid[:12]} shares host network namespace",
                           "Use bridge or custom network instead")

            # Host PID
            if host_cfg.get("PidMode") == "host":
                self._add("HIGH", f"Host PID namespace: {name}",
                           f"Container {cid[:12]} shares host PID namespace",
                           "Remove --pid=host")

            # Sensitive mounts
            binds = host_cfg.get("Binds", []) or []
            for bind in binds:
                mount_src = bind.split(":")[0]
                if mount_src in ("/", "/etc", "/var", "/proc", "/sys", "/dev"):
                    self._add("CRITICAL", f"Sensitive mount in {name}",
                               f"Container mounts host path: {bind}",
                               "Avoid mounting sensitive host directories")

            # Read-only root
            if not host_cfg.get("ReadonlyRootfs"):
                self._add("LOW", f"Writable root filesystem: {name}",
                           f"Container {cid[:12]} has writable root FS",
                           "Use --read-only where possible")

            # No memory limit
            mem_limit = host_cfg.get("Memory", 0)
            if mem_limit == 0:
                self._add("MEDIUM", f"No memory limit: {name}",
                           f"Container {cid[:12]} has no memory limit",
                           "Set --memory limit to prevent DoS")

    def audit_images(self):
        rc, out, _ = self._run(["docker", "images", "--format",
                                  "{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.CreatedAt}}"])
        if rc != 0 or not out: return

        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 4: continue
            repo, tag, iid, created = parts

            if tag == "latest":
                self._add("MEDIUM", f"Image uses 'latest' tag: {repo}",
                           "Unpinned 'latest' tag causes unpredictable deployments",
                           "Pin image versions: e.g. nginx:1.25.3")

    def audit(self, output_file: Optional[str] = None):
        print(BANNER)
        print(f"\n  [\033[36m*\033[0m] Starting Docker Security Audit...")

        if not self.check_docker_available():
            print("  [!] Docker not available or permission denied.")
            print("      Try: sudo python3 containeraudit.py\n")
            return

        print("  [\033[36m*\033[0m] Checking daemon configuration...")
        self.audit_daemon_config()
        print("  [\033[36m*\033[0m] Inspecting running containers...")
        self.audit_containers()
        print("  [\033[36m*\033[0m] Scanning images...")
        self.audit_images()

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m"}
        reset = "\033[0m"

        print(f"\n  {'═'*65}")
        print(f"  DOCKER AUDIT REPORT")
        print(f"  {'═'*65}")

        if not self.findings:
            print("  \033[92m[✓] No security issues found.\033[0m")
        else:
            for f in sorted(self.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x["severity"])):
                c = colors.get(f["severity"], "")
                print(f"\n  {c}[{f['severity']}]\033[0m {f['title']}")
                print(f"    Detail : {f['detail']}")
                if f.get("recommendation"):
                    print(f"    Fix    : {f['recommendation']}")

        by_sev = {}
        for f in self.findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        print(f"\n  Total: {len(self.findings)} | "
              f"\033[91mCRIT:{by_sev.get('CRITICAL',0)}\033[0m  "
              f"\033[31mHIGH:{by_sev.get('HIGH',0)}\033[0m  "
              f"\033[33mMED:{by_sev.get('MEDIUM',0)}\033[0m")
        print(f"  {'═'*65}\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"findings": self.findings,
                           "scan_time": datetime.now().isoformat()}, f, indent=2)
            print(f"  [\033[32m+\033[0m] Saved: {output_file}")


def main():
    parser = argparse.ArgumentParser(description="NeonOS Docker Security Auditor")
    parser.add_argument("-o", "--output", help="JSON output file")
    args = parser.parse_args()
    ContainerAuditor().audit(args.output)

if __name__ == "__main__":
    main()
