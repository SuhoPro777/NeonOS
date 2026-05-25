#!/usr/bin/env python3
"""NeonOS CloudAudit - AWS/GCP/Azure Misconfiguration Auditor"""
import subprocess, json, os, sys, argparse
from typing import Dict, List
from datetime import datetime

VERSION = "1.0.0"
BANNER = "\033[36m  NeonOS CloudAudit v{} — Cloud Security Auditor\033[0m\n".format(VERSION)

class CloudAuditor:
    def __init__(self, provider: str):
        self.provider = provider
        self.findings: List[Dict] = []

    def _add(self, sev, title, detail, fix=""):
        self.findings.append({"severity": sev, "title": title, "detail": detail, "fix": fix})

    def _run(self, cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            return r.returncode, r.stdout, r.stderr
        except FileNotFoundError:
            return 127, "", "CLI not installed"
        except Exception as e:
            return 1, "", str(e)

    # ─── AWS ───────────────────────────────────────────────────
    def audit_aws(self):
        print("  Checking AWS IAM...")
        # Root account MFA
        rc, out, _ = self._run(["aws", "iam", "get-account-summary", "--output", "json"])
        if rc == 0:
            try:
                data = json.loads(out)["SummaryMap"]
                if data.get("AccountMFAEnabled", 0) == 0:
                    self._add("CRITICAL", "Root MFA disabled",
                               "AWS root account has no MFA", "Enable MFA in IAM console")
                users = data.get("Users", 0)
                mfa_devices = data.get("MFADevices", 0)
                if users > 0 and mfa_devices < users:
                    self._add("HIGH", f"Users without MFA: {users - mfa_devices}",
                               f"{users} users, only {mfa_devices} MFA devices",
                               "Enforce MFA policy for all IAM users")
            except Exception: pass

        # Public S3 buckets
        print("  Checking S3 buckets...")
        rc, out, _ = self._run(["aws", "s3api", "list-buckets", "--output", "json"])
        if rc == 0:
            try:
                buckets = json.loads(out).get("Buckets", [])
                for bucket in buckets:
                    name = bucket["Name"]
                    rc2, acl_out, _ = self._run(["aws", "s3api", "get-bucket-acl",
                                                  "--bucket", name, "--output", "json"])
                    if rc2 == 0:
                        acl = json.loads(acl_out)
                        for grant in acl.get("Grants", []):
                            grantee = grant.get("Grantee", {})
                            if grantee.get("URI", "").endswith("AllUsers"):
                                self._add("CRITICAL", f"Public S3: {name}",
                                           "Bucket grants AllUsers read/write access",
                                           f"aws s3api put-bucket-acl --bucket {name} --acl private")
            except Exception: pass

        # CloudTrail
        print("  Checking CloudTrail...")
        rc, out, _ = self._run(["aws", "cloudtrail", "describe-trails", "--output", "json"])
        if rc == 0:
            try:
                trails = json.loads(out).get("trailList", [])
                if not trails:
                    self._add("CRITICAL", "No CloudTrail trails",
                               "AWS API activity is not being logged", "Enable CloudTrail")
                for trail in trails:
                    if not trail.get("IsMultiRegionTrail"):
                        self._add("HIGH", f"Single-region trail: {trail['Name']}",
                                   "CloudTrail not logging all regions",
                                   "Enable multi-region trail")
            except Exception: pass

        # Security Groups
        print("  Checking Security Groups...")
        rc, out, _ = self._run(["aws", "ec2", "describe-security-groups", "--output", "json"])
        if rc == 0:
            try:
                groups = json.loads(out).get("SecurityGroups", [])
                for sg in groups:
                    for rule in sg.get("IpPermissions", []):
                        for r in rule.get("IpRanges", []):
                            if r.get("CidrIp") == "0.0.0.0/0":
                                from_port = rule.get("FromPort", 0)
                                to_port = rule.get("ToPort", 65535)
                                if from_port in (22, 3389, 0):
                                    self._add("CRITICAL",
                                               f"SG {sg['GroupId']} open to world",
                                               f"Port {from_port}-{to_port} open to 0.0.0.0/0",
                                               "Restrict to specific IP ranges")
            except Exception: pass

    # ─── GCP ───────────────────────────────────────────────────
    def audit_gcp(self):
        print("  Checking GCP IAM...")
        rc, out, _ = self._run(["gcloud", "projects", "list", "--format=json"])
        if rc == 0:
            try:
                projects = json.loads(out)
                for proj in projects:
                    pid = proj["projectId"]
                    # Check for allUsers IAM bindings
                    rc2, pol, _ = self._run(["gcloud", "projects", "get-iam-policy",
                                             pid, "--format=json"])
                    if rc2 == 0:
                        policy = json.loads(pol)
                        for binding in policy.get("bindings", []):
                            if "allUsers" in binding.get("members", []) or \
                               "allAuthenticatedUsers" in binding.get("members", []):
                                self._add("CRITICAL",
                                           f"GCP project {pid}: public IAM binding",
                                           f"Role {binding['role']} granted to allUsers",
                                           "Remove allUsers from IAM bindings")
            except Exception: pass

    # ─── Azure ─────────────────────────────────────────────────
    def audit_azure(self):
        print("  Checking Azure resources...")
        rc, out, _ = self._run(["az", "account", "show", "--output", "json"])
        if rc != 0:
            self._add("INFO", "Azure CLI not configured", "Run: az login")
            return
        try:
            account = json.loads(out)
            print(f"  Subscription: {account.get('name', 'unknown')}")
        except Exception: pass

        # Check storage accounts
        rc, out, _ = self._run(["az", "storage", "account", "list", "--output", "json"])
        if rc == 0:
            try:
                accounts = json.loads(out)
                for acc in accounts:
                    name = acc.get("name", "?")
                    allow_blob_public = acc.get("allowBlobPublicAccess", True)
                    https_only = acc.get("supportsHttpsTrafficOnly", False)
                    if allow_blob_public:
                        self._add("HIGH", f"Blob public access: {name}",
                                   "Storage account allows public blob access",
                                   f"az storage account update -n {name} --allow-blob-public-access false")
                    if not https_only:
                        self._add("HIGH", f"HTTP allowed: {name}",
                                   "Storage account allows plain HTTP",
                                   f"az storage account update -n {name} --https-only true")
            except Exception: pass

    def audit(self, output_file=None):
        print(BANNER)
        if   self.provider == "aws":   self.audit_aws()
        elif self.provider == "gcp":   self.audit_gcp()
        elif self.provider == "azure": self.audit_azure()
        else:
            self.audit_aws(); self.audit_gcp(); self.audit_azure()

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[32m", "INFO": "\033[36m"}
        reset = "\033[0m"

        print(f"\n  {'═'*65}")
        print(f"  CLOUD AUDIT REPORT — {self.provider.upper()}")
        print(f"  {'═'*65}")
        if not self.findings:
            print("  \033[92m[✓] No issues found (or CLI not configured).\033[0m")
        else:
            for f in sorted(self.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x.get("severity","INFO"))):
                c = colors.get(f["severity"], "")
                print(f"\n  {c}[{f['severity']}]\033[0m {f['title']}")
                print(f"    {f['detail']}")
                if f.get("fix"): print(f"    \033[32mFix:\033[0m {f['fix']}")
        print(f"\n  Total: {len(self.findings)} findings\n")

        if output_file:
            with open(output_file, "w") as f:
                json.dump({"provider": self.provider, "findings": self.findings,
                           "scan_time": datetime.now().isoformat()}, f, indent=2)

def main():
    parser = argparse.ArgumentParser(description="NeonOS Cloud Security Auditor")
    parser.add_argument("-p", "--provider", choices=["aws","gcp","azure","all"], default="all")
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    CloudAuditor(args.provider).audit(args.output)

if __name__ == "__main__":
    main()
