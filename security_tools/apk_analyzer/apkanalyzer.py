#!/usr/bin/env python3
"""NeonOS APKAnalyzer - Android APK Static Security Analyzer"""
import zipfile, os, re, sys, json, argparse
from typing import List, Dict
from datetime import datetime

VERSION = "1.0.0"
BANNER = "\033[36m  NeonOS APKAnalyzer v{} — Android APK Security Analyzer\033[0m\n".format(VERSION)

# Dangerous Android permissions
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS":             "CRITICAL",
    "android.permission.SEND_SMS":             "HIGH",
    "android.permission.RECEIVE_SMS":          "HIGH",
    "android.permission.READ_CALL_LOG":        "HIGH",
    "android.permission.PROCESS_OUTGOING_CALLS": "HIGH",
    "android.permission.RECORD_AUDIO":         "HIGH",
    "android.permission.CAMERA":               "MEDIUM",
    "android.permission.ACCESS_FINE_LOCATION": "MEDIUM",
    "android.permission.READ_CONTACTS":        "MEDIUM",
    "android.permission.WRITE_CONTACTS":       "MEDIUM",
    "android.permission.GET_ACCOUNTS":         "MEDIUM",
    "android.permission.READ_PHONE_STATE":     "HIGH",
    "android.permission.CHANGE_NETWORK_STATE": "MEDIUM",
    "android.permission.INTERNET":             "LOW",
    "android.permission.ACCESS_WIFI_STATE":    "LOW",
    "android.permission.CHANGE_WIFI_STATE":    "MEDIUM",
    "android.permission.BLUETOOTH_ADMIN":      "MEDIUM",
    "android.permission.INSTALL_PACKAGES":     "CRITICAL",
    "android.permission.DELETE_PACKAGES":      "CRITICAL",
    "android.permission.BIND_DEVICE_ADMIN":    "CRITICAL",
    "android.permission.RECEIVE_BOOT_COMPLETED": "MEDIUM",
    "android.permission.DISABLE_KEYGUARD":     "CRITICAL",
    "android.permission.READ_EXTERNAL_STORAGE": "MEDIUM",
    "android.permission.WRITE_EXTERNAL_STORAGE": "MEDIUM",
}

# Suspicious code patterns in DEX/smali (string-based search in raw bytes)
SUSPICIOUS_PATTERNS = [
    (b"Runtime.getRuntime().exec",     "CRITICAL", "Dynamic code execution via Runtime.exec"),
    (b"DexClassLoader",                "HIGH",     "Dynamic DEX loading — possible code injection"),
    (b"System.loadLibrary",            "MEDIUM",   "Native library loading"),
    (b"getDeviceId",                   "MEDIUM",   "IMEI/device ID collection"),
    (b"getSubscriberId",               "HIGH",     "IMSI collection"),
    (b"getSimSerialNumber",            "HIGH",     "SIM serial number collection"),
    (b"sendTextMessage",               "HIGH",     "SMS sending capability"),
    (b"ContentResolver",               "MEDIUM",   "Content provider access (contacts/SMS/etc)"),
    (b"android.os.Build",              "LOW",      "Device fingerprinting"),
    (b"PackageManager",                "LOW",      "Package enumeration"),
    (b"TelephonyManager",              "HIGH",     "Telephony data access"),
    (b"android.location",              "MEDIUM",   "Location access"),
    (b"MediaRecorder",                 "HIGH",     "Audio/video recording"),
    (b"setWifiEnabled",                "MEDIUM",   "WiFi control"),
    (b"ClipboardManager",              "MEDIUM",   "Clipboard access"),
    (b"http://",                       "LOW",      "Unencrypted HTTP URL found"),
    (b"127.0.0.1",                     "LOW",      "Localhost reference — possible C2"),
    (b"su\x00",                        "CRITICAL", "Root 'su' binary call"),
    (b"/system/bin/su",                "CRITICAL", "Root shell access attempt"),
    (b"busybox",                       "HIGH",     "BusyBox reference — possible exploit kit"),
]

class APKAnalyzer:
    def __init__(self, apk_path: str):
        self.apk_path = apk_path
        self.findings: List[Dict] = []
        self.permissions: List[Dict] = []
        self.files: List[str] = []
        self.manifest_content = ""

    def _add(self, sev, category, title, detail):
        self.findings.append({"severity": sev, "category": category,
                               "title": title, "detail": detail})

    def extract_manifest(self, apk: zipfile.ZipFile) -> str:
        """Extract AndroidManifest.xml as raw bytes (binary XML)"""
        try:
            data = apk.read("AndroidManifest.xml")
            # Try to decode as text (won't work for binary XML, but catches uncompiled manifests)
            try:
                return data.decode("utf-8", errors="ignore")
            except:
                return data.decode("latin-1", errors="ignore")
        except KeyError:
            return ""

    def parse_permissions(self, manifest: str):
        """Extract permissions from manifest"""
        # Match both compiled and source manifests
        perms = re.findall(r'android\.permission\.[A-Z_]+', manifest)
        for perm in set(perms):
            sev = DANGEROUS_PERMISSIONS.get(perm, "INFO")
            self.permissions.append({"permission": perm, "severity": sev})
            if sev in ("CRITICAL", "HIGH"):
                self._add(sev, "PERMISSION", f"Dangerous permission: {perm.split('.')[-1]}",
                           f"App requests: {perm}")

    def check_debuggable(self, manifest: str):
        if "android:debuggable=\"true\"" in manifest or b"debuggable" in manifest.encode():
            self._add("HIGH", "CONFIG", "App is debuggable",
                       "android:debuggable=true — never ship debug builds")

    def check_backup(self, manifest: str):
        if "allowBackup=\"true\"" in manifest or "allowBackup" not in manifest:
            self._add("MEDIUM", "CONFIG", "Backup allowed",
                       "android:allowBackup not disabled — app data can be extracted via adb backup")

    def check_exported_components(self, manifest: str):
        exported = re.findall(r'android:exported="true".*?(?:activity|service|receiver|provider)',
                               manifest, re.DOTALL)
        if exported:
            self._add("MEDIUM", "CONFIG", f"{len(exported)} exported components",
                       "Components accessible by other apps — verify intentional")

    def scan_code(self, apk: zipfile.ZipFile):
        """Scan DEX files for suspicious patterns"""
        dex_files = [f for f in apk.namelist() if f.endswith(".dex")]
        for dex in dex_files:
            try:
                data = apk.read(dex)
                for pattern, sev, desc in SUSPICIOUS_PATTERNS:
                    if pattern in data:
                        self._add(sev, "CODE", desc, f"Found in: {dex}")
            except Exception as e:
                pass

    def check_native_libs(self, apk: zipfile.ZipFile):
        so_files = [f for f in apk.namelist() if f.endswith(".so")]
        if so_files:
            self._add("LOW", "NATIVE", f"{len(so_files)} native libraries",
                       f"Files: {', '.join(so_files[:5])}")

    def check_suspicious_files(self, apk: zipfile.ZipFile):
        suspicious_exts = [".sh", ".bat", ".exe", ".dex"]
        found = [f for f in apk.namelist()
                  if any(f.endswith(e) for e in suspicious_exts) and "classes" not in f]
        for f in found:
            self._add("HIGH", "FILE", f"Suspicious file: {f}",
                       "Non-standard file type inside APK")

    def analyze(self) -> Dict:
        print(BANNER)
        print(f"  [\033[36m*\033[0m] Analyzing: {self.apk_path}\n")

        if not os.path.exists(self.apk_path):
            print(f"  [!] File not found: {self.apk_path}"); return {}

        try:
            with zipfile.ZipFile(self.apk_path, "r") as apk:
                self.files = apk.namelist()
                manifest = self.extract_manifest(apk)
                self.manifest_content = manifest
                self.parse_permissions(manifest)
                self.check_debuggable(manifest)
                self.check_backup(manifest)
                self.check_exported_components(manifest)
                self.scan_code(apk)
                self.check_native_libs(apk)
                self.check_suspicious_files(apk)
        except zipfile.BadZipFile:
            print("  [!] Not a valid APK (ZIP) file"); return {}
        except Exception as e:
            print(f"  [!] Error: {e}"); return {}

        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"

        print(f"  {'═'*65}")
        print(f"  APK ANALYSIS REPORT")
        print(f"  {'═'*65}")
        print(f"  File      : {os.path.basename(self.apk_path)}")
        print(f"  Size      : {os.path.getsize(self.apk_path)//1024} KB")
        print(f"  Files     : {len(self.files)}")
        print(f"  DEX count : {sum(1 for f in self.files if f.endswith('.dex'))}")

        if self.permissions:
            print(f"\n  Permissions ({len(self.permissions)}):")
            for p in sorted(self.permissions, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] else 4)[:10]:
                c = colors.get(p["severity"], "")
                print(f"    {c}[{p['severity']:<8}]\033[0m {p['permission'].split('.')[-1]}")

        if self.findings:
            print(f"\n  Security Findings ({len(self.findings)}):")
            for f in sorted(self.findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] else 4):
                c = colors.get(f["severity"], "")
                print(f"\n    {c}[{f['severity']}]\033[0m [{f['category']}] {f['title']}")
                print(f"      {f['detail']}")

        by_sev = {}
        for f in self.findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        print(f"\n  Summary: "
              f"\033[91mCRIT:{by_sev.get('CRITICAL',0)}\033[0m  "
              f"\033[31mHIGH:{by_sev.get('HIGH',0)}\033[0m  "
              f"\033[33mMED:{by_sev.get('MEDIUM',0)}\033[0m  "
              f"\033[34mLOW:{by_sev.get('LOW',0)}\033[0m")
        print(f"  {'═'*65}\n")

        return {"file": self.apk_path, "permissions": self.permissions,
                "findings": self.findings, "scan_time": datetime.now().isoformat()}


def main():
    parser = argparse.ArgumentParser(description="NeonOS APK Security Analyzer")
    parser.add_argument("apk", help="APK file to analyze")
    parser.add_argument("-o", "--output", help="JSON output")
    args = parser.parse_args()
    result = APKAnalyzer(args.apk).analyze()
    if args.output and result:
        with open(args.output, "w") as f:
            json.dump(result, f, indent=2)
        print(f"  [\033[32m+\033[0m] Saved: {args.output}")

if __name__ == "__main__":
    main()
