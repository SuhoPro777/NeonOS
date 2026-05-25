# NeonOS Security Guide — Updated with NEO Suite

## Quick Security Reference

### One-Click Lockdown

```
NORMAL (0)    → Standart ish rejimi
ELEVATED (1)  → Monitoring kuchaytirilgan
LOCKDOWN (2)  → internet+USB off, trusted apps only
EMERGENCY (3) → Faqat critical system tools
QUARANTINE(4) → Read-only FS, butunlay izolyatsiya
```
**Hotkey:** `Ctrl+Shift+N` → `L` / `E` / `U`

---

## PRO Security Hotkey System (NEW .0)
**Trigger:** `Ctrl+Alt+N`

| Shortcut | Action |
|----------|--------|
| Ctrl+Alt+N + D | Deep Analysis Mode |
| Ctrl+Alt+N + B | Behavior Trace |
| Ctrl+Alt+N + I | Network Intercept |
| Ctrl+Alt+N + M | Memory Scan |
| Ctrl+Alt+N + S | Sandbox Launch |
| Ctrl+Alt+N + K | Hard Kill Mode (confirm required) |
| Ctrl+Alt+N + R | Raw System View |
| Ctrl+Alt+N + L | Log Dump |
| Hold 2s | Advanced Panel |
| 1/2/3 | Sequence: scan/network/sandbox |

```bash
python3 security_tools/pro_hotkeys/neon_pro_hotkeys.py
python3 security_tools/pro_hotkeys/neon_pro_hotkeys.py D
python3 security_tools/pro_hotkeys/neon_pro_hotkeys.py --advanced
```

---

## NEO Security Suite — 15 Engines

```bash
python3 security_tools/neo_suite.py
```

### Replacement Engines
| # | Engine | Replaces | Key Innovation |
|---|--------|----------|----------------|
| 1 | NeoNetScanner | Nmap | Risk score + device identity |
| 2 | LiveTraffic Inspector | Wireshark | "Who is spying?" detection |
| 3 | Exploit Sim Engine | Metasploit | Safe what-if attack model |
| 4 | Web Risk Analyzer | Burp Suite | Phishing AI + UI spoof |
| 5 | Smart Password Auditor | John/Hashcat | AI weakness map |
| 6 | Hash Integrity Guard | Tripwire | Ransomware early warning |
| 7 | File Behavior Tracker | auditd | Process-to-file attribution |
| 8 | USB Threat Analyzer | usbguard | HID attack detection |
| 9 | Sandbox Execution Lab | Cuckoo | Virtual OS clone |
| 10 | System Audit Timeline | Forensic tools | Forensic OS history |

### Brand New Engines
| # | Engine | Innovation |
|---|--------|------------|
| 11 | Digital Process DNA | Unique behavioral fingerprint per process |
| 12 | Security Decision Engine | Real-time block/allow/sandbox decisions |
| 13 | Attack Prediction Core | Pre-attack signal recognition |
| 14 | Live Threat Universe Map | Terminal visual threat map |
| 15 | Self-Healing Kernel Assistant | OS auto-repair + infected rollback |

---

## Usage Examples

```bash
python3 security_tools/neo_engines/neo_net_scanner.py 192.168.1.0/24
python3 security_tools/neo_engines/live_traffic_inspector.py --live
python3 security_tools/neo_engines/exploit_sim_engine.py 192.168.1.1
python3 security_tools/neo_engines/web_risk_analyzer.py https://example.com
python3 security_tools/neo_engines/smart_password_auditor.py --pwned
python3 security_tools/neo_engines/hash_integrity_guard.py --baseline /home
python3 security_tools/neo_engines/hash_integrity_guard.py --watch /home
python3 security_tools/neo_engines/file_behavior_tracker.py scan
python3 security_tools/neo_engines/usb_threat_analyzer.py --monitor
python3 security_tools/neo_engines/sandbox_exec_lab.py "curl https://example.com"
python3 security_tools/neo_engines/system_audit_timeline.py --forensic out.json
python3 security_tools/neo_engines/digital_process_dna.py --scan
python3 security_tools/neo_engines/security_decision_engine.py --interactive
python3 security_tools/neo_engines/attack_prediction_core.py --watch
python3 security_tools/neo_engines/live_threat_universe_map.py --live
python3 security_tools/neo_engines/self_healing_kernel_assistant.py --watch
```

---

## Security Architecture (9 Layers)

```
Layer 1: Hardware        — TPM 2.0, Secure Enclave, RDRAND
Layer 2: Secure Boot     — UEFI verification, kernel signature
Layer 3: Kernel          — KASLR, SMEP/SMAP, NX bits, canaries
Layer 4: Syscall Filter  — Seccomp: PARANOID/BROWSER/OFFICE
Layer 5: Permissions     — permission_firewall.py
Layer 6: File Security   — Hash Integrity Guard (NEW) + self_healing
Layer 7: Network         — NeoNetScanner (NEW) + LiveTraffic (NEW)
Layer 8: Behavior AI     — Process DNA (NEW) + Decision Engine (NEW)
                           Attack Prediction (NEW) + Self-Healing (NEW)
Layer 9: Advanced Tools  — PRO Hotkeys (NEW) + Threat Map (NEW)
                           USB Analyzer (NEW) + Sandbox Lab (NEW)
```
