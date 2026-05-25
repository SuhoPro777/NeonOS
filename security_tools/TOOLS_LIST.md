# NeonOS Security Tools v3.0 — Complete Reference

## Overview
30 professional security tools, all Python-based, modular, Phantom-themed.

---

## 🔴 EXPLOITATION (3 tools)

### 1. NeonXploit — Exploit Framework
`python3 exploit/neonxploit.py`
- Metasploit-style interactive framework
- Modules: reverse shell handler, SMB brute, port scanner
- Commands: use, set, run, show, search
- Session management

### 2. PayloadGen — Payload Generator
`python3 payload/payloadgen.py`
- 12 payload types: bash, python, nc, php, perl, ruby, powershell, socat, awk...
- 7 encoders: raw, base64, base64_double, url, hex, rot13, xor_ff
- Auto-wraps with decoder stubs

### 3. NeonC2 — C2 Framework
`python3 c2/neonc2.py [--port 8080]`
- HTTP-based C2 server
- Agent registration, task queue, encrypted comms
- Interactive console: agents, use, task, sessions

---

## 🌐 WEB TOOLS (6 tools)

### 4. SQLScan — SQL Injection Scanner
`python3 web_tools/sqlscan.py -u <url>`
- Error-based, boolean-blind, time-based, UNION detection

### 5. XSSHunter — XSS Scanner
`python3 web_tools/xsshunter.py -u <url>`
- Reflected, DOM, stored XSS detection

### 6. DirFuzz — Directory Fuzzer
`python3 web_tools/dirfuzz.py -u <url> [-w wordlist]`
- Multi-threaded, custom wordlists

### 7. SubEnum — Subdomain Enumerator
`python3 web_tools/subenum.py -d <domain>`
- DNS brute-force + Certificate Transparency logs

### 8. WebProxy — Intercepting Proxy
`python3 proxy/webproxy.py [-p 8888]`
- HTTP/HTTPS interception and logging
- Credential detection in POST bodies
- JSON request log

### 9. JWTool — JWT Attack Tool
`python3 jwt/jwtool.py decode <token>`
`python3 jwt/jwtool.py none <token>       # alg:none attack`
`python3 jwt/jwtool.py brute <token>      # secret brute-force`
`python3 jwt/jwtool.py forge <token> --secret KEY role=admin`

---

## 📡 NETWORK & TRAFFIC (6 tools)

### 10. PortScan — Advanced Port Scanner
`python3 scanner/portscan.py -t <target>`

### 11. NeonSniffer — Packet Analyzer
`python3 sniffer/neonsniffer.py [-i eth0] [-c 100] [-H ip] [-p port] [-v] [-w out.pcap]`
- Protocol decode: TCP, UDP, ICMP
- PCAP export, hex dump, live stats

### 12. MITM — Man-in-the-Middle Toolkit
`python3 mitm/mitm.py arp -t <target> -g <gateway> -i eth0`
`python3 mitm/mitm.py sniff -i eth0`
- ARP spoofing engine + credential sniffer
- Captures HTTP, FTP, Telnet, SMTP credentials

### 13. ARPTool — ARP Security Tool
`python3 arp/arptool.py scan --network 192.168.1.0 --prefix 24`
`python3 arp/arptool.py monitor`
- Host discovery, cache poisoning detection

### 14. DNSTool — DNS Security Tool
`python3 dns_tools/dnstool.py <domain> [--sub] [--axfr] [--all]`
- Full recon (A/NS/MX/TXT/SOA)
- Subdomain enumeration (30 built-in + custom)
- Zone transfer attempt
- DNS tunneling detection

### 15. NetMap — Network Mapper
`python3 network_tools/netmap.py`

---

## 🔑 PASSWORDS & CRYPTO (3 tools)

### 16. HashID — Hash Identifier & Cracker
`python3 password/hashid.py`

### 17. WordGen — Wordlist Generator
`python3 password/wordgen.py`

### 18. HashTool — Hash Calculator
`python3 crypto/hash_tool.py`

---

## 🔍 OSINT & RECON (4 tools)

### 19. UserTrace — Username OSINT
`python3 osint/usertrace.py <username>`

### 20. ReconKit — Domain/IP Recon
`python3 osint/reconkit.py <target>`

### 21. ThreatIntel — Threat Intelligence
`python3 threat/threatintel.py <ip|domain|hash>`
- AbuseIPDB, VirusTotal, ip-api, ipinfo.io
- Auto-detects query type
- Set VT_KEY, ABUSEIPDB_KEY env vars for full access

### 22. VulnScan — Vulnerability Scanner
`python3 vulnscan/vulnscan.py <target>`
- Port scan + service banner grab
- CVE hints per service
- HTTP security header analysis
- JSON report output

---

## 📶 WIRELESS (3 tools)

### 23. WiFiScan — WiFi Scanner
`python3 wireless/wifiscan.py`

### 24. WiFiMon — Passive WiFi Monitor
`python3 deauth/wifi_monitor.py -i wlan0mon [-t 60] [--whitelist SSID1 SSID2]`
- Beacon frame parsing
- Deauth storm detection
- Open AP detection, rogue AP alerts

### 25. BTScanner — Bluetooth Scanner
`python3 bluehack/btscanner.py [--demo]`
- Classic BT + BLE scanning
- Service enumeration (SDP)
- KNOB/BIAS/BlueBorne vulnerability hints

---

## 🔬 FORENSICS & ANALYSIS (6 tools)

### 26. LogAnalyzer — Log Analyzer
`python3 forensics/log_analyzer.py`

### 27. MemoryDump — Memory Analyzer
`python3 forensics/memory_dump.py`

### 28. BinAnalyze — Binary Analyzer
`python3 reverse/binanalyze.py <file>`

### 29. Sandbox — Dynamic Malware Analysis
`python3 sandbox/sandbox.py <binary> [args] [--timeout 30]`
- strace-based syscall monitoring
- File system diff (before/after)
- Network activity logging
- JSON report

### 30. CTFTools — CTF Swiss Army Knife
`python3 ctf/ctftools.py`
Interactive: decode, freq, hash, xor, magic
- Auto-detects encoding (base64/32, hex, binary, rot13, caesar)
- Letter frequency analysis
- XOR brute-force (all 256 keys)
- File magic byte detection

---

## 🛡 DEFENSE & MONITORING (5 tools)

### 31. FIM — File Integrity Monitor
`python3 fim/fim.py [paths] [--init] [--interval 30]`
- SHA-256 baseline, real-time comparison
- Detects: new, modified, deleted, permission changes

### 32. Honeypot — Multi-Port Deception
`python3 honeypot/honeypot.py [--ssh-port 2222] [--http-port 8080]`
- Fake SSH, HTTP, FTP, Telnet services
- Full credential logging to JSON

### 33. ExfilDetect — Exfiltration Detector
`python3 exfil/dataexfil_detector.py --demo`
`python3 exfil/dataexfil_detector.py --live`
- Beaconing detection (interval regularity)
- Large upload alerts
- DNS tunneling heuristics (entropy, label length)

### 34. IOCHunter — IOC Scanner
`python3 ioc/iochunter.py [paths] [--net]`
- Scans logs/files for suspicious commands, URLs, hashes
- Known-bad hash matching
- Network connection anomaly check

### 35. PrivEsc — Privilege Escalation Checker
`python3 privesc/privesc.py`
- SUID dangerous binaries
- Sudo NOPASSWD rights
- Writable sensitive files (/etc/passwd etc.)
- Cron job analysis
- Linux capabilities
- PATH hijacking check
- Root services enumeration

---

## 📁 Office Tools (5 apps)

| App | Command | Description |
|-----|---------|-------------|
| NeonEdit | `neonedit [file]` | Text editor with syntax highlighting |
| NeonSheet | `neonsheet [file.csv]` | Spreadsheet with formulas (SUM/AVG/MAX/MIN) |
| NeonPresent | `neonpresent [file]` | Slide presentation viewer |
| NeonPDF | `neonpdf <file.pdf>` | PDF viewer (text extraction, search) |
| NeonCal | `neoncal` | Calendar + event manager + todo list |
| NeonNotes | `neonnotes` | Note-taking with tags and search |

---

## Quick Launch
```bash
neon          # Opens the central tool launcher menu
neon <name>   # Run tool directly, e.g.: neon vulnscan
```

---

## 🛡️ USB SECURITY (6 yangi tool)

### USB Behavior Analyzer
`python3 usb_analyzer/usb_behavior_analyzer.py`
- Real-time USB harakatini kuzatadi
- Anomaly detection (file flood, hidden writes, HID injection)
- Network bridge aniqlash
- Risk scoring: 0-100
- Auto-block: 80+ ball bo'lsa USB bloklandi

### USB Forensics Snapshot Tool
`python3 usb_snapshot/usb_forensics_snapshot.py`
- USB ulanganida avtomatik fayl strukturasi snapshot
- MD5 + SHA256 + SHA512 hashing
- Ikki snapshot solishtirish (diff engine)
- O'zgargan/yangi/o'chirilgan fayllar aniqlash
- Xavf darajasi hisoblash

### Portable Threat Scanner (Offline)
`python3 portable_scanner/portable_threat_scanner.py [path]`
- Internetga bog'liq emas — to'liq offline
- YARA-style 20+ malware signature
- Shannon entropy analizi
- PE/ELF header tekshirish
- Strings extraction va analiz
- MD5/SHA256 blacklist tekshirish

### HID Attack Detector
`python3 hid_detector/hid_attack_detector.py`
- Rubber Ducky, BadUSB, O.MG Cable aniqlash
- Typing tezligi analizi (1000+ CPM → CRITICAL)
- Keystroke sequence pattern matching
- Vendor ID database (shubhali vendorlar)
- Auto-block: kritik tahdid aniqlanganda

### Network Bridge Detector (USB)
`python3 network_bridge_detector/net_bridge_detector.py`
- USB → network adapter konversiyasini aniqlash
- RNDIS/ECM gadget aniqlash
- ARP spoofing tekshirish
- Shubhali port va IP ulanishlar
- Default route o'zgarishi monitoring

### Secure USB Vault
`python3 secure_vault/secure_usb_vault.py`
- AES-256-GCM shifrlash
- PBKDF2-SHA256 (600,000 iteratsiya) kalit chiqarish
- Auto-lock (5 daqiqa idle)
- Fayl qo'shish/chiqarish/o'chirish
- Parol o'zgartirish (re-encrypt)

---

## 🧠 BEHAVIOR & AI SECURITY (5 yangi tool)

### System Behavior Intelligence Engine
`python3 behavior_engine/behavior_intelligence.py`
- Barcha jarayonlar xatti-harakatini kuzatadi
- Threat signature matching (8 kategoriya)
- Baseline modeling — normal vs anomalous
- Cryptominer, reverse shell, keylogger, ransomware aniqlash
- Behavior score: 0-100

### Smart File DNA Scanner
`python3 file_dna/file_dna_scanner.py [path] [-r] [-s] [-j]`
- Har fayl uchun "digital fingerprint"
- MD5 + SHA1 + SHA256 + SHA512 birga
- Magic bytes identifikatsiya (30+ format)
- Entropy analizi (packed/encrypted fayllar)
- Strings extraction va analiz
- Extension/magic mismatch aniqlash

### Anomaly Prediction Engine
`python3 anomaly_predictor/anomaly_prediction_engine.py`
- Log fayllarni o'qib pattern topadi
- Hujumdan OLDIN ogohlantiradi
- Attack chain aniqlash (brute force → compromise)
- IP behavior profiling
- Statistical baseline modeling

### Live Threat Map
`python3 threat_map/live_threat_map.py`
- Real-time terminal dashboard (auto-refresh)
- Faol processlar va CPU threat scoring
- Network ulanishlar xaritasi
- Ochiq portlar monitoring
- So'nggi o'zgargan fayllar
- Umumiy xavf darajasi grafigi

---

## 🔒 SYSTEM PROTECTION (4 yangi tool)

### Universal Permission Firewall
`python3 permission_firewall/universal_perm_firewall.py`
- Network, fayl, kamera, mikrofon, USB, IPC boshqaruvi
- Prompt dialog (har qanday resurs so'rovi)
- Doimiy/vaqtinchalik ruxsatlar
- App-based whitelist/blacklist
- Access log va dashboard

### Process Isolation Manager (PIM)
`python3 process_isolation/process_isolation_manager.py`
- Har app uchun mini sandbox
- 5 ta izolyatsiya darajasi (NONE → MAXIMUM)
- Linux namespace izolyatsiya (PID, NET, MNT, UTS, IPC)
- cgroup resurs limitlari
- Seccomp syscall filtering profillari
- Auto-template tanlov (app nomiga qarab)

### Self-Healing System Core
`python3 self_healing/self_healing_core.py [--init|--check|--daemon|--status]`
- Tizim fayllarini backup va monitoring
- Buzilgan faylni avtomatik tiklash
- Zararli processlarni avtomatik o'chirish
- Muhim servislarni qayta ishga tushirish
- Daemon rejimida ishlash (--interval N)

### Unified Security Key System
`python3 unified_key/unified_security_key.py`
- Multi-factor autentifikatsiya (MFA)
- Password + TOTP + Hardware Key + Biometric
- Session token management (TTL: 1 soat)
- Brute force protection (5 urinish → lock)
- PBKDF2-SHA256 parol hashing
- Zero-trust session verification

---

## 🔌 PORTABLE SECURITY

### Portable Security Mode
`python3 portable_security_mode/portable_security_mode.py`
- Safe Mode: internet cheklangan, minimal processlar
- Forensic Mode: write-protect, RAM disk, swap off
- Lockdown Mode: faqat root + security tools
- Recovery Mode: buzilgan system tiklash
- Barcha NeonOS security toollarini birdan boshqaradi

---

## 🔬 KERNEL SECURITY LAYER (C)

### neon_ksec.h / neon_ksec.c
`kernel/security/neon_ksec.c`
- Kernel-level syscall filtering
- Process sandbox (namespace + seccomp-like)
- Memory access control (kernel/userspace separation)
- Privilege escalation prevention
- ptrace blocking
- Kernel integrity verification
- Security event ring buffer

---

## 📊 UMUMIY STATISTIKA

| Kategoriya        | Toollar soni |
|-------------------|-------------|
| USB Security      | 6           |
| Behavior/AI       | 5           |
| System Protection | 4           |
| Portable Mode     | 1           |
| Kernel Layer (C)  | 1           |
| **YANGI JAMI**    | **17**      |
| **AVVALGI**       | **30+**     |
| **HAMMASI**       | **47+**     |

