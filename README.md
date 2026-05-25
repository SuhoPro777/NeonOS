# NeonOS

```
  ███╗   ██╗███████╗ ██████╗ ███╗   ██╗ ██████╗ ███████╗
  ████╗  ██║██╔════╝██╔═══██╗████╗  ██║██╔═══██╗██╔════╝
  ██╔██╗ ██║█████╗  ██║   ██║██╔██╗ ██║██║   ██║███████╗
  ██║╚██╗██║██╔══╝  ██║   ██║██║╚██╗██║██║   ██║╚════██║
  ██║ ╚████║███████╗╚██████╔╝██║ ╚████║╚██████╔╝███████║
  ╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝
```

**NeonOS** — Xavfsizlikka yo'naltirilgan operatsion tizim  
**Communication OS** qatlami bilan — yangi turdagi muloqot  
Arxitektura: x86_64 / ARM64

---

## 🧠 NeonOS Communication Layer

Bu oddiy messenger emas. Bu — **kommunikatsiya operatsion tizimi**.

### 🟣 NeonPresence — Nozik holat tizimi
- `available` / `focus` / `thinking` / `deep_work` / `do_not_disturb` / `invisible`
- "Typing emas" → **thinking mode** — o'ylayapti signali
- Holat ko'rinishi: barcha / faqat circles / faqat yaqinlar / hech kim
- E2EE: server faqat shifrlangan blob ko'radi

### 🔵 NeonRooms — Doimiy audio fazolar
- Har doim ochiq xonalar — call boshlanmaydi, kirib chiqasiz
- `dev_room` / `study_room` / `chill_room` / `private` / `focus`
- OPUS + ChaCha20-Poly1305 real-time shifrlash
- Kalit har 10 daqiqada rotate (PFS)
- Server audio eshitmaydi — faqat relay

### 🟢 NeonCircles — Kichik yopiq tarmoqlar (3–10 kishi)
- Har Circle: alohida Kyber-1024 group key
- A'zo qo'shilsa/chiqarilsa → kalit avtomatik yangilanadi
- `family` / `project_team` / `secret_group`
- Admin imzosi: Dilithium-5
- Alohida metadata shifrlash — kim kimga yozdi ham sir

### 🟡 NeonMemory — Kommunikatsiya bilim qatlami
- "Sen kecha nima haqida gapirganding?" — javob topiladi
- Xabarlardan avtomatik ma'no chiqarish (local AI)
- Per-peer alohida xotira bo'limlari
- XChaCha20 bilan local shifrlangan — server bilmaydi
- "Forget" buyrug'i — kriptografik o'chirish

### 🔴 NeonVault — Maxfiy suhbat rejimi
- **Self-destruct**: ko'rilgandan keyin kriptografik o'chadi
- **Screenshot block**: OS darajasida bloklash
- **Device-bound**: faqat ruxsat berilgan qurilmada o'qiladi
- **Sealed sender**: kimdan ekani server bilmaydi (Kyber-1024)
- **Duress PIN**: majburlov holatida soxta inbox ko'rsatadi
- Signal "sealed sender"dan ham kuchli

### ⚪ NeonSync — Qurilmalar orasida uzluksiz aloqa
- Telefon → PC → wearable → boshqa device — hech narsa uzilmaydi
- Delta sync: faqat o'zganlar yuboriladi
- Qurilma autentifikatsiyasi: Ed25519 + Kyber-1024
- Untrusted device rejimi: cheklangan sinxronizatsiya

### 🟤 NeonIdentityLayers — Shaxs qatlamlari
- `work_identity` / `private_identity` / `anonymous_identity`
- Har qatlam: alohida Ed25519 + X25519 + Kyber-1024 + Dilithium-5
- Qatlamlar bir-biriga bog'lanmaydi (unlinkability)
- Biometrik + PIN himoya

### ⚡ NeonLink — Qo'ng'iroqsiz ultra-tez aloqa
- Call ham emas, chat ham emas — **intent signal**
- 128 bayt paket, < 100ms yetib boradi
- `COMING` / `URGENT` / `YES` / `NO` / `PING` + custom signallar
- SMS / BLE fallback (offline rejim)
- E2EE: Kyber-1024

---

## 🛡️ Xavfsizlik Arxitekturasi

### Post-Quantum Kriptografiya (NIST standartlari)
| Algoritm | Standart | Maqsad |
|---|---|---|
| CRYSTALS-Kyber-1024 | NIST FIPS 203 | Kalit almashuvi (KEM) |
| CRYSTALS-Dilithium-5 | NIST FIPS 204 | Raqamli imzo |
| SPHINCS+-SHA2-256f | NIST FIPS 205 | Zaxira imzo (stateless) |

### Hybrid Arxitektura (ikki qatlam)
- **X25519 + Kyber-1024** → Hybrid KEM
- Kvant kompyuter va klassik hujumlar ikkalasiga ham bardoshli
- "Harvest now, decrypt later" hujumi — befoyda

### Protokol xavfsizligi
- **Perfect Forward Secrecy** — har sessiya yangi ephemeral kalit
- **Sealed sender** — kimdan ekani server bilmaydi
- **Metadata encryption** — kim kimga, qachon — ham sir
- **Replay protection** — monotonic sequence + single-use nonce cache
- **Timing attack himoya** — `sodium_memcmp` (constant-time)
- **KASLR / NX / SMEP / SMAP / Stack Canaries** — kernel darajasida

---

## 🚀 Xususiyatlar

### Xavfsizlik vositalari (700+)
- **Tarmoq skanerlash**: PortScanner, NetMap, nmap, masscan
- **Web xavfsizlik**: SQLMap, nikto, ffuf, nuclei, dalfox
- **Kriptografiya**: AES-256, ChaCha20, RSA, BLAKE3 (kernel darajasida)
- **Forensika**: Volatility, memory_dump, log_analyzer
- **OSINT**: theHarvester, Shodan, Maltego, Sherlock

### Ofis vositalari (20+)
- NeonEdit, LibreOffice Suite, PDF Viewer, Calendar, Notes

### Terminal o'yinlar (10+)
- Snake, Tetris, Pong, Minesweeper, Chess, 2048, Asteroids, Dungeon

### Dasturlash tillari (30+)
- C, C++, Rust, Go, Python 3.12, Java 21, JavaScript, TypeScript va boshqalar

---

## 🔨 Qurishdan

```bash
# Debian/Ubuntu
sudo apt install build-essential nasm gcc g++ \
    grub-pc-bin grub-common xorriso \
    qemu-system-x86 python3 libsodium-dev

# Qurish
make all          # Hammasini qurish
make iso          # Yuklanadigan ISO yaratish
make run          # QEMUda ishga tushirish
```

---

## 📁 Katalog tuzilishi

```
NeonOS/
├── boot/                Bootloader (BIOS + UEFI)
├── kernel/              Kernel manba kodi
│   ├── core/            Asosiy kernel
│   ├── memory/          Xotira boshqaruvi
│   ├── process/         Jarayon/thread boshqaruvi
│   ├── interrupt/       IDT, IRQ, istisnolar
│   ├── security/        PQC (Kyber + Dilithium)
│   └── drivers/         Apparat drayverlar
├── system/              Tizim xizmatlari
│   ├── fs/              VFS + ext4/FAT32
│   ├── security/        Xavfsizlik + kriptografiya
│   ├── network/         TCP/UDP/IP stack
│   └── syscall/         Tizim chaqiruv jadvali
├── userland/            Foydalanuvchi dasturlari
│   ├── shell/           NSH — NeonOS Shell
│   ├── comms/           Communication OS qatlami
│   │   ├── core/            NeonID (identifikatsiya)
│   │   ├── messenger/       E2EE xabar almashish
│   │   ├── call/            E2EE audio/video qo'ng'iroq
│   │   ├── presence/    🟣 NeonPresence
│   │   ├── rooms/       🔵 NeonRooms
│   │   ├── circles/     🟢 NeonCircles
│   │   ├── memory/      🟡 NeonMemory
│   │   ├── vault/       🔴 NeonVault
│   │   ├── sync/        ⚪ NeonSync
│   │   ├── identity_layers/ 🟤 NeonIdentityLayers
│   │   └── link/        ⚡ NeonLink
│   └── coreutils/       ls, cat, ps, kill...
├── security_tools/      700+ xavfsizlik vositalari
├── office_tools/        Ofis dasturlari
├── terminal_games/      10+ terminal o'yinlar
├── gui/                 Oyna menejeri + compositor
├── docs/                Hujjatlar
└── scripts/             O'rnatish/qurish skriptlari
```

---

## 📄 Litsenziya
NeonOS MIT litsenziyasi ostida tarqatiladi. Qarang: `LICENSE`

## 🤝 Hissa qo'shish
Pull request-lar xush kelibsiz! `CONTRIBUTING.md` ga qarang.

Still being worked on.
