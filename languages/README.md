# NeonOS — Dasturlash Tillari Integratsiyasi

NeonOS quyidagi tillarga ish vaqti (runtime) yoki kompilyator qo'llab-quvvatlashini ta'minlaydi.

## O'rnatilgan tillar

| Til       | Versiya  | Integratsiya   | Holat      |
|-----------|----------|----------------|------------|
| C/C++     | C11/C++20| Native kernel  | ✅ To'liq  |
| Assembly  | x86_64   | NASM/GAS       | ✅ To'liq  |
| Python    | 3.12+    | NeonPython env | ✅ To'liq  |
| Rust      | 1.78+    | Cargo          | 🔧 Beta    |
| Lua       | 5.4      | Embedded       | ✅ To'liq  |
| Bash      | 5.2      | NeonShell      | ✅ To'liq  |

## NeonOS tizim API

Barcha tillar `libneon` orqali OS xizmatlariga murojaat qilishi mumkin:

```c
// C
#include <neon/pqc.h>
neon_pqc_session_t sess;
neon_pqc_session_create(&sess);
```

```python
# Python
import neon
sess = neon.pqc.Session()
```

## PQC kutubxona

Barcha tillarda `neon.crypto.pqc` moduli mavjud:
- `kyber1024_keygen()` — ML-KEM kalitlari
- `dilithium5_sign()` — ML-DSA imzo
- `blake3_hash()` — tezkor hashing

## Qo'shimcha tillar

`npm` / `apt` uslubidagi `npkg` paket menejeri orqali o'rnatiladi:

```bash
npkg install lang-go
npkg install lang-ruby
npkg install lang-haskell
```
