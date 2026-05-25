# NeonOS ga Hissa Qo'shish

## Boshlanish

```bash
git clone https://github.com/neonos/neonos
cd neonos
make test    # barcha testlar o'tishi kerak
```

## Kod uslubi

- **C**: `kernel/` — GNU C11, 4-bo'shliq chekinish, `snake_case`
- **Python**: `security_tools/` — PEP 8, type hint-lar ixtiyoriy
- **Assembly**: NASM sintaksisi, izohlar majburiy

## Qo'shishdan oldin

1. `make test` — barcha testlar o'tishi
2. `make lint` — Python sintaksis tekshiruvi
3. Yangi xavfsizlik moduli uchun `tests/security_tests/` da test yozing
4. PQC o'zgarishlari uchun NIST FIPS 203/204/205 ga muvofiqligi tekshiring

## PR qoidalari

- Bir PR — bir o'zgarish
- Commit xabari: `[modul] qisqa tavsif`
- Breaking change bo'lsa major versiyani oshiring

## Xavfsizlik zaifligini topganingizda

**E'lon qilmang** — `security@neonos.dev` ga yozing.
Responsible disclosure siyosatimiz bor.
