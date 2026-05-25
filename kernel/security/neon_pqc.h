/*
 * ╔══════════════════════════════════════════════════════════════════════════╗
 * ║   NeonOS — Post-Quantum Cryptography Engine                             ║
 * ║   neon_pqc.h — NIST PQC standartlari asosidagi kernel-darajali         ║
 * ║                kvant-bardoshli kriptografiya                            ║
 * ╠══════════════════════════════════════════════════════════════════════════╣
 * ║  Algoritmlar:                                                           ║
 * ║   • CRYSTALS-Kyber  (ML-KEM, FIPS 203)  — kalit almashuvi             ║
 * ║   • CRYSTALS-Dilithium (ML-DSA, FIPS 204) — raqamli imzo              ║
 * ║   • SPHINCS+ (SLH-DSA, FIPS 205)        — hash-asosli imzo            ║
 * ║   • BLAKE3                               — ichki hashing               ║
 * ║                                                                         ║
 * ║  Xavfsizlik darajasi: AES-256 ekvivalent (128-qubit quantum bardoshi)  ║
 * ╚══════════════════════════════════════════════════════════════════════════╝
 */

#ifndef NEON_PQC_H
#define NEON_PQC_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ── Kyber-1024 (ML-KEM-1024) parametrlari ──────────────────────────────────
 * NIST FIPS 203 — eng yuqori xavfsizlik darajasi
 * 256-qubit kvant kompyuterga ham bardoshli
 */
#define KYBER_K               4       /* Modul o'lchami (1024 variant) */
#define KYBER_N               256     /* Polinom darajasi */
#define KYBER_Q               3329    /* Modulli arifmetika primi */
#define KYBER_ETA1            2       /* Binomial taqsimot parametri */
#define KYBER_ETA2            2
#define KYBER_DU              11      /* Siqish parametri u */
#define KYBER_DV              5       /* Siqish parametri v */

#define KYBER_SYMBYTES        32      /* Seed/nonce hajmi */
#define KYBER_POLYBYTES       384
#define KYBER_POLYVECBYTES    (KYBER_K * KYBER_POLYBYTES)

#define KYBER_PK_BYTES        1568    /* Ommaviy kalit */
#define KYBER_SK_BYTES        3168    /* Maxfiy kalit */
#define KYBER_CT_BYTES        1568    /* Shifrlangan matn */
#define KYBER_SS_BYTES        32      /* Umumiy sir (shared secret) */

/* ── Dilithium-5 (ML-DSA-87) parametrlari ───────────────────────────────────
 * NIST FIPS 204 — CRYSTALS-Dilithium eng kuchli variant
 */
#define DILITHIUM_K           8       /* Matritsa qatori */
#define DILITHIUM_L           7       /* Matritsa ustuni */
#define DILITHIUM_ETA         2
#define DILITHIUM_TAU         60
#define DILITHIUM_BETA        120
#define DILITHIUM_GAMMA1      (1 << 19)
#define DILITHIUM_GAMMA2      ((KYBER_Q-1)/32)
#define DILITHIUM_OMEGA       75

#define DILITHIUM_PK_BYTES    2592    /* Imzo ommaviy kaliti */
#define DILITHIUM_SK_BYTES    4896    /* Imzo maxfiy kaliti */
#define DILITHIUM_SIG_BYTES   4595   /* Imzo hajmi */

/* ── SPHINCS+-SHA2-256f parametrlari ────────────────────────────────────────
 * NIST FIPS 205 — lattice-asosli emas, hash-asosli (ortiqcha ishonch)
 */
#define SPHINCS_N             32      /* Xavfsizlik parametri */
#define SPHINCS_H             64      /* Giperdaraxt balandligi */
#define SPHINCS_D             8       /* Qatlamlar soni */
#define SPHINCS_A             14      /* FORS daraxtlar parametri */
#define SPHINCS_K             22      /* FORS daraxtlar soni */
#define SPHINCS_W             16      /* Winternitz parametri */

#define SPHINCS_PK_BYTES      64      /* Ommaviy kalit */
#define SPHINCS_SK_BYTES      128     /* Maxfiy kalit */
#define SPHINCS_SIG_BYTES     49856  /* Imzo hajmi */

/* ── Hybrid kalit (klassik + kvant) ─────────────────────────────────────────
 * X25519 + Kyber-1024: Hozirgi va kelajakdagi tahdidlarga qarshi
 * "Harvest now, decrypt later" hujumiga to'liq bardoshli
 */
#define NEON_HYBRID_PK_BYTES  (32 + KYBER_PK_BYTES)   /* X25519 + Kyber */
#define NEON_HYBRID_SK_BYTES  (32 + KYBER_SK_BYTES)
#define NEON_HYBRID_CT_BYTES  (32 + KYBER_CT_BYTES)
#define NEON_HYBRID_SS_BYTES  64      /* Kombinatsiyalangan sir */

/* ── BLAKE3 (ichki hashing) ──────────────────────────────────────────────── */
#define BLAKE3_OUT_LEN        32
#define BLAKE3_KEY_LEN        32
#define BLAKE3_BLOCK_LEN      64
#define BLAKE3_CHUNK_LEN      1024

/* ── Xato kodlari ────────────────────────────────────────────────────────── */
#define NEON_PQC_OK           0
#define NEON_PQC_ERR_PARAM   -1   /* Noto'g'ri parametr */
#define NEON_PQC_ERR_RNG     -2   /* Tasodifiy son generatori xatosi */
#define NEON_PQC_ERR_VERIFY  -3   /* Imzo yoki decapsulation muvaffaqiyatsiz */
#define NEON_PQC_ERR_NOMEM   -4   /* Yetarli xotira yo'q */

/* ═══════════════════════════════════════════════════════════════════════════
 * Ma'lumot tuzilmalari
 * ═══════════════════════════════════════════════════════════════════════════*/

/* Kyber polinom */
typedef struct { int16_t coeffs[KYBER_N]; } kyber_poly_t;

/* Kyber polinom vektori */
typedef struct { kyber_poly_t vec[KYBER_K]; } kyber_polyvec_t;

/* Kyber kalit juftligi */
typedef struct {
    uint8_t pk[KYBER_PK_BYTES];
    uint8_t sk[KYBER_SK_BYTES];
} kyber_keypair_t;

/* Dilithium kalit juftligi */
typedef struct {
    uint8_t pk[DILITHIUM_PK_BYTES];
    uint8_t sk[DILITHIUM_SK_BYTES];
} dilithium_keypair_t;

/* SPHINCS+ kalit juftligi */
typedef struct {
    uint8_t pk[SPHINCS_PK_BYTES];
    uint8_t sk[SPHINCS_SK_BYTES];
} sphincs_keypair_t;

/* Hybrid kalit (X25519 + Kyber) */
typedef struct {
    uint8_t pk[NEON_HYBRID_PK_BYTES];
    uint8_t sk[NEON_HYBRID_SK_BYTES];
    bool    initialized;
} neon_hybrid_keypair_t;

/* BLAKE3 holatı */
typedef struct {
    uint32_t cv[8];
    uint8_t  buf[BLAKE3_BLOCK_LEN];
    uint8_t  buf_len;
    uint8_t  blocks_compressed;
    uint32_t flags;
} blake3_hasher_t;

/* PQC sessiya konteksti */
typedef struct {
    neon_hybrid_keypair_t  kem_key;        /* KEM kalitlari */
    dilithium_keypair_t    sign_key;       /* Imzo kalitlari */
    sphincs_keypair_t      backup_sign;    /* Zaxira imzo (hash-based) */
    uint8_t                session_id[32]; /* Sessiya identifikatori */
    uint8_t                shared_secret[NEON_HYBRID_SS_BYTES];
    bool                   established;
    uint64_t               created_at;    /* Unix timestamp */
    uint32_t               use_count;     /* Foydalanish hisoblagichi */
} neon_pqc_session_t;

/* ═══════════════════════════════════════════════════════════════════════════
 * Funksiya prototiplari
 * ═══════════════════════════════════════════════════════════════════════════*/

/* Initsializatsiya */
int  neon_pqc_init(void);
void neon_pqc_zeroize(void *buf, size_t len);

/* Kyber-1024 (ML-KEM) */
int neon_kyber_keygen(kyber_keypair_t *kp);
int neon_kyber_encapsulate(const uint8_t pk[KYBER_PK_BYTES],
                           uint8_t ct[KYBER_CT_BYTES],
                           uint8_t ss[KYBER_SS_BYTES]);
int neon_kyber_decapsulate(const uint8_t sk[KYBER_SK_BYTES],
                           const uint8_t ct[KYBER_CT_BYTES],
                           uint8_t ss[KYBER_SS_BYTES]);

/* Dilithium-5 (ML-DSA) */
int neon_dilithium_keygen(dilithium_keypair_t *kp);
int neon_dilithium_sign(const uint8_t sk[DILITHIUM_SK_BYTES],
                        const uint8_t *msg, size_t mlen,
                        uint8_t *sig, size_t *siglen);
int neon_dilithium_verify(const uint8_t pk[DILITHIUM_PK_BYTES],
                          const uint8_t *msg, size_t mlen,
                          const uint8_t *sig, size_t siglen);

/* SPHINCS+ (SLH-DSA) */
int neon_sphincs_keygen(sphincs_keypair_t *kp);
int neon_sphincs_sign(const uint8_t sk[SPHINCS_SK_BYTES],
                      const uint8_t *msg, size_t mlen,
                      uint8_t *sig, size_t *siglen);
int neon_sphincs_verify(const uint8_t pk[SPHINCS_PK_BYTES],
                        const uint8_t *msg, size_t mlen,
                        const uint8_t *sig, size_t siglen);

/* Hybrid KEM (X25519 + Kyber-1024) */
int neon_hybrid_keygen(neon_hybrid_keypair_t *kp);
int neon_hybrid_encapsulate(const uint8_t pk[NEON_HYBRID_PK_BYTES],
                             uint8_t ct[NEON_HYBRID_CT_BYTES],
                             uint8_t ss[NEON_HYBRID_SS_BYTES]);
int neon_hybrid_decapsulate(const uint8_t sk[NEON_HYBRID_SK_BYTES],
                             const uint8_t ct[NEON_HYBRID_CT_BYTES],
                             uint8_t ss[NEON_HYBRID_SS_BYTES]);

/* BLAKE3 */
void blake3_init(blake3_hasher_t *h);
void blake3_init_keyed(blake3_hasher_t *h, const uint8_t key[BLAKE3_KEY_LEN]);
void blake3_update(blake3_hasher_t *h, const void *input, size_t input_len);
void blake3_finalize(const blake3_hasher_t *h, uint8_t *out, size_t out_len);

/* Sessiya boshqaruvi */
int  neon_pqc_session_create(neon_pqc_session_t *sess);
int  neon_pqc_session_establish(neon_pqc_session_t *sess,
                                const uint8_t remote_pk[NEON_HYBRID_PK_BYTES]);
void neon_pqc_session_destroy(neon_pqc_session_t *sess);

/* Kernel integrlik tekshiruvi (PQC asosida) */
int  neon_pqc_sign_kernel_region(uintptr_t addr, size_t size,
                                  uint8_t sig[DILITHIUM_SIG_BYTES]);
bool neon_pqc_verify_kernel_region(uintptr_t addr, size_t size,
                                    const uint8_t sig[DILITHIUM_SIG_BYTES]);
bool neon_pqc_integrity_check(void);
bool neon_pqc_secure_boot_verify(void);

#endif /* NEON_PQC_H */
