/*
 * userland/comms/core/neonid.h — NeonID
 *
 * Previous → Current o'zgarishlar (5 ta muhim xavfsizlik tuzatmasi):
 *
 *  FIX 1: memcmp → sodium_memcmp  (timing attack yo'q)
 *  FIX 2: 30s window → single-use nonce cache  (replay yo'q)
 *  FIX 3: IP-only rate limit → distributed rate limiting  (botnet-safe)
 *  FIX 4: Ed25519 faqat identity — X25519+ChaCha20-Poly1305 encryption qo'shildi
 *  FIX 5: Key lifecycle: revoke, rotation, multi-device sync
 *
 * ─────────────────────────────────────────────────────────────
 * ARXITEKTURA (to'liq):
 *
 *   IDENTITY (kim ekanligini isbotlash):
 *     Ed25519 keypair  →  sign challenge  →  server verify
 *
 *   ENCRYPTION (xabar/call shifrlash):
 *     X25519 keypair   →  ECDH key exchange  →  ChaCha20-Poly1305
 *     (har sessiya uchun yangi ephemeral kalit — PFS)
 *
 *   IDENTITY ≠ ENCRYPTION  (ikki alohida kalit juftligi!)
 *   Bu Signal protokolining asosiy printsipi.
 */

#ifndef NEONID_H
#define NEONID_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <sodium.h>

/* ──────────────────────────────────────────────────────────
 *  KONSTANTALAR
 * ────────────────────────────────────────────────────────── */

#define NEONID_LEN              8
#define NEONID_STR_SIZE         9    /* + null terminator                 */

/* Ed25519 — IDENTITY */
#define NEONID_SIGN_PK_LEN     32
#define NEONID_SIGN_SK_LEN     64
#define NEONID_SIG_LEN         64

/* X25519 — ENCRYPTION */
#define NEONID_ENC_PK_LEN      32
#define NEONID_ENC_SK_LEN      32

/* Fingerprint */
#define NEONID_FINGERPRINT_LEN 20
#define NEONID_FINGERPRINT_STR 33    /* "XXXX-XXXX-XXXX-XXXX-XXXX\0"     */

/* Nonce cache (FIX 2) */
#define NEONID_NONCE_LEN        32
#define NEONID_NONCE_CACHE_MAX  1024
#define NEONID_CHALLENGE_TTL_MS 15000   /* 15s (previously 30s)           */

/* Key lifecycle (FIX 5) */
#define NEONID_ROTATION_DAYS    90
#define NEONID_MAX_DEVICES       8
#define NEONID_DEVICE_NAME_MAX  64

/* Distributed rate limit (FIX 3) */
#define NEONID_RL_WINDOW_MS     60000
#define NEONID_RL_MAX_PER_WIN   10
#define NEONID_RL_BACKOFF_BASE  1000
#define NEONID_RL_BACKOFF_MAX   600000   /* 10 daqiqa max                */
#define NEONID_RL_CAPTCHA_AT    3
#define NEONID_RL_HARD_BLOCK    10
#define NEONID_RL_GLOBAL_MAX    100      /* barcha IP yig'indisi/daqiqa  */
#define NEONID_RL_STORE_MAX     65536

/* Encryption (FIX 4) */
#define NEONID_SESSION_KEY_LEN  32
#define NEONID_NONCE_ENC_LEN    24       /* XChaCha20                    */
#define NEONID_MAC_LEN          16       /* Poly1305                     */

#define NEONID_ALPHABET  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
#define NEONID_BASE      62

/* ──────────────────────────────────────────────────────────
 *  XATO KODLARI
 * ────────────────────────────────────────────────────────── */

#define NEONID_OK               0
#define NEONID_ERR_INVALID     -1
#define NEONID_ERR_CRYPTO      -2
#define NEONID_ERR_NOT_FOUND   -4
#define NEONID_ERR_VERIFY      -5
#define NEONID_ERR_EXPIRED     -6
#define NEONID_ERR_REPLAY      -7   /* nonce qayta ishlatilmoqda          */
#define NEONID_ERR_REVOKED     -8   /* kalit bekor qilingan               */
#define NEONID_ERR_RATE_LIMIT  -9
#define NEONID_ERR_DEVICE_FULL -10
#define NEONID_ERR_NOMEM       -11

/* ──────────────────────────────────────────────────────────
 *  ASOSIY TUZILMALAR
 * ────────────────────────────────────────────────────────── */

typedef struct { char str[NEONID_STR_SIZE]; } NeonIDStr;

/* Ed25519 — faqat imzolash uchun */
typedef struct {
    uint8_t pk[NEONID_SIGN_PK_LEN];
    uint8_t sk[NEONID_SIGN_SK_LEN];
} NeonKeyPairSign;

/* X25519 — faqat ECDH key exchange uchun (FIX 4) */
typedef struct {
    uint8_t pk[NEONID_ENC_PK_LEN];
    uint8_t sk[NEONID_ENC_SK_LEN];
} NeonKeyPairEnc;

/* Bir qurilma (FIX 5 — multi-device) */
typedef struct {
    uint8_t  device_id[16];
    char     name[NEONID_DEVICE_NAME_MAX];
    uint8_t  sign_pk[NEONID_SIGN_PK_LEN];
    uint8_t  enc_pk[NEONID_ENC_PK_LEN];
    uint64_t added_at;
    uint64_t last_seen;
    bool     active;
    bool     trusted;
} NeonDevice;

/*
 * NeonIdentity — to'liq kriptografik identifikatsiya
 *
 * FIX 4: sign_kp (identity) + enc_kp (encryption) ALOHIDA
 * FIX 5: revoked, expires_at, rotation_count, multi-device
 */
typedef struct {
    NeonIDStr      id;

    /* IDENTITY (Ed25519) */
    NeonKeyPairSign sign_kp;

    /* ENCRYPTION (X25519) — FIX 4 */
    NeonKeyPairEnc  enc_kp;

    uint8_t        fingerprint[NEONID_FINGERPRINT_LEN];

    /* Key lifecycle — FIX 5 */
    uint64_t       created_at;
    uint64_t       expires_at;
    uint32_t       rotation_count;
    bool           revoked;
    uint64_t       revoked_at;

    /* Multi-device — FIX 5 */
    NeonDevice     devices[NEONID_MAX_DEVICES];
    int            device_count;
    uint8_t        my_device_id[16];

    char           alias[64];
} NeonIdentity;

/* Boshqa foydalanuvchi haqida (tarmoqdan olinadi) */
typedef struct {
    NeonIDStr id;
    uint8_t   sign_pk[NEONID_SIGN_PK_LEN];   /* imzoni tekshirish        */
    uint8_t   enc_pk[NEONID_ENC_PK_LEN];     /* ECDH uchun — FIX 4       */
    uint8_t   fingerprint[NEONID_FINGERPRINT_LEN];
    bool      verified;
    bool      revoked;
} NeonPeerInfo;

/* ──────────────────────────────────────────────────────────
 *  FIX 2: SINGLE-USE NONCE CACHE
 *
 *  Har nonce faqat bir marta qabul qilinadi.
 *  used=true bo'lgandan keyin qayta ishlatib bo'lmaydi.
 *  TTL (15s) o'tgandan keyin cache'dan o'chiriladi.
 * ────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  nonce[NEONID_NONCE_LEN];
    uint64_t issued_at;
    bool     used;        /* true = single-use kafolati */
} NeonNonceEntry;

typedef struct {
    NeonNonceEntry entries[NEONID_NONCE_CACHE_MAX];
    int            head;
    int            count;
} NeonNonceCache;

/* Challenge: timestamp o'chirildi (FIX 2) — faqat nonce + cache */
typedef struct {
    uint8_t  nonce[NEONID_NONCE_LEN];
    uint64_t issued_at;   /* server vaqti — TTL hisoblash uchun */
} NeonIDChallenge;

typedef struct {
    NeonIDStr id;
    uint8_t   signature[NEONID_SIG_LEN];
    uint8_t   sign_pk[NEONID_SIGN_PK_LEN];
    uint8_t   enc_pk[NEONID_ENC_PK_LEN];   /* FIX 4: enc key ham yuboriladi */
    uint8_t   device_id[16];
} NeonIDResponse;

/* ──────────────────────────────────────────────────────────
 *  FIX 3: DISTRIBUTED RATE LIMITING
 *
 *  IP + device fingerprint + account + global limit
 *  Botnet bypass qilolmaydi (IP rotatsiya qilsa ham device hash bor)
 * ────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t ip_hash[16];              /* SipHash-2-4(ip, secret)          */
    uint8_t device_hash[16];          /* SipHash-2-4(ua+tls_fp, secret)   */
    char    account_id[NEONID_STR_SIZE];
} NeonRLKey;

typedef struct {
    NeonRLKey key;
    uint64_t  window_start_ms;
    int       count_in_window;
    int       failed_count;
    uint64_t  blocked_until_ms;
    bool      captcha_required;
    bool      hard_blocked;
    int       global_signal;          /* 0=normal, 1=suspicious, 2=malicious */
} NeonRLEntry;

typedef struct {
    NeonRLEntry *entries;
    int          count;
    uint64_t     global_window_ms;
    int          global_count;
} NeonRLStore;

/* ──────────────────────────────────────────────────────────
 *  FIX 4: ENCRYPTION SESSIYASI
 *
 *  X25519 ECDH → BLAKE2b KDF → XChaCha20-Poly1305
 *  PFS: har sessiyada yangi ephemeral kalit
 *  msg_counter: monotonic → replay himoya
 * ────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  session_key[NEONID_SESSION_KEY_LEN];
    uint8_t  local_eph_pk[NEONID_ENC_PK_LEN];
    uint64_t established_at;
    uint64_t msg_counter;   /* har encrypt da oshadi — replay safe */
    bool     active;
} NeonEncSession;

/* ──────────────────────────────────────────────────────────
 *  FIX 5: KEY REVOCATION
 * ────────────────────────────────────────────────────────── */

typedef enum {
    NEONID_REVOKE_MANUAL      = 0,
    NEONID_REVOKE_COMPROMISED = 1,
    NEONID_REVOKE_DEVICE_LOST = 2,
    NEONID_REVOKE_ROTATION    = 3,
} NeonRevokeReason;

typedef struct {
    NeonIDStr        id;
    uint8_t          sign_pk[NEONID_SIGN_PK_LEN];
    uint8_t          device_id[16];
    NeonRevokeReason reason;
    uint64_t         revoked_at;
    uint8_t          signature[NEONID_SIG_LEN];   /* revoke o'zi imzolangan */
    char             reason_text[256];
} NeonRevokeRecord;

/* ──────────────────────────────────────────────────────────
 *  FIX 1: CONSTANT-TIME SOLISHTIRISH
 *
 *  memcmp → sodium_memcmp  (har doim bir xil vaqt)
 * ────────────────────────────────────────────────────────── */

/*
 * neonid_equal — CONSTANT-TIME NeonIDStr solishtirish
 * ❌ XATO: memcmp() — timing leak
 * ✔ TO'G'RI: sodium_memcmp() — constant-time
 */
static inline bool neonid_equal(const NeonIDStr *a, const NeonIDStr *b) {
    return sodium_memcmp(a->str, b->str, NEONID_STR_SIZE) == 0;
}

static inline bool neonid_bytes_equal(const uint8_t *a,
                                       const uint8_t *b, size_t len) {
    return sodium_memcmp(a, b, len) == 0;
}

static inline bool neonid_valid_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z');
}

static inline bool neonid_valid_str(const char *s) {
    if (!s) return false;
    for (int i = 0; i < NEONID_LEN; i++)
        if (!neonid_valid_char(s[i])) return false;
    return s[NEONID_LEN] == '\0';
}

static inline void neonid_copy(NeonIDStr *dst, const NeonIDStr *src) {
    memcpy(dst->str, src->str, NEONID_STR_SIZE);
}

/* ──────────────────────────────────────────────────────────
 *  API — ID VA KALIT GENERATSIYA
 * ────────────────────────────────────────────────────────── */

int  neonid_generate_str(char out[NEONID_STR_SIZE]);
int  neonid_create(NeonIdentity *identity, const char *alias,
                   const char *device_name);
void neonid_destroy(NeonIdentity *identity);

/* ──────────────────────────────────────────────────────────
 *  API — AUTENTIFIKATSIYA (FIX 1 + FIX 2)
 * ────────────────────────────────────────────────────────── */

int  neonid_challenge_create(NeonNonceCache *cache,
                              NeonIDChallenge *out);

int  neonid_sign_challenge(const NeonIdentity *identity,
                            const NeonIDChallenge *challenge,
                            NeonIDResponse *out);

/* FIX 1: constant-time verify | FIX 2: single-use nonce check */
int  neonid_verify_response(NeonNonceCache *cache,
                             const NeonPeerInfo *peer,
                             const NeonIDChallenge *challenge,
                             const NeonIDResponse *response);

void neonid_cache_cleanup(NeonNonceCache *cache, uint64_t now_ms);

/* ──────────────────────────────────────────────────────────
 *  API — ENCRYPTION SESSIYASI (FIX 4)
 * ────────────────────────────────────────────────────────── */

/* Initiator (Alice) */
int  neonid_session_init(const NeonIdentity *identity,
                          const NeonPeerInfo *peer,
                          NeonEncSession *session_out,
                          uint8_t eph_pk_out[NEONID_ENC_PK_LEN]);

/* Responder (Bob) */
int  neonid_session_respond(const NeonIdentity *identity,
                             const uint8_t peer_eph_pk[NEONID_ENC_PK_LEN],
                             const NeonPeerInfo *peer,
                             NeonEncSession *session_out);

/* XChaCha20-Poly1305 encrypt/decrypt */
int  neonid_encrypt(NeonEncSession *session,
                     const uint8_t *plaintext, size_t pt_len,
                     uint8_t *out, size_t *out_len);

int  neonid_decrypt(NeonEncSession *session,
                     const uint8_t *ciphertext, size_t ct_len,
                     uint8_t *out, size_t *out_len);

void neonid_session_destroy(NeonEncSession *session);

/* ──────────────────────────────────────────────────────────
 *  API — KEY LIFECYCLE (FIX 5)
 * ────────────────────────────────────────────────────────── */

int  neonid_rotate_keys(NeonIdentity *identity,
                         uint8_t rotation_sig_out[NEONID_SIG_LEN]);

int  neonid_revoke(NeonIdentity *identity,
                    NeonRevokeReason reason,
                    const char *reason_text,
                    NeonRevokeRecord *record_out);

int  neonid_device_add(NeonIdentity *identity,
                        const NeonDevice *new_device);

int  neonid_device_remove(NeonIdentity *identity,
                           const uint8_t device_id[16],
                           NeonRevokeRecord *record_out);

int  neonid_export_encrypted(const NeonIdentity *identity,
                               const char *password,
                               uint8_t **out, size_t *out_len);

int  neonid_import_encrypted(const uint8_t *data, size_t data_len,
                               const char *password,
                               NeonIdentity *identity_out);

/* ──────────────────────────────────────────────────────────
 *  API — DISTRIBUTED RATE LIMITING (FIX 3)
 * ────────────────────────────────────────────────────────── */

int  neonid_rl_store_init(NeonRLStore *store);
void neonid_rl_store_destroy(NeonRLStore *store);

int  neonid_rl_check(NeonRLStore *store,
                      const NeonRLKey *key, uint64_t now_ms);

void neonid_rl_record_fail(NeonRLStore *store,
                            const NeonRLKey *key, uint64_t now_ms);

void neonid_rl_record_success(NeonRLStore *store,
                               const NeonRLKey *key, uint64_t now_ms);

int  neonid_rl_key_from_request(const char *ip_str,
                                  const char *ua,
                                  const uint8_t *tls_fp, size_t tls_fp_len,
                                  const char *account_id,
                                  const uint8_t server_secret[32],
                                  NeonRLKey *key_out);

/* ──────────────────────────────────────────────────────────
 *  API — FINGERPRINT VA PUBLIC INFO
 * ────────────────────────────────────────────────────────── */

/* sign_pk + enc_pk dan birgalikda fingerprint (FIX 4) */
void neonid_compute_fingerprint(const uint8_t sign_pk[NEONID_SIGN_PK_LEN],
                                 const uint8_t enc_pk[NEONID_ENC_PK_LEN],
                                 uint8_t out[NEONID_FINGERPRINT_LEN]);

void neonid_fingerprint_str(const uint8_t fp[NEONID_FINGERPRINT_LEN],
                             char out[NEONID_FINGERPRINT_STR]);

void neonid_export_public(const NeonIdentity *identity,
                           NeonPeerInfo *peer_out);

/* ──────────────────────────────────────────────────────────
 *  LEGACY MOSLIK
 * ────────────────────────────────────────────────────────── */

#define NEON_ID_MIN      10000000U
#define NEON_ID_MAX      99999999U
typedef uint32_t NeonID_legacy;

static inline bool neonid_legacy_valid(NeonID_legacy id) {
    return id >= NEON_ID_MIN && id <= NEON_ID_MAX;
}

int neonid_migrate_legacy(NeonID_legacy old_id, NeonIDStr *new_id_out);

#ifdef NEONID_DEBUG
void neonid_print_info(const NeonIdentity *identity);
void neonid_print_session(const NeonEncSession *session);
#endif

#endif /* NEONID_H */
