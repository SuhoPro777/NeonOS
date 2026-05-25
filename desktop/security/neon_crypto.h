/*
 * security/neon_crypto.h — NeonOS Cryptography Layer
 *
 * 2-qavat xavfsizlik modeli:
 *   Qavat 1: FILE ENCRYPTION  (AES-256-GCM)
 *   Qavat 2: SECURE CHANNEL   (ECDH + ChaCha20-Poly1305)
 *
 * Tashqi bog'liqlik: libsodium  (apt: libsodium-dev)
 */

#ifndef NEON_CRYPTO_H
#define NEON_CRYPTO_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ─────────────────────────────────────────────────
 *  KONSTANTLAR
 * ───────────────────────────────────────────────── */
#define NEON_KEY_LEN        32   /* 256-bit  */
#define NEON_NONCE_LEN      24   /* XChaCha20 nonce */
#define NEON_MAC_LEN        16   /* Poly1305 tag   */
#define NEON_PUBKEY_LEN     32   /* X25519 public  */
#define NEON_SECKEY_LEN     32   /* X25519 secret  */
#define NEON_SESSION_LEN    32   /* session key    */

/* Encrypted frame overhead = nonce + mac */
#define NEON_FRAME_OVERHEAD (NEON_NONCE_LEN + NEON_MAC_LEN)

/* ─────────────────────────────────────────────────
 *  QAVAT 1: FILE ENCRYPTION
 *  Fayl → shifrlangan (AES-256-GCM via libsodium secretbox)
 * ───────────────────────────────────────────────── */
typedef struct {
    uint8_t key[NEON_KEY_LEN];
    uint8_t salt[32];     /* key derivation uchun */
} NeonFileKey;

/*
 * neon_file_key_derive:
 *   password + salt → 256-bit kalit (Argon2id)
 *   Har faylda yangi salt ishlatiladi.
 */
int neon_file_key_derive(NeonFileKey *out,
                         const char  *password,
                         const uint8_t salt[32]);

/*
 * neon_file_encrypt:
 *   plain_data → encrypted_out  (nonce + ciphertext + mac)
 *   *out_len = plain_len + NEON_FRAME_OVERHEAD
 *   Caller: out bufferini (plain_len + NEON_FRAME_OVERHEAD) ajratadi.
 */
int neon_file_encrypt(const NeonFileKey *key,
                      const uint8_t     *plain,   size_t plain_len,
                      uint8_t           *out,     size_t *out_len);

/*
 * neon_file_decrypt:
 *   encrypted → plain_out
 *   *out_len = enc_len - NEON_FRAME_OVERHEAD
 */
int neon_file_decrypt(const NeonFileKey *key,
                      const uint8_t     *enc,     size_t enc_len,
                      uint8_t           *out,     size_t *out_len);

/*
 * neon_file_encrypt_path / neon_file_decrypt_path:
 *   Fayl yo'li orqali to'g'ridan to'g'ri shifrlash.
 *   Natija: <path>.neon  (encrypt) yoki asl fayl (decrypt).
 */
int neon_file_encrypt_path(const char *path, const char *password);
int neon_file_decrypt_path(const char *enc_path, const char *password);

/* ─────────────────────────────────────────────────
 *  QAVAT 2: SECURE CHANNEL (SSH-ga o'xshash)
 *
 *  Protokol:
 *    Client                       Server
 *      │── HELLO (pubkey) ──────────▶│
 *      │◀─ HELLO (pubkey) ───────────│
 *      │   [ECDH X25519 → shared]   │
 *      │   [HKDF → session_key]     │
 *      │── VERIFY (MAC) ────────────▶│
 *      │◀─ VERIFY (MAC) ─────────────│
 *      │   [Encrypted frames]        │
 *      │   [Auto-rotate every 5 min] │
 * ───────────────────────────────────────────────── */
typedef struct {
    uint8_t  pub[NEON_PUBKEY_LEN];
    uint8_t  sec[NEON_SECKEY_LEN];
} NeonKeyPair;

typedef struct {
    uint8_t  key[NEON_SESSION_LEN];    /* ChaCha20-Poly1305 session key */
    uint64_t msg_counter;              /* replay attack himoyasi         */
    uint64_t created_at;              /* unix timestamp                 */
    bool     established;
} NeonSession;

/*
 * neon_keypair_generate: yangi X25519 kalit juftligi yaratadi
 */
int neon_keypair_generate(NeonKeyPair *kp);

/*
 * neon_session_establish:
 *   ECDH + HKDF orqali session key hisoblaydi.
 *   my_kp = o'zimizning kalit, peer_pub = boshqa tarafning public key.
 */
int neon_session_establish(NeonSession       *sess,
                           const NeonKeyPair *my_kp,
                           const uint8_t      peer_pub[NEON_PUBKEY_LEN]);

/*
 * neon_session_should_rotate:
 *   5 daqiqadan oshsa yoki 10,000 xabar o'tsa → true
 */
bool neon_session_should_rotate(const NeonSession *sess);

/* ─────────────────────────────────────────────────
 *  ENCRYPTED FRAME  (Secure Channel xabarlari)
 *
 *  Wire format:
 *   [8 bytes: counter][24 bytes: nonce][N bytes: ciphertext+mac]
 * ───────────────────────────────────────────────── */
#define NEON_EFHDR_LEN   (8 + NEON_NONCE_LEN)   /* 32 bytes */

/*
 * neon_frame_seal:
 *   plain → encrypted wire frame
 *   out_len = plain_len + NEON_EFHDR_LEN + NEON_MAC_LEN
 */
int neon_frame_seal(NeonSession *sess,
                    const uint8_t *plain, size_t plain_len,
                    uint8_t       *out,   size_t *out_len);

/*
 * neon_frame_open:
 *   encrypted wire frame → plain
 *   Replay attack tekshiruvi ham bor (counter).
 */
int neon_frame_open(NeonSession *sess,
                    const uint8_t *frame, size_t frame_len,
                    uint8_t       *out,   size_t *out_len);

/* ─────────────────────────────────────────────────
 *  UTILITY
 * ───────────────────────────────────────────────── */

/* Xavfsiz xotirani o'chirish (compiler optimize qilmaydi) */
void neon_secure_zero(void *ptr, size_t len);

/* Konstantlar vaqtida taqqoslash (timing attack himoyasi) */
int neon_memcmp_const(const void *a, const void *b, size_t len);

/* Tasodifiy baytlar (CSPRNG) */
int neon_random_bytes(uint8_t *out, size_t len);

#endif /* NEON_CRYPTO_H */
