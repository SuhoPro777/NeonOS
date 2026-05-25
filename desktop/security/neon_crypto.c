/*
 * security/neon_crypto.c — NeonOS Cryptography Implementation
 *
 * Backend: libsodium
 *   - File encrypt:    crypto_secretbox_xchacha20poly1305
 *   - Key derivation:  crypto_pwhash (Argon2id)
 *   - ECDH:            crypto_kx (X25519)
 *   - Session frames:  crypto_aead_xchacha20poly1305_ietf
 *   - HKDF:            crypto_kdf_hkdf_sha256
 *
 * Compile flag: -lsodium
 */

#include "neon_crypto.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

/* ═══════════════════════════════════════════════════
 *  UTILITY
 * ═══════════════════════════════════════════════════ */

void neon_secure_zero(void *ptr, size_t len) {
    sodium_memzero(ptr, len);
}

int neon_memcmp_const(const void *a, const void *b, size_t len) {
    /* sodium_memcmp returns 0 if equal, -1 otherwise — constant time */
    return sodium_memcmp(a, b, len);
}

int neon_random_bytes(uint8_t *out, size_t len) {
    randombytes_buf(out, len);
    return 0;
}

/* libsodium bir marta init bo'lishi kerak */
static bool g_sodium_ready = false;
static void ensure_sodium(void) {
    if (!g_sodium_ready) {
        if (sodium_init() < 0) {
            fprintf(stderr, "[crypto] libsodium init FAILED\n");
            abort();
        }
        g_sodium_ready = true;
    }
}

/* ═══════════════════════════════════════════════════
 *  QAVAT 1: FILE ENCRYPTION
 * ═══════════════════════════════════════════════════ */

int neon_file_key_derive(NeonFileKey *out,
                         const char  *password,
                         const uint8_t salt[32]) {
    ensure_sodium();
    memcpy(out->salt, salt, 32);

    /*
     * Argon2id — memory=64MB, iterations=3
     * Bu brute-force hujumlarini juda qimmatga tushiradi.
     */
    int rc = crypto_pwhash(
        out->key, NEON_KEY_LEN,
        password, strlen(password),
        salt,
        crypto_pwhash_OPSLIMIT_MODERATE,   /* ~3 iteration */
        crypto_pwhash_MEMLIMIT_MODERATE,   /* ~64 MB RAM   */
        crypto_pwhash_ALG_ARGON2ID13
    );

    if (rc != 0) {
        fprintf(stderr, "[crypto] key_derive: out of memory or params wrong\n");
        return -1;
    }
    return 0;
}

int neon_file_encrypt(const NeonFileKey *key,
                      const uint8_t     *plain,   size_t plain_len,
                      uint8_t           *out,     size_t *out_len) {
    ensure_sodium();

    /* Yangi tasodifiy nonce */
    uint8_t nonce[crypto_secretbox_xchacha20poly1305_NONCEBYTES];
    randombytes_buf(nonce, sizeof(nonce));

    /* out layout: [nonce][ciphertext+mac] */
    memcpy(out, nonce, sizeof(nonce));
    uint8_t *cipher_buf = out + sizeof(nonce);

    int rc = crypto_secretbox_xchacha20poly1305_easy(
        cipher_buf,
        plain, plain_len,
        nonce,
        key->key
    );

    if (rc != 0) {
        fprintf(stderr, "[crypto] file_encrypt failed\n");
        return -1;
    }

    *out_len = sizeof(nonce) + plain_len + crypto_secretbox_xchacha20poly1305_MACBYTES;
    return 0;
}

int neon_file_decrypt(const NeonFileKey *key,
                      const uint8_t     *enc,     size_t enc_len,
                      uint8_t           *out,     size_t *out_len) {
    ensure_sodium();

    size_t nonce_len = crypto_secretbox_xchacha20poly1305_NONCEBYTES;
    size_t mac_len   = crypto_secretbox_xchacha20poly1305_MACBYTES;

    if (enc_len < nonce_len + mac_len) {
        fprintf(stderr, "[crypto] file_decrypt: frame too short\n");
        return -1;
    }

    const uint8_t *nonce      = enc;
    const uint8_t *cipher_buf = enc + nonce_len;
    size_t         cipher_len = enc_len - nonce_len;

    int rc = crypto_secretbox_xchacha20poly1305_open_easy(
        out,
        cipher_buf, cipher_len,
        nonce,
        key->key
    );

    if (rc != 0) {
        fprintf(stderr, "[crypto] file_decrypt: authentication FAILED (tampered?)\n");
        return -1;
    }

    *out_len = cipher_len - mac_len;
    return 0;
}

/* ── Fayl yo'li orqali shifrlash ── */

static uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    *len = (size_t)ftell(f);
    rewind(f);
    uint8_t *buf = malloc(*len);
    if (!buf) { fclose(f); return NULL; }
    fread(buf, 1, *len, f);
    fclose(f);
    return buf;
}

static int write_file(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(data, 1, len, f);
    fclose(f);
    return 0;
}

int neon_file_encrypt_path(const char *path, const char *password) {
    size_t plain_len;
    uint8_t *plain = read_file(path, &plain_len);
    if (!plain) { perror("[crypto] read_file"); return -1; }

    /* Yangi salt */
    uint8_t salt[32];
    randombytes_buf(salt, sizeof(salt));

    NeonFileKey fk;
    if (neon_file_key_derive(&fk, password, salt) < 0) {
        free(plain); return -1;
    }

    size_t enc_len = plain_len + NEON_FRAME_OVERHEAD;
    uint8_t *enc_buf = malloc(32 + enc_len);   /* 32 = salt header */
    if (!enc_buf) { free(plain); return -1; }

    /* [32 bytes salt][nonce][ciphertext+mac] */
    memcpy(enc_buf, salt, 32);
    size_t actual;
    if (neon_file_encrypt(&fk, plain, plain_len, enc_buf + 32, &actual) < 0) {
        free(plain); free(enc_buf); return -1;
    }

    /* Faylni yoz: <path>.neon */
    char out_path[512];
    snprintf(out_path, sizeof(out_path), "%s.neon", path);
    int rc = write_file(out_path, enc_buf, 32 + actual);

    neon_secure_zero(&fk, sizeof(fk));
    neon_secure_zero(plain, plain_len);
    free(plain);
    free(enc_buf);

    if (rc == 0)
        fprintf(stdout, "[crypto] Encrypted: %s → %s\n", path, out_path);
    return rc;
}

int neon_file_decrypt_path(const char *enc_path, const char *password) {
    size_t enc_total;
    uint8_t *enc_buf = read_file(enc_path, &enc_total);
    if (!enc_buf) { perror("[crypto] read_file"); return -1; }

    if (enc_total < 32 + NEON_FRAME_OVERHEAD) {
        fprintf(stderr, "[crypto] File too short to be valid .neon\n");
        free(enc_buf); return -1;
    }

    uint8_t *salt    = enc_buf;
    uint8_t *enc_dat = enc_buf + 32;
    size_t   enc_len = enc_total - 32;

    NeonFileKey fk;
    if (neon_file_key_derive(&fk, password, salt) < 0) {
        free(enc_buf); return -1;
    }

    uint8_t *plain = malloc(enc_len);
    size_t   plain_len;

    if (neon_file_decrypt(&fk, enc_dat, enc_len, plain, &plain_len) < 0) {
        neon_secure_zero(&fk, sizeof(fk));
        free(enc_buf); free(plain);
        return -1;
    }

    /* Chiqish: .neon kengaytmasini olib tashlash */
    char out_path[512];
    strncpy(out_path, enc_path, sizeof(out_path) - 1);
    char *dot = strrchr(out_path, '.');
    if (dot && strcmp(dot, ".neon") == 0) *dot = '\0';
    else strncat(out_path, ".dec", sizeof(out_path) - strlen(out_path) - 1);

    int rc = write_file(out_path, plain, plain_len);

    neon_secure_zero(&fk, sizeof(fk));
    neon_secure_zero(plain, plain_len);
    free(enc_buf);
    free(plain);

    if (rc == 0)
        fprintf(stdout, "[crypto] Decrypted: %s → %s\n", enc_path, out_path);
    return rc;
}

/* ═══════════════════════════════════════════════════
 *  QAVAT 2: SECURE CHANNEL
 * ═══════════════════════════════════════════════════ */

int neon_keypair_generate(NeonKeyPair *kp) {
    ensure_sodium();
    /*
     * X25519 kalit juftligi.
     * crypto_kx_keypair() libsodium funksiyasi.
     */
    return crypto_kx_keypair(kp->pub, kp->sec);
}

int neon_session_establish(NeonSession       *sess,
                           const NeonKeyPair *my_kp,
                           const uint8_t      peer_pub[NEON_PUBKEY_LEN]) {
    ensure_sodium();

    /*
     * X25519 ECDH → 32-byte shared secret
     * libsodium crypto_kx_client_session_keys va server_session_keys
     * ichki HKDF ishlatadi. Biz ikkisini xohlasak ham bitta
     * simmetrik key yetarli (bitta yo'nalishli loopback IPC uchun).
     */
    uint8_t rx[NEON_SESSION_LEN], tx[NEON_SESSION_LEN];

    /*
     * Server/client rolini aniqlash: kim kichik pub key → server.
     * Bu deterministik bo'lishi uchun.
     */
    int cmp = memcmp(my_kp->pub, peer_pub, NEON_PUBKEY_LEN);
    int rc;
    if (cmp <= 0) {
        /* Biz "client" */
        rc = crypto_kx_client_session_keys(rx, tx,
                                           my_kp->pub, my_kp->sec,
                                           peer_pub);
    } else {
        /* Biz "server" */
        rc = crypto_kx_server_session_keys(rx, tx,
                                           my_kp->pub, my_kp->sec,
                                           peer_pub);
    }

    if (rc != 0) {
        fprintf(stderr, "[crypto] ECDH failed (peer key invalid?)\n");
        return -1;
    }

    /*
     * Ikki kalitni XOR qilib bitta session key yasaymiz.
     * Har ikkala tomon bir xil natija oladi.
     */
    for (int i = 0; i < NEON_SESSION_LEN; i++)
        sess->key[i] = rx[i] ^ tx[i];

    sess->msg_counter  = 0;
    sess->created_at   = (uint64_t)time(NULL);
    sess->established  = true;

    neon_secure_zero(rx, sizeof(rx));
    neon_secure_zero(tx, sizeof(tx));

    fprintf(stdout, "[crypto] Secure channel established\n");
    return 0;
}

bool neon_session_should_rotate(const NeonSession *sess) {
    uint64_t now = (uint64_t)time(NULL);
    /* 5 daqiqa = 300 soniya */
    if (now - sess->created_at > 300)  return true;
    /* 10,000 xabardan keyin */
    if (sess->msg_counter > 10000)     return true;
    return false;
}

/* ═══════════════════════════════════════════════════
 *  ENCRYPTED FRAMES
 *  Wire: [8 counter][24 nonce][ciphertext+mac]
 * ═══════════════════════════════════════════════════ */

int neon_frame_seal(NeonSession *sess,
                    const uint8_t *plain, size_t plain_len,
                    uint8_t       *out,   size_t *out_len) {
    if (!sess->established) return -1;

    /* Counter → big-endian (replay attack uchun AD) */
    uint64_t cnt = sess->msg_counter++;
    uint8_t cnt_bytes[8];
    for (int i = 7; i >= 0; i--) {
        cnt_bytes[i] = cnt & 0xFF;
        cnt >>= 8;
    }

    /* Tasodifiy nonce */
    uint8_t nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    randombytes_buf(nonce, sizeof(nonce));

    /* Wire format: [cnt(8)][nonce(24)][ciphertext+mac] */
    memcpy(out,     cnt_bytes, 8);
    memcpy(out + 8, nonce,     sizeof(nonce));
    uint8_t *cipher_out = out + NEON_EFHDR_LEN;

    unsigned long long cipher_len;
    int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        cipher_out, &cipher_len,
        plain, plain_len,
        cnt_bytes, 8,    /* Additional data = counter (authenticated) */
        NULL,            /* nsec unused */
        nonce,
        sess->key
    );

    if (rc != 0) return -1;
    *out_len = NEON_EFHDR_LEN + (size_t)cipher_len;
    return 0;
}

int neon_frame_open(NeonSession *sess,
                    const uint8_t *frame, size_t frame_len,
                    uint8_t       *out,   size_t *out_len) {
    if (!sess->established) return -1;

    if (frame_len < NEON_EFHDR_LEN + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        fprintf(stderr, "[crypto] frame_open: too short\n");
        return -1;
    }

    const uint8_t *cnt_bytes  = frame;
    const uint8_t *nonce      = frame + 8;
    const uint8_t *cipher_buf = frame + NEON_EFHDR_LEN;
    size_t         cipher_len = frame_len - NEON_EFHDR_LEN;

    /* Counter replay tekshiruvi */
    uint64_t cnt = 0;
    for (int i = 0; i < 8; i++)
        cnt = (cnt << 8) | cnt_bytes[i];
    if (cnt < sess->msg_counter) {
        fprintf(stderr, "[crypto] Replay attack detected! (got %llu, expected >= %llu)\n",
                (unsigned long long)cnt,
                (unsigned long long)sess->msg_counter);
        return -1;
    }
    sess->msg_counter = cnt + 1;

    unsigned long long plain_len;
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        out, &plain_len,
        NULL,
        cipher_buf, cipher_len,
        cnt_bytes, 8,
        nonce,
        sess->key
    );

    if (rc != 0) {
        fprintf(stderr, "[crypto] frame_open: authentication FAILED\n");
        return -1;
    }

    *out_len = (size_t)plain_len;
    return 0;
}
