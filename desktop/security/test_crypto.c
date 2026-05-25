/*
 * security/test_crypto.c — NeonOS Crypto Layer Test
 *
 * GTK kerak emas. Tezda tekshirish uchun:
 *   make crypto_test && ./crypto_test
 *
 * Nima test qilinadi:
 *   1. File encryption/decryption (round-trip)
 *   2. ECDH session establishment
 *   3. Encrypted frame seal/open
 *   4. Replay attack detection
 *   5. Session rotation trigger
 */

#include "neon_crypto.h"
#include "../ipc/ipc_secure.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* ── Rang chiqarish ── */
#define GRN  "\033[32m"
#define RED  "\033[31m"
#define YLW  "\033[33m"
#define RST  "\033[0m"

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, name) do { \
    if (cond) { printf(GRN "  [OK]  " RST "%s\n", name); g_pass++; } \
    else       { printf(RED "  [FAIL]" RST " %s  (line %d)\n", name, __LINE__); g_fail++; } \
} while(0)

/* ══════════════════════════════════════════════════
 *  TEST 1: File encryption round-trip
 * ══════════════════════════════════════════════════ */
static void test_file_encryption(void) {
    printf(YLW "\n── TEST 1: File Encryption ──\n" RST);

    const char *password  = "NeonOS@2025!SecurePass";
    const char *plaintext = "NeonOS maxfiy fayl: bu matn shifrlangan bo'lishi kerak.";
    size_t      plen      = strlen(plaintext);

    /* Kalit hosil qilish */
    uint8_t salt[32];
    neon_random_bytes(salt, sizeof(salt));

    NeonFileKey fk;
    int rc = neon_file_key_derive(&fk, password, salt);
    CHECK(rc == 0, "key_derive (Argon2id)");

    /* Shifrlash */
    size_t enc_max = plen + NEON_FRAME_OVERHEAD;
    uint8_t *enc = malloc(enc_max);
    size_t enc_len;
    rc = neon_file_encrypt(&fk, (const uint8_t*)plaintext, plen, enc, &enc_len);
    CHECK(rc == 0, "file_encrypt");
    CHECK(enc_len == plen + NEON_FRAME_OVERHEAD, "encrypted size correct");

    /* Deshifrlash */
    uint8_t *dec = malloc(enc_len);
    size_t dec_len;
    rc = neon_file_decrypt(&fk, enc, enc_len, dec, &dec_len);
    CHECK(rc == 0, "file_decrypt");
    CHECK(dec_len == plen, "decrypted length matches");
    CHECK(memcmp(dec, plaintext, plen) == 0, "plaintext round-trip");

    /* Tampered ciphertext → decrypt fail */
    enc[enc_len / 2] ^= 0xFF;   /* bir bit o'zgar */
    rc = neon_file_decrypt(&fk, enc, enc_len, dec, &dec_len);
    CHECK(rc != 0, "tampered ciphertext rejected");

    /* Noto'g'ri parol → fail */
    NeonFileKey wrong_fk;
    uint8_t wrong_salt[32];
    neon_random_bytes(wrong_salt, 32);
    neon_file_key_derive(&wrong_fk, "wrongpassword", wrong_salt);
    enc[enc_len / 2] ^= 0xFF;  /* tuzat */
    rc = neon_file_decrypt(&wrong_fk, enc, enc_len, dec, &dec_len);
    CHECK(rc != 0, "wrong key rejected");

    neon_secure_zero(&fk, sizeof(fk));
    free(enc); free(dec);
}

/* ══════════════════════════════════════════════════
 *  TEST 2: ECDH Session
 * ══════════════════════════════════════════════════ */
static void test_ecdh_session(void) {
    printf(YLW "\n── TEST 2: ECDH Secure Channel ──\n" RST);

    /* Ikkita tomon: server va client */
    NeonKeyPair server_kp, client_kp;
    CHECK(neon_keypair_generate(&server_kp) == 0, "server keypair");
    CHECK(neon_keypair_generate(&client_kp) == 0, "client keypair");

    /* Ikkala tomon ham bir xil session key ni hisoblashi kerak */
    NeonSession server_sess, client_sess;
    CHECK(neon_session_establish(&server_sess, &server_kp, client_kp.pub) == 0,
          "server session_establish");
    CHECK(neon_session_establish(&client_sess, &client_kp, server_kp.pub) == 0,
          "client session_establish");

    CHECK(memcmp(server_sess.key, client_sess.key, NEON_SESSION_LEN) == 0,
          "server & client session keys match");

    /* ── Frame round-trip ── */
    const char *msg = "IPC: WIN_CREATE x=100 y=200 w=800 h=600";
    size_t msg_len  = strlen(msg);

    size_t frame_max = msg_len + NEON_EFHDR_LEN + NEON_MAC_LEN + 64;
    uint8_t *frame   = malloc(frame_max);
    size_t   frame_len;

    int rc = neon_frame_seal(&client_sess, (const uint8_t*)msg, msg_len,
                              frame, &frame_len);
    CHECK(rc == 0, "frame_seal (client → server)");

    uint8_t dec_out[512];
    size_t  dec_len;
    rc = neon_frame_open(&server_sess, frame, frame_len, dec_out, &dec_len);
    CHECK(rc == 0, "frame_open (server decrypt)");
    CHECK(dec_len == msg_len, "frame payload length");
    CHECK(memcmp(dec_out, msg, msg_len) == 0, "frame content correct");

    /* ── Replay attack ── */
    /* Xuddi shu freyimni qayta jo'natish → counter orqaga ketadi → reject */
    server_sess.msg_counter = 9999;  /* simulate high counter */
    /* frame ichidagi counter eski (kichik) bo'ladi → replay */
    rc = neon_frame_open(&server_sess, frame, frame_len, dec_out, &dec_len);
    CHECK(rc != 0, "replay attack rejected");

    neon_secure_zero(&server_sess, sizeof(server_sess));
    neon_secure_zero(&client_sess, sizeof(client_sess));
    free(frame);
}

/* ══════════════════════════════════════════════════
 *  TEST 3: Session rotation trigger
 * ══════════════════════════════════════════════════ */
static void test_session_rotation(void) {
    printf(YLW "\n── TEST 3: Session Rotation ──\n" RST);

    NeonSession sess = {0};
    sess.established = true;
    neon_random_bytes(sess.key, NEON_SESSION_LEN);

    /* Yangi session — rotate kerak emas */
    sess.created_at   = (uint64_t)time(NULL);
    sess.msg_counter  = 100;
    CHECK(!neon_session_should_rotate(&sess), "new session: no rotation needed");

    /* 10,001 xabar → rotate */
    sess.msg_counter = 10001;
    CHECK(neon_session_should_rotate(&sess), "10001 messages: rotate triggered");

    /* 6 daqiqa o'tdi → rotate */
    sess.msg_counter = 0;
    sess.created_at  = (uint64_t)time(NULL) - 361;
    CHECK(neon_session_should_rotate(&sess), "6 min elapsed: rotate triggered");

    neon_secure_zero(&sess, sizeof(sess));
}

/* ══════════════════════════════════════════════════
 *  TEST 4: Secure zero
 * ══════════════════════════════════════════════════ */
static void test_secure_zero(void) {
    printf(YLW "\n── TEST 4: Secure Zero ──\n" RST);

    uint8_t secret[64];
    neon_random_bytes(secret, sizeof(secret));

    /* Hammasi nol emasligini tekshir */
    int nonzero = 0;
    for (int i = 0; i < 64; i++) if (secret[i]) nonzero++;
    CHECK(nonzero > 0, "random bytes generated");

    neon_secure_zero(secret, sizeof(secret));

    int allzero = 1;
    for (int i = 0; i < 64; i++) if (secret[i]) { allzero = 0; break; }
    CHECK(allzero, "secure_zero clears memory");
}

/* ══════════════════════════════════════════════════
 *  MAIN
 * ══════════════════════════════════════════════════ */
int main(void) {
    printf("\n" YLW "╔══════════════════════════════════════╗\n"
           "║   NeonOS Crypto Layer — Unit Tests  ║\n"
           "╚══════════════════════════════════════╝\n" RST);

    test_file_encryption();
    test_ecdh_session();
    test_session_rotation();
    test_secure_zero();

    printf("\n──────────────────────────────────────\n");
    printf("  " GRN "PASS: %d" RST "   " RED "FAIL: %d" RST "\n\n",
           g_pass, g_fail);

    if (g_fail > 0) {
        printf(RED "❌  Ba'zi testlar muvaffaqiyatsiz!\n" RST);
        return 1;
    }
    printf(GRN "✅  Barcha testlar o'tdi!\n" RST);
    return 0;
}
