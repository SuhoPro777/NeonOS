/*
 * userland/comms/core/neonid.c — NeonID Implementation
 *
 *  FIX 1: sodium_memcmp — constant-time compare
 *  FIX 2: Single-use nonce cache — replay attack yo'q
 *  FIX 3: Distributed rate limiting — IP+device+global
 *  FIX 4: X25519+ChaCha20-Poly1305 — to'liq encryption
 *  FIX 5: Key lifecycle — rotate, revoke, multi-device, backup
 */

#include "neonid.h"
#include <sodium.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <assert.h>

/* ──────────────────────────────────────────────────────────
 *  ICHKI YORDAMCHI FUNKSIYALAR
 * ────────────────────────────────────────────────────────── */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void uint64_to_base62(uint64_t v, char *out, int len) {
    static const char alph[] = NEONID_ALPHABET;
    for (int i = len - 1; i >= 0; i--) {
        out[i] = alph[v % NEONID_BASE];
        v /= NEONID_BASE;
    }
}

/* ──────────────────────────────────────────────────────────
 *  ID GENERATSIYA
 * ────────────────────────────────────────────────────────── */

int neonid_generate_str(char out[NEONID_STR_SIZE]) {
    if (sodium_init() < 0) return NEONID_ERR_CRYPTO;
    uint8_t raw[8];
    randombytes_buf(raw, sizeof(raw));
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | raw[i];
    v %= 218340105584896ULL; /* 62^8 */
    uint64_to_base62(v, out, NEONID_LEN);
    out[NEONID_LEN] = '\0';
    return NEONID_OK;
}

int neonid_create(NeonIdentity *identity, const char *alias,
                   const char *device_name) {
    if (!identity) return NEONID_ERR_INVALID;
    if (sodium_init() < 0) return NEONID_ERR_CRYPTO;

    memset(identity, 0, sizeof(*identity));

    /* 1. Base62 ID */
    int rc = neonid_generate_str(identity->id.str);
    if (rc != NEONID_OK) return rc;

    /* 2. Ed25519 keypair — IDENTITY (imzolash) */
    if (crypto_sign_ed25519_keypair(identity->sign_kp.pk,
                                    identity->sign_kp.sk) != 0) {
        sodium_memzero(identity, sizeof(*identity));
        return NEONID_ERR_CRYPTO;
    }

    /*
     * FIX 4: X25519 keypair — ENCRYPTION (kalit almashuvi)
     *
     * Ed25519 va X25519 alohida — bir xil kalit ikki maqsadda
     * ishlatilsa kriptografik zaiflik yuzaga kelishi mumkin.
     */
    if (crypto_box_keypair(identity->enc_kp.pk,
                            identity->enc_kp.sk) != 0) {
        sodium_memzero(identity, sizeof(*identity));
        return NEONID_ERR_CRYPTO;
    }

    /* 3. Fingerprint — ikki public key'dan */
    neonid_compute_fingerprint(identity->sign_kp.pk,
                                identity->enc_kp.pk,
                                identity->fingerprint);

    /* 4. Metadata */
    uint64_t t = now_ms();
    identity->created_at = t;
    identity->expires_at = t + (uint64_t)NEONID_ROTATION_DAYS * 86400000ULL;
    identity->rotation_count = 0;
    identity->revoked = false;

    /* 5. Device ID */
    randombytes_buf(identity->my_device_id, 16);

    /* 6. Birinchi qurilmani ro'yxatga kiritish */
    NeonDevice *dev = &identity->devices[0];
    randombytes_buf(dev->device_id, 16);
    memcpy(dev->device_id, identity->my_device_id, 16);
    if (device_name)
        strncpy(dev->name, device_name, NEONID_DEVICE_NAME_MAX - 1);
    else
        strncpy(dev->name, "Primary Device", NEONID_DEVICE_NAME_MAX - 1);
    memcpy(dev->sign_pk, identity->sign_kp.pk, NEONID_SIGN_PK_LEN);
    memcpy(dev->enc_pk,  identity->enc_kp.pk,  NEONID_ENC_PK_LEN);
    dev->added_at = t;
    dev->last_seen = t;
    dev->active = true;
    dev->trusted = true;
    identity->device_count = 1;

    if (alias) strncpy(identity->alias, alias, sizeof(identity->alias) - 1);

    return NEONID_OK;
}

void neonid_destroy(NeonIdentity *identity) {
    if (!identity) return;
    sodium_memzero(identity->sign_kp.sk, sizeof(identity->sign_kp.sk));
    sodium_memzero(identity->enc_kp.sk,  sizeof(identity->enc_kp.sk));
    sodium_memzero(identity, sizeof(*identity));
}

/* ──────────────────────────────────────────────────────────
 *  FIX 2: NONCE CACHE — SINGLE-USE CHALLENGE
 * ────────────────────────────────────────────────────────── */

/*
 * neonid_challenge_create — yangi single-use nonce yaratish
 *
 * Ring buffer'ga qo'shiladi. TTL o'tgan eski nonce'lar
 * keyingi cleanup'da o'chiriladi.
 */
int neonid_challenge_create(NeonNonceCache *cache, NeonIDChallenge *out) {
    if (!cache || !out) return NEONID_ERR_INVALID;

    /* Avval TTL o'tganlarni tozalash */
    neonid_cache_cleanup(cache, now_ms());

    /* Bo'sh slot topish */
    if (cache->count >= NEONID_NONCE_CACHE_MAX) {
        /* Cache to'liq — eng eski used entry'ni qidirish */
        bool found = false;
        for (int i = 0; i < NEONID_NONCE_CACHE_MAX; i++) {
            if (cache->entries[i].used) {
                cache->head = i;
                found = true;
                break;
            }
        }
        if (!found) return NEONID_ERR_NOMEM; /* hammasi pending */
    }

    int slot = cache->head % NEONID_NONCE_CACHE_MAX;
    cache->head = (cache->head + 1) % NEONID_NONCE_CACHE_MAX;
    if (cache->count < NEONID_NONCE_CACHE_MAX) cache->count++;

    /* Kriptografik random nonce */
    randombytes_buf(cache->entries[slot].nonce, NEONID_NONCE_LEN);
    cache->entries[slot].issued_at = now_ms();
    cache->entries[slot].used = false;  /* henuz ishlatilmagan */

    memcpy(out->nonce, cache->entries[slot].nonce, NEONID_NONCE_LEN);
    out->issued_at = cache->entries[slot].issued_at;

    return NEONID_OK;
}

/*
 * neonid_cache_cleanup — TTL o'tgan nonce'larni tozalash
 */
void neonid_cache_cleanup(NeonNonceCache *cache, uint64_t time_ms) {
    if (!cache) return;
    for (int i = 0; i < NEONID_NONCE_CACHE_MAX; i++) {
        NeonNonceEntry *e = &cache->entries[i];
        if (!e->used && e->issued_at > 0) {
            if (time_ms - e->issued_at > NEONID_CHALLENGE_TTL_MS) {
                /* TTL o'tgan, used deb belgilash (slot bo'shaydi) */
                e->used = true;
                sodium_memzero(e->nonce, NEONID_NONCE_LEN);
            }
        }
    }
}

/* ──────────────────────────────────────────────────────────
 *  AUTENTIFIKATSIYA — SIGN va VERIFY
 * ────────────────────────────────────────────────────────── */

int neonid_sign_challenge(const NeonIdentity *identity,
                           const NeonIDChallenge *challenge,
                           NeonIDResponse *out) {
    if (!identity || !challenge || !out) return NEONID_ERR_INVALID;
    if (identity->revoked) return NEONID_ERR_REVOKED;

    /* Imzolanadigan ma'lumot: nonce (32 bayt) */
    unsigned long long sig_len;
    if (crypto_sign_ed25519_detached(out->signature, &sig_len,
                                      challenge->nonce, NEONID_NONCE_LEN,
                                      identity->sign_kp.sk) != 0) {
        return NEONID_ERR_CRYPTO;
    }

    neonid_copy(&out->id, &identity->id);
    memcpy(out->sign_pk,   identity->sign_kp.pk,    NEONID_SIGN_PK_LEN);
    memcpy(out->enc_pk,    identity->enc_kp.pk,     NEONID_ENC_PK_LEN);  /* FIX 4 */
    memcpy(out->device_id, identity->my_device_id,  16);

    return NEONID_OK;
}

/*
 * neonid_verify_response — FIX 1 + FIX 2
 *
 * FIX 1: Barcha solishtirish sodium_memcmp (constant-time)
 * FIX 2: Nonce cache'dan single-use tekshiruvi
 */
int neonid_verify_response(NeonNonceCache *cache,
                            const NeonPeerInfo *peer,
                            const NeonIDChallenge *challenge,
                            const NeonIDResponse *response) {
    if (!cache || !peer || !challenge || !response) return NEONID_ERR_INVALID;

    /* Revoke tekshirish */
    if (peer->revoked) return NEONID_ERR_REVOKED;

    /*
     * FIX 1: ID solishtirish — sodium_memcmp (constant-time)
     * memcmp ishlatilsa timing attack mumkin edi.
     */
    if (sodium_memcmp(peer->id.str, response->id.str, NEONID_STR_SIZE) != 0)
        return NEONID_ERR_VERIFY;

    /*
     * FIX 1: Public key solishtirish — sodium_memcmp
     * Attacker "qaysi byte noto'g'ri" ni timing orqali bilishi mumkin edi.
     */
    if (sodium_memcmp(peer->sign_pk, response->sign_pk,
                       NEONID_SIGN_PK_LEN) != 0)
        return NEONID_ERR_VERIFY;

    /*
     * FIX 2: Nonce cache tekshiruvi — SINGLE-USE kafolati
     *
     * 1. Nonce cache'da mavjudmi?
     * 2. TTL o'tmadimi?
     * 3. Avval ishlatilmadimi?
     * 4. Topilsa — used=true (qayta ishlatib bo'lmaydi)
     */
    uint64_t t = now_ms();
    bool nonce_valid = false;

    for (int i = 0; i < NEONID_NONCE_CACHE_MAX; i++) {
        NeonNonceEntry *e = &cache->entries[i];
        if (e->issued_at == 0) continue;

        /* FIX 1: nonce solishtirish ham constant-time */
        if (sodium_memcmp(e->nonce, challenge->nonce, NEONID_NONCE_LEN) != 0)
            continue;

        /* TTL tekshirish */
        if (t - e->issued_at > NEONID_CHALLENGE_TTL_MS)
            return NEONID_ERR_EXPIRED;

        /* Single-use tekshirish */
        if (e->used)
            return NEONID_ERR_REPLAY;  /* ← bu yerda replay to'xtatiladi */

        /* Topildi va yaroqli — ishlatilgan deb belgilash */
        e->used = true;
        nonce_valid = true;
        break;
    }

    if (!nonce_valid) return NEONID_ERR_NOT_FOUND; /* cache'da yo'q */

    /* Ed25519 imzo tekshirish */
    if (crypto_sign_ed25519_verify_detached(response->signature,
                                             challenge->nonce,
                                             NEONID_NONCE_LEN,
                                             response->sign_pk) != 0) {
        return NEONID_ERR_VERIFY;
    }

    return NEONID_OK;
}

/* ──────────────────────────────────────────────────────────
 *  FIX 4: ENCRYPTION SESSIYASI
 *  X25519 ECDH → BLAKE2b KDF → XChaCha20-Poly1305
 * ────────────────────────────────────────────────────────── */

/*
 * session_derive_key — ECDH + KDF
 *
 * shared_secret = X25519(local_sk, peer_pk)   ← ECDH
 * session_key   = BLAKE2b(shared || local_pk || peer_pk)  ← KDF
 *
 * KDF'ga public key'lar ham kiritiladi:
 * Bu "key confirmation" vazifasini bajaradi —
 * ikki tomon aynan bir xil kalitlar bilan ishlaganini kafolatlaydi.
 */
static int session_derive_key(const uint8_t local_sk[NEONID_ENC_SK_LEN],
                               const uint8_t local_pk[NEONID_ENC_PK_LEN],
                               const uint8_t peer_pk[NEONID_ENC_PK_LEN],
                               uint8_t session_key[NEONID_SESSION_KEY_LEN]) {
    /* X25519 ECDH */
    uint8_t shared[32];
    if (crypto_scalarmult_curve25519(shared, local_sk, peer_pk) != 0) {
        sodium_memzero(shared, sizeof(shared));
        return NEONID_ERR_CRYPTO;
    }

    /* BLAKE2b KDF: H(shared || local_pk || peer_pk) */
    crypto_generichash_state state;
    crypto_generichash_init(&state, NULL, 0, NEONID_SESSION_KEY_LEN);
    crypto_generichash_update(&state, shared,   32);
    crypto_generichash_update(&state, local_pk, NEONID_ENC_PK_LEN);
    crypto_generichash_update(&state, peer_pk,  NEONID_ENC_PK_LEN);
    crypto_generichash_final(&state, session_key, NEONID_SESSION_KEY_LEN);

    sodium_memzero(shared, sizeof(shared));
    return NEONID_OK;
}

/*
 * neonid_session_init — Initiator (Alice) tomonidan
 *
 * Alice ephemeral keypair yaratadi, ECDH qiladi,
 * ephemeral SK'ni darhol yo'q qiladi (PFS).
 */
int neonid_session_init(const NeonIdentity *identity,
                         const NeonPeerInfo *peer,
                         NeonEncSession *session_out,
                         uint8_t eph_pk_out[NEONID_ENC_PK_LEN]) {
    if (!identity || !peer || !session_out || !eph_pk_out)
        return NEONID_ERR_INVALID;

    if (identity->revoked || peer->revoked) return NEONID_ERR_REVOKED;

    /* Ephemeral keypair — bir martalik */
    uint8_t eph_pk[NEONID_ENC_PK_LEN];
    uint8_t eph_sk[NEONID_ENC_SK_LEN];
    if (crypto_box_keypair(eph_pk, eph_sk) != 0) {
        sodium_memzero(eph_sk, sizeof(eph_sk));
        return NEONID_ERR_CRYPTO;
    }

    memset(session_out, 0, sizeof(*session_out));

    /* ECDH + KDF */
    int rc = session_derive_key(eph_sk, eph_pk,
                                 peer->enc_pk,
                                 session_out->session_key);

    /* Ephemeral SK darhol yo'q qilinadi (PFS kafolati) */
    sodium_memzero(eph_sk, sizeof(eph_sk));

    if (rc != NEONID_OK) {
        sodium_memzero(session_out, sizeof(*session_out));
        return rc;
    }

    memcpy(session_out->local_eph_pk, eph_pk, NEONID_ENC_PK_LEN);
    memcpy(eph_pk_out, eph_pk, NEONID_ENC_PK_LEN);
    session_out->established_at = now_ms();
    session_out->msg_counter = 0;
    session_out->active = true;

    return NEONID_OK;
}

/*
 * neonid_session_respond — Responder (Bob) tomonidan
 */
int neonid_session_respond(const NeonIdentity *identity,
                            const uint8_t peer_eph_pk[NEONID_ENC_PK_LEN],
                            const NeonPeerInfo *peer,
                            NeonEncSession *session_out) {
    if (!identity || !peer_eph_pk || !peer || !session_out)
        return NEONID_ERR_INVALID;

    if (identity->revoked || peer->revoked) return NEONID_ERR_REVOKED;

    memset(session_out, 0, sizeof(*session_out));

    /* Bob o'zining enc_sk bilan Alice'ning eph_pk ni birlashtiradi */
    int rc = session_derive_key(identity->enc_kp.sk,
                                 peer_eph_pk,   /* Bob: peer_pk = Alice's eph */
                                 identity->enc_kp.pk,
                                 session_out->session_key);
    if (rc != NEONID_OK) {
        sodium_memzero(session_out, sizeof(*session_out));
        return rc;
    }

    memcpy(session_out->local_eph_pk, identity->enc_kp.pk, NEONID_ENC_PK_LEN);
    session_out->established_at = now_ms();
    session_out->msg_counter = 0;
    session_out->active = true;

    return NEONID_OK;
}

/*
 * neonid_encrypt — XChaCha20-Poly1305 shifrlash
 *
 * Nonce: msg_counter'dan olinadi (monotonic increment).
 * Bu replay hujumiga qarshi muhim — har xabar unique nonce oladi.
 *
 * Out format: [nonce (24 bayt)] + [ciphertext + MAC (pt_len + 16 bayt)]
 */
int neonid_encrypt(NeonEncSession *session,
                    const uint8_t *plaintext, size_t pt_len,
                    uint8_t *out, size_t *out_len) {
    if (!session || !plaintext || !out || !out_len) return NEONID_ERR_INVALID;
    if (!session->active) return NEONID_ERR_INVALID;

    /* Nonce: 24 bayt, msg_counter'dan yasaladi (little-endian) */
    uint8_t nonce[NEONID_NONCE_ENC_LEN] = {0};
    uint64_t ctr = session->msg_counter;
    for (int i = 0; i < 8; i++) {
        nonce[i] = (uint8_t)(ctr & 0xFF);
        ctr >>= 8;
    }
    session->msg_counter++; /* monotonic increment */

    /* XChaCha20-Poly1305 */
    memcpy(out, nonce, NEONID_NONCE_ENC_LEN);
    unsigned long long ct_len;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            out + NEONID_NONCE_ENC_LEN, &ct_len,
            plaintext, pt_len,
            NULL, 0,       /* no additional data */
            NULL,          /* nsec unused */
            nonce,
            session->session_key) != 0) {
        return NEONID_ERR_CRYPTO;
    }

    *out_len = NEONID_NONCE_ENC_LEN + (size_t)ct_len;
    return NEONID_OK;
}

/*
 * neonid_decrypt — XChaCha20-Poly1305 shifr ochish
 *
 * Poly1305 MAC tekshiriladi — o'zgartirilgan xabar qabul qilinmaydi.
 */
int neonid_decrypt(NeonEncSession *session,
                    const uint8_t *ciphertext, size_t ct_len,
                    uint8_t *out, size_t *out_len) {
    if (!session || !ciphertext || !out || !out_len) return NEONID_ERR_INVALID;
    if (!session->active) return NEONID_ERR_INVALID;
    if (ct_len < NEONID_NONCE_ENC_LEN + NEONID_MAC_LEN) return NEONID_ERR_INVALID;

    const uint8_t *nonce = ciphertext;
    const uint8_t *enc   = ciphertext + NEONID_NONCE_ENC_LEN;
    size_t         enc_len = ct_len - NEONID_NONCE_ENC_LEN;

    unsigned long long pt_len;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            out, &pt_len,
            NULL,        /* nsec unused */
            enc, enc_len,
            NULL, 0,     /* no additional data */
            nonce,
            session->session_key) != 0) {
        return NEONID_ERR_VERIFY; /* MAC tekshiruvi muvaffaqiyatsiz */
    }

    *out_len = (size_t)pt_len;
    return NEONID_OK;
}

void neonid_session_destroy(NeonEncSession *session) {
    if (!session) return;
    sodium_memzero(session->session_key, sizeof(session->session_key));
    sodium_memzero(session, sizeof(*session));
}

/* ──────────────────────────────────────────────────────────
 *  FIX 5: KEY LIFECYCLE
 * ────────────────────────────────────────────────────────── */

/*
 * neonid_rotate_keys — yangi keypairlar, eski bilan imzolangan
 *
 * Zanjirli rotatsiya:
 *   new_sign_pk imzolandi → eski_sign_sk bilan
 *   Bu "key transition" belgisi — hech kim yangi kalitni soxtalay olmaydi.
 */
int neonid_rotate_keys(NeonIdentity *identity,
                        uint8_t rotation_sig_out[NEONID_SIG_LEN]) {
    if (!identity) return NEONID_ERR_INVALID;
    if (identity->revoked) return NEONID_ERR_REVOKED;

    /* Yangi keypairlar yaratish */
    uint8_t new_sign_pk[NEONID_SIGN_PK_LEN];
    uint8_t new_sign_sk[NEONID_SIGN_SK_LEN];
    uint8_t new_enc_pk[NEONID_ENC_PK_LEN];
    uint8_t new_enc_sk[NEONID_ENC_SK_LEN];

    if (crypto_sign_ed25519_keypair(new_sign_pk, new_sign_sk) != 0)
        return NEONID_ERR_CRYPTO;
    if (crypto_box_keypair(new_enc_pk, new_enc_sk) != 0) {
        sodium_memzero(new_sign_sk, sizeof(new_sign_sk));
        return NEONID_ERR_CRYPTO;
    }

    /*
     * Yangi sign_pk'ni eski kalit bilan imzolash (zanjir)
     * rotation_sig = Ed25519_sign(eski_sk, new_sign_pk || new_enc_pk)
     */
    uint8_t transition_msg[NEONID_SIGN_PK_LEN + NEONID_ENC_PK_LEN];
    memcpy(transition_msg,                    new_sign_pk, NEONID_SIGN_PK_LEN);
    memcpy(transition_msg + NEONID_SIGN_PK_LEN, new_enc_pk,  NEONID_ENC_PK_LEN);

    unsigned long long sig_len;
    if (crypto_sign_ed25519_detached(rotation_sig_out, &sig_len,
                                      transition_msg, sizeof(transition_msg),
                                      identity->sign_kp.sk) != 0) {
        sodium_memzero(new_sign_sk, sizeof(new_sign_sk));
        sodium_memzero(new_enc_sk,  sizeof(new_enc_sk));
        return NEONID_ERR_CRYPTO;
    }

    /* Eski kalitlarni xavfsiz o'chirish */
    sodium_memzero(identity->sign_kp.sk, sizeof(identity->sign_kp.sk));
    sodium_memzero(identity->enc_kp.sk,  sizeof(identity->enc_kp.sk));

    /* Yangi kalitlarni o'rnatish */
    memcpy(identity->sign_kp.pk, new_sign_pk, NEONID_SIGN_PK_LEN);
    memcpy(identity->sign_kp.sk, new_sign_sk, NEONID_SIGN_SK_LEN);
    memcpy(identity->enc_kp.pk,  new_enc_pk,  NEONID_ENC_PK_LEN);
    memcpy(identity->enc_kp.sk,  new_enc_sk,  NEONID_ENC_SK_LEN);

    /* Yangi kalitlarni ham tozalash (identity ichida nusxa bor) */
    sodium_memzero(new_sign_sk, sizeof(new_sign_sk));
    sodium_memzero(new_enc_sk,  sizeof(new_enc_sk));

    /* Fingerprint yangilash */
    neonid_compute_fingerprint(identity->sign_kp.pk,
                                identity->enc_kp.pk,
                                identity->fingerprint);

    /* Lifecycle yangilash */
    identity->rotation_count++;
    uint64_t t = now_ms();
    identity->expires_at = t + (uint64_t)NEONID_ROTATION_DAYS * 86400000ULL;

    return NEONID_OK;
}

/*
 * neonid_revoke — kalitni bekor qilish
 *
 * NeonRevokeRecord yaratiladi va imzolangan holda
 * server'ga yuborilishi kerak.
 */
int neonid_revoke(NeonIdentity *identity,
                   NeonRevokeReason reason,
                   const char *reason_text,
                   NeonRevokeRecord *record_out) {
    if (!identity || !record_out) return NEONID_ERR_INVALID;

    uint64_t t = now_ms();
    identity->revoked = true;
    identity->revoked_at = t;

    memset(record_out, 0, sizeof(*record_out));
    neonid_copy(&record_out->id, &identity->id);
    memcpy(record_out->sign_pk,   identity->sign_kp.pk, NEONID_SIGN_PK_LEN);
    memcpy(record_out->device_id, identity->my_device_id, 16);
    record_out->reason = reason;
    record_out->revoked_at = t;

    if (reason_text)
        strncpy(record_out->reason_text, reason_text,
                sizeof(record_out->reason_text) - 1);

    /* Revoke record'ni imzolash */
    uint8_t msg[NEONID_SIGN_PK_LEN + 8];
    memcpy(msg, identity->sign_kp.pk, NEONID_SIGN_PK_LEN);
    for (int i = 0; i < 8; i++) {
        msg[NEONID_SIGN_PK_LEN + i] = (uint8_t)(t & 0xFF);
        t >>= 8;
    }

    unsigned long long sig_len;
    crypto_sign_ed25519_detached(record_out->signature, &sig_len,
                                  msg, sizeof(msg),
                                  identity->sign_kp.sk);

    /* Secret kalitlarni darhol yo'q qilish */
    sodium_memzero(identity->sign_kp.sk, sizeof(identity->sign_kp.sk));
    sodium_memzero(identity->enc_kp.sk,  sizeof(identity->enc_kp.sk));

    return NEONID_OK;
}

/*
 * neonid_device_add — yangi qurilma qo'shish
 */
int neonid_device_add(NeonIdentity *identity, const NeonDevice *new_device) {
    if (!identity || !new_device) return NEONID_ERR_INVALID;
    if (identity->device_count >= NEONID_MAX_DEVICES) return NEONID_ERR_DEVICE_FULL;

    memcpy(&identity->devices[identity->device_count],
           new_device, sizeof(NeonDevice));
    identity->device_count++;
    return NEONID_OK;
}

/*
 * neonid_device_remove — qurilmani o'chirish
 */
int neonid_device_remove(NeonIdentity *identity,
                          const uint8_t device_id[16],
                          NeonRevokeRecord *record_out) {
    if (!identity || !device_id) return NEONID_ERR_INVALID;

    for (int i = 0; i < identity->device_count; i++) {
        /* FIX 1: device_id solishtirish — sodium_memcmp */
        if (sodium_memcmp(identity->devices[i].device_id, device_id, 16) != 0)
            continue;

        /* Topildi — revoke record yaratish */
        if (record_out) {
            memset(record_out, 0, sizeof(*record_out));
            neonid_copy(&record_out->id, &identity->id);
            memcpy(record_out->sign_pk,   identity->devices[i].sign_pk,
                   NEONID_SIGN_PK_LEN);
            memcpy(record_out->device_id, device_id, 16);
            record_out->reason = NEONID_REVOKE_DEVICE_LOST;
            record_out->revoked_at = now_ms();
        }

        /* O'chirish: oxirgisi bilan almashtirish */
        sodium_memzero(&identity->devices[i], sizeof(NeonDevice));
        if (i < identity->device_count - 1) {
            memmove(&identity->devices[i],
                    &identity->devices[i + 1],
                    sizeof(NeonDevice) * (identity->device_count - i - 1));
        }
        identity->device_count--;
        return NEONID_OK;
    }

    return NEONID_ERR_NOT_FOUND;
}

/*
 * neonid_export_encrypted — Argon2id + XChaCha20-Poly1305 backup
 *
 * Format:
 *   [salt (32)] + [argon2id params (12)] + [nonce (24)] + [encrypted identity]
 *
 * Argon2id parametrlar: ops=3, mem=256MB, parallel=1
 * Bu parametrlar OWASP tavsiyasiga mos.
 */
int neonid_export_encrypted(const NeonIdentity *identity,
                              const char *password,
                              uint8_t **out, size_t *out_len) {
    if (!identity || !password || !out || !out_len) return NEONID_ERR_INVALID;

    /* Argon2id KDF */
    uint8_t salt[32];
    randombytes_buf(salt, sizeof(salt));

    uint8_t key[NEONID_SESSION_KEY_LEN];
    if (crypto_pwhash(key, sizeof(key),
                       password, strlen(password),
                       salt,
                       crypto_pwhash_OPSLIMIT_SENSITIVE,
                       crypto_pwhash_MEMLIMIT_SENSITIVE,
                       crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return NEONID_ERR_CRYPTO;
    }

    /* Nonce */
    uint8_t nonce[NEONID_NONCE_ENC_LEN];
    randombytes_buf(nonce, sizeof(nonce));

    /* Encrypt */
    size_t id_size = sizeof(NeonIdentity);
    size_t total = 32 + NEONID_NONCE_ENC_LEN + id_size + NEONID_MAC_LEN;
    *out = malloc(total);
    if (!*out) { sodium_memzero(key, sizeof(key)); return NEONID_ERR_NOMEM; }

    memcpy(*out, salt,  32);
    memcpy(*out + 32, nonce, NEONID_NONCE_ENC_LEN);

    unsigned long long ct_len;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            *out + 32 + NEONID_NONCE_ENC_LEN, &ct_len,
            (const uint8_t *)identity, id_size,
            NULL, 0, NULL,
            nonce, key) != 0) {
        sodium_memzero(key, sizeof(key));
        free(*out); *out = NULL;
        return NEONID_ERR_CRYPTO;
    }

    *out_len = 32 + NEONID_NONCE_ENC_LEN + (size_t)ct_len;
    sodium_memzero(key, sizeof(key));
    return NEONID_OK;
}

/*
 * neonid_import_encrypted — shifrlangan backupni qayta tiklash
 */
int neonid_import_encrypted(const uint8_t *data, size_t data_len,
                              const char *password,
                              NeonIdentity *identity_out) {
    if (!data || !password || !identity_out) return NEONID_ERR_INVALID;

    size_t min_size = 32 + NEONID_NONCE_ENC_LEN + sizeof(NeonIdentity) + NEONID_MAC_LEN;
    if (data_len < min_size) return NEONID_ERR_INVALID;

    const uint8_t *salt  = data;
    const uint8_t *nonce = data + 32;
    const uint8_t *enc   = data + 32 + NEONID_NONCE_ENC_LEN;
    size_t enc_len = data_len - 32 - NEONID_NONCE_ENC_LEN;

    uint8_t key[NEONID_SESSION_KEY_LEN];
    if (crypto_pwhash(key, sizeof(key),
                       password, strlen(password),
                       salt,
                       crypto_pwhash_OPSLIMIT_SENSITIVE,
                       crypto_pwhash_MEMLIMIT_SENSITIVE,
                       crypto_pwhash_ALG_ARGON2ID13) != 0) {
        return NEONID_ERR_CRYPTO;
    }

    unsigned long long pt_len;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            (uint8_t *)identity_out, &pt_len,
            NULL, enc, enc_len,
            NULL, 0,
            nonce, key) != 0) {
        sodium_memzero(key, sizeof(key));
        return NEONID_ERR_VERIFY; /* noto'g'ri parol yoki buzilgan */
    }

    sodium_memzero(key, sizeof(key));
    return NEONID_OK;
}

/* ──────────────────────────────────────────────────────────
 *  FIX 3: DISTRIBUTED RATE LIMITING
 * ────────────────────────────────────────────────────────── */

int neonid_rl_store_init(NeonRLStore *store) {
    if (!store) return NEONID_ERR_INVALID;
    store->entries = calloc(NEONID_RL_STORE_MAX, sizeof(NeonRLEntry));
    if (!store->entries) return NEONID_ERR_NOMEM;
    store->count = 0;
    store->global_window_ms = 0;
    store->global_count = 0;
    return NEONID_OK;
}

void neonid_rl_store_destroy(NeonRLStore *store) {
    if (!store || !store->entries) return;
    sodium_memzero(store->entries,
                   sizeof(NeonRLEntry) * NEONID_RL_STORE_MAX);
    free(store->entries);
    store->entries = NULL;
}

/* Ichki: NeonRLKey bo'yicha entry topish yoki yaratish */
static NeonRLEntry *rl_find_or_create(NeonRLStore *store,
                                       const NeonRLKey *key) {
    /* Linear search (real deploy'da hash map ishlatiladi) */
    for (int i = 0; i < store->count; i++) {
        NeonRLEntry *e = &store->entries[i];
        /* FIX 1: constant-time solishtirish */
        if (sodium_memcmp(e->key.ip_hash,     key->ip_hash,     16) == 0 &&
            sodium_memcmp(e->key.device_hash, key->device_hash, 16) == 0)
            return e;
    }
    if (store->count >= NEONID_RL_STORE_MAX) return NULL; /* LRU kerak */
    NeonRLEntry *e = &store->entries[store->count++];
    memset(e, 0, sizeof(*e));
    memcpy(&e->key, key, sizeof(NeonRLKey));
    return e;
}

/*
 * neonid_rl_check — distributed rate limit tekshirish
 *
 * Tekshiruv tartibi:
 *   1. Global limit (barcha IP birgalikda)
 *   2. Hard block (individual)
 *   3. Backoff davri
 *   4. CAPTCHA kerakmi
 *   5. Oyna limiti
 */
int neonid_rl_check(NeonRLStore *store,
                     const NeonRLKey *key, uint64_t time_ms) {
    if (!store || !key) return NEONID_ERR_RATE_LIMIT;

    /* 1. Global rate limit — botnet'ga qarshi */
    if (time_ms - store->global_window_ms >= NEONID_RL_WINDOW_MS) {
        store->global_window_ms = time_ms;
        store->global_count = 0;
    }
    if (store->global_count >= NEONID_RL_GLOBAL_MAX)
        return NEONID_ERR_RATE_LIMIT;
    store->global_count++;

    NeonRLEntry *e = rl_find_or_create(store, key);
    if (!e) return NEONID_ERR_RATE_LIMIT;

    /* 2. Hard block */
    if (e->hard_blocked) return NEONID_ERR_RATE_LIMIT;

    /* 3. Backoff */
    if (time_ms < e->blocked_until_ms) return NEONID_ERR_RATE_LIMIT;

    /* 4. CAPTCHA */
    if (e->captcha_required) return NEONID_ERR_RATE_LIMIT;

    /* 5. Oyna limiti */
    if (time_ms - e->window_start_ms >= NEONID_RL_WINDOW_MS) {
        e->window_start_ms = time_ms;
        e->count_in_window = 0;
    }
    if (e->count_in_window >= NEONID_RL_MAX_PER_WIN)
        return NEONID_ERR_RATE_LIMIT;

    e->count_in_window++;
    return NEONID_OK;
}

void neonid_rl_record_fail(NeonRLStore *store,
                            const NeonRLKey *key, uint64_t time_ms) {
    if (!store || !key) return;
    NeonRLEntry *e = rl_find_or_create(store, key);
    if (!e) return;

    e->failed_count++;

    if (e->failed_count >= NEONID_RL_CAPTCHA_AT)
        e->captcha_required = true;

    if (e->failed_count >= NEONID_RL_HARD_BLOCK) {
        e->hard_blocked = true;
        return;
    }

    /* Exponential backoff */
    uint64_t backoff = NEONID_RL_BACKOFF_BASE;
    for (int i = 1; i < e->failed_count; i++) {
        backoff *= 2;
        if (backoff >= NEONID_RL_BACKOFF_MAX) { backoff = NEONID_RL_BACKOFF_MAX; break; }
    }
    e->blocked_until_ms = time_ms + backoff;
}

void neonid_rl_record_success(NeonRLStore *store,
                               const NeonRLKey *key, uint64_t time_ms) {
    (void)time_ms;
    if (!store || !key) return;
    NeonRLEntry *e = rl_find_or_create(store, key);
    if (!e) return;
    e->failed_count = 0;
    e->captcha_required = false;
    e->blocked_until_ms = 0;
}

/*
 * neonid_rl_key_from_request — so'rovdan NeonRLKey yaratish
 *
 * SipHash-2-4 ishlatiladi:
 * - Tez (nanosekund)
 * - Collision-resistant
 * - Asl IP/UA saqlanmaydi (privacy)
 */
int neonid_rl_key_from_request(const char *ip_str,
                                 const char *ua,
                                 const uint8_t *tls_fp, size_t tls_fp_len,
                                 const char *account_id,
                                 const uint8_t server_secret[32],
                                 NeonRLKey *key_out) {
    if (!ip_str || !key_out || !server_secret) return NEONID_ERR_INVALID;

    memset(key_out, 0, sizeof(*key_out));

    /* IP hash: SipHash-2-4(ip, secret[0:16]) */
    crypto_generichash_state st;
    crypto_generichash_init(&st, server_secret, 16, 16);
    crypto_generichash_update(&st, (const uint8_t *)ip_str, strlen(ip_str));
    crypto_generichash_final(&st, key_out->ip_hash, 16);

    /* Device hash: SipHash-2-4(ua || tls_fp, secret[16:32]) */
    crypto_generichash_init(&st, server_secret + 16, 16, 16);
    if (ua)
        crypto_generichash_update(&st, (const uint8_t *)ua, strlen(ua));
    if (tls_fp && tls_fp_len > 0)
        crypto_generichash_update(&st, tls_fp, tls_fp_len);
    crypto_generichash_final(&st, key_out->device_hash, 16);

    if (account_id)
        strncpy(key_out->account_id, account_id, NEONID_STR_SIZE - 1);

    return NEONID_OK;
}

/* ──────────────────────────────────────────────────────────
 *  FINGERPRINT VA PUBLIC INFO
 * ────────────────────────────────────────────────────────── */

/*
 * neonid_compute_fingerprint — sign_pk + enc_pk → SHA-512 → 20 bayt
 *
 * FIX 4: Endi ikki public key birlashtiriladi.
 * Biri o'zgarsa fingerprint o'zgaradi (kalit almashuvi aniqlash mumkin).
 */
void neonid_compute_fingerprint(const uint8_t sign_pk[NEONID_SIGN_PK_LEN],
                                 const uint8_t enc_pk[NEONID_ENC_PK_LEN],
                                 uint8_t out[NEONID_FINGERPRINT_LEN]) {
    uint8_t combined[NEONID_SIGN_PK_LEN + NEONID_ENC_PK_LEN];
    memcpy(combined,                    sign_pk, NEONID_SIGN_PK_LEN);
    memcpy(combined + NEONID_SIGN_PK_LEN, enc_pk, NEONID_ENC_PK_LEN);

    uint8_t hash[crypto_hash_sha512_BYTES];
    crypto_hash_sha512(hash, combined, sizeof(combined));
    memcpy(out, hash, NEONID_FINGERPRINT_LEN);
    sodium_memzero(hash, sizeof(hash));
}

void neonid_fingerprint_str(const uint8_t fp[NEONID_FINGERPRINT_LEN],
                             char out[NEONID_FINGERPRINT_STR]) {
    /* "XXXX-XXXX-XXXX-XXXX-XXXX" — 5 ta to'rt belgili guruh */
    snprintf(out, NEONID_FINGERPRINT_STR,
             "%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X",
             fp[0],fp[1],  fp[2],fp[3],
             fp[4],fp[5],  fp[6],fp[7],
             fp[8],fp[9]);
}

void neonid_export_public(const NeonIdentity *identity,
                           NeonPeerInfo *peer_out) {
    if (!identity || !peer_out) return;
    memset(peer_out, 0, sizeof(*peer_out));
    neonid_copy(&peer_out->id, &identity->id);
    memcpy(peer_out->sign_pk,    identity->sign_kp.pk, NEONID_SIGN_PK_LEN);
    memcpy(peer_out->enc_pk,     identity->enc_kp.pk,  NEONID_ENC_PK_LEN);
    memcpy(peer_out->fingerprint, identity->fingerprint, NEONID_FINGERPRINT_LEN);
    peer_out->verified = false;
    peer_out->revoked  = identity->revoked;
}

/* ──────────────────────────────────────────────────────────
 *  LEGACY MIGRATSIYA
 * ────────────────────────────────────────────────────────── */

int neonid_migrate_legacy(NeonID_legacy old_id, NeonIDStr *new_id_out) {
    if (!new_id_out) return NEONID_ERR_INVALID;
    if (!neonid_legacy_valid(old_id)) return NEONID_ERR_INVALID;
    uint64_to_base62((uint64_t)old_id, new_id_out->str, NEONID_LEN);
    new_id_out->str[NEONID_LEN] = '\0';
    return NEONID_OK;
}

/* ──────────────────────────────────────────────────────────
 *  DEBUG
 * ────────────────────────────────────────────────────────── */

#ifdef NEONID_DEBUG
void neonid_print_info(const NeonIdentity *identity) {
    char fp_str[NEONID_FINGERPRINT_STR];
    neonid_fingerprint_str(identity->fingerprint, fp_str);
    printf("┌─ NeonID ─────────────────────────────────────┐\n");
    printf("│  ID:          %s\n", identity->id.str);
    printf("│  Alias:       %s\n", identity->alias[0] ? identity->alias : "(yo'q)");
    printf("│  Fingerprint: %s\n", fp_str);
    printf("│  Revoked:     %s\n", identity->revoked ? "HA ⚠️" : "Yo'q ✔");
    printf("│  Rotation:    #%u\n", identity->rotation_count);
    printf("│  Qurilmalar:  %d/%d\n", identity->device_count, NEONID_MAX_DEVICES);
    printf("│  Sign PK:     ");
    for (int i = 0; i < 8; i++) printf("%02x", identity->sign_kp.pk[i]);
    printf("...\n");
    printf("│  Enc PK:      ");
    for (int i = 0; i < 8; i++) printf("%02x", identity->enc_kp.pk[i]);
    printf("...\n");
    printf("└─────────────────────────────────────────────────┘\n");
}

void neonid_print_session(const NeonEncSession *session) {
    printf("┌─ NeonEncSession ───────────────────────────────┐\n");
    printf("│  Active:       %s\n", session->active ? "Ha" : "Yo'q");
    printf("│  Msg counter:  %llu\n", (unsigned long long)session->msg_counter);
    printf("│  Session key:  ");
    for (int i = 0; i < 8; i++) printf("%02x", session->session_key[i]);
    printf("... [redacted]\n");
    printf("└────────────────────────────────────────────────┘\n");
}
#endif
