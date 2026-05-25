/*
 * userland/comms/identity_layers/neon_identity_layers.h — NeonIdentityLayers
 *
 * Bir odam — bir nechta "shaxs qatlamlari".
 *
 * G'oya:
 *   Hayotda biz turli kontekstlarda turli "biz" bo'lamiz.
 *   NeonIdentityLayers buni texnik jihatdan qo'llab-quvvatlaydi.
 *
 *   work_identity    → hamkasblar ko'radi
 *   private_identity → do'stlar va oila
 *   anon_identity    → noma'lum qolish
 *
 * Har qatlam:
 *   ✔ Alohida Ed25519 + X25519 keypair
 *   ✔ Alohida Kyber-1024 (PQC)
 *   ✔ Alohida kontaktlar ro'yxati
 *   ✔ Alohida Circle a'zoliklari
 *   ✔ Bir qatlamdan boshqasiga "ko'rib bo'lmaydi"
 *   ✔ Qatlamlar orasida kalit izolyatsiyasi
 *
 * Xavfsizlik:
 *   ✔ Har qatlam alohida kriptografik shaxs — bir-biriga bog'lanmaydi
 *   ✔ Anonymous qatlam: metadata ham shifrlanadi
 *   ✔ "Unlinkability" — ikki qatlam bir odamga tegishli ekani bilinmaydi
 *   ✔ Qurilma biometrikasi bilan qatlamlar himoyalanadi
 */

#ifndef NEON_IDENTITY_LAYERS_H
#define NEON_IDENTITY_LAYERS_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  QATLAM TURLARI
 * ───────────────────────────────────────────────── */
typedef enum {
    LAYER_WORK        = 0,   /* professional identitet               */
    LAYER_PRIVATE     = 1,   /* shaxsiy — oila, do'stlar             */
    LAYER_ANONYMOUS   = 2,   /* noma'lum — hech qanday ma'lumot yo'q */
    LAYER_CUSTOM      = 3,   /* foydalanuvchi nomlangan qatlam       */
} NeonLayerType;

/* ─────────────────────────────────────────────────
 *  QATLAM XAVFSIZLIK DARAJASI
 * ───────────────────────────────────────────────── */
typedef enum {
    LAYER_SEC_NORMAL  = 0,   /* oddiy E2EE                           */
    LAYER_SEC_HIGH    = 1,   /* + metadata izolyatsiya               */
    LAYER_SEC_ANON    = 2,   /* + Tor-like routing, vaqt normallashtirish */
} NeonLayerSecLevel;

/* ─────────────────────────────────────────────────
 *  BIOMETRIK HIMOYA TURI
 * ───────────────────────────────────────────────── */
typedef enum {
    LAYER_AUTH_PIN         = 0,
    LAYER_AUTH_FINGERPRINT = 1,
    LAYER_AUTH_FACE        = 2,
    LAYER_AUTH_PIN_PLUS_BIO = 3,  /* ikki faktorli                   */
} NeonLayerAuthType;

/* ─────────────────────────────────────────────────
 *  IDENTITET QATLAMI
 * ───────────────────────────────────────────────── */
#define LAYER_ID_LEN       16
#define LAYER_NAME_MAX     64
#define LAYER_BIO_MAX      256

/* Kyber-1024 konstantalar */
#define KYBER1024_SK_LEN  3168
#define KYBER1024_PK_LEN  1568

typedef struct {
    uint8_t           layer_id[LAYER_ID_LEN];
    char              name[LAYER_NAME_MAX];
    char              bio[LAYER_BIO_MAX];
    NeonLayerType     type;
    NeonLayerSecLevel security_level;

    /* Bu qatlam uchun alohida NeonID */
    NeonIDStr         identity_id;

    /* IDENTITY KALITLARI — bu qatlamga xos */
    uint8_t           sign_pk[32];      /* Ed25519 public               */
    uint8_t           sign_sk[64];      /* Ed25519 secret               */

    /* SHIFRLASH KALITLARI */
    uint8_t           enc_pk[32];       /* X25519 public                */
    uint8_t           enc_sk[32];       /* X25519 secret                */

    /* POST-QUANTUM */
    uint8_t           kyber_pk[KYBER1024_PK_LEN];
    uint8_t           kyber_sk[KYBER1024_SK_LEN];

    /* Dilithium-5 (imzolash — PQC) */
    uint8_t           dilithium_pk[1952];
    uint8_t           dilithium_sk[4032];

    /* Avatar / profil */
    uint8_t          *avatar_data;      /* ixtiyoriy                    */
    size_t            avatar_len;

    /* Qatlamga kirish himoyasi */
    NeonLayerAuthType auth_type;
    uint8_t           auth_hash[32];    /* BLAKE3(pin+salt)             */
    uint8_t           auth_salt[32];

    /* Holat */
    uint64_t          created_at;
    uint64_t          last_used;
    bool              active;
    bool              locked;           /* autentifikatsiya kerak       */

    /* Izolyatsiya sozlamalari */
    bool              isolated_contacts;  /* kontaktlar boshqa qatlamga ko'rinmasin */
    bool              isolated_circles;
    bool              isolated_memory;
} NeonIdentityLayer;

/* ─────────────────────────────────────────────────
 *  IDENTITY LAYERS KONTEKST
 * ───────────────────────────────────────────────── */
#define LAYERS_MAX  10

typedef struct {
    NeonIdentityLayer  layers[LAYERS_MAX];
    int                layer_count;

    /* Hozir aktiv qatlam */
    int                active_layer_idx;

    /* Master kalit — barcha qatlamlarni shifrlash uchun */
    uint8_t            master_key[32];  /* foydalanuvchi paroli + KDF  */

    /* Callback'lar */
    void (*on_layer_switched)(int old_idx, int new_idx);
    void (*on_layer_locked)(int layer_idx);
} NeonIdentityLayersCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_layers_init(NeonIdentityLayersCtx *ctx,
                       const uint8_t master_key[32]);
void neon_layers_destroy(NeonIdentityLayersCtx *ctx);

/* Qatlam yaratish */
int  neon_layer_create(NeonIdentityLayersCtx *ctx,
                        const char *name, const char *bio,
                        NeonLayerType type,
                        NeonLayerSecLevel sec_level,
                        NeonLayerAuthType auth_type,
                        const char *auth_credential,
                        NeonIdentityLayer *layer_out);

/* Qatlamni o'chirish */
int  neon_layer_delete(NeonIdentityLayersCtx *ctx,
                        const uint8_t layer_id[LAYER_ID_LEN]);

/* Qatlamga kirish (autentifikatsiya) */
int  neon_layer_unlock(NeonIdentityLayersCtx *ctx,
                        const uint8_t layer_id[LAYER_ID_LEN],
                        const char *credential);

/* Qatlamni qulflash */
int  neon_layer_lock(NeonIdentityLayersCtx *ctx,
                      const uint8_t layer_id[LAYER_ID_LEN]);

/* Aktiv qatlamni almashtirish */
int  neon_layer_switch(NeonIdentityLayersCtx *ctx,
                        const uint8_t layer_id[LAYER_ID_LEN]);

/* Joriy aktiv qatlamni olish */
const NeonIdentityLayer *neon_layer_active(
        const NeonIdentityLayersCtx *ctx);

/* Xabar imzolash (aktiv qatlam kaliti bilan) */
int  neon_layer_sign(NeonIdentityLayersCtx *ctx,
                      const uint8_t *data, size_t data_len,
                      uint8_t sig_out[4595],  /* Dilithium-5 sig size   */
                      bool use_pqc);

/* Shifrlash (aktiv qatlam kaliti bilan) */
int  neon_layer_encrypt(NeonIdentityLayersCtx *ctx,
                         const NeonIdentityLayer *recipient_layer,
                         const uint8_t *plaintext, size_t pt_len,
                         uint8_t **ct_out, size_t *ct_len_out);

/* Public info eksport (boshqalarga beriladi) */
int  neon_layer_export_public(const NeonIdentityLayersCtx *ctx,
                                const uint8_t layer_id[LAYER_ID_LEN],
                                NeonPeerInfo *peer_out);

/* Avatar o'rnatish */
int  neon_layer_set_avatar(NeonIdentityLayersCtx *ctx,
                             const uint8_t layer_id[LAYER_ID_LEN],
                             const uint8_t *data, size_t len);

/* Barcha qatlamlarni shifrlangan holda saqlash */
int  neon_layers_save(NeonIdentityLayersCtx *ctx,
                       const char *path);
int  neon_layers_load(NeonIdentityLayersCtx *ctx,
                       const char *path);

#endif /* NEON_IDENTITY_LAYERS_H */
