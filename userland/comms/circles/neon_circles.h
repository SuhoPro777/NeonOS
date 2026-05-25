/*
 * userland/comms/circles/neon_circles.h — NeonCircles
 *
 * Kichik yopiq tarmoqlar — 3-10 kishi.
 *
 * G'oya:
 *   Har Circle — alohida "mini dunyo".
 *   O'z kaliti, o'z qoidalari, o'z xotirasi.
 *   Bir Circle'dagi ma'lumot boshqasiga o'tmaydi.
 *
 * Misol:
 *   • family_circle    — oila
 *   • project_circle   — ish jamoasi
 *   • secret_circle    — maxfiy guruh
 *
 * Xavfsizlik arxitekturasi:
 *   ✔ Har Circle uchun alohida Kyber-1024 group key
 *   ✔ A'zo qo'shilsa → kalit yangilanadi (forward secrecy)
 *   ✔ A'zo chiqarilsa → kalit yangilanadi (backward secrecy)
 *   ✔ Admin imzosi Dilithium-5 bilan (NIST FIPS 204)
 *   ✔ Server Circle ichini bilmaydi
 *   ✔ Alohida metadata shifrlash — kim kimga yozdi, bu ham sir
 *   ✔ Per-circle storage — har qaysi Circle'ning o'z ombori
 */

#ifndef NEON_CIRCLES_H
#define NEON_CIRCLES_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  KONSTANTALAR
 * ───────────────────────────────────────────────── */
#define CIRCLE_MIN_MEMBERS     3
#define CIRCLE_MAX_MEMBERS    10
#define CIRCLE_NAME_MAX       64
#define CIRCLE_DESC_MAX      256
#define CIRCLE_ID_LEN         16

/* Kalit versiyalar — har a'zo o'zgarishida yangilanadi */
#define CIRCLE_KEY_VERSION_MAX  256

/* ─────────────────────────────────────────────────
 *  CIRCLE XAVFSIZLIK DARAJASI
 *  Har Circle o'z xavfsizlik darajasini belgilaydi
 * ───────────────────────────────────────────────── */
typedef enum {
    CIRCLE_SEC_STANDARD  = 0,  /* E2EE, PFS                            */
    CIRCLE_SEC_HIGH      = 1,  /* + metadata encryption                */
    CIRCLE_SEC_MAX       = 2,  /* + ephemeral messages, screenshot lock*/
    CIRCLE_SEC_PARANOID  = 3,  /* + device-bound, no cloud backup      */
} NeonCircleSecLevel;

/* ─────────────────────────────────────────────────
 *  A'ZO ROLI
 * ───────────────────────────────────────────────── */
typedef enum {
    CIRCLE_ROLE_ADMIN    = 0,  /* Circle boshqaruvchisi               */
    CIRCLE_ROLE_MEMBER   = 1,  /* oddiy a'zo                          */
    CIRCLE_ROLE_READONLY = 2,  /* faqat o'qish (observer)             */
} NeonCircleRole;

/* ─────────────────────────────────────────────────
 *  A'ZO
 * ───────────────────────────────────────────────── */
typedef struct {
    NeonIDStr        peer_id;
    NeonCircleRole   role;
    uint64_t         joined_at;
    uint64_t         last_active;

    /* Bu a'zoning Circle kaliti — Kyber bilan shifrlangan */
    uint8_t          wrapped_key[1600];   /* kyber-1024 ciphertext       */
    size_t           wrapped_key_len;

    /* Admin imzosi — bu a'zo qonuniy ekanligi tasdiqlaydi */
    uint8_t          admin_sig[4595];     /* Dilithium-5 signature       */

    bool             active;
} NeonCircleMember;

/* ─────────────────────────────────────────────────
 *  GROUP KEY  (har a'zo o'zgarishida yangilanadi)
 * ───────────────────────────────────────────────── */
typedef struct {
    uint32_t version;
    uint8_t  group_key[32];              /* AES-256 / ChaCha20 uchun    */
    uint64_t created_at;
    uint8_t  admin_sig[4595];            /* Dilithium-5 — admin imzoladi*/
} NeonCircleGroupKey;

/* ─────────────────────────────────────────────────
 *  CIRCLE QOIDALARI
 * ───────────────────────────────────────────────── */
typedef struct {
    bool     allow_screenshots;
    bool     allow_forward;              /* xabarni boshqasiga yuborish  */
    bool     allow_invite;              /* a'zolar yangi odam taklif qila oladimi */
    bool     ephemeral_messages;        /* ko'rilgandan keyin o'chadi    */
    uint32_t ephemeral_ttl_sec;         /* 0 = o'chirilgan               */
    bool     require_device_verify;     /* faqat tekshirilgan qurilmalar */
    NeonCircleSecLevel security_level;
} NeonCircleRules;

/* ─────────────────────────────────────────────────
 *  CIRCLE
 * ───────────────────────────────────────────────── */
typedef struct {
    uint8_t            circle_id[CIRCLE_ID_LEN];
    char               name[CIRCLE_NAME_MAX];
    char               description[CIRCLE_DESC_MAX];
    NeonIDStr          owner_id;
    NeonCircleRules    rules;

    /* A'zolar */
    NeonCircleMember   members[CIRCLE_MAX_MEMBERS];
    int                member_count;

    /* Joriy group key */
    NeonCircleGroupKey current_key;

    /* Oldingi kalitlar (dekriptlash uchun saqlanadi) */
    NeonCircleGroupKey old_keys[CIRCLE_KEY_VERSION_MAX];
    int                old_key_count;

    uint64_t           created_at;
    uint64_t           last_activity;

    /* O'z storage namespace'i */
    char               storage_prefix[32]; /* "circle:<hex_id>:"        */
} NeonCircle;

/* ─────────────────────────────────────────────────
 *  CIRCLES KONTEKST
 * ───────────────────────────────────────────────── */
#define CIRCLES_MAX   32

typedef struct {
    NeonIDStr   my_id;
    NeonCircle  circles[CIRCLES_MAX];
    int         circle_count;

    /* Callback'lar */
    void (*on_member_added)(const uint8_t circle_id[CIRCLE_ID_LEN],
                             NeonIDStr peer_id);
    void (*on_member_removed)(const uint8_t circle_id[CIRCLE_ID_LEN],
                               NeonIDStr peer_id);
    void (*on_key_rotated)(const uint8_t circle_id[CIRCLE_ID_LEN],
                            uint32_t new_version);
    void (*on_rules_updated)(const uint8_t circle_id[CIRCLE_ID_LEN],
                              const NeonCircleRules *rules);
} NeonCirclesCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_circles_init(NeonCirclesCtx *ctx, NeonIDStr my_id);
void neon_circles_destroy(NeonCirclesCtx *ctx);

/* Circle boshqaruvi */
int  neon_circle_create(NeonCirclesCtx *ctx,
                         const char *name, const char *desc,
                         const NeonCircleRules *rules,
                         NeonCircle *circle_out);

int  neon_circle_delete(NeonCirclesCtx *ctx,
                         const uint8_t circle_id[CIRCLE_ID_LEN]);

/* A'zo boshqaruvi */
int  neon_circle_add_member(NeonCirclesCtx *ctx,
                              const uint8_t circle_id[CIRCLE_ID_LEN],
                              NeonIDStr peer_id, NeonCircleRole role);

int  neon_circle_remove_member(NeonCirclesCtx *ctx,
                                 const uint8_t circle_id[CIRCLE_ID_LEN],
                                 NeonIDStr peer_id);

int  neon_circle_update_role(NeonCirclesCtx *ctx,
                               const uint8_t circle_id[CIRCLE_ID_LEN],
                               NeonIDStr peer_id, NeonCircleRole new_role);

/* Kalit rotation (a'zo qo'shilganda/chiqarilganda avtomatik) */
int  neon_circle_rotate_key(NeonCirclesCtx *ctx,
                               const uint8_t circle_id[CIRCLE_ID_LEN]);

/* Xabar yuborish — group key bilan shifrlangan */
int  neon_circle_send(NeonCirclesCtx *ctx,
                       const uint8_t circle_id[CIRCLE_ID_LEN],
                       const uint8_t *plaintext, size_t pt_len,
                       uint8_t **ciphertext_out, size_t *ct_len_out);

/* Xabar qabul qilish */
int  neon_circle_decrypt(NeonCirclesCtx *ctx,
                          const uint8_t circle_id[CIRCLE_ID_LEN],
                          const uint8_t *ciphertext, size_t ct_len,
                          uint32_t key_version,
                          uint8_t *plaintext_out, size_t *pt_len_out);

/* Qoidalar yangilash (faqat admin) */
int  neon_circle_update_rules(NeonCirclesCtx *ctx,
                                const uint8_t circle_id[CIRCLE_ID_LEN],
                                const NeonCircleRules *new_rules);

/* Ma'lumot */
const NeonCircle *neon_circle_get(const NeonCirclesCtx *ctx,
                                   const uint8_t circle_id[CIRCLE_ID_LEN]);

#endif /* NEON_CIRCLES_H */
