/*
 * userland/comms/vault/neon_vault.h — NeonVault
 *
 * Maxfiy suhbat rejimi — Signal "sealed sender"dan ham kuchli.
 *
 * G'oya:
 *   Ba'zi suhbatlar hech qachon iz qoldirmasligi kerak.
 *   NeonVault bunni texnik jihatdan kafolatlaydi — faqat va'da emas.
 *
 * Kafolatlar:
 *   ✔ Xabarlar self-destruct: ko'rilgandan keyin kriptografik o'chadi
 *   ✔ Screenshot bloklash (OS darajasida)
 *   ✔ Device-bound: faqat ruxsat berilgan qurilmada o'qiladi
 *   ✔ "Sealed sender": kim yuborganini server bilmaydi
 *   ✔ Forward secrecy: har xabar alohida one-time kalit
 *   ✔ Metadata yo'q: vaqt, hajm ham shifrlanadi
 *   ✔ Plausible deniability: shifrlangan ma'lumot "mavjud emas"
 *   ✔ Duress PIN: majburlov bo'lsa — soxta ma'lumot ko'rsatadi
 *   ✔ Post-quantum: Kyber-1024 + Dilithium-5
 *
 * "Sealed sender" mexanizmi:
 *   Kim yubordi → Kyber-1024 bilan shifrlanadi → server anonym
 *   Faqat qabul qiluvchi "kimdan" ekanini bilib oladi
 */

#ifndef NEON_VAULT_H
#define NEON_VAULT_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  VAULT XABAR SOZLAMALARI
 * ───────────────────────────────────────────────── */
typedef enum {
    VAULT_TTL_ON_READ      = 0,  /* ko'rgan zahoti o'chadi             */
    VAULT_TTL_30_SEC       = 1,
    VAULT_TTL_5_MIN        = 2,
    VAULT_TTL_1_HOUR       = 3,
    VAULT_TTL_24_HOUR      = 4,
    VAULT_TTL_CUSTOM       = 5,  /* foydalanuvchi belgilaydi           */
} NeonVaultTTL;

typedef struct {
    NeonVaultTTL ttl_mode;
    uint32_t     custom_ttl_sec;    /* TTL_CUSTOM bo'lsa ishlatiladi   */
    bool         screenshot_block;  /* OS darajasida blok              */
    bool         forward_block;     /* forward/copy bloklash           */
    bool         sealed_sender;     /* kimdan — shifrlanadi            */
    bool         device_bound;      /* faqat bir qurilmada o'qilsin    */
    bool         require_confirm;   /* qabul qiluvchi tasdiq so'rasin  */
} NeonVaultMsgConfig;

/* ─────────────────────────────────────────────────
 *  SEALED SENDER  (yuboruvchi anonimligi)
 *
 *  Mexanizm:
 *    1. Yuboruvchi (Alice) ephemeral keypair yaratadi
 *    2. Qabul qiluvchi (Bob) Kyber public key oladi
 *    3. Alice o'z ID sini Kyber bilan shifrlaydi
 *    4. Server kimdan ekanini bilmaydi — faqat relay
 *    5. Bob o'z kaliti bilan Alice ID sini ochadi
 * ───────────────────────────────────────────────── */
#define KYBER1024_CT_LEN   1568
#define KYBER1024_PK_LEN    1568
#define DILITHIUM5_SIG_LEN  4595

typedef struct {
    /* Kyber-1024 bilan shifrlangan yuboruvchi ID */
    uint8_t  sealed_sender_ct[KYBER1024_CT_LEN];  /* Kyber ciphertext   */
    uint8_t  sender_eph_pk[32];                    /* X25519 ephemeral   */

    /* Asosiy payload */
    uint8_t *ciphertext;
    size_t   ct_len;

    /* Metadata ham shifrlangan */
    uint8_t  sealed_metadata[256];
    uint8_t  meta_mac[16];

    /* Dilithium-5 imzo (ixtiyoriy, sealed_sender=false bo'lsa) */
    uint8_t  signature[DILITHIUM5_SIG_LEN];
    bool     has_signature;
} NeonVaultEnvelope;

/* ─────────────────────────────────────────────────
 *  VAULT XABAR
 * ───────────────────────────────────────────────── */
#define VAULT_MSG_ID_LEN    16
#define VAULT_MSG_MAX_LEN   4096

typedef enum {
    VAULT_STATE_PENDING   = 0,  /* yuborilmagan                        */
    VAULT_STATE_SENT      = 1,  /* server qabul qildi                  */
    VAULT_STATE_DELIVERED = 2,  /* qurilmaga yetdi                     */
    VAULT_STATE_READ      = 3,  /* ko'rildi — TTL boshlandi            */
    VAULT_STATE_EXPIRED   = 4,  /* o'chdi                              */
    VAULT_STATE_DESTROYED = 5,  /* kriptografik o'chirildi             */
} NeonVaultMsgState;

typedef struct {
    uint8_t           id[VAULT_MSG_ID_LEN];
    NeonIDStr         from_id;       /* sealed_sender=true bo'lsa bo'sh*/
    NeonIDStr         to_id;
    NeonVaultMsgConfig config;
    NeonVaultMsgState state;

    uint64_t          sent_at;
    uint64_t          read_at;
    uint64_t          expires_at;

    /* Plaintext — faqat xotirada, diskka yozilmaydi */
    char              plaintext[VAULT_MSG_MAX_LEN];
    bool              decrypted;

    /* Shifrlangan envelope */
    NeonVaultEnvelope envelope;
} NeonVaultMsg;

/* ─────────────────────────────────────────────────
 *  DURESS PIN
 *  Majburlov holatida: soxta ma'lumot ko'rsatadi
 *
 *  Real PIN   → haqiqiy xabarlar
 *  Duress PIN → bo'sh / soxta inbox
 * ───────────────────────────────────────────────── */
typedef struct {
    uint8_t  real_pin_hash[32];    /* BLAKE3(real_pin + salt)           */
    uint8_t  duress_pin_hash[32];  /* BLAKE3(duress_pin + salt)         */
    uint8_t  salt[32];
    bool     duress_active;        /* hozir duress rejimidami           */
} NeonVaultDuress;

/* ─────────────────────────────────────────────────
 *  VAULT SESSIYA
 * ───────────────────────────────────────────────── */
#define VAULT_MAX_MESSAGES  100

typedef struct {
    NeonIDStr          peer_id;
    NeonVaultMsg       messages[VAULT_MAX_MESSAGES];
    int                msg_count;

    /* Har sessiya uchun ephemeral Kyber keypair */
    uint8_t            sess_kyber_pk[KYBER1024_PK_LEN];
    uint8_t            sess_kyber_sk[3168];          /* Kyber-1024 sk    */

    uint64_t           created_at;
    uint64_t           last_activity;
} NeonVaultSession;

/* ─────────────────────────────────────────────────
 *  VAULT KONTEKST
 * ───────────────────────────────────────────────── */
#define VAULT_MAX_SESSIONS  50

typedef struct {
    NeonIDStr          my_id;
    NeonVaultDuress    duress;

    /* Kyber-1024 identity keypair (sealed sender uchun) */
    uint8_t            kyber_pk[KYBER1024_PK_LEN];
    uint8_t            kyber_sk[3168];

    NeonVaultSession   sessions[VAULT_MAX_SESSIONS];
    int                session_count;

    /* Screenshot bloklash (OS hook) */
    bool               screenshot_block_enabled;
    void              *os_screenshot_hook;

    /* Callback'lar */
    void (*on_message_read)(const uint8_t msg_id[VAULT_MSG_ID_LEN]);
    void (*on_message_expired)(const uint8_t msg_id[VAULT_MSG_ID_LEN]);
    void (*on_screenshot_attempt)(void);  /* urindi — xabar beriladi    */
} NeonVaultCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_vault_init(NeonVaultCtx *ctx, NeonIDStr my_id,
                      const char *real_pin, const char *duress_pin);
void neon_vault_destroy(NeonVaultCtx *ctx);

/* PIN tekshirish */
bool neon_vault_unlock(NeonVaultCtx *ctx, const char *pin);
bool neon_vault_is_duress(const NeonVaultCtx *ctx);

/* Xabar yuborish */
int  neon_vault_send(NeonVaultCtx *ctx,
                      NeonIDStr to_id,
                      const char *plaintext,
                      const NeonVaultMsgConfig *config);

/* Xabar qabul qilish + ochish */
int  neon_vault_receive(NeonVaultCtx *ctx,
                         const NeonVaultEnvelope *env,
                         NeonVaultMsg *msg_out);

/* "Ko'rildim" belgisi — TTL boshlaydi */
int  neon_vault_mark_read(NeonVaultCtx *ctx,
                           const uint8_t msg_id[VAULT_MSG_ID_LEN]);

/* Kriptografik o'chirish */
int  neon_vault_destroy_msg(NeonVaultCtx *ctx,
                              const uint8_t msg_id[VAULT_MSG_ID_LEN]);

/* TTL nazorati (event loop da chaqiriladi) */
void neon_vault_tick(NeonVaultCtx *ctx, uint64_t now_ms);

/* Screenshot bloklash yoqish/o'chirish */
int  neon_vault_set_screenshot_block(NeonVaultCtx *ctx, bool enabled);

/* Sealed sender: qabul qiluvchining Kyber PK sini olish */
int  neon_vault_get_peer_kyber_pk(NeonVaultCtx *ctx,
                                    NeonIDStr peer_id,
                                    uint8_t pk_out[KYBER1024_PK_LEN]);

#endif /* NEON_VAULT_H */
