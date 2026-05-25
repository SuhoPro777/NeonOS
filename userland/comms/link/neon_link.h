/*
 * userland/comms/link/neon_link.h — NeonLink
 *
 * Qo'ng'iroqsiz aloqa — eng yangi g'oya.
 *
 * Call ham emas, chat ham emas.
 * Faqat "signal" — intent.
 *
 * G'oya:
 *   Ba'zan bir so'z yoki signal yetarli.
 *   Uzun xabar yozishga vaqt yo'q.
 *   Qo'ng'iroq qilish haddan oshiq.
 *
 *   NeonLink: real-time "niyat" uzatish.
 *
 * Misol signallar:
 *   • "kelayapman"          → 🚶 Coming
 *   • "tez yordam kerak"    → 🚨 Urgent
 *   • "ha"                  → ✅ Yes
 *   • "yo'q"                → ❌ No
 *   • "keyinroq"            → ⏰ Later
 *   • "seni o'yladim"       → 💭 Thinking of you
 *   • "omad"                → 🌟 Good luck
 *   • custom signal         → foydalanuvchi belgilagan
 *
 * Xususiyatlari:
 *   • Ultra-tez: < 100ms yetib boradi
 *   • Minimal bandwidth: 128 bayt paket
 *   • Batareya tejamkor
 *   • Offline qo'llab-quvvatlash (SMS/BLE fallback)
 *   • Reaction: qabul qiluvchi javob signali qaytaradi
 *
 * Xavfsizlik:
 *   ✔ Signal ham E2EE — Kyber-1024
 *   ✔ Replay himoya — monotonic sequence
 *   ✔ Rate limiting — spam himoya
 *   ✔ "Sealed sender" ixtiyoriy
 *   ✔ Signal mazmuni serverlarga ko'rinmaydi
 */

#ifndef NEON_LINK_H
#define NEON_LINK_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  TIZIM SIGNALLARI
 * ───────────────────────────────────────────────── */
typedef enum {
    /* Harakatlar */
    LINK_COMING         = 0,   /* Kelayapman                          */
    LINK_ARRIVED        = 1,   /* Yetib keldim                        */
    LINK_LEAVING        = 2,   /* Ketayapman                          */
    LINK_ON_THE_WAY     = 3,   /* Yo'lda                              */

    /* Holat */
    LINK_BUSY           = 10,  /* Band                                */
    LINK_FREE           = 11,  /* Bo'shman                            */
    LINK_SLEEPING       = 12,  /* Uxlayapman                          */
    LINK_EATING         = 13,  /* Ovqatlanayapman                     */

    /* Javoblar */
    LINK_YES            = 20,  /* Ha                                  */
    LINK_NO             = 21,  /* Yo'q                                */
    LINK_LATER          = 22,  /* Keyinroq                            */
    LINK_OK             = 23,  /* Mayli                               */
    LINK_WAIT           = 24,  /* Bir oz kut                          */

    /* Muhimlik */
    LINK_URGENT         = 30,  /* Tez yordam kerak 🚨                 */
    LINK_PING           = 31,  /* Bormisan?                           */
    LINK_ACKNOWLEDGE    = 32,  /* Ko'rdim / Angladim                  */

    /* His-tuyg'u */
    LINK_THINKING_OF_YOU = 40, /* Seni o'yladim 💭                   */
    LINK_GOOD_LUCK      = 41,  /* Omad 🌟                             */
    LINK_MISS_YOU       = 42,  /* Sog'indim                           */
    LINK_SMILE          = 43,  /* 😊                                  */

    /* Transport fallback */
    LINK_SMS_FALLBACK   = 90,  /* SMS orqali yuborildi (offline)      */
    LINK_BLE_BROADCAST  = 91,  /* Bluetooth LE (proximity)            */

    /* Custom */
    LINK_CUSTOM         = 100, /* foydalanuvchi belgilagan             */
} NeonLinkSignalType;

/* ─────────────────────────────────────────────────
 *  SIGNAL PAKETI  (ultra-minimal: 128 bayt)
 *
 *  Maqsad: 100ms da yetib borsin.
 *  Hamma narsa 128 baytga sig'ishi kerak.
 * ───────────────────────────────────────────────── */
#define LINK_SIGNAL_ID_LEN    8    /* 64-bit noyob ID                  */
#define LINK_CUSTOM_DATA_MAX  32   /* custom signal uchun qo'shimcha   */
#define LINK_PACKET_SIZE     128   /* maqsad paket hajmi               */

typedef struct __attribute__((packed, aligned(1))) {
    /* Header (8 bayt) */
    uint8_t   signal_id[LINK_SIGNAL_ID_LEN];

    /* Kimdan → Kimga (18 bayt) */
    char      from_id[9];          /* NeonIDStr                        */
    char      to_id[9];            /* NeonIDStr                        */

    /* Signal (2 bayt) */
    uint16_t  signal_type;         /* NeonLinkSignalType               */

    /* Vaqt + tartib (12 bayt) */
    uint64_t  timestamp_ms;
    uint32_t  seq;                 /* monotonic — replay himoya        */

    /* Custom ma'lumot (32 bayt) */
    uint8_t   custom_data[LINK_CUSTOM_DATA_MAX];
    uint8_t   custom_len;

    /* Flags (1 bayt) */
    uint8_t   flags;               /* bit 0: ack_requested             */
                                   /* bit 1: sealed_sender             */
                                   /* bit 2: sms_fallback              */
                                   /* bit 3: ble_mode                  */

    /* MAC (16 bayt) — Poly1305 */
    uint8_t   mac[16];

    /* Padding — 128 baytga to'ldirish */
    uint8_t   _pad[2];
} NeonLinkPacket;  /* = 128 bayt */

/* ─────────────────────────────────────────────────
 *  CUSTOM SIGNAL TAVSIFI
 *  Foydalanuvchi o'z signallarini belgilaydi
 * ───────────────────────────────────────────────── */
#define LINK_CUSTOM_NAME_MAX   32
#define LINK_CUSTOM_EMOJI_MAX   8

typedef struct {
    uint16_t  custom_id;           /* LINK_CUSTOM + offset             */
    char      name[LINK_CUSTOM_NAME_MAX];
    char      emoji[LINK_CUSTOM_EMOJI_MAX];
    uint8_t   default_data[LINK_CUSTOM_DATA_MAX];
} NeonLinkCustomSignal;

/* ─────────────────────────────────────────────────
 *  TRANSPORT QATLAMLARI
 *  Asosiy kanal yo'q bo'lsa — fallback
 * ───────────────────────────────────────────────── */
typedef enum {
    LINK_TRANSPORT_NEON  = 0,  /* NeonOS tarmoq (asosiy, E2EE)        */
    LINK_TRANSPORT_SMS   = 1,  /* SMS (offline fallback)               */
    LINK_TRANSPORT_BLE   = 2,  /* Bluetooth LE (yaqin masofa)          */
    LINK_TRANSPORT_PUSH  = 3,  /* Push notification (uyqu rejimi)      */
} NeonLinkTransport;

/* ─────────────────────────────────────────────────
 *  RATE LIMIT  (spam himoya)
 * ───────────────────────────────────────────────── */
#define LINK_RATE_WINDOW_MS   60000   /* 1 daqiqa                      */
#define LINK_RATE_MAX           20    /* daqiqasiga max 20 signal       */
#define LINK_URGENT_RATE_MAX     3    /* URGENT signali — max 3/daqiqa  */

typedef struct {
    uint64_t window_start;
    int      count;
    int      urgent_count;
} NeonLinkRateLimit;

/* ─────────────────────────────────────────────────
 *  LINK KONTEKST
 * ───────────────────────────────────────────────── */
#define LINK_MAX_CUSTOM_SIGNALS  32
#define LINK_HISTORY_MAX        200

typedef struct {
    NeonIDStr              my_id;

    /* Session kalit — Kyber-1024 */
    uint8_t                session_key[32];
    uint32_t               seq_counter;    /* har signal uchun oshadi   */

    /* Custom signallar */
    NeonLinkCustomSignal   custom_signals[LINK_MAX_CUSTOM_SIGNALS];
    int                    custom_count;

    /* Yuborilgan/qabul qilingan tarix */
    NeonLinkPacket         history[LINK_HISTORY_MAX];
    int                    history_count;

    /* Rate limit */
    NeonLinkRateLimit      rate_limit;

    /* Transport sozlamalari */
    NeonLinkTransport      preferred_transport;
    bool                   sms_fallback_enabled;
    char                   sms_number[20];  /* SMS fallback raqami      */
    bool                   ble_enabled;

    /* Callback'lar */
    void (*on_signal_received)(const NeonLinkPacket *pkt,
                                NeonLinkSignalType type,
                                const char *custom_name);
    void (*on_ack_received)(const uint8_t signal_id[LINK_SIGNAL_ID_LEN]);
    void (*on_transport_fallback)(NeonLinkTransport from,
                                   NeonLinkTransport to);
} NeonLinkCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_link_init(NeonLinkCtx *ctx, NeonIDStr my_id);
void neon_link_destroy(NeonLinkCtx *ctx);

/* Signal yuborish */
int  neon_link_send(NeonLinkCtx *ctx,
                     NeonIDStr to_id,
                     NeonLinkSignalType type,
                     const uint8_t *custom_data,  /* NULL = standart    */
                     uint8_t custom_len,
                     bool request_ack);

/* Tezkor yordamchi — tez chaqirish */
static inline int neon_link_urgent(NeonLinkCtx *ctx, NeonIDStr to_id) {
    return neon_link_send(ctx, to_id, LINK_URGENT, NULL, 0, true);
}
static inline int neon_link_yes(NeonLinkCtx *ctx, NeonIDStr to_id) {
    return neon_link_send(ctx, to_id, LINK_YES, NULL, 0, false);
}
static inline int neon_link_no(NeonLinkCtx *ctx, NeonIDStr to_id) {
    return neon_link_send(ctx, to_id, LINK_NO, NULL, 0, false);
}
static inline int neon_link_coming(NeonLinkCtx *ctx, NeonIDStr to_id) {
    return neon_link_send(ctx, to_id, LINK_COMING, NULL, 0, false);
}
static inline int neon_link_ping(NeonLinkCtx *ctx, NeonIDStr to_id) {
    return neon_link_send(ctx, to_id, LINK_PING, NULL, 0, true);
}

/* Custom signal qo'shish */
int  neon_link_add_custom(NeonLinkCtx *ctx,
                           const char *name, const char *emoji,
                           const uint8_t default_data[LINK_CUSTOM_DATA_MAX],
                           NeonLinkCustomSignal *signal_out);

/* Qabul qilish */
int  neon_link_receive(NeonLinkCtx *ctx, const NeonLinkPacket *raw_pkt);

/* ACK yuborish */
int  neon_link_ack(NeonLinkCtx *ctx,
                    const uint8_t signal_id[LINK_SIGNAL_ID_LEN],
                    NeonIDStr to_id);

/* Transport sozlash */
int  neon_link_set_transport(NeonLinkCtx *ctx,
                               NeonLinkTransport preferred);
int  neon_link_set_sms_fallback(NeonLinkCtx *ctx,
                                  bool enabled, const char *number);

/* Event loop */
int  neon_link_poll(NeonLinkCtx *ctx);

/* Tarix */
int  neon_link_get_history(const NeonLinkCtx *ctx,
                             NeonIDStr peer_id,
                             const NeonLinkPacket **out, int *count_out);

#endif /* NEON_LINK_H */
