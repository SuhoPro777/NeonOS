/*
 * userland/comms/presence/neon_presence.h — NeonPresence
 *
 * "Yangi turdagi kommunikatsiya OS" — holat tizimi.
 *
 * Bu oddiy online/offline emas.
 * Foydalanuvchining "borligini" real vaqtda his qilish mumkin:
 *   — Yozmayapti, lekin "o'ylayapti"
 *   — Mavjud, lekin fokus rejimida
 *   — Ko'rinmas, lekin faol
 *
 * Xavfsizlik:
 *   ✔ Presence ma'lumoti E2EE — server faqat shifrlangan blob ko'radi
 *   ✔ Har Circle uchun alohida presence kanal
 *   ✔ Invisible rejim: hech kim "online" ko'rmaydi
 *   ✔ "Thinking" signali faqat ruxsat berilgan kontaktlarga ko'rinadi
 *   ✔ Post-quantum: Kyber-1024 kanal shifrlash
 *
 * MUHIM: Presence intentional — siz nazorat qilasiz, tizim emas.
 */

#ifndef NEON_PRESENCE_H
#define NEON_PRESENCE_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  HOLAT TURLARI  (NeonPresence States)
 *  Discord/WhatsApp dan tubdan farqli — yangi paradigma
 * ───────────────────────────────────────────────── */
typedef enum {
    /* Asosiy mavjudlik holatlari */
    PRESENCE_AVAILABLE      = 0,   /* ochiq, muloqotga tayyor            */
    PRESENCE_FOCUS          = 1,   /* ishda, faqat muhim xabarlar        */
    PRESENCE_DO_NOT_DISTURB = 2,   /* hech narsa o'tmaydi                */
    PRESENCE_INVISIBLE      = 3,   /* hech kim bilmaydi                  */
    PRESENCE_OFFLINE        = 4,   /* haqiqatan ulanmagan                */

    /* YANGI — nozik holat signallari */
    PRESENCE_THINKING       = 5,   /* online, lekin o'ylayapti           */
    PRESENCE_LISTENING      = 6,   /* audio xonada, lekin gapirmayapti   */
    PRESENCE_DEEP_WORK      = 7,   /* mutlaq joy etmasin                 */
    PRESENCE_BE_RIGHT_BACK  = 8,   /* 5 daqiqadan kam ketadi             */
    PRESENCE_AWAY           = 9,   /* uzoqroq vaqt yo'q                  */
    PRESENCE_IN_CALL        = 10,  /* NeonCall yoki NeonRoom'da          */
    PRESENCE_CUSTOM         = 11,  /* foydalanuvchi o'z statusini yozadi */
} NeonPresenceState;

/* ─────────────────────────────────────────────────
 *  RUXSAT DARAJALARI
 *  Kim qaysi holatingizni ko'ra oladi
 * ───────────────────────────────────────────────── */
typedef enum {
    PRESENCE_VIS_ALL        = 0,   /* barcha Circle'lar                  */
    PRESENCE_VIS_CIRCLES    = 1,   /* faqat siz qo'shgan Circle'lar      */
    PRESENCE_VIS_CLOSE      = 2,   /* faqat "close" belgilangan kontakt  */
    PRESENCE_VIS_NOBODY     = 3,   /* hech kim (invisible mode)          */
} NeonPresenceVisibility;

/* ─────────────────────────────────────────────────
 *  HOLAT MA'LUMOTI
 * ───────────────────────────────────────────────── */
#define PRESENCE_STATUS_MAX  128   /* custom status matn uzunligi        */
#define PRESENCE_EMOJI_MAX    8    /* unicode emoji (UTF-8)              */

typedef struct {
    NeonPresenceState      state;
    NeonPresenceVisibility visibility;

    /* Custom status (ixtiyoriy) */
    char   status_text[PRESENCE_STATUS_MAX];
    char   status_emoji[PRESENCE_EMOJI_MAX];

    /* Vaqt ma'lumotlari */
    uint64_t updated_at;           /* unix ms                            */
    uint64_t auto_away_after_ms;   /* 0 = o'chirilgan                   */
    uint64_t expires_at;           /* 0 = muddatsiz                      */

    /* "Thinking" signali — faqat aktiv yozish sessiyasida               */
    bool   is_typing;              /* xabar yozilayotgan (tezkor signal) */
    uint64_t typing_peer_id;       /* kim uchun yozilayapti              */
} NeonPresenceInfo;

/* ─────────────────────────────────────────────────
 *  SHIFRLANGAN PRESENCE PAKETI
 *  Server faqat shu formatni ko'radi — ichini bilmaydi
 * ───────────────────────────────────────────────── */
typedef struct {
    NeonIDStr  user_id;
    uint64_t   timestamp;
    uint8_t   *encrypted_presence; /* NeonPresenceInfo → E2EE            */
    size_t     enc_len;
    uint8_t    mac[16];            /* Poly1305                           */
} NeonPresencePacket;

/* ─────────────────────────────────────────────────
 *  PRESENCE KONTEKST
 * ───────────────────────────────────────────────── */
#define PRESENCE_MAX_SUBSCRIBERS  512  /* kuzatuvchi kontaktlar          */

typedef struct {
    NeonIDStr          my_id;
    NeonPresenceInfo   my_presence;

    /* Kuzatilayotgan kontaktlar va ularning holati */
    struct {
        NeonIDStr         peer_id;
        NeonPresenceInfo  info;
        uint64_t          last_seen;
        bool              subscribed;
    } peers[PRESENCE_MAX_SUBSCRIBERS];
    int peer_count;

    /* Callback — UI yangilash uchun */
    void (*on_peer_presence_changed)(NeonIDStr peer_id,
                                     const NeonPresenceInfo *info);
    void (*on_typing_start)(NeonIDStr peer_id);
    void (*on_typing_stop)(NeonIDStr peer_id);
} NeonPresenceCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_presence_init(NeonPresenceCtx *ctx, NeonIDStr my_id);
void neon_presence_destroy(NeonPresenceCtx *ctx);

/* O'z holatini o'rnatish */
int  neon_presence_set(NeonPresenceCtx *ctx,
                        NeonPresenceState state,
                        NeonPresenceVisibility vis,
                        const char *status_text,
                        const char *emoji);

/* Typing signal (250ms debounce ichida chaqiriladi) */
int  neon_presence_set_typing(NeonPresenceCtx *ctx,
                               NeonIDStr to_peer_id, bool is_typing);

/* Boshqa foydalanuvchini kuzatish / to'xtatish */
int  neon_presence_subscribe(NeonPresenceCtx *ctx, NeonIDStr peer_id);
int  neon_presence_unsubscribe(NeonPresenceCtx *ctx, NeonIDStr peer_id);

/* Serverdan yangilanishlarni qabul qilish */
int  neon_presence_poll(NeonPresenceCtx *ctx);

/* Presence ma'lumotini olish */
const NeonPresenceInfo *neon_presence_get_peer(NeonPresenceCtx *ctx,
                                                NeonIDStr peer_id);

/* Auto-away: faollik yo'q bo'lganda avtomatik o'zgartirish */
void neon_presence_tick(NeonPresenceCtx *ctx, uint64_t now_ms);

/* Holat nomini matn sifatida olish (UI uchun) */
const char *neon_presence_state_name(NeonPresenceState state);

#endif /* NEON_PRESENCE_H */
