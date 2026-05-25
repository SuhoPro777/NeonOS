/*
 * userland/comms/sync/neon_sync.h — NeonSync
 *
 * Qurilmalar orasida uzluksiz aloqa.
 *
 * G'oya:
 *   Bitta suhbat — barcha qurilmalarda jonli.
 *   Telefon → PC → wearable → boshqa device.
 *   Hech narsa uzilmaydi. Hech narsa qayta boshlanmaydi.
 *
 * Nima sinxronlanadi:
 *   • Barcha suhbatlar (E2EE holatida)
 *   • Presence holati
 *   • Room a'zoliging
 *   • Circle kalitlari
 *   • Memory (ixtiyoriy)
 *   • Vault (device-bound emas bo'lsa)
 *   • O'qilgan/o'qilmagan belgilar
 *
 * Xavfsizlik:
 *   ✔ Sync channel: Kyber-1024 + Dilithium-5
 *   ✔ Server sync ma'lumotini o'qiy olmaydi
 *   ✔ Qurilma autentifikatsiyasi — faqat ruxsat berilgan
 *   ✔ "Untrusted device" rejimi — cheklangan sinxronizatsiya
 *   ✔ Qurilma o'chirilsa → uning kaliti bekor qilinadi
 */

#ifndef NEON_SYNC_H
#define NEON_SYNC_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  QURILMA TURLARI
 * ───────────────────────────────────────────────── */
typedef enum {
    DEVICE_TYPE_PHONE    = 0,
    DEVICE_TYPE_PC       = 1,
    DEVICE_TYPE_TABLET   = 2,
    DEVICE_TYPE_WEARABLE = 3,
    DEVICE_TYPE_OTHER    = 4,
} NeonDeviceType;

/* ─────────────────────────────────────────────────
 *  QURILMA
 * ───────────────────────────────────────────────── */
#define DEVICE_ID_LEN       16
#define DEVICE_NAME_MAX     64
#define DEVICE_MODEL_MAX    64

typedef struct {
    uint8_t         id[DEVICE_ID_LEN];
    char            name[DEVICE_NAME_MAX];
    char            model[DEVICE_MODEL_MAX];
    NeonDeviceType  type;

    /* Qurilma kaliti (Kyber-1024) */
    uint8_t         kyber_pk[1568];
    uint8_t         sign_pk[32];     /* Ed25519 — qurilma imzosi        */

    uint64_t        registered_at;
    uint64_t        last_seen;
    bool            trusted;
    bool            active;

    /* Cheklangan qurilma (untrusted) */
    bool            limited_sync;    /* faqat asosiy ma'lumotlar        */
} NeonSyncDevice;

/* ─────────────────────────────────────────────────
 *  SINXRONIZATSIYA TURLARI
 * ───────────────────────────────────────────────── */
typedef enum {
    SYNC_TYPE_MESSAGE     = 0,  /* yangi/o'zgargan xabar              */
    SYNC_TYPE_READ_STATE  = 1,  /* o'qildi belgisi                    */
    SYNC_TYPE_PRESENCE    = 2,  /* holat o'zgarishi                   */
    SYNC_TYPE_CONTACT     = 3,  /* kontakt o'zgarishi                 */
    SYNC_TYPE_CIRCLE_KEY  = 4,  /* Circle kalit rotation              */
    SYNC_TYPE_MEMORY      = 5,  /* Memory yozuvi (ixtiyoriy)          */
    SYNC_TYPE_SETTINGS    = 6,  /* sozlamalar                         */
    SYNC_TYPE_DEVICE      = 7,  /* qurilma qo'shildi/chiqarildi       */
} NeonSyncType;

/* ─────────────────────────────────────────────────
 *  SINXRONIZATSIYA PAKETI
 *  Server faqat shifrlangan blob ko'radi
 * ───────────────────────────────────────────────── */
#define SYNC_PKT_ID_LEN  16

typedef struct {
    uint8_t      pkt_id[SYNC_PKT_ID_LEN];
    NeonSyncType type;
    uint64_t     timestamp;
    uint64_t     seq;              /* monotonic — tartib kafolati       */

    uint8_t      from_device[DEVICE_ID_LEN];
    uint8_t      to_device[DEVICE_ID_LEN];  /* ALL_DEVICES = {0xFF...}  */

    /* Shifrlangan payload */
    uint8_t     *ciphertext;
    size_t       ct_len;
    uint8_t      mac[16];

    /* Qurilma imzosi */
    uint8_t      device_sig[64];   /* Ed25519                          */
} NeonSyncPacket;

/* ─────────────────────────────────────────────────
 *  DELTA SINXRONIZATSIYA
 *  Faqat o'zgarganlar yuboriladi — bandwidth tejash
 * ───────────────────────────────────────────────── */
typedef struct {
    uint64_t  last_sync_seq;       /* bu qurilma qaysi seq gacha biladi */
    uint64_t  last_sync_time;
    uint32_t  pending_count;       /* server da kutayotgan paketlar     */
} NeonSyncState;

/* ─────────────────────────────────────────────────
 *  KONFLIK YECHIMLASH STRATEGIYASI
 *  Bir vaqtda ikki qurilmada o'zgarsa
 * ───────────────────────────────────────────────── */
typedef enum {
    SYNC_CONFLICT_LATEST_WINS = 0,  /* timestamp kattasi g'alaba qiladi */
    SYNC_CONFLICT_MERGE       = 1,  /* qo'shib yuboriladi               */
    SYNC_CONFLICT_MANUAL      = 2,  /* foydalanuvchi qaror qiladi       */
} NeonSyncConflictStrategy;

/* ─────────────────────────────────────────────────
 *  SYNC KONTEKST
 * ───────────────────────────────────────────────── */
#define SYNC_MAX_DEVICES   8
#define SYNC_QUEUE_MAX   512

typedef struct {
    NeonIDStr               my_id;
    uint8_t                 my_device_id[DEVICE_ID_LEN];

    /* Ro'yxatdagi qurilmalar */
    NeonSyncDevice          devices[SYNC_MAX_DEVICES];
    int                     device_count;

    /* Joriy holat */
    NeonSyncState           state;
    NeonSyncConflictStrategy conflict_strategy;

    /* Yuborish navbati */
    NeonSyncPacket         *out_queue[SYNC_QUEUE_MAX];
    int                     out_count;

    /* Qabul qilish navbati */
    NeonSyncPacket         *in_queue[SYNC_QUEUE_MAX];
    int                     in_count;

    /* Sozlamalar */
    bool sync_messages;
    bool sync_presence;
    bool sync_memory;      /* Memory sinxronizatsiyasi (ixtiyoriy)    */
    bool sync_vault;       /* Vault (device-bound=false bo'lsa)       */

    /* Callback'lar */
    void (*on_sync_received)(const NeonSyncPacket *pkt, const void *data);
    void (*on_device_added)(const NeonSyncDevice *device);
    void (*on_device_removed)(const uint8_t device_id[DEVICE_ID_LEN]);
    void (*on_conflict)(NeonSyncType type, const void *local,
                        const void *remote);
} NeonSyncCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_sync_init(NeonSyncCtx *ctx, NeonIDStr my_id,
                     const uint8_t device_id[DEVICE_ID_LEN]);
void neon_sync_destroy(NeonSyncCtx *ctx);

/* Qurilma boshqaruvi */
int  neon_sync_register_device(NeonSyncCtx *ctx,
                                 const NeonSyncDevice *device);
int  neon_sync_remove_device(NeonSyncCtx *ctx,
                               const uint8_t device_id[DEVICE_ID_LEN]);
int  neon_sync_trust_device(NeonSyncCtx *ctx,
                              const uint8_t device_id[DEVICE_ID_LEN]);

/* Ma'lumot yuborish (boshqa qurilmalarga) */
int  neon_sync_push(NeonSyncCtx *ctx, NeonSyncType type,
                     const void *data, size_t data_len,
                     const uint8_t target_device[DEVICE_ID_LEN]); /* NULL=all */

/* Serverdan yangilanishlarni yuklash */
int  neon_sync_pull(NeonSyncCtx *ctx);

/* Paket qayta ishlash */
int  neon_sync_process(NeonSyncCtx *ctx, const NeonSyncPacket *pkt);

/* Delta: qaysi paketlar yetib kelmagan */
int  neon_sync_get_missing(NeonSyncCtx *ctx,
                             uint64_t from_seq, uint64_t to_seq,
                             NeonSyncPacket **out, int *count_out);

/* Event loop */
int  neon_sync_poll(NeonSyncCtx *ctx);

/* To'liq resync — yangi qurilma uchun */
int  neon_sync_full_resync(NeonSyncCtx *ctx,
                             const uint8_t from_device[DEVICE_ID_LEN]);

#endif /* NEON_SYNC_H */
