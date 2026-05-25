/*
 * userland/comms/memory/neon_memory.h — NeonMemory
 *
 * Chat emas — "bilim qatlami".
 *
 * G'oya:
 *   Oddiy messengerlar xabarlarni saqlaydi.
 *   NeonMemory muloqotdan MA'NO chiqaradi va eslab qoladi.
 *
 *   "Sen kecha nima haqida gapirganding?"
 *   "Bu odam bilan oxirgi marta qanday muammo bo'lgan?"
 *   "Biz bu mavzuni qachon hal qilganmiz?"
 *
 * Bu — personal communication AI layer.
 * Server hech narsani bilmaydi. Hamma narsa local + E2EE.
 *
 * Xavfsizlik:
 *   ✔ Barcha xotira local qurilmada, shifrlangan (XChaCha20)
 *   ✔ Memory export/import faqat foydalanuvchi kaliti bilan
 *   ✔ Per-peer alohida xotira bo'limlari
 *   ✔ AI inference local (server ga ma'lumot ketmaydi)
 *   ✔ "Forget" buyrug'i — kriptografik o'chirish
 */

#ifndef NEON_MEMORY_H
#define NEON_MEMORY_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  XOTIRA TURLARI
 * ───────────────────────────────────────────────── */
typedef enum {
    MEM_TYPE_TOPIC       = 0,  /* mavzu / muhokama qilindi             */
    MEM_TYPE_DECISION    = 1,  /* qaror qabul qilindi                  */
    MEM_TYPE_CONFLICT    = 2,  /* muammo / kelishmovchilik             */
    MEM_TYPE_PROMISE     = 3,  /* va'da / majburiyat                   */
    MEM_TYPE_PREFERENCE  = 4,  /* shaxsiy xohish/yoqtirish            */
    MEM_TYPE_FACT        = 5,  /* muhim ma'lumot eslatib qolindi       */
    MEM_TYPE_EMOTION     = 6,  /* emotional moment                     */
    MEM_TYPE_EVENT       = 7,  /* uchrashuv / voqea                    */
    MEM_TYPE_CUSTOM      = 8,  /* foydalanuvchi qo'lda qo'shgan        */
} NeonMemoryType;

/* ─────────────────────────────────────────────────
 *  XOTIRA YOZUVI
 * ───────────────────────────────────────────────── */
#define MEMORY_TEXT_MAX    512
#define MEMORY_TAGS_MAX    8
#define MEMORY_TAG_LEN     32
#define MEMORY_ID_LEN      16

typedef struct {
    uint8_t        id[MEMORY_ID_LEN];
    NeonIDStr      peer_id;           /* kim bilan bog'liq              */
    NeonMemoryType type;

    /* Shifrlangan mazmun */
    char           summary[MEMORY_TEXT_MAX];   /* qisqacha xulosa       */
    char           detail[MEMORY_TEXT_MAX * 4]; /* to'liq tafsilot      */

    /* Teglar — qidirish uchun */
    char           tags[MEMORY_TAGS_MAX][MEMORY_TAG_LEN];
    int            tag_count;

    /* Vaqt */
    uint64_t       created_at;
    uint64_t       updated_at;
    uint64_t       expires_at;        /* 0 = muddatsiz                  */

    /* Ahamiyat darajasi */
    uint8_t        importance;        /* 1–10                           */
    bool           pinned;            /* muhim, o'chirilmasin            */

    /* Manba xabarlar (ixtiyoriy) */
    uint8_t        source_msg_ids[8][16];
    int            source_count;
} NeonMemoryEntry;

/* ─────────────────────────────────────────────────
 *  PEER XOTIRA PROFILI
 *  Har kontakt uchun alohida xotira bo'limi
 * ───────────────────────────────────────────────── */
#define MEMORY_MAX_PER_PEER  256

typedef struct {
    NeonIDStr        peer_id;
    char             peer_alias[64];

    NeonMemoryEntry  entries[MEMORY_MAX_PER_PEER];
    int              entry_count;

    /* Oxirgi muloqot xulosasi */
    char             last_summary[MEMORY_TEXT_MAX];
    uint64_t         last_interaction;

    /* Xotira statistikasi */
    uint32_t         total_memories;
    uint32_t         active_memories;
} NeonPeerMemory;

/* ─────────────────────────────────────────────────
 *  QIDIRUV NATIJASI
 * ───────────────────────────────────────────────── */
#define MEMORY_SEARCH_MAX_RESULTS  20

typedef struct {
    const NeonMemoryEntry *entries[MEMORY_SEARCH_MAX_RESULTS];
    int                    count;
    float                  relevance[MEMORY_SEARCH_MAX_RESULTS];
} NeonMemorySearchResult;

/* ─────────────────────────────────────────────────
 *  MEMORY KONTEKST
 * ───────────────────────────────────────────────── */
#define MEMORY_MAX_PEERS  200

typedef struct {
    NeonIDStr      my_id;

    /* Local shifrlangan saqlash */
    uint8_t        storage_key[32];   /* XChaCha20 key — faqat local    */
    char           storage_path[256]; /* ~/.neonos/memory/<id>.enc       */

    /* Peer xotiralari */
    NeonPeerMemory peers[MEMORY_MAX_PEERS];
    int            peer_count;

    /* Global xotira (Circle'lar, umumiy voqealar) */
    NeonMemoryEntry global[256];
    int             global_count;

    /* Auto-extract sozlamalari */
    bool           auto_extract;      /* xabarlardan avtomatik xotira    */
    uint8_t        extract_threshold; /* qaysi ahamiyatdan saqlash (1-10)*/
} NeonMemoryCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_memory_init(NeonMemoryCtx *ctx, NeonIDStr my_id,
                       const char *storage_path,
                       const uint8_t storage_key[32]);
void neon_memory_destroy(NeonMemoryCtx *ctx);

/* Xotira qo'shish */
int  neon_memory_add(NeonMemoryCtx *ctx,
                      NeonIDStr peer_id,
                      NeonMemoryType type,
                      const char *summary,
                      const char *detail,
                      uint8_t importance);

/* Xabardan avtomatik xotira chiqarish (AI layer) */
int  neon_memory_extract_from_message(NeonMemoryCtx *ctx,
                                        NeonIDStr peer_id,
                                        const char *message_text,
                                        uint64_t timestamp);

/* Qidirish */
int  neon_memory_search(const NeonMemoryCtx *ctx,
                         const char *query,
                         NeonIDStr peer_id,         /* NULL_ID = hammasi */
                         NeonMemorySearchResult *out);

/* Tabiiy til so'rovi: "kecha nima haqida gapirgandik?" */
int  neon_memory_query(const NeonMemoryCtx *ctx,
                        const char *natural_query,
                        NeonIDStr peer_id,
                        char *answer_out, size_t answer_max);

/* O'chirish — kriptografik: kalit o'chiriladi */
int  neon_memory_forget(NeonMemoryCtx *ctx,
                         const uint8_t entry_id[MEMORY_ID_LEN]);

int  neon_memory_forget_peer(NeonMemoryCtx *ctx, NeonIDStr peer_id);
int  neon_memory_forget_all(NeonMemoryCtx *ctx);

/* Saqlash/yuklash (shifrlangan) */
int  neon_memory_save(NeonMemoryCtx *ctx);
int  neon_memory_load(NeonMemoryCtx *ctx);

/* Export/import (faqat foydalanuvchi kaliti bilan) */
int  neon_memory_export(const NeonMemoryCtx *ctx,
                         const char *password,
                         uint8_t **out, size_t *out_len);
int  neon_memory_import(NeonMemoryCtx *ctx,
                         const uint8_t *data, size_t data_len,
                         const char *password);

/* Peer xotirasini ko'rish */
const NeonPeerMemory *neon_memory_get_peer(const NeonMemoryCtx *ctx,
                                            NeonIDStr peer_id);

/* Xulosa — "bu odam bilan munosabat tarixi" */
int  neon_memory_peer_summary(const NeonMemoryCtx *ctx,
                                NeonIDStr peer_id,
                                char *summary_out, size_t max_len);

#endif /* NEON_MEMORY_H */
