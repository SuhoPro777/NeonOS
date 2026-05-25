/*
 * userland/comms/rooms/neon_rooms.h — NeonRooms
 *
 * Doimiy ochiq audio fazolar — "always-on presence".
 *
 * G'oya:
 *   Call boshlanmaydi — siz xonaga "kirib chiqasiz".
 *   Xona har doim ochiq. Kim bor — ko'rinadi.
 *   Xuddi bir idorada ishlayotgandek his.
 *
 * Turlari:
 *   • dev_room    — kod yozayotganlar uchun
 *   • study_room  — jimgina ishlash
 *   • chill_room  — erkin suhbat
 *   • private     — faqat taklif bilan
 *
 * Xavfsizlik:
 *   ✔ Har xona alohida Kyber-1024 session key
 *   ✔ Audio OPUS + ChaCha20-Poly1305 real-time shifrlash
 *   ✔ Server audio eshitmaydi — faqat relay qiladi
 *   ✔ Xona kaliti har 10 daqiqada rotate bo'ladi (PFS)
 *   ✔ "Mute all" — server tomondan emas, kalit yo'q qilinadi
 *   ✔ Post-quantum: Kyber-1024 (NIST FIPS 203)
 */

#ifndef NEON_ROOMS_H
#define NEON_ROOMS_H

#include "../core/neon_comm.h"
#include "../core/neonid.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  XONA TURLARI
 * ───────────────────────────────────────────────── */
typedef enum {
    ROOM_TYPE_DEV     = 0,   /* ishlab chiqarish xonasi              */
    ROOM_TYPE_STUDY   = 1,   /* o'qish — audio ixtiyoriy             */
    ROOM_TYPE_CHILL   = 2,   /* erkin muloqot                        */
    ROOM_TYPE_PRIVATE = 3,   /* faqat taklif bilan                   */
    ROOM_TYPE_FOCUS   = 4,   /* mutlaq sukunat — faqat presence      */
    ROOM_TYPE_CUSTOM  = 5,
} NeonRoomType;

/* ─────────────────────────────────────────────────
 *  XONA A'ZOSI HOLATI
 * ───────────────────────────────────────────────── */
typedef enum {
    MEMBER_ACTIVE    = 0,    /* gapirmoqda                           */
    MEMBER_LISTENING = 1,    /* eshitmoqda, gapirayotgan yo'q        */
    MEMBER_MUTED     = 2,    /* o'zi o'chirdi (mic off)              */
    MEMBER_AWAY      = 3,    /* xonada, lekin klaviatura faol emas   */
} NeonRoomMemberState;

/* ─────────────────────────────────────────────────
 *  A'ZO
 * ───────────────────────────────────────────────── */
#define ROOM_DISPLAY_NAME_MAX  64

typedef struct {
    NeonIDStr            peer_id;
    char                 display_name[ROOM_DISPLAY_NAME_MAX];
    NeonRoomMemberState  state;
    uint64_t             joined_at;
    float                audio_level;  /* 0.0–1.0, real-time            */
    bool                 has_video;
} NeonRoomMember;

/* ─────────────────────────────────────────────────
 *  XONA (ROOM)
 * ───────────────────────────────────────────────── */
#define ROOM_ID_LEN       16
#define ROOM_NAME_MAX     64
#define ROOM_MAX_MEMBERS  50

/* Kalit rotation: har 10 daqiqada PFS uchun */
#define ROOM_KEY_ROTATION_MS  (10 * 60 * 1000)

typedef struct {
    uint8_t        room_id[ROOM_ID_LEN];
    char           name[ROOM_NAME_MAX];
    NeonRoomType   type;
    NeonIDStr      owner_id;

    /* Shifrlash — Kyber-1024 session key */
    uint8_t        session_key[32];      /* ChaCha20-Poly1305 uchun      */
    uint8_t        kyber_ct[1568];       /* Kyber-1024 ciphertext        */
    uint64_t       key_established_at;
    uint64_t       next_key_rotation;

    /* A'zolar */
    NeonRoomMember members[ROOM_MAX_MEMBERS];
    int            member_count;

    /* Xona sozlamalari */
    bool           always_on;           /* serverdagi doimiy xona        */
    bool           requires_invite;     /* private xona                  */
    uint32_t       max_members;
    uint64_t       created_at;
} NeonRoom;

/* ─────────────────────────────────────────────────
 *  AUDIO FRAME  (real-time)
 *  OPUS codec → ChaCha20-Poly1305 → server relay
 * ───────────────────────────────────────────────── */
#define AUDIO_FRAME_MAX_BYTES  1500   /* MTU safe                        */
#define AUDIO_SAMPLE_RATE      48000
#define AUDIO_CHANNELS         1      /* mono (stereo ixtiyoriy)         */
#define AUDIO_FRAME_MS         20     /* 20ms chunks = 60fps audio       */

typedef struct {
    uint8_t  room_id[ROOM_ID_LEN];
    uint64_t seq;                     /* monotonic, replay himoya        */
    uint32_t timestamp_ms;
    uint8_t  encrypted_audio[AUDIO_FRAME_MAX_BYTES];
    uint16_t enc_len;
    uint8_t  mac[16];                 /* Poly1305                        */
    NeonIDStr sender_id;
} NeonAudioFrame;

/* ─────────────────────────────────────────────────
 *  ROOMS KONTEKST
 * ───────────────────────────────────────────────── */
#define ROOMS_MAX_JOINED  10          /* bir vaqtda nechta xona          */

typedef struct {
    NeonIDStr  my_id;
    NeonRoom   joined_rooms[ROOMS_MAX_JOINED];
    int        joined_count;

    /* Audio I/O */
    bool       mic_enabled;
    bool       speaker_enabled;
    float      mic_gain;
    float      noise_suppression;

    /* Aktiv xona (bir vaqtda faqat bitta xonada gapirish) */
    uint8_t    active_room_id[ROOM_ID_LEN];
    bool       in_active_room;

    /* Callback'lar */
    void (*on_member_join)(const uint8_t room_id[ROOM_ID_LEN],
                            const NeonRoomMember *member);
    void (*on_member_leave)(const uint8_t room_id[ROOM_ID_LEN],
                             NeonIDStr peer_id);
    void (*on_member_state_changed)(const uint8_t room_id[ROOM_ID_LEN],
                                     NeonIDStr peer_id,
                                     NeonRoomMemberState state);
    void (*on_audio_frame)(const NeonAudioFrame *frame,
                            const uint8_t *pcm_data, size_t pcm_len);
    void (*on_key_rotated)(const uint8_t room_id[ROOM_ID_LEN]);
} NeonRoomsCtx;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

int  neon_rooms_init(NeonRoomsCtx *ctx, NeonIDStr my_id);
void neon_rooms_destroy(NeonRoomsCtx *ctx);

/* Xona boshqaruvi */
int  neon_room_create(NeonRoomsCtx *ctx, const char *name,
                       NeonRoomType type, NeonRoom *room_out);
int  neon_room_join(NeonRoomsCtx *ctx,
                     const uint8_t room_id[ROOM_ID_LEN]);
int  neon_room_leave(NeonRoomsCtx *ctx,
                      const uint8_t room_id[ROOM_ID_LEN]);
int  neon_room_invite(NeonRoomsCtx *ctx,
                       const uint8_t room_id[ROOM_ID_LEN],
                       NeonIDStr peer_id);

/* Audio */
int  neon_room_send_audio(NeonRoomsCtx *ctx,
                           const uint8_t room_id[ROOM_ID_LEN],
                           const uint8_t *pcm, size_t pcm_len);
int  neon_room_set_mic(NeonRoomsCtx *ctx, bool enabled);
int  neon_room_set_state(NeonRoomsCtx *ctx,
                          const uint8_t room_id[ROOM_ID_LEN],
                          NeonRoomMemberState state);

/* Event loop */
int  neon_rooms_poll(NeonRoomsCtx *ctx);

/* Kalit rotation (avtomatik chaqiriladi, manual ham mumkin) */
int  neon_room_rotate_key(NeonRoomsCtx *ctx,
                           const uint8_t room_id[ROOM_ID_LEN]);

/* Ma'lumot olish */
const NeonRoom *neon_room_get(const NeonRoomsCtx *ctx,
                               const uint8_t room_id[ROOM_ID_LEN]);

#endif /* NEON_ROOMS_H */
