/*
 * userland/comms/call/neoncall.h — NeonCall
 *
 * WebRTC-based audio/video call over NeonID.
 *
 * Arxitektura:
 *   Client A ──[signal]──▶ Signaling Server ──[signal]──▶ Client B
 *   Client A ◀────────── P2P (WebRTC) ──────────────────▶ Client B
 *   (NAT muammo bo'lsa: TURN relay server orqali)
 *
 * Xavfsizlik:
 *   ✔ Har call uchun yangi ephemeral X25519 kalit (PFS)
 *   ✔ Audio/video SRTP orqali shifrlangan
 *   ✔ Signaling channel: neon_frame_seal() bilan
 *   ✔ Server audio/video eshitmaydi (server blind)
 *   ✔ Session expiration — call tugaganidan keyin kalit yo'q qilinadi
 *   ✔ Rate limiting: sekundiga 1 ta call invite (anti-spam)
 *   ✔ Unknown caller → request mode (auto-reject o'chirilgan bo'lmasa)
 *   ✔ Anti-spoofing: device key verification
 */

#ifndef NEON_CALL_H
#define NEON_CALL_H

#include "../core/neon_comm.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  CALL HOLATI
 * ───────────────────────────────────────────────── */
typedef enum {
    CALL_STATE_IDLE        = 0,
    CALL_STATE_CALLING     = 1,   /* chiquvchi — javob kutilmoqda   */
    CALL_STATE_RINGING     = 2,   /* kiruvchi — foydalanuvchi qaror  */
    CALL_STATE_CONNECTING  = 3,   /* WebRTC ICE jarayoni             */
    CALL_STATE_ACTIVE      = 4,   /* call davom etmoqda              */
    CALL_STATE_ENDED       = 5,
    CALL_STATE_FAILED      = 6,
    CALL_STATE_REJECTED    = 7,
} NeonCallState;

typedef enum {
    CALL_TYPE_AUDIO = 1,
    CALL_TYPE_VIDEO = 2,
} NeonCallType;

/* ─────────────────────────────────────────────────
 *  ICE CANDIDATE  (WebRTC NAT traversal)
 * ───────────────────────────────────────────────── */
#define ICE_CANDIDATE_MAX_LEN  512
#define ICE_MAX_CANDIDATES      16

typedef struct {
    char     candidate[ICE_CANDIDATE_MAX_LEN];
    char     sdp_mid[32];
    uint32_t sdp_mline_index;
} IceCandidate;

/* ─────────────────────────────────────────────────
 *  SDP  (Session Description Protocol)
 *  WebRTC offer/answer uchun
 * ───────────────────────────────────────────────── */
#define SDP_MAX_LEN  4096

typedef enum { SDP_OFFER = 1, SDP_ANSWER = 2 } SdpType;

typedef struct {
    SdpType type;
    char    sdp[SDP_MAX_LEN];
} NeonSdp;

/* ─────────────────────────────────────────────────
 *  CALL SESSIYASI
 * ───────────────────────────────────────────────── */
#define CALL_ID_LEN  16

typedef struct {
    uint8_t       call_id[CALL_ID_LEN];     /* noyob call identifikator */
    NeonID        local_id;
    NeonID        remote_id;
    NeonCallType  type;
    NeonCallState state;
    bool          is_outgoing;
    uint64_t      started_at;               /* unix ms                  */
    uint64_t      connected_at;
    uint64_t      ended_at;

    /* E2EE: har call uchun yangi kalit */
    NeonKeyPair   ephemeral_kp;             /* bir martalik             */
    NeonSession   e2ee_session;             /* audio shifrlash uchun    */

    /* WebRTC state */
    NeonSdp       local_sdp;
    NeonSdp       remote_sdp;
    IceCandidate  local_ice[ICE_MAX_CANDIDATES];
    IceCandidate  remote_ice[ICE_MAX_CANDIDATES];
    int           local_ice_count;
    int           remote_ice_count;

    /* Audio/Video stats */
    uint64_t      bytes_sent;
    uint64_t      bytes_recv;
    uint32_t      rtt_ms;                   /* round-trip time          */
    uint32_t      bitrate_kbps;
} NeonCallSession;

/* ─────────────────────────────────────────────────
 *  RATE LIMITER  (anti-spam)
 * ───────────────────────────────────────────────── */
typedef struct {
    uint64_t last_invite_time;   /* unix ms */
    int      invites_in_window;
    uint64_t window_start;
} CallRateLimit;

#define CALL_RATE_WINDOW_MS    10000   /* 10 sekund                  */
#define CALL_RATE_MAX_INVITES      3   /* 10 sekundda max 3 ta invite */

/* ─────────────────────────────────────────────────
 *  CALL KONTEKST
 * ───────────────────────────────────────────────── */
typedef struct {
    NeonID         my_id;
    NeonKeyPair    identity_kp;
    int            signal_fd;      /* signaling server socket */
    NeonSession    signal_session; /* server bilan shifrlash  */

    NeonCallSession current;       /* hozirgi call (bitta vaqtda) */
    bool            in_call;

    CallRateLimit   rate_limit;

    /* TURN server ma'lumotlari (relay fallback) */
    char     turn_host[128];
    uint16_t turn_port;
    char     turn_username[64];
    char     turn_password[64];    /* TURN credential — xavfsiz saqlanadi */

    /* Callback'lar (UI uchun) */
    void (*on_incoming_call)(NeonID from_id, NeonCallType type);
    void (*on_call_state_changed)(NeonCallState new_state);
    void (*on_error)(int error_code, const char *msg);
} NeonCall;

/*
 * SIGNALING FRAME  (wire format)
 *
 * Server faqat type va ID'larni ko'radi.
 * ICE/SDP ma'lumotlari shifrlangan.
 *
 * NeonID: from_id/to_id endi char[9] (base62 + null)
 */
typedef struct __attribute__((packed)) {
    uint32_t type;                      /* NeonCommType              */
    uint32_t payload_len;
    char     from_id[NEONID_STR_SIZE];  /* "A3k9Xm2Q\0" (9 bayt)   */
    char     to_id[NEONID_STR_SIZE];    /* "B7mK4nQx\0" (9 bayt)   */
    uint8_t  call_id[CALL_ID_LEN];
    /* keyin: encrypted payload */
} CallSignalHeader;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

/* Initializatsiya */
int  neoncall_init(NeonCall *nc, NeonID my_id,
                   const char *signal_host, uint16_t signal_port,
                   const char *turn_host,   uint16_t turn_port,
                   const char *turn_user,   const char *turn_pass);
void neoncall_destroy(NeonCall *nc);

/* Serverga ulanish */
int  neoncall_connect(NeonCall *nc);

/* Chiquvchi call */
int  neoncall_dial(NeonCall *nc, NeonID target_id, NeonCallType type);

/* Kiruvchi call qabul qilish / rad etish */
int  neoncall_accept(NeonCall *nc);
int  neoncall_reject(NeonCall *nc);

/* Call yakunlash */
int  neoncall_hangup(NeonCall *nc);

/* Signaling eventlarini qayta ishlash (event loop) */
int  neoncall_poll(NeonCall *nc);

/* Call sessiyasi ma'lumoti */
uint64_t neoncall_duration_ms(const NeonCall *nc);

/* TURN ma'lumotlarini yangilash */
void neoncall_update_turn(NeonCall *nc,
                          const char *host, uint16_t port,
                          const char *user, const char *pass);

#endif /* NEON_CALL_H */
