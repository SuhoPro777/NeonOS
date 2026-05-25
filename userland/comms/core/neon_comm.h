/*
 * userland/comms/core/neon_comm.h — NeonOS Communication Suite v2
 *
 * Barcha modullar uchun umumiy tiplar:
 *   NeonID  — 8-belgili base62 foydalanuvchi identifikatori (NeonID)
 *   NeonContact — kontakt tuzilmasi
 *   NeonCommSession — shifrlangan ulanish holati
 *
 * Xavfsizlik modeli:
 *   ✔ E2EE: X25519 ECDH + XChaCha20-Poly1305
 *   ✔ Perfect Forward Secrecy: har call/sessiya uchun yangi kalit
 *   ✔ Server Blind: server faqat routing qiladi, o'qimaydi
 *   ✔ Anti-brute-force: NeonID qidiruvi rate-limited + exponential backoff
 *   ✔ Replay protection: monotonic counter har frameda
 *   ✔ NeonID: base62 (218 trillion kombinatsiya) + Ed25519 identity
 */

#ifndef NEON_COMM_H
#define NEON_COMM_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include "../../desktop/security/neon_crypto.h"
#include "neonid.h"   /* NeonID: NeonIDStr, NeonIdentity, NeonPeerInfo */

/*
 * NeonID — v2 formatida base62 string identifikator
 * Eski uint32_t NeonID o'rniga NeonIDStr ishlatiladi.
 *
 * Foydalanuvchi ko'radi: "A3k9Xm2Q"  (8 belgi, base62)
 * Kombinatsiya:           62^8 = 218,340,105,584,896 (~218 trillion)
 * Kriptografik identifikator: Ed25519 identity key (neonid.h dan)
 *
 * typedef — backward compatibility uchun
 */
typedef NeonIDStr NeonID;

/* ─────────────────────────────────────────────────
 *  QURILMA (DEVICE)
 *  Bir user bir nechta qurilmadan kirishi mumkin.
 *  Har qurilmada o'z public key bor.
 * ───────────────────────────────────────────────── */
#define NEON_DEVICE_NAME_MAX  64
#define NEON_MAX_DEVICES       8   /* bir user uchun max qurilma */

typedef struct {
    uint8_t  pubkey[NEON_PUBKEY_LEN];  /* X25519 device public key  */
    char     name[NEON_DEVICE_NAME_MAX];
    uint64_t last_seen;                 /* unix timestamp             */
    bool     active;
} NeonDevice;

/* ─────────────────────────────────────────────────
 *  KONTAKT
 * ───────────────────────────────────────────────── */
#define NEON_CONTACT_NAME_MAX  128
#define NEON_MAX_CONTACTS      500

typedef enum {
    NEON_STATUS_OFFLINE  = 0,
    NEON_STATUS_ONLINE   = 1,
    NEON_STATUS_AWAY     = 2,
    NEON_STATUS_DND      = 3,       /* Do Not Disturb */
} NeonStatus;

typedef struct {
    NeonID     id;                              /* base62 identifikator      */
    char       name[NEON_CONTACT_NAME_MAX];
    NeonStatus status;
    uint64_t   last_seen;
    bool       favorite;
    bool       blocked;
    NeonDevice devices[NEON_MAX_DEVICES];
    int        device_count;

    /* NeonID: kriptografik identifikatsiya */
    NeonPeerInfo peer_info;   /* identity_pk + fingerprint + verified flag */
} NeonContact;

/* ─────────────────────────────────────────────────
 *  SHIFRLANGAN SESSIYA
 *  Har xabar/call uchun neon_session_establish() bilan yaratiladi.
 *  PFS: har yangi sessiyada yangi ephemeral kalit.
 * ───────────────────────────────────────────────── */
typedef struct {
    NeonID      peer_id;          /* base62 format: "A3k9Xm2Q"     */
    NeonKeyPair ephemeral_kp;     /* sessiya kaliti (bir martalik)  */
    NeonSession session;          /* ECDH natijasi                  */
    uint64_t    established_at;
    bool        active;
} NeonCommSession;

/* ─────────────────────────────────────────────────
 *  XABAR TURLARI (server uchun)
 *  Server bu typelarni ko'radi, lekin payload'ni o'qimaydi.
 * ───────────────────────────────────────────────── */
typedef enum {
    NCOMM_MSG_TEXT        = 0x01,   /* shifrlangan matn xabar      */
    NCOMM_MSG_DELIVERY    = 0x02,   /* yetkazilganlik tasdiq       */
    NCOMM_CALL_INVITE     = 0x10,   /* call taklif (signaling)     */
    NCOMM_CALL_ACCEPT     = 0x11,
    NCOMM_CALL_REJECT     = 0x12,
    NCOMM_CALL_HANGUP     = 0x13,
    NCOMM_CALL_ICE        = 0x14,   /* WebRTC ICE candidate        */
    NCOMM_CALL_SDP        = 0x15,   /* WebRTC SDP offer/answer     */
    NCOMM_CONTACT_SYNC    = 0x20,   /* kontaktlar yangilanishi     */
    NCOMM_PRESENCE        = 0x21,   /* online/offline holati       */
    NCOMM_KEY_EXCHANGE    = 0x30,   /* identity key yangilash      */
    NCOMM_AUTH_CHALLENGE  = 0x40,
    NCOMM_AUTH_RESPONSE   = 0x41,
} NeonCommType;

/* ─────────────────────────────────────────────────
 *  XATO KODLARI
 * ───────────────────────────────────────────────── */
#define NCOMM_OK                0
#define NCOMM_ERR_CRYPTO       -1
#define NCOMM_ERR_NETWORK      -2
#define NCOMM_ERR_AUTH         -3
#define NCOMM_ERR_NOT_FOUND    -4
#define NCOMM_ERR_RATE_LIMIT   -5
#define NCOMM_ERR_OFFLINE      -6
#define NCOMM_ERR_INVALID_ID   -7
#define NCOMM_ERR_FULL         -8

#endif /* NEON_COMM_H */
