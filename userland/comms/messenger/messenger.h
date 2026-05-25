/*
 * userland/comms/messenger/messenger.h — NeonMessenger
 *
 * E2EE text messaging + offline queue.
 *
 * Xavfsizlik:
 *   ✔ Har xabar alohida neon_frame_seal() bilan shifrlangan
 *   ✔ Server payload'ni o'qiy olmaydi (server blind)
 *   ✔ Offline xabarlar serverda shifrlangan holda saqlanadi
 *   ✔ Delivery tasdiq (double-tick)
 *   ✔ Forward secrecy: har 100 xabarda kalit rotate
 */

#ifndef NEON_MESSENGER_H
#define NEON_MESSENGER_H

#include "../core/neon_comm.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  XABAR
 * ───────────────────────────────────────────────── */
#define NEON_MSG_MAX_LEN     4096    /* plaintext maksimum */
#define NEON_MSG_ID_LEN        16    /* random 128-bit     */

typedef enum {
    MSG_STATE_SENDING   = 0,
    MSG_STATE_SENT      = 1,   /* serverga yetdi     */
    MSG_STATE_DELIVERED = 2,   /* qabul qurilmaga yetdi */
    MSG_STATE_READ      = 3,
    MSG_STATE_FAILED    = 4,
} NeonMsgState;

typedef struct {
    uint8_t    id[NEON_MSG_ID_LEN];  /* noyob xabar ID     */
    NeonID     from_id;
    NeonID     to_id;
    uint64_t   timestamp;            /* unix ms            */
    NeonMsgState state;
    bool       is_outgoing;

    /* Shifrlangan payload (server faqat shu qismni ko'radi) */
    uint8_t   *ciphertext;
    size_t     ciphertext_len;

    /* Plaintext — faqat decrypt qilingandan keyin to'ldiriladi */
    char       plaintext[NEON_MSG_MAX_LEN];
    bool       decrypted;
} NeonMessage;

/* ─────────────────────────────────────────────────
 *  SUHBAT (CONVERSATION)
 * ───────────────────────────────────────────────── */
#define NEON_CONV_HISTORY_MAX  1000

typedef struct {
    NeonID         peer_id;
    NeonCommSession session;         /* aktiv sessiya          */
    uint32_t        msg_count_since_rotate;
    uint64_t        last_activity;

    NeonMessage    *history[NEON_CONV_HISTORY_MAX];
    int             history_len;
    int             unread;
} NeonConversation;

/* ─────────────────────────────────────────────────
 *  MESSENGER KONTEKST
 * ───────────────────────────────────────────────── */
#define NEON_MESSENGER_MAX_CONVS  200

typedef struct {
    NeonID          my_id;
    NeonKeyPair     identity_kp;     /* uzoq muddatli kalit     */
    int             server_fd;       /* server socket           */
    NeonSession     server_session;  /* server bilan sessiya    */

    NeonConversation convs[NEON_MESSENGER_MAX_CONVS];
    int              conv_count;

    /* Offline queue — serverdan kelgan, hali ko'rsatilmagan */
    NeonMessage     *offline_queue[256];
    int              offline_count;
} NeonMessenger;

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

/* Initializatsiya */
int  messenger_init(NeonMessenger *m, NeonID my_id,
                    const char *server_host, uint16_t server_port);
void messenger_destroy(NeonMessenger *m);

/* Serverga ulanish va autentifikatsiya */
int  messenger_connect(NeonMessenger *m);

/* Xabar yuborish — E2EE bilan */
int  messenger_send(NeonMessenger *m, NeonID to_id, const char *text);

/* Kiruvchi xabarlarni qabul qilish (event loop ichida chaqiriladi) */
int  messenger_poll(NeonMessenger *m);

/* Suhbat topish yoki yaratish */
NeonConversation *messenger_get_conv(NeonMessenger *m, NeonID peer_id);

/* Offline xabarlarni yuklash */
int  messenger_fetch_offline(NeonMessenger *m);

/* Yaxshi yopish */
void messenger_disconnect(NeonMessenger *m);

#endif /* NEON_MESSENGER_H */
