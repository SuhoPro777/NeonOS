/*
 * userland/comms/messenger/messenger.c — NeonMessenger
 *
 * Compile:
 *   gcc -O2 -o neon_messenger messenger.c \
 *       ../core/neon_comm.c                \
 *       ../../desktop/security/neon_crypto.c \
 *       $(pkg-config --cflags --libs libsodium)
 */

#include "messenger.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sodium.h>

/* ─────────────────────────────────────────────────
 *  INTERNAL: KEY ROTATION CHEGARASI
 *  Har 100 xabarda kalit yangilanadi (Forward Secrecy)
 * ───────────────────────────────────────────────── */
#define MSG_KEY_ROTATE_AFTER  100

/* ─────────────────────────────────────────────────
 *  WIRE FRAME FORMAT
 *
 *  Server bilan aloqa uchun:
 *  [4B: NeonCommType][4B: payload_len][NB: encrypted_payload]
 *
 *  payload ichida:
 *  [8B: from_id][8B: to_id][16B: msg_id][8B: timestamp][...ciphertext]
 *
 *  MUHIM: server faqat from_id, to_id, msg_id, type ko'radi.
 *         Xabar matni (ciphertext) server uchun shifrlangan.
 * ───────────────────────────────────────────────── */
typedef struct __attribute__((packed)) {
    uint32_t type;
    uint32_t payload_len;
} WireHeader;

typedef struct __attribute__((packed)) {
    uint32_t from_id;
    uint32_t to_id;
    uint8_t  msg_id[NEON_MSG_ID_LEN];
    uint64_t timestamp_ms;
    /* keyin: E2EE ciphertext */
} MsgEnvelope;

/* ─────────────────────────────────────────────────
 *  UTILITY
 * ───────────────────────────────────────────────── */
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000);
}

static int tcp_connect(const char *host, uint16_t port) {
    struct addrinfo hints = {0}, *res;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0)
        return -1;

    int fd = socket(res->ai_family, SOCK_STREAM, 0);
    if (fd < 0) { freeaddrinfo(res); return -1; }

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ─────────────────────────────────────────────────
 *  SEND/RECV HELPERS (server bilan)
 *  Server bilan barcha aloqa neon_frame_seal() orqali.
 * ───────────────────────────────────────────────── */
static int srv_send_frame(NeonMessenger *m, NeonCommType type,
                          const void *payload, size_t plen) {
    /* 1. payload → encrypted frame */
    size_t    frame_cap = sizeof(WireHeader) + plen + NEON_EFHDR_LEN + NEON_MAC_LEN;
    uint8_t  *frame     = malloc(frame_cap);
    if (!frame) return -ENOMEM;

    /* Header (type + encrypted_len preview — real len qo'yiladi keyin) */
    WireHeader *hdr = (WireHeader *)frame;
    hdr->type = (uint32_t)type;

    /* payload → sealed */
    uint8_t *sealed = frame + sizeof(WireHeader);
    size_t   sealed_len = 0;
    if (neon_frame_seal(&m->server_session,
                        payload, plen,
                        sealed, &sealed_len) != 0) {
        free(frame);
        return NCOMM_ERR_CRYPTO;
    }
    hdr->payload_len = (uint32_t)sealed_len;

    ssize_t sent = send(m->server_fd, frame,
                        sizeof(WireHeader) + sealed_len, MSG_NOSIGNAL);
    free(frame);
    return (sent < 0) ? NCOMM_ERR_NETWORK : NCOMM_OK;
}

static int srv_recv_frame(NeonMessenger *m, NeonCommType *type_out,
                          uint8_t *out_buf, size_t *out_len) {
    WireHeader hdr;
    ssize_t n = recv(m->server_fd, &hdr, sizeof(hdr), MSG_WAITALL);
    if (n != (ssize_t)sizeof(hdr)) return NCOMM_ERR_NETWORK;

    if (hdr.payload_len > IPC_SECURE_BUF_MAX) return NCOMM_ERR_NETWORK;

    uint8_t *raw = malloc(hdr.payload_len);
    if (!raw) return -ENOMEM;

    n = recv(m->server_fd, raw, hdr.payload_len, MSG_WAITALL);
    if (n != (ssize_t)hdr.payload_len) {
        free(raw); return NCOMM_ERR_NETWORK;
    }

    int rc = neon_frame_open(&m->server_session, raw, hdr.payload_len,
                              out_buf, out_len);
    free(raw);
    if (rc != 0) return NCOMM_ERR_CRYPTO;

    *type_out = (NeonCommType)hdr.type;
    return NCOMM_OK;
}

/* ─────────────────────────────────────────────────
 *  SERVER HANDSHAKE
 *  Client → server ECDH handshake (neon_crypto.h protokoli)
 * ───────────────────────────────────────────────── */
static int server_handshake(NeonMessenger *m) {
    /* 1. Ephemeral kalit yaratish */
    NeonKeyPair eph_kp;
    if (neon_keypair_generate(&eph_kp) != 0)
        return NCOMM_ERR_CRYPTO;

    /* 2. HELLO yuborish: [magic(4)][pubkey(32)] */
    struct { uint32_t magic; uint8_t pub[32]; } hello;
    hello.magic = 0x4E484C4F; /* "NHLO" */
    memcpy(hello.pub, eph_kp.pub, 32);
    if (send(m->server_fd, &hello, sizeof(hello), MSG_NOSIGNAL)
            != (ssize_t)sizeof(hello)) {
        neon_secure_zero(&eph_kp, sizeof(eph_kp));
        return NCOMM_ERR_NETWORK;
    }

    /* 3. Server HELLO qabul */
    struct { uint32_t magic; uint8_t pub[32]; } srv_hello;
    if (recv(m->server_fd, &srv_hello, sizeof(srv_hello), MSG_WAITALL)
            != (ssize_t)sizeof(srv_hello) ||
        srv_hello.magic != 0x4E535256) { /* "NSRV" */
        neon_secure_zero(&eph_kp, sizeof(eph_kp));
        return NCOMM_ERR_AUTH;
    }

    /* 4. ECDH → session key */
    if (neon_session_establish(&m->server_session, &eph_kp, srv_hello.pub) != 0) {
        neon_secure_zero(&eph_kp, sizeof(eph_kp));
        return NCOMM_ERR_CRYPTO;
    }
    neon_secure_zero(&eph_kp, sizeof(eph_kp));

    /* 5. VERIFY MAC */
    uint8_t mac[16];
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, m->server_session.key, NEON_SESSION_LEN);
    crypto_auth_hmacsha256_update(&st,
        (const uint8_t *)"NEON-IPC-VERIFY", 15);
    uint8_t full_mac[32];
    crypto_auth_hmacsha256_final(&st, full_mac);
    memcpy(mac, full_mac, 16);

    struct { uint32_t magic; uint8_t mac[16]; } vrf;
    vrf.magic = 0x4E565246; /* "NVRF" */
    memcpy(vrf.mac, mac, 16);
    if (send(m->server_fd, &vrf, sizeof(vrf), MSG_NOSIGNAL)
            != (ssize_t)sizeof(vrf))
        return NCOMM_ERR_NETWORK;

    /* 6. ACK kutish */
    struct { uint32_t magic; uint8_t pad[16]; } ack;
    if (recv(m->server_fd, &ack, sizeof(ack), MSG_WAITALL)
            != (ssize_t)sizeof(ack) ||
        ack.magic != 0x4E41434B) /* "NACK" */
        return NCOMM_ERR_AUTH;

    /* 7. Identity yuborish */
    struct { uint32_t neon_id; uint8_t identity_pub[32]; } auth;
    auth.neon_id = m->my_id;
    memcpy(auth.identity_pub, m->identity_kp.pub, 32);
    return srv_send_frame(m, NCOMM_AUTH_CHALLENGE, &auth, sizeof(auth));
}

/* ─────────────────────────────────────────────────
 *  E2EE: xabar shifrlash
 *
 *  from → to: XChaCha20-Poly1305
 *  Kalit: to'ning identity_key bilan ephemeral ECDH
 *  PFS: har NeonConversation'da alohida sessiya
 * ───────────────────────────────────────────────── */
static int conv_ensure_session(NeonMessenger *m, NeonConversation *conv,
                                const uint8_t peer_identity_pub[32]) {
    /* Sessiya yo'q yoki kalit rotate kerak */
    if (!conv->session.active ||
        conv->msg_count_since_rotate >= MSG_KEY_ROTATE_AFTER ||
        neon_session_should_rotate(&conv->session.session)) {

        /* Eski kalitni tozalash */
        neon_secure_zero(&conv->session.ephemeral_kp,
                         sizeof(conv->session.ephemeral_kp));
        neon_secure_zero(&conv->session.session,
                         sizeof(conv->session.session));

        /* Yangi ephemeral kalit */
        if (neon_keypair_generate(&conv->session.ephemeral_kp) != 0)
            return NCOMM_ERR_CRYPTO;

        /* ECDH → session key */
        if (neon_session_establish(&conv->session.session,
                                   &conv->session.ephemeral_kp,
                                   peer_identity_pub) != 0) {
            neon_secure_zero(&conv->session.ephemeral_kp,
                             sizeof(conv->session.ephemeral_kp));
            return NCOMM_ERR_CRYPTO;
        }

        conv->session.established_at       = (uint64_t)time(NULL);
        conv->session.active               = true;
        conv->msg_count_since_rotate       = 0;
        conv->session.peer_id              = conv->peer_id;
    }
    return NCOMM_OK;
}

/* ─────────────────────────────────────────────────
 *  PUBLIC API
 * ───────────────────────────────────────────────── */
int messenger_init(NeonMessenger *m, NeonID my_id,
                   const char *server_host, uint16_t server_port) {
    if (!neonid_valid(my_id)) return NCOMM_ERR_INVALID_ID;

    if (sodium_init() < 0) return NCOMM_ERR_CRYPTO;

    memset(m, 0, sizeof(*m));
    m->my_id     = my_id;
    m->server_fd = -1;

    /* Uzoq muddatli identity kalit yaratish */
    if (neon_keypair_generate(&m->identity_kp) != 0)
        return NCOMM_ERR_CRYPTO;

    /* TCP ulanish */
    m->server_fd = tcp_connect(server_host, server_port);
    if (m->server_fd < 0) {
        neon_secure_zero(&m->identity_kp, sizeof(m->identity_kp));
        return NCOMM_ERR_NETWORK;
    }

    /* Server handshake */
    int rc = server_handshake(m);
    if (rc != NCOMM_OK) {
        close(m->server_fd);
        m->server_fd = -1;
        neon_secure_zero(&m->identity_kp, sizeof(m->identity_kp));
        return rc;
    }

    fprintf(stdout, "[messenger] NeonID %08u tayyor\n", my_id);
    return NCOMM_OK;
}

int messenger_connect(NeonMessenger *m) {
    /* Qayta ulanish (agar uzilgan bo'lsa) */
    if (m->server_fd >= 0) return NCOMM_OK;
    /* TODO: server host/port saqlash va qayta ulash */
    return NCOMM_ERR_NETWORK;
}

NeonConversation *messenger_get_conv(NeonMessenger *m, NeonID peer_id) {
    for (int i = 0; i < m->conv_count; i++) {
        if (m->convs[i].peer_id == peer_id)
            return &m->convs[i];
    }
    if (m->conv_count >= NEON_MESSENGER_MAX_CONVS) return NULL;
    NeonConversation *c = &m->convs[m->conv_count++];
    memset(c, 0, sizeof(*c));
    c->peer_id = peer_id;
    return c;
}

int messenger_send(NeonMessenger *m, NeonID to_id, const char *text) {
    if (!neonid_valid(to_id)) return NCOMM_ERR_INVALID_ID;
    if (!text || !*text)       return NCOMM_ERR_INVALID_ID;

    size_t text_len = strlen(text);
    if (text_len > NEON_MSG_MAX_LEN - 1) return NCOMM_ERR_INVALID_ID;

    /* Suhbat topish */
    NeonConversation *conv = messenger_get_conv(m, to_id);
    if (!conv) return NCOMM_ERR_FULL;

    /* E2EE sessiya (kontaktning identity key kerak) */
    /* TODO: kontaktlar modulidan identity_pub olish
     *       Hozircha placeholder — real implementatsiyada
     *       contacts_get_identity_pub(to_id) chaqiriladi.
     */
    uint8_t peer_pub[32] = {0};  /* placeholder */
    int rc = conv_ensure_session(m, conv, peer_pub);
    if (rc != NCOMM_OK) return rc;

    /* Xabar shifrlash */
    size_t  ct_cap = text_len + NEON_EFHDR_LEN + NEON_MAC_LEN;
    uint8_t *ct    = malloc(ct_cap);
    if (!ct) return -ENOMEM;

    size_t ct_len = 0;
    if (neon_frame_seal(&conv->session.session,
                        (const uint8_t *)text, text_len,
                        ct, &ct_len) != 0) {
        free(ct); return NCOMM_ERR_CRYPTO;
    }

    /* Envelope yasash */
    size_t   env_cap = sizeof(MsgEnvelope) + ct_len;
    uint8_t *env     = malloc(env_cap);
    if (!env) { free(ct); return -ENOMEM; }

    MsgEnvelope *e = (MsgEnvelope *)env;
    e->from_id     = m->my_id;
    e->to_id       = to_id;
    e->timestamp_ms = now_ms();
    neon_random_bytes(e->msg_id, NEON_MSG_ID_LEN);
    memcpy(env + sizeof(MsgEnvelope), ct, ct_len);
    free(ct);

    /* Serverga yuborish (server transport sessiyasi bilan) */
    rc = srv_send_frame(m, NCOMM_MSG_TEXT, env, env_cap);
    free(env);

    if (rc == NCOMM_OK) {
        conv->msg_count_since_rotate++;
        conv->last_activity = (uint64_t)time(NULL);
    }
    return rc;
}

int messenger_poll(NeonMessenger *m) {
    NeonCommType type;
    uint8_t      buf[IPC_SECURE_BUF_MAX];
    size_t       len = 0;

    int rc = srv_recv_frame(m, &type, buf, &len);
    if (rc != NCOMM_OK) return rc;

    switch (type) {
        case NCOMM_MSG_TEXT: {
            if (len < sizeof(MsgEnvelope)) return NCOMM_ERR_NETWORK;
            MsgEnvelope *e = (MsgEnvelope *)buf;

            NeonConversation *conv = messenger_get_conv(m, e->from_id);
            if (!conv) return NCOMM_ERR_FULL;

            /* Ciphertext decrypt */
            uint8_t *ct     = buf + sizeof(MsgEnvelope);
            size_t   ct_len = len - sizeof(MsgEnvelope);

            NeonMessage *msg = calloc(1, sizeof(NeonMessage));
            if (!msg) return -ENOMEM;

            memcpy(msg->id, e->msg_id, NEON_MSG_ID_LEN);
            msg->from_id    = e->from_id;
            msg->to_id      = e->to_id;
            msg->timestamp  = e->timestamp_ms;
            msg->is_outgoing = false;

            size_t plain_len = 0;
            if (conv->session.active &&
                neon_frame_open(&conv->session.session, ct, ct_len,
                                (uint8_t *)msg->plaintext, &plain_len) == 0) {
                msg->plaintext[plain_len] = '\0';
                msg->decrypted = true;
            } else {
                snprintf(msg->plaintext, sizeof(msg->plaintext),
                         "[shifrlangan xabar — kalit yo'q]");
                msg->decrypted = false;
            }
            msg->state = MSG_STATE_DELIVERED;

            if (conv->history_len < NEON_CONV_HISTORY_MAX)
                conv->history[conv->history_len++] = msg;

            conv->unread++;
            fprintf(stdout, "[messenger] %08u: %s\n",
                    msg->from_id,
                    msg->decrypted ? msg->plaintext : "[decrypt xatosi]");
            break;
        }

        case NCOMM_MSG_DELIVERY: {
            /* Yetkazilganlik tasdiq */
            if (len >= NEON_MSG_ID_LEN) {
                fprintf(stdout, "[messenger] Xabar yetkazildi ✓✓\n");
            }
            break;
        }

        case NCOMM_PRESENCE: {
            if (len >= sizeof(uint32_t) + sizeof(uint8_t)) {
                uint32_t uid    = *(uint32_t *)buf;
                uint8_t  status = buf[4];
                fprintf(stdout, "[messenger] %08u holati: %d\n", uid, status);
            }
            break;
        }

        default:
            /* Boshqa turlar messenger uchun emas — o'tkazib yuboramiz */
            break;
    }
    return NCOMM_OK;
}

int messenger_fetch_offline(NeonMessenger *m) {
    /* Serverga offline xabarlarni so'rash */
    uint32_t req = m->my_id;
    return srv_send_frame(m, NCOMM_CONTACT_SYNC, &req, sizeof(req));
}

void messenger_disconnect(NeonMessenger *m) {
    if (m->server_fd >= 0) {
        close(m->server_fd);
        m->server_fd = -1;
    }
}

void messenger_destroy(NeonMessenger *m) {
    messenger_disconnect(m);

    /* Barcha sessiya kalitlarini xavfsiz o'chirish */
    for (int i = 0; i < m->conv_count; i++) {
        NeonConversation *c = &m->convs[i];
        neon_secure_zero(&c->session.ephemeral_kp, sizeof(c->session.ephemeral_kp));
        neon_secure_zero(&c->session.session, sizeof(c->session.session));

        for (int j = 0; j < c->history_len; j++) {
            if (c->history[j]) {
                neon_secure_zero(c->history[j]->plaintext,
                                 sizeof(c->history[j]->plaintext));
                free(c->history[j]);
            }
        }
    }
    for (int i = 0; i < m->offline_count; i++)
        free(m->offline_queue[i]);

    neon_secure_zero(&m->identity_kp, sizeof(m->identity_kp));
    neon_secure_zero(&m->server_session, sizeof(m->server_session));
    memset(m, 0, sizeof(*m));
}
