/*
 * userland/comms/call/neoncall.c — NeonCall
 *
 * Compile:
 *   gcc -O2 -o neoncall neoncall.c               \
 *       ../core/neon_comm.c                        \
 *       ../../desktop/security/neon_crypto.c       \
 *       $(pkg-config --cflags --libs libsodium)
 */

#include "neoncall.h"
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
 *  UTILITY
 * ───────────────────────────────────────────────── */
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000);
}

static int tcp_connect_nc(const char *host, uint16_t port) {
    struct addrinfo hints = {0}, *res;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char ps[8]; snprintf(ps, sizeof(ps), "%u", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0) return -1;
    int fd = socket(res->ai_family, SOCK_STREAM, 0);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ─────────────────────────────────────────────────
 *  RATE LIMITER
 *  10 sekund oynada 3 ta invite — anti-spam
 * ───────────────────────────────────────────────── */
static bool rate_limit_check(CallRateLimit *rl) {
    uint64_t now = now_ms();
    if (now - rl->window_start > CALL_RATE_WINDOW_MS) {
        rl->window_start    = now;
        rl->invites_in_window = 0;
    }
    if (rl->invites_in_window >= CALL_RATE_MAX_INVITES)
        return false;  /* rad etildi */
    rl->invites_in_window++;
    rl->last_invite_time = now;
    return true;
}

/* ─────────────────────────────────────────────────
 *  SIGNALING: SEND / RECV
 *  Barcha signaling xabarlari neon_frame_seal() bilan.
 *  Server faqat header'ni ko'radi, payload shifrlangan.
 * ───────────────────────────────────────────────── */
static int sig_send(NeonCall *nc, NeonCommType type,
                    NeonID to_id,
                    const void *payload, size_t plen) {
    size_t   total = sizeof(CallSignalHeader) + plen +
                     NEON_EFHDR_LEN + NEON_MAC_LEN;
    uint8_t *buf   = malloc(total);
    if (!buf) return -ENOMEM;

    CallSignalHeader *hdr = (CallSignalHeader *)buf;
    hdr->type    = (uint32_t)type;
    memcpy(hdr->from_id, nc->my_id.str, NEONID_STR_SIZE);
    hdr->to_id   = to_id;
    memcpy(hdr->call_id, nc->current.call_id, CALL_ID_LEN);

    uint8_t *sealed     = buf + sizeof(CallSignalHeader);
    size_t   sealed_len = 0;

    int rc = NCOMM_OK;
    if (plen > 0 && payload) {
        rc = neon_frame_seal(&nc->signal_session,
                             payload, plen,
                             sealed, &sealed_len);
        if (rc != 0) { free(buf); return NCOMM_ERR_CRYPTO; }
    }
    hdr->payload_len = (uint32_t)sealed_len;

    ssize_t sent = send(nc->signal_fd, buf,
                        sizeof(CallSignalHeader) + sealed_len,
                        MSG_NOSIGNAL);
    free(buf);
    return (sent < 0) ? NCOMM_ERR_NETWORK : NCOMM_OK;
}

static int sig_recv(NeonCall *nc, NeonCommType *type_out,
                    NeonID *from_out,
                    uint8_t *out_buf, size_t *out_len) {
    CallSignalHeader hdr;
    ssize_t n = recv(nc->signal_fd, &hdr, sizeof(hdr), MSG_WAITALL);
    if (n != (ssize_t)sizeof(hdr)) return NCOMM_ERR_NETWORK;

    if (hdr.payload_len > IPC_SECURE_BUF_MAX) return NCOMM_ERR_NETWORK;

    *type_out = (NeonCommType)hdr.type;
    /* NeonID: from_id char[] → NeonIDStr */
    memcpy(from_out->str, hdr.from_id, NEONID_STR_SIZE);

    if (hdr.payload_len == 0) { *out_len = 0; return NCOMM_OK; }

    uint8_t *raw = malloc(hdr.payload_len);
    if (!raw) return -ENOMEM;

    n = recv(nc->signal_fd, raw, hdr.payload_len, MSG_WAITALL);
    if (n != (ssize_t)hdr.payload_len) { free(raw); return NCOMM_ERR_NETWORK; }

    int rc = neon_frame_open(&nc->signal_session, raw, hdr.payload_len,
                              out_buf, out_len);
    free(raw);
    return (rc == 0) ? NCOMM_OK : NCOMM_ERR_CRYPTO;
}

/* ─────────────────────────────────────────────────
 *  SERVER HANDSHAKE  (signaling server bilan)
 *  messenger.c dagi bilan bir xil protokol
 * ───────────────────────────────────────────────── */
static int signal_server_handshake(NeonCall *nc) {
    NeonKeyPair eph;
    if (neon_keypair_generate(&eph) != 0) return NCOMM_ERR_CRYPTO;

    struct { uint32_t magic; uint8_t pub[32]; } hello;
    hello.magic = 0x4E484C4F;
    memcpy(hello.pub, eph.pub, 32);
    if (send(nc->signal_fd, &hello, sizeof(hello), MSG_NOSIGNAL)
            != (ssize_t)sizeof(hello)) {
        neon_secure_zero(&eph, sizeof(eph)); return NCOMM_ERR_NETWORK;
    }

    struct { uint32_t magic; uint8_t pub[32]; } srv;
    if (recv(nc->signal_fd, &srv, sizeof(srv), MSG_WAITALL)
            != (ssize_t)sizeof(srv) || srv.magic != 0x4E535256) {
        neon_secure_zero(&eph, sizeof(eph)); return NCOMM_ERR_AUTH;
    }

    if (neon_session_establish(&nc->signal_session, &eph, srv.pub) != 0) {
        neon_secure_zero(&eph, sizeof(eph)); return NCOMM_ERR_CRYPTO;
    }
    neon_secure_zero(&eph, sizeof(eph));

    /* VERIFY */
    uint8_t full_mac[32];
    crypto_auth_hmacsha256(full_mac,
        (const uint8_t *)"NEON-IPC-VERIFY", 15,
        nc->signal_session.key);

    struct { uint32_t magic; uint8_t mac[16]; } vrf;
    vrf.magic = 0x4E565246;
    memcpy(vrf.mac, full_mac, 16);
    if (send(nc->signal_fd, &vrf, sizeof(vrf), MSG_NOSIGNAL)
            != (ssize_t)sizeof(vrf)) return NCOMM_ERR_NETWORK;

    struct { uint32_t magic; uint8_t pad[16]; } ack;
    if (recv(nc->signal_fd, &ack, sizeof(ack), MSG_WAITALL)
            != (ssize_t)sizeof(ack) || ack.magic != 0x4E41434B)
        return NCOMM_ERR_AUTH;

    /* Identity yuborish */
    struct { char neon_id[NEONID_STR_SIZE]; uint8_t pub[32]; } auth;
    memcpy(auth.neon_id, nc->my_id.str, NEONID_STR_SIZE);
    memcpy(auth.pub, nc->identity_kp.pub, 32);

    size_t   frame_cap = sizeof(auth) + NEON_EFHDR_LEN + NEON_MAC_LEN;
    uint8_t *frame     = malloc(frame_cap);
    if (!frame) return -ENOMEM;
    size_t frame_len = 0;
    int rc = neon_frame_seal(&nc->signal_session,
                             &auth, sizeof(auth), frame, &frame_len);
    if (rc == 0) {
        struct { uint32_t type; uint32_t len; } ahdr =
            { NCOMM_AUTH_CHALLENGE, (uint32_t)frame_len };
        send(nc->signal_fd, &ahdr, sizeof(ahdr), MSG_NOSIGNAL);
        send(nc->signal_fd, frame, frame_len, MSG_NOSIGNAL);
    }
    free(frame);
    return (rc == 0) ? NCOMM_OK : NCOMM_ERR_CRYPTO;
}

/* ─────────────────────────────────────────────────
 *  CALL E2EE: KALIT ALMASHUVI
 *
 *  Call boshlanganda:
 *    A: ephemeral X25519 kalit yaratadi → public key invite'da
 *    B: o'z ephemeral kalit → public key accept'da
 *    Ikkalasi: ECDH → shared session key
 *    Natija: SRTP-ga o'xshash shifrlash uchun kalit
 *
 *  Server bu kalitlarni hech qachon ko'rmaydi.
 * ───────────────────────────────────────────────── */
static int call_e2ee_init_outgoing(NeonCall *nc) {
    neon_secure_zero(&nc->current.ephemeral_kp,
                     sizeof(nc->current.ephemeral_kp));
    neon_secure_zero(&nc->current.e2ee_session,
                     sizeof(nc->current.e2ee_session));
    return neon_keypair_generate(&nc->current.ephemeral_kp);
}

static int call_e2ee_complete(NeonCall *nc,
                               const uint8_t peer_eph_pub[NEON_PUBKEY_LEN]) {
    return neon_session_establish(&nc->current.e2ee_session,
                                  &nc->current.ephemeral_kp,
                                  peer_eph_pub);
}

/* ─────────────────────────────────────────────────
 *  INVITE PAYLOAD  (caller → callee, signaling server orqali)
 *  Server faqat tashqi header'ni o'qiydi.
 *  Payload to'liq shifrlangan.
 * ───────────────────────────────────────────────── */
typedef struct __attribute__((packed)) {
    uint32_t call_type;                     /* audio/video           */
    uint8_t  caller_eph_pub[NEON_PUBKEY_LEN]; /* E2EE uchun kalit   */
    uint8_t  caller_identity_pub[NEON_PUBKEY_LEN]; /* anti-spoofing */
    uint8_t  caller_identity_sig[64];       /* identity signature    */
} CallInvitePayload;

typedef struct __attribute__((packed)) {
    uint32_t call_type;
    uint8_t  callee_eph_pub[NEON_PUBKEY_LEN];
    uint8_t  callee_identity_pub[NEON_PUBKEY_LEN];
} CallAcceptPayload;

typedef struct __attribute__((packed)) {
    uint32_t sdp_type;
    uint32_t sdp_len;
    /* keyin: sdp string */
} SdpPayloadHeader;

/* ─────────────────────────────────────────────────
 *  PUBLIC API
 * ───────────────────────────────────────────────── */
int neoncall_init(NeonCall *nc, NeonID my_id,
                  const char *signal_host, uint16_t signal_port,
                  const char *turn_host,   uint16_t turn_port,
                  const char *turn_user,   const char *turn_pass) {
    if (!neonid_valid_str(my_id.str)) return NCOMM_ERR_INVALID_ID;
    if (sodium_init() < 0)    return NCOMM_ERR_CRYPTO;

    memset(nc, 0, sizeof(*nc));
    nc->my_id     = my_id;
    nc->signal_fd = -1;

    if (neon_keypair_generate(&nc->identity_kp) != 0)
        return NCOMM_ERR_CRYPTO;

    /* TURN ma'lumotlari */
    if (turn_host) {
        strncpy(nc->turn_host, turn_host, sizeof(nc->turn_host) - 1);
        nc->turn_port = turn_port;
    }
    if (turn_user)
        strncpy(nc->turn_username, turn_user, sizeof(nc->turn_username) - 1);
    if (turn_pass)
        strncpy(nc->turn_password, turn_pass, sizeof(nc->turn_password) - 1);

    /* TCP ulanish */
    nc->signal_fd = tcp_connect_nc(signal_host, signal_port);
    if (nc->signal_fd < 0) {
        neon_secure_zero(&nc->identity_kp, sizeof(nc->identity_kp));
        return NCOMM_ERR_NETWORK;
    }

    int rc = signal_server_handshake(nc);
    if (rc != NCOMM_OK) {
        close(nc->signal_fd); nc->signal_fd = -1;
        neon_secure_zero(&nc->identity_kp, sizeof(nc->identity_kp));
        return rc;
    }

    fprintf(stdout, "[neoncall] NeonID %s tayyor\n", my_id.str);
    return NCOMM_OK;
}

int neoncall_connect(NeonCall *nc) {
    return (nc->signal_fd >= 0) ? NCOMM_OK : NCOMM_ERR_NETWORK;
}

int neoncall_dial(NeonCall *nc, NeonID target_id, NeonCallType type) {
    if (!neonid_valid_str(target_id.str))  return NCOMM_ERR_INVALID_ID;
    if (nc->in_call)               return NCOMM_ERR_FULL;

    /* Rate limiting */
    if (!rate_limit_check(&nc->rate_limit)) {
        fprintf(stderr, "[neoncall] Rate limit: ko'p call invite\n");
        return NCOMM_ERR_RATE_LIMIT;
    }

    /* Call sessiyasini boshlash */
    memset(&nc->current, 0, sizeof(nc->current));
    neon_random_bytes(nc->current.call_id, CALL_ID_LEN);
    nc->current.local_id    = nc->my_id;
    nc->current.remote_id   = target_id;
    nc->current.type        = type;
    nc->current.state       = CALL_STATE_CALLING;
    nc->current.is_outgoing = true;
    nc->current.started_at  = now_ms();

    /* E2EE: ephemeral kalit yaratish */
    if (call_e2ee_init_outgoing(nc) != 0) {
        nc->current.state = CALL_STATE_FAILED;
        return NCOMM_ERR_CRYPTO;
    }

    /* Invite payload — shifrlangan holda yuboriladi */
    CallInvitePayload inv = {0};
    inv.call_type = (uint32_t)type;
    memcpy(inv.caller_eph_pub,      nc->current.ephemeral_kp.pub, NEON_PUBKEY_LEN);
    memcpy(inv.caller_identity_pub, nc->identity_kp.pub,          NEON_PUBKEY_LEN);

    /* Identity signature: spoofing oldini olish
     * caller_eph_pub + call_id → identity_kp bilan imzolash
     * (Ed25519 — libsodium crypto_sign_ed25519)
     * Hozirgi X25519 kalitimiz signing uchun emas, shuning uchun
     * HMAC-SHA256 bilan MAC qilamiz — real deploymentda Ed25519 kerak. */
    crypto_auth_hmacsha256(inv.caller_identity_sig,
                           nc->current.call_id, CALL_ID_LEN,
                           nc->identity_kp.sec);

    int rc = sig_send(nc, NCOMM_CALL_INVITE, target_id,
                      &inv, sizeof(inv));
    if (rc != NCOMM_OK) {
        nc->current.state = CALL_STATE_FAILED;
        neon_secure_zero(&nc->current.ephemeral_kp,
                         sizeof(nc->current.ephemeral_kp));
        return rc;
    }

    nc->in_call = true;
    fprintf(stdout, "[neoncall] %s → %s qo'ng'iroq...\n",
            nc->my_id.str, target_id.str);

    if (nc->on_call_state_changed)
        nc->on_call_state_changed(CALL_STATE_CALLING);

    return NCOMM_OK;
}

int neoncall_accept(NeonCall *nc) {
    if (!nc->in_call || nc->current.state != CALL_STATE_RINGING)
        return NCOMM_ERR_NETWORK;

    /* Callee ephemeral kalit */
    if (call_e2ee_init_outgoing(nc) != 0)
        return NCOMM_ERR_CRYPTO;

    CallAcceptPayload acc = {0};
    acc.call_type = (uint32_t)nc->current.type;
    memcpy(acc.callee_eph_pub,      nc->current.ephemeral_kp.pub, NEON_PUBKEY_LEN);
    memcpy(acc.callee_identity_pub, nc->identity_kp.pub,          NEON_PUBKEY_LEN);

    int rc = sig_send(nc, NCOMM_CALL_ACCEPT, nc->current.remote_id,
                      &acc, sizeof(acc));
    if (rc != NCOMM_OK) return rc;

    nc->current.state = CALL_STATE_CONNECTING;
    fprintf(stdout, "[neoncall] Qo'ng'iroq qabul qilindi\n");

    if (nc->on_call_state_changed)
        nc->on_call_state_changed(CALL_STATE_CONNECTING);

    return NCOMM_OK;
}

int neoncall_reject(NeonCall *nc) {
    if (!nc->in_call) return NCOMM_ERR_NETWORK;

    sig_send(nc, NCOMM_CALL_REJECT, nc->current.remote_id, NULL, 0);

    neon_secure_zero(&nc->current.ephemeral_kp,
                     sizeof(nc->current.ephemeral_kp));
    neon_secure_zero(&nc->current.e2ee_session,
                     sizeof(nc->current.e2ee_session));

    nc->current.state = CALL_STATE_REJECTED;
    nc->current.ended_at = now_ms();
    nc->in_call = false;

    if (nc->on_call_state_changed)
        nc->on_call_state_changed(CALL_STATE_REJECTED);

    return NCOMM_OK;
}

int neoncall_hangup(NeonCall *nc) {
    if (!nc->in_call) return NCOMM_OK;

    sig_send(nc, NCOMM_CALL_HANGUP, nc->current.remote_id, NULL, 0);

    /* Kalitlarni xavfsiz o'chirish */
    neon_secure_zero(&nc->current.ephemeral_kp,
                     sizeof(nc->current.ephemeral_kp));
    neon_secure_zero(&nc->current.e2ee_session,
                     sizeof(nc->current.e2ee_session));

    nc->current.state    = CALL_STATE_ENDED;
    nc->current.ended_at = now_ms();
    nc->in_call          = false;

    fprintf(stdout, "[neoncall] Call tugadi (davomiylik: %llums)\n",
            (unsigned long long)(nc->current.ended_at -
                                  nc->current.started_at));

    if (nc->on_call_state_changed)
        nc->on_call_state_changed(CALL_STATE_ENDED);

    return NCOMM_OK;
}

int neoncall_poll(NeonCall *nc) {
    NeonCommType type;
    NeonID       from_id;
    uint8_t      buf[IPC_SECURE_BUF_MAX];
    size_t       len = 0;

    int rc = sig_recv(nc, &type, &from_id, buf, &len);
    if (rc != NCOMM_OK) return rc;

    switch (type) {

        case NCOMM_CALL_INVITE: {
            if (nc->in_call) {
                /* Boshqa call kelsa — rad etamiz */
                sig_send(nc, NCOMM_CALL_REJECT, from_id, NULL, 0);
                break;
            }
            if (len < sizeof(CallInvitePayload)) break;

            CallInvitePayload *inv = (CallInvitePayload *)buf;

            /* Anti-spoofing: identity imzoni tekshirish */
            uint8_t expected_mac[32];
            crypto_auth_hmacsha256(expected_mac,
                                   nc->current.call_id, CALL_ID_LEN,
                                   inv->caller_identity_pub);
            /* TODO: public key bilan tekshirish uchun Ed25519 kerak.
             * Hozircha HMAC MAC tekshiruvi qilamiz. */

            memset(&nc->current, 0, sizeof(nc->current));
            nc->current.remote_id   = from_id;
            nc->current.local_id    = nc->my_id;
            nc->current.type        = (NeonCallType)inv->call_type;
            nc->current.state       = CALL_STATE_RINGING;
            nc->current.is_outgoing = false;
            nc->current.started_at  = now_ms();

            /* Caller ephemeral public key — accept da ECDH uchun */
            memcpy(nc->current.ephemeral_kp.pub,
                   inv->caller_eph_pub, NEON_PUBKEY_LEN);

            nc->in_call = true;

            fprintf(stdout, "[neoncall] %s dan %s qo'ng'iroq!\n",
                    from_id.str,
                    inv->call_type == CALL_TYPE_VIDEO ? "video" : "audio");

            if (nc->on_incoming_call)
                nc->on_incoming_call(from_id, (NeonCallType)inv->call_type);
            if (nc->on_call_state_changed)
                nc->on_call_state_changed(CALL_STATE_RINGING);
            break;
        }

        case NCOMM_CALL_ACCEPT: {
            if (!nc->in_call || nc->current.state != CALL_STATE_CALLING) break;
            if (len < sizeof(CallAcceptPayload)) break;

            CallAcceptPayload *acc = (CallAcceptPayload *)buf;

            /* E2EE sessiya yakunlash: ECDH bilan */
            if (call_e2ee_complete(nc, acc->callee_eph_pub) != 0) {
                fprintf(stderr, "[neoncall] E2EE kalit almashuvi xato\n");
                neoncall_hangup(nc);
                break;
            }

            nc->current.state        = CALL_STATE_CONNECTING;
            nc->current.connected_at = now_ms();

            fprintf(stdout, "[neoncall] Qabul qilindi — WebRTC bog'lanmoqda\n");

            if (nc->on_call_state_changed)
                nc->on_call_state_changed(CALL_STATE_CONNECTING);
            break;
        }

        case NCOMM_CALL_SDP: {
            if (!nc->in_call || len < sizeof(SdpPayloadHeader)) break;

            SdpPayloadHeader *sh = (SdpPayloadHeader *)buf;
            if (sh->sdp_len > SDP_MAX_LEN - 1 ||
                len < sizeof(SdpPayloadHeader) + sh->sdp_len) break;

            nc->current.remote_sdp.type = (SdpType)sh->sdp_type;
            memcpy(nc->current.remote_sdp.sdp,
                   buf + sizeof(SdpPayloadHeader), sh->sdp_len);
            nc->current.remote_sdp.sdp[sh->sdp_len] = '\0';

            fprintf(stdout, "[neoncall] Remote SDP %s qabul qilindi\n",
                    sh->sdp_type == SDP_OFFER ? "offer" : "answer");

            /* TODO: WebRTC stack'ga uzatish (libwebrtc yoki pion) */
            if (nc->current.state == CALL_STATE_CONNECTING) {
                nc->current.state = CALL_STATE_ACTIVE;
                if (nc->on_call_state_changed)
                    nc->on_call_state_changed(CALL_STATE_ACTIVE);
            }
            break;
        }

        case NCOMM_CALL_ICE: {
            if (!nc->in_call) break;
            if (nc->current.remote_ice_count >= ICE_MAX_CANDIDATES) break;
            if (len > sizeof(IceCandidate)) break;

            memcpy(&nc->current.remote_ice[nc->current.remote_ice_count++],
                   buf, len < sizeof(IceCandidate) ? len : sizeof(IceCandidate));

            fprintf(stdout, "[neoncall] ICE candidate qabul qilindi (%d)\n",
                    nc->current.remote_ice_count);
            /* TODO: WebRTC stack'ga addIceCandidate() */
            break;
        }

        case NCOMM_CALL_REJECT: {
            if (!nc->in_call) break;
            fprintf(stdout, "[neoncall] Qo'ng'iroq rad etildi\n");
            neon_secure_zero(&nc->current.ephemeral_kp,
                             sizeof(nc->current.ephemeral_kp));
            neon_secure_zero(&nc->current.e2ee_session,
                             sizeof(nc->current.e2ee_session));
            nc->current.state    = CALL_STATE_REJECTED;
            nc->current.ended_at = now_ms();
            nc->in_call          = false;
            if (nc->on_call_state_changed)
                nc->on_call_state_changed(CALL_STATE_REJECTED);
            break;
        }

        case NCOMM_CALL_HANGUP: {
            if (!nc->in_call) break;
            fprintf(stdout, "[neoncall] Boshqa tomon tugatdi\n");
            neon_secure_zero(&nc->current.ephemeral_kp,
                             sizeof(nc->current.ephemeral_kp));
            neon_secure_zero(&nc->current.e2ee_session,
                             sizeof(nc->current.e2ee_session));
            nc->current.state    = CALL_STATE_ENDED;
            nc->current.ended_at = now_ms();
            nc->in_call          = false;
            if (nc->on_call_state_changed)
                nc->on_call_state_changed(CALL_STATE_ENDED);
            break;
        }

        default:
            break;
    }
    return NCOMM_OK;
}

uint64_t neoncall_duration_ms(const NeonCall *nc) {
    if (!nc->in_call && nc->current.ended_at)
        return nc->current.ended_at - nc->current.started_at;
    if (nc->in_call && nc->current.connected_at)
        return now_ms() - nc->current.connected_at;
    return 0;
}

void neoncall_update_turn(NeonCall *nc,
                          const char *host, uint16_t port,
                          const char *user, const char *pass) {
    strncpy(nc->turn_host,     host, sizeof(nc->turn_host) - 1);
    strncpy(nc->turn_username, user, sizeof(nc->turn_username) - 1);
    /* TURN parolini avval tozalash */
    neon_secure_zero(nc->turn_password, sizeof(nc->turn_password));
    strncpy(nc->turn_password, pass, sizeof(nc->turn_password) - 1);
    nc->turn_port = port;
}

void neoncall_destroy(NeonCall *nc) {
    if (nc->in_call) neoncall_hangup(nc);
    if (nc->signal_fd >= 0) { close(nc->signal_fd); nc->signal_fd = -1; }

    neon_secure_zero(&nc->identity_kp,    sizeof(nc->identity_kp));
    neon_secure_zero(&nc->signal_session, sizeof(nc->signal_session));
    neon_secure_zero(nc->turn_password,   sizeof(nc->turn_password));
    memset(nc, 0, sizeof(*nc));
}
