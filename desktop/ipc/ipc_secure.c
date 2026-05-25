/*
 * ipc/ipc_secure.c — NeonOS Encrypted IPC Implementation
 */

#include "ipc_secure.h"
#include "../security/neon_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <sodium.h>

/* ─────────────────────────────────────────────────
 *  Yordamchi: butun bufer yubor/qabul
 * ───────────────────────────────────────────────── */
static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        p   += n;
        len -= n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, MSG_WAITALL);
        if (n <= 0) return -1;
        p   += n;
        len -= n;
    }
    return 0;
}

/* ─────────────────────────────────────────────────
 *  INIT
 * ───────────────────────────────────────────────── */
int ipc_secure_init(NeonKeyPair *server_kp) {
    if (neon_keypair_generate(server_kp) != 0) {
        fprintf(stderr, "[ipc_secure] keypair_generate failed\n");
        return -1;
    }
    fprintf(stdout, "[ipc_secure] Server keypair ready\n");
    return 0;
}

/* ─────────────────────────────────────────────────
 *  HANDSHAKE
 *
 *  Client → [NHLO][client_pub]  (36 bytes)
 *  Server → [NSRV][server_pub]  (36 bytes)
 *  Client → [NVRF][mac(16)]     (20 bytes)
 *  Server → [NACK][zero(16)]    (20 bytes)
 *
 *  verify_mac = HMAC-SHA256(session_key, "NEON-IPC-VERIFY")[:16]
 *  Bu MitM va key mismatch ni aniqlaydi.
 * ───────────────────────────────────────────────── */
int ipc_secure_handshake(SecureClient      *sc,
                         const NeonKeyPair *server_kp) {
    /* ── 1. Client hello olish ── */
    IPCHelloMsg client_hello;
    if (recv_all(sc->fd, &client_hello, sizeof(client_hello)) < 0) {
        fprintf(stderr, "[ipc_secure] recv client_hello failed\n");
        return -1;
    }
    if (client_hello.magic != IPC_MAGIC_HELLO) {
        fprintf(stderr, "[ipc_secure] bad magic 0x%08X\n", client_hello.magic);
        return -1;
    }

    /* ── 2. Server hello yuborish ── */
    IPCHelloMsg server_hello;
    server_hello.magic = IPC_MAGIC_SERVER;
    memcpy(server_hello.pubkey, server_kp->pub, NEON_PUBKEY_LEN);
    if (send_all(sc->fd, &server_hello, sizeof(server_hello)) < 0) {
        fprintf(stderr, "[ipc_secure] send server_hello failed\n");
        return -1;
    }

    /* ── 3. ECDH → session key ── */
    if (neon_session_establish(&sc->session,
                               server_kp,
                               client_hello.pubkey) != 0) {
        fprintf(stderr, "[ipc_secure] ECDH failed\n");
        return -1;
    }

    /* ── 4. Client verify qabul ── */
    IPCVerifyMsg client_verify;
    if (recv_all(sc->fd, &client_verify, sizeof(client_verify)) < 0) {
        fprintf(stderr, "[ipc_secure] recv verify failed\n");
        return -1;
    }

    /* Kutilgan MAC hisoblash */
    uint8_t expected_mac[crypto_auth_hmacsha256_BYTES];
    const char *verify_str = "NEON-IPC-VERIFY";
    crypto_auth_hmacsha256(expected_mac,
                           (const uint8_t *)verify_str, strlen(verify_str),
                           sc->session.key);

    if (neon_memcmp_const(client_verify.mac, expected_mac, 16) != 0) {
        fprintf(stderr, "[ipc_secure] VERIFY MAC mismatch — handshake rejected\n");
        neon_secure_zero(&sc->session, sizeof(sc->session));
        return -1;
    }

    /* ── 5. ACK yuborish ── */
    IPCVerifyMsg ack;
    ack.magic = IPC_MAGIC_ACK;
    memset(ack.mac, 0, 16);
    if (send_all(sc->fd, &ack, sizeof(ack)) < 0) {
        fprintf(stderr, "[ipc_secure] send ACK failed\n");
        return -1;
    }

    sc->handshake_done = true;
    sc->last_rotate    = (uint64_t)time(NULL);

    fprintf(stdout, "[ipc_secure] Handshake OK (fd=%d)\n", sc->fd);
    return 0;
}

/* ─────────────────────────────────────────────────
 *  SEND / RECV  (encrypted frames)
 *
 *  Wire prefix: [4 bytes: frame_total_len][frame...]
 * ───────────────────────────────────────────────── */
int ipc_secure_send(SecureClient *sc,
                    const void *payload, size_t len) {
    if (!sc->handshake_done) return -1;

    /* Max encrypted size */
    size_t enc_max = len + NEON_EFHDR_LEN + NEON_MAC_LEN + 64;
    uint8_t *enc_buf = malloc(enc_max);
    if (!enc_buf) return -1;

    size_t enc_len;
    if (neon_frame_seal(&sc->session, payload, len, enc_buf, &enc_len) < 0) {
        free(enc_buf); return -1;
    }

    /* 4-byte length prefix */
    uint32_t plen = (uint32_t)enc_len;
    if (send_all(sc->fd, &plen, 4) < 0 ||
        send_all(sc->fd, enc_buf, enc_len) < 0) {
        free(enc_buf); return -1;
    }

    free(enc_buf);
    return 0;
}

int ipc_secure_recv(SecureClient *sc,
                    uint8_t *out_buf, size_t *out_len) {
    if (!sc->handshake_done) return -1;

    /* Frame uzunligini o'qi */
    uint32_t flen;
    if (recv_all(sc->fd, &flen, 4) < 0) return -1;

    if (flen > IPC_SECURE_BUF_MAX + NEON_EFHDR_LEN + NEON_MAC_LEN) {
        fprintf(stderr, "[ipc_secure] frame too large (%u)\n", flen);
        return -1;
    }

    uint8_t *enc_buf = malloc(flen);
    if (!enc_buf) return -1;

    if (recv_all(sc->fd, enc_buf, flen) < 0) {
        free(enc_buf); return -1;
    }

    int rc = neon_frame_open(&sc->session, enc_buf, flen, out_buf, out_len);
    free(enc_buf);
    return rc;
}

/* ─────────────────────────────────────────────────
 *  SESSION ROTATION
 *  5 daqiqa o'tsa yoki 10k xabar → yangi handshake
 * ───────────────────────────────────────────────── */
int ipc_secure_maybe_rotate(SecureClient      *sc,
                             const NeonKeyPair *server_kp) {
    if (!neon_session_should_rotate(&sc->session))
        return 0;

    fprintf(stdout, "[ipc_secure] Session rotating (fd=%d)...\n", sc->fd);

    /* Eski kalitni o'chir */
    neon_secure_zero(&sc->session, sizeof(sc->session));
    sc->handshake_done = false;

    /* Yangi handshake */
    int rc = ipc_secure_handshake(sc, server_kp);
    if (rc == 0)
        fprintf(stdout, "[ipc_secure] Session rotated OK\n");
    else
        fprintf(stderr, "[ipc_secure] Session rotation FAILED\n");
    return rc;
}

/* ─────────────────────────────────────────────────
 *  CLOSE
 * ───────────────────────────────────────────────── */
void ipc_secure_close(SecureClient *sc) {
    neon_secure_zero(&sc->session, sizeof(sc->session));
    sc->handshake_done = false;
    if (sc->fd > 0) {
        close(sc->fd);
        sc->fd = -1;
    }
    fprintf(stdout, "[ipc_secure] Client closed, keys zeroed\n");
}
