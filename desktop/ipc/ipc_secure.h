/*
 * ipc/ipc_secure.h — NeonOS Encrypted IPC Channel
 *
 * Mavjud ipc_server.c ustiga xavfsizlik qatlami.
 * Har bir client ulanishida:
 *   1. ECDH handshake → session key
 *   2. Barcha xabarlar neon_frame_seal/open orqali o'tadi
 *   3. Session 5 daqiqadan keyin avtomatik rotate
 *
 * Apps uchun API o'zgarmaydi — shaffof shifrlash.
 */

#ifndef IPC_SECURE_H
#define IPC_SECURE_H

#include "../security/neon_crypto.h"
#include <stdint.h>
#include <stdbool.h>

/* ─────────────────────────────────────────────────
 *  HANDSHAKE PROTOKOL
 *
 *  Wire (handshake bosqichi):
 *   Client → Server:  [4 magic]["NHLO"][32 client_pubkey]
 *   Server → Client:  [4 magic]["NSRV"][32 server_pubkey]
 *   Client → Server:  [4 magic]["NVRFY"][16 verify_mac]
 *   Server → Client:  [4 magic]["NACK\0"]
 *
 *  So'ngra: barcha xabarlar neon_frame_seal() bilan
 * ───────────────────────────────────────────────── */
#define IPC_MAGIC_HELLO   0x4E484C4F   /* "NHLO" */
#define IPC_MAGIC_SERVER  0x4E535256   /* "NSRV" */
#define IPC_MAGIC_VERIFY  0x4E565246   /* "NVRF" */
#define IPC_MAGIC_ACK     0x4E41434B   /* "NACK" */

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  pubkey[NEON_PUBKEY_LEN];
} IPCHelloMsg;   /* 36 bytes */

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  mac[16];
} IPCVerifyMsg;  /* 20 bytes */

/* ─────────────────────────────────────────────────
 *  SECURE CLIENT CONTEXT
 * ───────────────────────────────────────────────── */
typedef struct {
    int         fd;
    NeonSession session;
    bool        handshake_done;
    uint64_t    last_rotate;
} SecureClient;

/* ─────────────────────────────────────────────────
 *  SERVER API
 * ───────────────────────────────────────────────── */

/*
 * ipc_secure_init:
 *   Server keypairini yaratadi. Bir marta chaqiriladi.
 */
int ipc_secure_init(NeonKeyPair *server_kp);

/*
 * ipc_secure_handshake:
 *   Yangi ulangan client bilan ECDH handshake o'tkazadi.
 *   Muvaffaqiyatli bo'lsa sc->session tayyor bo'ladi.
 */
int ipc_secure_handshake(SecureClient *sc,
                         const NeonKeyPair *server_kp);

/*
 * ipc_secure_send:
 *   Plain payload → encrypted frame → socket
 */
int ipc_secure_send(SecureClient *sc,
                    const void *payload, size_t len);

/*
 * ipc_secure_recv:
 *   socket → encrypted frame → plain payload
 *   out_buf: caller ajratadi (IPC_SECURE_BUF_MAX)
 */
#define IPC_SECURE_BUF_MAX  8192

int ipc_secure_recv(SecureClient *sc,
                    uint8_t *out_buf, size_t *out_len);

/*
 * ipc_secure_maybe_rotate:
 *   Vaqt yoki xabar limiti o'tsa → re-handshake
 *   ipc server loop ichida har xabardan keyin chaqiriladi.
 */
int ipc_secure_maybe_rotate(SecureClient *sc,
                             const NeonKeyPair *server_kp);

/*
 * ipc_secure_close:
 *   Session kalitlarini xavfsiz o'chiradi.
 */
void ipc_secure_close(SecureClient *sc);

#endif /* IPC_SECURE_H */
