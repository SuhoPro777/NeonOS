/*
 * ipc/ipc_server.c — NeonOS Desktop IPC Server  (v2 — Thread-safe + Encrypted)
 *
 * UNIX domain socket: /run/neond.sock
 * Har bir app shu socket orqali WM bilan gaplashadi:
 *   app → neond: IPC request (win create, move, close...)
 *   neond → app: IPC response / events
 *
 * Protocol (v2 — Encrypted):
 *   Handshake: ECDH (ipc_secure.h)
 *   Frames:    neon_frame_seal / neon_frame_open
 *   Plain fallback: ipc_server_init_ex(..., false) — test uchun
 *
 * Thread safety:
 *   IPC.clients[] → g_clients_mtx mutex bilan himoyalangan
 *   Broadcast     → snapshot usuli (lock → copy → unlock → send)
 */

#include "ipc_server.h"
#include "ipc_secure.h"
#include "../neon_desktop.h"
#include "../wm/wm.h"
#include "../power/power.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>

/* ─────────────────────────────────────────────────
 *  FRAME FORMAT
 * ───────────────────────────────────────────────── */
#define IPC_MAX_CLIENTS  32
#define IPC_BUF_SIZE     4096
#define IPC_FRAME_HDR    5   /* 4 len + 1 type */

typedef struct __attribute__((packed)) {
    uint32_t len;      /* payload length */
    uint8_t  type;     /* NeonIPCType    */
} IPCFrameHdr;

/* Win-create payload */
typedef struct __attribute__((packed)) {
    int32_t x, y, w, h;
    uint32_t flags;
    char    title[256];
} IPCWinCreate;

/* Win-move payload */
typedef struct __attribute__((packed)) {
    int32_t id;
    int32_t x, y;
} IPCWinMove;

/* Win-resize payload */
typedef struct __attribute__((packed)) {
    int32_t id;
    int32_t w, h;
} IPCWinResize;

/* Notification payload */
typedef struct __attribute__((packed)) {
    uint32_t colour;
    uint32_t timeout_ms;
    char     title[64];
    char     body[256];
} IPCNotif;

/* ─────────────────────────────────────────────────
 *  CLIENT SLOT
 * ───────────────────────────────────────────────── */
typedef struct {
    int          fd;
    bool         active;
    SecureClient secure;
} IPCClient;

/* ─────────────────────────────────────────────────
 *  GLOBAL STATE
 * ───────────────────────────────────────────────── */
static struct {
    int              server_fd;
    IPCClient        clients[IPC_MAX_CLIENTS];
    int              client_count;
    pthread_t        thread;
    volatile bool    running;
    char             socket_path[256];
    bool             encrypt_enabled;
    NeonKeyPair      server_kp;
    pthread_mutex_t  clients_mtx;
} IPC = { .clients_mtx = PTHREAD_MUTEX_INITIALIZER };

/* ─────────────────────────────────────────────────
 *  SEND HELPERS
 * ───────────────────────────────────────────────── */
static void ipc_send_plain(int fd, NeonIPCType type,
                           const void *payload, uint32_t len) {
    IPCFrameHdr hdr = { .len = len, .type = (uint8_t)type };
    send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL);
    if (len > 0 && payload)
        send(fd, payload, len, MSG_NOSIGNAL);
}

static void ipc_send_secure(IPCClient *c, NeonIPCType type,
                             const void *payload, uint32_t plen) {
    size_t   msg_len = 1 + plen;
    uint8_t *msg     = malloc(msg_len);
    if (!msg) return;
    msg[0] = (uint8_t)type;
    if (plen > 0 && payload) memcpy(msg + 1, payload, plen);
    ipc_secure_send(&c->secure, msg, msg_len);
    free(msg);
}

static void ipc_client_send(IPCClient *c, NeonIPCType type,
                             const void *payload, uint32_t len) {
    if (IPC.encrypt_enabled && c->secure.handshake_done)
        ipc_send_secure(c, type, payload, len);
    else
        ipc_send_plain(c->fd, type, payload, len);
}

/* ─────────────────────────────────────────────────
 *  HANDLE ONE MESSAGE
 * ───────────────────────────────────────────────── */
static void handle_msg(IPCClient *c, uint8_t type,
                       const uint8_t *payload, uint32_t len) {
    switch ((NeonIPCType)type) {

    case IPC_WIN_CREATE: {
        if (len < sizeof(IPCWinCreate)) {
            fprintf(stderr, "[ipc] WIN_CREATE: payload too short (%u)\n", len);
            break;
        }
        const IPCWinCreate *p = (const IPCWinCreate *)payload;
        char safe_title[257];
        memcpy(safe_title, p->title, 256);
        safe_title[256] = '\0';
        NeonWindow *win = wm_create_window(0, safe_title,
                                           p->x, p->y, p->w, p->h,
                                           p->flags);
        int32_t id = win ? win->id : -1;
        if (!win) fprintf(stderr, "[ipc] WIN_CREATE: wm_create_window failed\n");
        ipc_client_send(c, IPC_WIN_CREATE, &id, sizeof(id));
        break;
    }

    case IPC_WIN_CLOSE: {
        if (len < 4) break;
        int32_t id = *(int32_t *)payload;
        NeonWindow *win = wm_find_by_id(id);
        if (win) wm_close_window(win);
        else fprintf(stderr, "[ipc] WIN_CLOSE: id=%d not found\n", id);
        break;
    }

    case IPC_WIN_MOVE: {
        if (len < sizeof(IPCWinMove)) break;
        const IPCWinMove *p = (const IPCWinMove *)payload;
        NeonWindow *win = wm_find_by_id(p->id);
        if (win) wm_move_window(win, p->x, p->y);
        break;
    }

    case IPC_WIN_RESIZE: {
        if (len < sizeof(IPCWinResize)) break;
        const IPCWinResize *p = (const IPCWinResize *)payload;
        NeonWindow *win = wm_find_by_id(p->id);
        if (win) wm_resize_window(win, p->w, p->h);
        break;
    }

    case IPC_WIN_MAXIMIZE: {
        if (len < 4) break;
        int32_t id = *(int32_t *)payload;
        NeonWindow *win = wm_find_by_id(id);
        if (win) wm_maximize_window(win);
        break;
    }

    case IPC_WIN_RESTORE: {
        if (len < 4) break;
        int32_t id = *(int32_t *)payload;
        NeonWindow *win = wm_find_by_id(id);
        if (win) wm_restore_window(win);
        break;
    }

    case IPC_WIN_MINIMIZE: {
        if (len < 4) break;
        int32_t id = *(int32_t *)payload;
        NeonWindow *win = wm_find_by_id(id);
        if (win) wm_minimize_window(win);
        break;
    }

    case IPC_POWER_SLEEP:    power_do_sleep();    break;
    case IPC_POWER_SHUTDOWN: power_do_shutdown(); break;
    case IPC_POWER_REBOOT:   power_do_reboot();   break;
    case IPC_POWER_LOCK:     power_do_lock();      break;

    case IPC_NOTIF_SHOW: {
        if (len < sizeof(IPCNotif)) break;
        const IPCNotif *n = (const IPCNotif *)payload;
        char safe_title[65], safe_body[257];
        memcpy(safe_title, n->title, 64); safe_title[64] = '\0';
        memcpy(safe_body,  n->body,  256); safe_body[256] = '\0';
        fprintf(stdout, "[ipc] Notification: [%s] %s\n", safe_title, safe_body);
        /* TODO: route to notification daemon */
        break;
    }

    default:
        fprintf(stderr, "[ipc] Unknown message type 0x%02x — ignoring\n", type);
        break;
    }
}

/* ─────────────────────────────────────────────────
 *  CLIENT SLOT: qo'shish / o'chirish  (mutex)
 * ───────────────────────────────────────────────── */
static IPCClient *client_slot_acquire(int fd) {
    pthread_mutex_lock(&IPC.clients_mtx);
    IPCClient *slot = NULL;
    if (IPC.client_count < IPC_MAX_CLIENTS) {
        for (int i = 0; i < IPC_MAX_CLIENTS; i++) {
            if (!IPC.clients[i].active) {
                IPC.clients[i].fd     = fd;
                IPC.clients[i].active = true;
                memset(&IPC.clients[i].secure, 0, sizeof(IPC.clients[i].secure));
                IPC.clients[i].secure.fd = fd;
                IPC.client_count++;
                slot = &IPC.clients[i];
                break;
            }
        }
    }
    pthread_mutex_unlock(&IPC.clients_mtx);
    return slot;
}

static void client_slot_release(IPCClient *c) {
    pthread_mutex_lock(&IPC.clients_mtx);
    ipc_secure_close(&c->secure);
    c->fd     = -1;
    c->active = false;
    IPC.client_count--;
    pthread_mutex_unlock(&IPC.clients_mtx);
}

/* ─────────────────────────────────────────────────
 *  CLIENT THREAD
 * ───────────────────────────────────────────────── */
static void *client_thread(void *arg) {
    IPCClient *c = (IPCClient *)arg;
    fprintf(stdout, "[ipc] Client connected (fd=%d, encrypt=%s)\n",
            c->fd, IPC.encrypt_enabled ? "yes" : "no");

    if (IPC.encrypt_enabled) {
        if (ipc_secure_handshake(&c->secure, &IPC.server_kp) < 0) {
            fprintf(stderr, "[ipc] Handshake FAILED (fd=%d) — drop\n", c->fd);
            close(c->fd);
            client_slot_release(c);
            return NULL;
        }
    }

    if (IPC.encrypt_enabled) {
        uint8_t plain[IPC_SECURE_BUF_MAX];
        while (IPC.running) {
            if (ipc_secure_maybe_rotate(&c->secure, &IPC.server_kp) < 0) break;
            size_t plen;
            if (ipc_secure_recv(&c->secure, plain, &plen) < 0) break;
            if (plen < 1) continue;
            handle_msg(c, plain[0], plain + 1, (uint32_t)(plen - 1));
        }
    } else {
        uint8_t payload[IPC_BUF_SIZE];
        while (IPC.running) {
            IPCFrameHdr hdr;
            ssize_t n = recv(c->fd, &hdr, sizeof(hdr), MSG_WAITALL);
            if (n <= 0) break;
            uint32_t plen = hdr.len;
            if (plen > sizeof(payload)) {
                fprintf(stderr, "[ipc] Frame too large (%u) — drop client\n", plen);
                break;
            }
            if (plen > 0) {
                n = recv(c->fd, payload, plen, MSG_WAITALL);
                if (n <= 0) break;
            }
            handle_msg(c, hdr.type, payload, plen);
        }
    }

    fprintf(stdout, "[ipc] Client disconnected (fd=%d)\n", c->fd);
    client_slot_release(c);
    return NULL;
}

/* ─────────────────────────────────────────────────
 *  ACCEPT THREAD
 * ───────────────────────────────────────────────── */
static void *accept_thread(void *arg) {
    (void)arg;
    while (IPC.running) {
        int client_fd = accept(IPC.server_fd, NULL, NULL);
        if (client_fd < 0) {
            if (IPC.running) perror("[ipc] accept");
            break;
        }

        IPCClient *slot = client_slot_acquire(client_fd);
        if (!slot) {
            fprintf(stderr, "[ipc] Max clients (%d) reached — reject\n",
                    IPC_MAX_CLIENTS);
            close(client_fd);
            continue;
        }

        pthread_t tid;
        if (pthread_create(&tid, NULL, client_thread, slot) != 0) {
            perror("[ipc] pthread_create");
            client_slot_release(slot);
            continue;
        }
        pthread_detach(tid);
    }
    return NULL;
}

/* ─────────────────────────────────────────────────
 *  BROADCAST
 *  Lock → slot index snapshot → unlock → send
 *  (lock ichida send qilmaymiz: deadlock xavfi bor)
 *
 *  FIX: har bir mijoz uchun ipc_client_send() ishlatiladi —
 *  shifrlangan mijozlarga plain text yuborilmaydi.
 *  Slot indekslari snapshot qilinadi; IPCClient* emas,
 *  chunki pointer snapshot mutex tashqarisida xavfli.
 *  Send paytida har bir slot qayta lock ostida tekshiriladi.
 * ───────────────────────────────────────────────── */
void ipc_broadcast(NeonIPCType type, const void *payload, uint32_t len) {
    int snap_idx[IPC_MAX_CLIENTS];
    int snap_n = 0;

    pthread_mutex_lock(&IPC.clients_mtx);
    for (int i = 0; i < IPC_MAX_CLIENTS; i++) {
        if (IPC.clients[i].active)
            snap_idx[snap_n++] = i;
    }
    pthread_mutex_unlock(&IPC.clients_mtx);

    for (int i = 0; i < snap_n; i++) {
        pthread_mutex_lock(&IPC.clients_mtx);
        IPCClient *c = &IPC.clients[snap_idx[i]];
        if (c->active)
            ipc_client_send(c, type, payload, len);
        pthread_mutex_unlock(&IPC.clients_mtx);
    }
}

/* ─────────────────────────────────────────────────
 *  INIT / SHUTDOWN
 * ───────────────────────────────────────────────── */
int ipc_server_init(const char *path) {
    return ipc_server_init_ex(path, /*encrypt=*/true);
}

int ipc_server_init_ex(const char *path, bool encrypt) {
    strncpy(IPC.socket_path, path, sizeof(IPC.socket_path) - 1);
    IPC.encrypt_enabled = encrypt;

    if (encrypt) {
        if (ipc_secure_init(&IPC.server_kp) < 0) {
            fprintf(stderr, "[ipc] ipc_secure_init failed\n");
            return -1;
        }
    }

    unlink(path);

    IPC.server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (IPC.server_fd < 0) { perror("[ipc] socket"); return -1; }

    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    if (bind(IPC.server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[ipc] bind");
        close(IPC.server_fd);
        return -1;
    }

    chmod(path, 0600);

    if (listen(IPC.server_fd, 16) < 0) {
        perror("[ipc] listen");
        close(IPC.server_fd);
        return -1;
    }

    IPC.running = true;
    if (pthread_create(&IPC.thread, NULL, accept_thread, NULL) != 0) {
        perror("[ipc] pthread_create");
        close(IPC.server_fd);
        return -1;
    }

    fprintf(stdout, "[ipc] Server on %s (encrypt=%s)\n",
            path, encrypt ? "ON" : "OFF");
    return 0;
}

void ipc_server_shutdown(void) {
    IPC.running = false;

    if (IPC.server_fd > 0) {
        shutdown(IPC.server_fd, SHUT_RDWR);
        close(IPC.server_fd);
        IPC.server_fd = -1;
    }
    unlink(IPC.socket_path);

    pthread_mutex_lock(&IPC.clients_mtx);
    for (int i = 0; i < IPC_MAX_CLIENTS; i++) {
        if (IPC.clients[i].active) {
            ipc_secure_close(&IPC.clients[i].secure);
            close(IPC.clients[i].fd);
            IPC.clients[i].active = false;
        }
    }
    IPC.client_count = 0;
    pthread_mutex_unlock(&IPC.clients_mtx);

    fprintf(stdout, "[ipc] Server shut down\n");
}
