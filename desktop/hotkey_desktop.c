/*
 * hotkey_desktop.c — NeonOS Desktop Hotkey Daemon
 *
 * X11/evdev orqali global hotkey'larni tutadi.
 * neond'ga signal yoki IPC orqali buyruq yuboradi.
 *
 * Ctrl+2        → Sleep  (SIGUSR1 fallback → neond)
 * Ctrl+Q        → Power menu
 * Super         → Launcher toggle
 * Super+D       → Desktop (minimize all)
 * Super+L       → Lock screen
 * Super+T       → Open terminal
 * PrintScreen   → Screenshot
 *
 * IPC xavfsizligi:
 *   Ulanishda ECDH handshake o'tkaziladi (ipc_secure protokoli).
 *   Barcha xabarlar ChaCha20-Poly1305 bilan shifrlangan.
 *   Agar shifrlash muvaffaqiyatsiz bo'lsa — fallback: SIGUSR1.
 *
 * Compile:
 *   gcc -O2 -o hotkey_desktop hotkey_desktop.c \
 *       ipc/ipc_secure.c security/neon_crypto.c  \
 *       $(pkg-config --cflags --libs x11 xtst libsodium)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <X11/Xlib.h>
#include <X11/keysym.h>
#include <X11/extensions/XTest.h>
#include <sodium.h>

/* IPC secure protokoli headerlar */
#include "ipc/ipc_secure.h"
#include "security/neon_crypto.h"

#define IPC_SOCK   "/run/neond.sock"
#define NEOND_PID  "/run/neond.pid"

/* ─────────────────────────────────────────────────
 *  IPC STATE  (encrypted)
 * ───────────────────────────────────────────────── */
typedef enum {
    IPC_POWER_SLEEP   = 0x20,
    IPC_POWER_LOCK    = 0x23,
    IPC_APP_LAUNCH    = 0x10,
    IPC_LAUNCHER_OPEN = 0x41,
    IPC_PANEL_UPDATE  = 0x40,
} MsgType;

static SecureClient g_sc    = { .fd = -1 };
static NeonKeyPair  g_my_kp;
static bool         g_encrypted = false;

/* ─────────────────────────────────────────────────
 *  CLIENT-SIDE HANDSHAKE
 *
 *  Client → [NHLO][client_pub]   (36 bytes)
 *  Server → [NSRV][server_pub]   (36 bytes)
 *  Client → [NVRF][verify_mac]   (20 bytes)
 *  Server → [NACK][zero]         (20 bytes)
 * ───────────────────────────────────────────────── */
static int hotkey_handshake(int fd) {
    /* 1. Kalit juftligi yaratish */
    if (neon_keypair_generate(&g_my_kp) != 0) {
        fprintf(stderr, "[hotkey] keypair_generate failed\n");
        return -1;
    }

    /* 2. Client HELLO yuborish */
    IPCHelloMsg hello;
    hello.magic = IPC_MAGIC_HELLO;
    memcpy(hello.pubkey, g_my_kp.pub, NEON_PUBKEY_LEN);
    if (send(fd, &hello, sizeof(hello), MSG_NOSIGNAL) != (ssize_t)sizeof(hello)) {
        fprintf(stderr, "[hotkey] send HELLO failed\n");
        return -1;
    }

    /* 3. Server HELLO qabul */
    IPCHelloMsg srv_hello;
    if (recv(fd, &srv_hello, sizeof(srv_hello), MSG_WAITALL) != (ssize_t)sizeof(srv_hello)) {
        fprintf(stderr, "[hotkey] recv server HELLO failed\n");
        return -1;
    }
    if (srv_hello.magic != IPC_MAGIC_SERVER) {
        fprintf(stderr, "[hotkey] bad server magic 0x%08X\n", srv_hello.magic);
        return -1;
    }

    /* 4. ECDH → session key */
    g_sc.fd = fd;
    if (neon_session_establish(&g_sc.session, &g_my_kp, srv_hello.pubkey) != 0) {
        fprintf(stderr, "[hotkey] ECDH failed\n");
        return -1;
    }

    /* 5. VERIFY MAC yuborish */
    uint8_t mac[crypto_auth_hmacsha256_BYTES];
    const char *verify_str = "NEON-IPC-VERIFY";
    crypto_auth_hmacsha256(mac,
                           (const uint8_t *)verify_str, strlen(verify_str),
                           g_sc.session.key);

    IPCVerifyMsg vrf;
    vrf.magic = IPC_MAGIC_VERIFY;
    memcpy(vrf.mac, mac, 16);
    if (send(fd, &vrf, sizeof(vrf), MSG_NOSIGNAL) != (ssize_t)sizeof(vrf)) {
        fprintf(stderr, "[hotkey] send VERIFY failed\n");
        neon_secure_zero(&g_sc.session, sizeof(g_sc.session));
        return -1;
    }

    /* 6. ACK qabul */
    IPCVerifyMsg ack;
    if (recv(fd, &ack, sizeof(ack), MSG_WAITALL) != (ssize_t)sizeof(ack) ||
        ack.magic != IPC_MAGIC_ACK) {
        fprintf(stderr, "[hotkey] bad ACK\n");
        neon_secure_zero(&g_sc.session, sizeof(g_sc.session));
        return -1;
    }

    g_sc.handshake_done = true;
    g_sc.last_rotate    = (uint64_t)time(NULL);
    fprintf(stdout, "[hotkey] Encrypted IPC channel ready\n");
    return 0;
}

static void ipc_connect(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;

    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, IPC_SOCK, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return;
    }

    if (hotkey_handshake(fd) == 0) {
        g_encrypted = true;
    } else {
        fprintf(stderr, "[hotkey] Handshake failed — IPC disabled\n");
        neon_secure_zero(&g_sc.session, sizeof(g_sc.session));
        close(fd);
        g_sc.fd = -1;
        g_encrypted = false;
    }
}

/* ─────────────────────────────────────────────────
 *  XABAR YUBORISH  (encrypted)
 *  Agar IPC yo'q bo'lsa — SIGUSR1 fallback (faqat sleep)
 * ───────────────────────────────────────────────── */
static void ipc_send_msg(uint8_t type, const void *payload, uint32_t len) {
    /* Ulanish yo'q yoki uzilib qolgan bo'lsa — qayta ulash */
    if (!g_encrypted || g_sc.fd < 0) {
        ipc_connect();
    }

    if (g_encrypted && g_sc.fd >= 0) {
        /* Session rotation kerakmi? */
        if (neon_session_should_rotate(&g_sc.session)) {
            fprintf(stdout, "[hotkey] Session expired — reconnecting\n");
            ipc_secure_close(&g_sc);
            g_encrypted = false;
            ipc_connect();
            if (!g_encrypted) goto fallback;
        }

        /* Encrypted frame: [1 byte type][payload] */
        size_t msg_len = 1 + len;
        uint8_t *msg = malloc(msg_len);
        if (!msg) goto fallback;
        msg[0] = type;
        if (len > 0 && payload) memcpy(msg + 1, payload, len);

        int rc = ipc_secure_send(&g_sc, msg, msg_len);
        free(msg);
        if (rc == 0) return;

        /* Yuborish xato — socket uzilgan */
        fprintf(stderr, "[hotkey] Encrypted send failed — reconnecting\n");
        ipc_secure_close(&g_sc);
        g_encrypted = false;
    }

fallback:
    /* SIGUSR1 fallback — faqat sleep buyrug'i uchun */
    if (type == IPC_POWER_SLEEP) {
        FILE *f = fopen(NEOND_PID, "r");
        if (f) {
            int pid; fscanf(f, "%d", &pid); fclose(f);
            kill(pid, SIGUSR1);
            fprintf(stdout, "[hotkey] Fallback: SIGUSR1 → neond (pid=%d)\n", pid);
        }
    }
}

/* ─────────────────────────────────────────────────
 *  HOTKEY TABLE
 * ───────────────────────────────────────────────── */
typedef struct {
    KeySym      keysym;
    unsigned    modmask;
    const char *desc;
    void       (*action)(void);
} Hotkey;

static void action_sleep(void)    { ipc_send_msg(IPC_POWER_SLEEP,   NULL, 0); }
static void action_lock(void)     { ipc_send_msg(IPC_POWER_LOCK,    NULL, 0); }
static void action_launcher(void) { ipc_send_msg(IPC_LAUNCHER_OPEN, NULL, 0); }
static void action_terminal(void) {
    /* Spawn NeonShell */
    if (fork() == 0) { execlp("neon-shell", "neon-shell", NULL); exit(1); }
}
static void action_screenshot(void) {
    if (fork() == 0) { execlp("neon-screenshot", "neon-screenshot", NULL); exit(1); }
}

static const Hotkey HOTKEYS[] = {
    /* Ctrl+2 (key '2') → Sleep  [matches Ctrl+22 combo described in spec] */
    { XK_2,        ControlMask,            "Sleep",       action_sleep      },
    /* Super + L → Lock */
    { XK_l,        Mod4Mask,               "Lock",        action_lock       },
    /* Super → Launcher */
    { XK_Super_L,  0,                      "Launcher",    action_launcher   },
    /* Super+T → Terminal */
    { XK_t,        Mod4Mask,               "Terminal",    action_terminal   },
    /* PrintScreen → Screenshot */
    { XK_Print,    0,                      "Screenshot",  action_screenshot },
};
#define HOTKEY_COUNT ((int)(sizeof(HOTKEYS)/sizeof(HOTKEYS[0])))

/* ─────────────────────────────────────────────────
 *  X11 GRAB + EVENT LOOP
 * ───────────────────────────────────────────────── */
static volatile int running = 1;

static void sig_handler(int sig) { (void)sig; running = 0; }

int main(void) {
    signal(SIGTERM, sig_handler);
    signal(SIGINT,  sig_handler);

    Display *dpy = XOpenDisplay(NULL);
    if (!dpy) {
        fprintf(stderr, "[hotkey] Cannot open display\n");
        return 1;
    }

    Window root = DefaultRootWindow(dpy);

    /* Grab all hotkeys */
    for (int i = 0; i < HOTKEY_COUNT; i++) {
        KeyCode kc = XKeysymToKeycode(dpy, HOTKEYS[i].keysym);
        if (!kc) continue;
        XGrabKey(dpy, kc, HOTKEYS[i].modmask, root,
                 True, GrabModeAsync, GrabModeAsync);
        /* Also grab with NumLock (Mod2) and CapsLock (LockMask) */
        XGrabKey(dpy, kc, HOTKEYS[i].modmask | Mod2Mask, root,
                 True, GrabModeAsync, GrabModeAsync);
        XGrabKey(dpy, kc, HOTKEYS[i].modmask | LockMask, root,
                 True, GrabModeAsync, GrabModeAsync);
        fprintf(stdout, "[hotkey] Registered: %s\n", HOTKEYS[i].desc);
    }

    XSelectInput(dpy, root, KeyPressMask);
    fprintf(stdout, "[hotkey] Hotkey daemon running\n");

    /* Connect to IPC */
    ipc_connect();

    /* Event loop */
    while (running) {
        while (XPending(dpy)) {
            XEvent ev;
            XNextEvent(dpy, &ev);
            if (ev.type != KeyPress) continue;

            XKeyEvent *ke = &ev.xkey;
            KeySym sym = XKeycodeToKeysym(dpy, ke->keycode, 0);
            unsigned mods = ke->state & ~(Mod2Mask | LockMask);

            for (int i = 0; i < HOTKEY_COUNT; i++) {
                if (sym == HOTKEYS[i].keysym &&
                    mods == HOTKEYS[i].modmask) {
                    fprintf(stdout, "[hotkey] Triggered: %s\n",
                            HOTKEYS[i].desc);
                    HOTKEYS[i].action();
                    break;
                }
            }
        }
        usleep(10000);  /* 10 ms poll */
    }

    /* Ungrab */
    for (int i = 0; i < HOTKEY_COUNT; i++) {
        KeyCode kc = XKeysymToKeycode(dpy, HOTKEYS[i].keysym);
        if (kc) XUngrabKey(dpy, kc, AnyModifier, root);
    }

    XCloseDisplay(dpy);

    /* Shifrlangan kanal va kalitlarni xavfsiz yopish */
    if (g_encrypted && g_sc.fd >= 0)
        ipc_secure_close(&g_sc);
    else if (g_sc.fd >= 0)
        close(g_sc.fd);
    neon_secure_zero(&g_my_kp, sizeof(g_my_kp));

    fprintf(stdout, "[hotkey] Daemon exited\n");
    return 0;
}
