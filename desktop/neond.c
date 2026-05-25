/*
 * neond.c — NeonOS Desktop Daemon
 *
 * Asosiy desktop process. Barcha quyi komponentlarni
 * ishga tushiradi va IPC orqali boshqaradi.
 *
 * Startup sequence:
 *   1. DRM/KMS framebuffer ochadi
 *   2. Compositor init
 *   3. WM init
 *   4. Panel (topbar + dock) init
 *   5. Launcher init
 *   6. IPC socket ochadi
 *   7. Main event loop
 *
 * Compile:
 *   gcc -O2 -o neond neond.c \
 *       wm/wm.c compositor/compositor.c \
 *       panel/panel.c launcher/launcher.c \
 *       power/power.c ipc/ipc_server.c \
 *       $(pkg-config --cflags --libs gtk4 cairo)
 */

#include "neon_desktop.h"
#include "wm/wm.h"
#include "compositor/compositor.h"
#include "panel/panel.h"
#include "launcher/launcher.h"
#include "power/power.h"
#include "ipc/ipc_server.h"
#include "theme/theme.h"
#include "widgets/sysmon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/time.h>
#include <time.h>
#include <pthread.h>
#include <gtk/gtk.h>

/* ─────────────────────────────────────────────────
 *  GLOBAL STATE
 * ───────────────────────────────────────────────── */
NeonDaemon g_daemon = {0};

static GMainLoop    *g_loop       = NULL;
static GtkApplication *g_app      = NULL;
static volatile bool g_running    = true;

/* ─────────────────────────────────────────────────
 *  SIGNAL HANDLER
 * ───────────────────────────────────────────────── */
static void handle_signal(int sig) {
    switch (sig) {
        case SIGTERM:
        case SIGINT:
            g_running = false;
            if (g_loop) g_main_loop_quit(g_loop);
            break;
        case SIGUSR1:
            /* SIGUSR1 = sleep request from hotkey daemon */
            power_do_sleep();
            break;
        case SIGUSR2:
            /* SIGUSR2 = wake-up signal */
            power_do_wake();
            break;
        default:
            break;
    }
}

/* ─────────────────────────────────────────────────
 *  METRICS UPDATER  (background thread, 1 Hz)
 * ───────────────────────────────────────────────── */
static void *metrics_thread(void *arg) {
    (void)arg;
    while (g_running) {
        sysmon_update(&g_daemon.metrics);
        /* Notify panel to refresh status bar */
        panel_refresh_status();
        sleep(1);
    }
    return NULL;
}

/* ─────────────────────────────────────────────────
 *  GTK ACTIVATE  (called once by GtkApplication)
 * ───────────────────────────────────────────────── */
static void on_activate(GtkApplication *app, gpointer user_data) {
    (void)user_data;

    /* 1. Apply Neon theme (GTK CSS override) */
    theme_apply_neon(app);

    /* 2. Compositor — owns the GDK display */
    if (compositor_init(app) < 0) {
        fprintf(stderr, "[neond] compositor_init failed\n");
        g_application_quit(G_APPLICATION(app));
        return;
    }

    /* 3. Window Manager */
    if (wm_init() < 0) {
        fprintf(stderr, "[neond] wm_init failed\n");
        g_application_quit(G_APPLICATION(app));
        return;
    }

    /* 4. Top panel + bottom dock */
    if (panel_init(app) < 0) {
        fprintf(stderr, "[neond] panel_init failed\n");
        g_application_quit(G_APPLICATION(app));
        return;
    }

    /* 5. Left launcher panel */
    if (launcher_init(app) < 0) {
        fprintf(stderr, "[neond] launcher_init failed\n");
        g_application_quit(G_APPLICATION(app));
        return;
    }

    /* 6. IPC socket (unix: /run/neond.sock) — FATAL */
    if (ipc_server_init("/run/neond.sock") < 0) {
        fprintf(stderr, "[neond] FATAL: ipc_server_init failed — abort\n");
        g_application_quit(G_APPLICATION(app));
        return;
    }

    /* 7. Metrics background thread */
    pthread_t tid;
    pthread_create(&tid, NULL, metrics_thread, NULL);
    pthread_detach(tid);

    /* 8. Print ready */
    fprintf(stdout, "[neond] NeonOS Desktop v%s ready\n",
            NEON_DESKTOP_VERSION_STR);
    fflush(stdout);
}

/* ─────────────────────────────────────────────────
 *  MAIN
 * ───────────────────────────────────────────────── */
int main(int argc, char **argv) {
    /* Signals */
    signal(SIGTERM, handle_signal);
    signal(SIGINT,  handle_signal);
    signal(SIGUSR1, handle_signal);   /* sleep  */
    signal(SIGUSR2, handle_signal);   /* wake   */
    signal(SIGPIPE, SIG_IGN);

    /* Daemon mode flag */
    bool daemonize = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--daemon") == 0) daemonize = true;
        if (strcmp(argv[i], "--version") == 0) {
            printf("neond %s\n", NEON_DESKTOP_VERSION_STR);
            return 0;
        }
    }

    if (daemonize) {
        if (daemon(0, 0) < 0) {
            perror("daemon");
            return 1;
        }
    }

    /* GTK Application */
    g_app = gtk_application_new("os.neon.desktop",
                                 G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(g_app, "activate", G_CALLBACK(on_activate), NULL);

    int status = g_application_run(G_APPLICATION(g_app), argc, argv);

    /* Cleanup */
    ipc_server_shutdown();
    launcher_shutdown();
    panel_shutdown();
    wm_shutdown();
    compositor_shutdown();

    g_object_unref(g_app);
    fprintf(stdout, "[neond] Desktop daemon exited (status=%d)\n", status);
    return status;
}
