/*
 * NeonOS Init System (PID 1)
 * ===========================
 * Lightweight init: starts services, handles orphans,
 * manages runlevels, graceful shutdown.
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/reboot.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <time.h>

#define MAX_SERVICES  128
#define SERVICE_DIR   "/etc/neonos/services"
#define LOG_FILE      "/var/log/neonos-init.log"
#define VERSION       "1.0.0"

typedef enum {
    SVC_STOPPED  = 0,
    SVC_STARTING = 1,
    SVC_RUNNING  = 2,
    SVC_FAILED   = 3,
    SVC_STOPPING = 4,
} svc_state_t;

typedef struct {
    char       name[64];
    char       exec[256];
    char       description[128];
    svc_state_t state;
    pid_t      pid;
    int        restart_count;
    int        max_restarts;
    time_t     start_time;
    int        priority;      /* Lower = start earlier */
    bool       essential;     /* Panic if this fails */
    bool       auto_restart;
} service_t;

static service_t services[MAX_SERVICES];
static int       svc_count  = 0;
static int       runlevel   = 0;
static FILE     *log_fp     = NULL;
static volatile sig_atomic_t got_sigchld = 0;

/* Built-in services */
static service_t DEFAULT_SERVICES[] = {
    {"udevd",      "/sbin/udevd --daemon",            "Device manager",     SVC_STOPPED,0,0,3,0,0,true, false,true},
    {"syslogd",    "/sbin/syslogd",                   "System logger",      SVC_STOPPED,0,0,3,0,0,false,false,true},
    {"networkd",   "/sbin/neon-networkd",              "Network daemon",     SVC_STOPPED,0,0,3,0,0,false,false,true},
    {"sshd",       "/usr/sbin/sshd -D",               "SSH daemon",         SVC_STOPPED,0,0,5,0,0,false,true, true},
    {"crond",      "/usr/sbin/cron -f",               "Cron scheduler",     SVC_STOPPED,0,0,3,0,0,false,true, true},
    {"neon-ids",   "/opt/neonos/bin/neon-ids",        "NeonOS IDS",         SVC_STOPPED,0,0,5,0,0,false,false,true},
    {"neon-fw",    "/opt/neonos/bin/neon-firewall",   "NeonOS Firewall",    SVC_STOPPED,0,0,3,0,0,true, false,true},
    {"login",      "/bin/login",                       "Login service",      SVC_STOPPED,0,0,99,0,0,true, true, true},
    {0}
};

static void init_log(const char *msg) {
    time_t now = time(NULL);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));
    if (log_fp) {
        fprintf(log_fp, "[%s] %s\n", ts, msg);
        fflush(log_fp);
    }
    printf("[init] %s\n", msg);
}

static service_t *find_service(const char *name) {
    for (int i = 0; i < svc_count; i++) {
        if (strcmp(services[i].name, name) == 0) return &services[i];
    }
    return NULL;
}

static int start_service(service_t *svc) {
    if (svc->state == SVC_RUNNING) return 0;

    char msg[256];
    snprintf(msg, sizeof(msg), "Starting: %s", svc->name);
    init_log(msg);

    pid_t pid = fork();
    if (pid < 0) {
        snprintf(msg, sizeof(msg), "Fork failed for %s: %s",
                 svc->name, strerror(errno));
        init_log(msg);
        svc->state = SVC_FAILED;
        return -1;
    }

    if (pid == 0) {
        /* Child: redirect stdio to log */
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            close(null_fd);
        }
        /* Open log for stdout/stderr */
        char log_path[256];
        snprintf(log_path, sizeof(log_path), "/var/log/%s.log", svc->name);
        int log_fd = open(log_path, O_WRONLY|O_CREAT|O_APPEND, 0644);
        if (log_fd >= 0) {
            dup2(log_fd, STDOUT_FILENO);
            dup2(log_fd, STDERR_FILENO);
            close(log_fd);
        }

        /* Parse and exec command */
        char *args[64] = {NULL};
        char  cmd_copy[256];
        strncpy(cmd_copy, svc->exec, sizeof(cmd_copy)-1);
        int n = 0;
        char *tok = strtok(cmd_copy, " ");
        while (tok && n < 63) { args[n++] = tok; tok = strtok(NULL, " "); }

        execv(args[0], args);
        fprintf(stderr, "exec failed: %s: %s\n", args[0], strerror(errno));
        exit(1);
    }

    svc->pid        = pid;
    svc->state      = SVC_RUNNING;
    svc->start_time = time(NULL);
    svc->restart_count = 0;

    snprintf(msg, sizeof(msg), "Started: %s (PID %d)", svc->name, pid);
    init_log(msg);
    return 0;
}

static void stop_service(service_t *svc, int sig) {
    if (svc->state != SVC_RUNNING || svc->pid <= 0) return;
    char msg[128];
    snprintf(msg, sizeof(msg), "Stopping: %s (PID %d)", svc->name, svc->pid);
    init_log(msg);
    svc->state = SVC_STOPPING;
    kill(svc->pid, sig);
}

/* SIGCHLD handler: reap zombie children */
static void sigchld_handler(int sig) {
    (void)sig;
    got_sigchld = 1;
}

static void reap_children(void) {
    int   status;
    pid_t pid;

    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        /* Find which service died */
        for (int i = 0; i < svc_count; i++) {
            if (services[i].pid == pid) {
                service_t *svc = &services[i];
                char msg[256];
                int exit_code = WEXITSTATUS(status);

                snprintf(msg, sizeof(msg),
                         "Service exited: %s (PID %d, code %d)",
                         svc->name, pid, exit_code);
                init_log(msg);

                svc->state = (exit_code == 0) ? SVC_STOPPED : SVC_FAILED;
                svc->pid   = 0;

                /* Auto-restart if configured */
                if (svc->auto_restart &&
                    svc->restart_count < svc->max_restarts) {
                    svc->restart_count++;
                    snprintf(msg, sizeof(msg),
                             "Restarting: %s (attempt %d/%d)",
                             svc->name, svc->restart_count, svc->max_restarts);
                    init_log(msg);
                    sleep(2);
                    start_service(svc);
                } else if (svc->essential) {
                    init_log("ESSENTIAL SERVICE FAILED — initiating emergency mode");
                    /* Trigger lockdown */
                    system("python3 /opt/neonos/system/lockdown/lockdown_mode.py "
                           "emergency --reason 'Essential service failure' --force &");
                }
                break;
            }
        }
    }
}

/* Graceful shutdown */
static void shutdown_all(void) {
    init_log("Shutting down all services...");
    for (int i = svc_count-1; i >= 0; i--) {
        if (services[i].state == SVC_RUNNING) {
            stop_service(&services[i], SIGTERM);
        }
    }
    sleep(3);
    /* SIGKILL stragglers */
    for (int i = 0; i < svc_count; i++) {
        if (services[i].pid > 0) {
            kill(services[i].pid, SIGKILL);
        }
    }
    init_log("All services stopped");
}

static void signal_handler(int sig) {
    char msg[64];
    switch (sig) {
        case SIGTERM:
        case SIGINT:
            snprintf(msg, sizeof(msg), "Signal %d received — shutting down", sig);
            init_log(msg);
            shutdown_all();
            reboot(RB_POWER_OFF);
            break;
        case SIGHUP:
            init_log("SIGHUP received — reloading config");
            break;
        case SIGUSR1:
            init_log("SIGUSR1 — switching to runlevel 1");
            break;
    }
}

int main(void) {
    /* We are PID 1 */
    if (getpid() != 1) {
        fprintf(stderr, "neon-init must run as PID 1\n");
        return 1;
    }

    /* Set up signal handlers */
    signal(SIGCHLD, sigchld_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGINT,  signal_handler);
    signal(SIGHUP,  signal_handler);

    /* Open log file */
    mkdir("/var/log", 0755);
    log_fp = fopen(LOG_FILE, "a");

    printf("\n");
    printf("  ╔══════════════════════════════════╗\n");
    printf("  ║  NeonOS Init v%-6s  PID 1      ║\n", VERSION);
    printf("  ╚══════════════════════════════════╝\n\n");
    init_log("NeonOS init starting");

    /* Load services */
    for (int i = 0; DEFAULT_SERVICES[i].name[0]; i++) {
        services[svc_count++] = DEFAULT_SERVICES[i];
    }

    /* Start services in priority order */
    for (int pri = 0; pri < 100; pri++) {
        for (int i = 0; i < svc_count; i++) {
            if (services[i].priority == pri) {
                start_service(&services[i]);
                usleep(100000); /* 100ms between starts */
            }
        }
    }

    init_log("All services started — entering main loop");
    runlevel = 5;

    /* Main loop */
    while (1) {
        if (got_sigchld) {
            got_sigchld = 0;
            reap_children();
        }
        sleep(1);
    }
    return 0;
}
