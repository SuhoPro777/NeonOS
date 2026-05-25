/*
 * NeonOS Boot Parameter Handler
 * ====================================
 * GRUB'dan kelgan parametrlarni qayta ishlaydi.
 * neon.lockdown=2 → kernel boot paytida lockdown yoqadi
 */

#include "kernel.h"
#include "../../system/lockdown/lockdown_kernel.h"

#define MAX_CMDLINE 4096

typedef struct {
    int  lockdown_level;   /* 0=normal, 1=elevated, 2=lockdown, 3=emergency, 4=quarantine */
    bool emergency;
    bool recovery;
    bool debug;
    bool secure_boot_required;
    int  loglevel;
} neon_boot_params_t;

static neon_boot_params_t boot_params = {
    .lockdown_level        = 0,
    .emergency             = false,
    .recovery              = false,
    .debug                 = false,
    .secure_boot_required  = true,
    .loglevel              = 3,
};

/*
 * parse_boot_cmdline - GRUB kernel command line parametrlarini tahlil qiladi
 * Misol: "neon.lockdown=2 quiet splash debug loglevel=7"
 */
void parse_boot_cmdline(const char *cmdline) {
    if (!cmdline) return;

    /* neon.lockdown=N */
    const char *p = strstr(cmdline, "neon.lockdown=");
    if (p) {
        boot_params.lockdown_level = atoi(p + strlen("neon.lockdown="));
        if (boot_params.lockdown_level < 0) boot_params.lockdown_level = 0;
        if (boot_params.lockdown_level > 4) boot_params.lockdown_level = 4;
    }

    /* neon.emergency */
    if (strstr(cmdline, "neon.emergency=1") ||
        strstr(cmdline, "neon.emergency")) {
        boot_params.emergency = true;
        if (boot_params.lockdown_level < 3)
            boot_params.lockdown_level = 3;
    }

    /* neon.recovery */
    if (strstr(cmdline, "neon.recovery=1")) {
        boot_params.recovery = true;
        boot_params.lockdown_level = 0;  /* Recovery mode is permissive */
    }

    /* loglevel=N */
    p = strstr(cmdline, "loglevel=");
    if (p) boot_params.loglevel = atoi(p + strlen("loglevel="));

    /* debug */
    if (strstr(cmdline, " debug") || strstr(cmdline, "debug ")) {
        boot_params.debug  = true;
        boot_params.loglevel = 7;
    }
}

/*
 * apply_boot_security - Boot parametrlariga asosan xavfsizlikni sozlaydi
 * kernel_main() dan chaqiriladi, init process ishga tushishidan OLDIN.
 */
void apply_boot_security(void) {
    const char *level_names[] = {
        "NORMAL", "ELEVATED", "LOCKDOWN", "EMERGENCY", "QUARANTINE"
    };

    int lvl = boot_params.lockdown_level;
    kprintf("[NeonOS] Boot security level: %s (%d)\n", level_names[lvl], lvl);

    if (lvl == 0) return;  /* Normal — no extra restrictions */

    /* Level 1+: Enable enhanced monitoring */
    if (lvl >= 1) {
        security_monitoring_enable(MONITOR_ALL);
        kprintf("[NeonOS] Enhanced monitoring: ON\n");
    }

    /* Level 2+: Block USB storage at boot */
    if (lvl >= 2) {
        usb_storage_block();
        kprintf("[NeonOS] USB storage: BLOCKED\n");
    }

    /* Level 2+: Restrict network to SSH+DNS only */
    if (lvl >= 2) {
        netfilter_lockdown_rules();
        kprintf("[NeonOS] Network: SSH+DNS only\n");
    }

    /* Level 3+: Emergency — minimal process set */
    if (lvl >= 3) {
        process_whitelist_enable(EMERGENCY_WHITELIST);
        kprintf("[NeonOS] Process whitelist: EMERGENCY\n");
    }

    /* Level 4: Quarantine — read-only root FS */
    if (lvl >= 4) {
        vfs_remount_readonly("/");
        kprintf("[NeonOS] Root filesystem: READ-ONLY\n");
    }

    kprintf("[NeonOS] *** %s MODE ACTIVE ***\n", level_names[lvl]);
}

/* Getters */
int  neon_get_lockdown_level(void) { return boot_params.lockdown_level; }
bool neon_is_emergency(void)       { return boot_params.emergency; }
bool neon_is_recovery(void)        { return boot_params.recovery; }
int  neon_get_loglevel(void)       { return boot_params.loglevel; }
