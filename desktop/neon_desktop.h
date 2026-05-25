/*
 * neon_desktop.h — NeonOS Desktop Environment
 * Central header: types, constants, shared API
 *
 * Architecture:
 *   neond (daemon)  ← IPC socket → apps
 *       ├── compositor   (Cairo/DRM rendering)
 *       ├── wm           (window management)
 *       ├── panel        (top bar + bottom dock)
 *       ├── launcher     (left app panel)
 *       └── power        (sleep / shutdown)
 */

#ifndef NEON_DESKTOP_H
#define NEON_DESKTOP_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ─────────────────────────────────────────────────
 *  VERSION
 * ───────────────────────────────────────────────── */
#define NEON_DESKTOP_VERSION_MAJOR  5
#define NEON_DESKTOP_VERSION_MINOR  0
#define NEON_DESKTOP_VERSION_PATCH  0
#define NEON_DESKTOP_VERSION_STR    "5.0.0"

/* ─────────────────────────────────────────────────
 *  NEON COLOUR PALETTE  (ARGB 32-bit)
 * ───────────────────────────────────────────────── */
#define NEON_COL_BG_DEEP        0xFF020408   /* near-black desktop */
#define NEON_COL_BG_PANEL       0xF0030810   /* panel background   */
#define NEON_COL_BG_GLASS       0x0A00F5FF   /* glass tint (4 % cyan) */
#define NEON_COL_BORDER_DIM     0x26000000   /* 15 % alpha border  */
#define NEON_COL_BORDER_GLOW    0x8000F5FF   /* 50 % glow border   */

#define NEON_CYAN               0xFF00F5FF   /* #00f5ff */
#define NEON_PINK               0xFFFF007A   /* #ff007a */
#define NEON_GREEN              0xFF39FF14   /* #39ff14 */
#define NEON_ORANGE             0xFFFF6600   /* #ff6600 */
#define NEON_PURPLE             0xFFBF00FF   /* #bf00ff */

#define NEON_TEXT_MAIN          0xFFC8E8F0
#define NEON_TEXT_DIM           0xFF4A7A88
#define NEON_TEXT_BRIGHT        0xFFFFFFFF

/* ─────────────────────────────────────────────────
 *  LAYOUT CONSTANTS  (pixels)
 * ───────────────────────────────────────────────── */
#define TOPBAR_HEIGHT           34
#define BOTTOMDOCK_HEIGHT       52
#define LEFT_PANEL_COLLAPSED    56
#define LEFT_PANEL_EXPANDED     200
#define RIGHT_PANEL_WIDTH       260
#define TITLEBAR_HEIGHT         28
#define BORDER_WIDTH            1
#define CORNER_RADIUS           8

/* ─────────────────────────────────────────────────
 *  WINDOW FLAGS
 * ───────────────────────────────────────────────── */
#define WF_VISIBLE      (1u << 0)
#define WF_FOCUSED      (1u << 1)
#define WF_MAXIMIZED    (1u << 2)
#define WF_MINIMIZED    (1u << 3)
#define WF_FULLSCREEN   (1u << 4)
#define WF_RESIZABLE    (1u << 5)
#define WF_DRAGGING     (1u << 6)
#define WF_DECORATED    (1u << 7)
#define WF_ALWAYS_TOP   (1u << 8)
#define WF_GLASS        (1u << 9)   /* blur/glass effect */

/* ─────────────────────────────────────────────────
 *  IPC MESSAGE TYPES
 * ───────────────────────────────────────────────── */
typedef enum {
    IPC_WIN_CREATE      = 0x01,
    IPC_WIN_CLOSE       = 0x02,
    IPC_WIN_MOVE        = 0x03,
    IPC_WIN_RESIZE      = 0x04,
    IPC_WIN_FOCUS       = 0x05,
    IPC_WIN_MINIMIZE    = 0x06,
    IPC_WIN_MAXIMIZE    = 0x07,
    IPC_WIN_RESTORE     = 0x08,
    IPC_WIN_REDRAW      = 0x09,

    IPC_APP_LAUNCH      = 0x10,
    IPC_APP_QUIT        = 0x11,

    IPC_POWER_SLEEP     = 0x20,
    IPC_POWER_SHUTDOWN  = 0x21,
    IPC_POWER_REBOOT    = 0x22,
    IPC_POWER_LOCK      = 0x23,

    IPC_NOTIF_SHOW      = 0x30,
    IPC_ALERT_SHOW      = 0x31,
    IPC_ALERT_DISMISS   = 0x32,

    IPC_PANEL_UPDATE    = 0x40,   /* update clock/battery/net */
    IPC_LAUNCHER_OPEN   = 0x41,
    IPC_RPANEL_TOGGLE   = 0x42,
} NeonIPCType;

/* ─────────────────────────────────────────────────
 *  POWER STATE
 * ───────────────────────────────────────────────── */
typedef enum {
    POWER_RUNNING   = 0,
    POWER_SLEEPING  = 1,
    POWER_SHUTDOWN  = 2,
    POWER_REBOOT    = 3,
    POWER_LOCKED    = 4,
} PowerState;

/* ─────────────────────────────────────────────────
 *  APP CATEGORY  (for icon auto-generation)
 * ───────────────────────────────────────────────── */
typedef enum {
    CAT_SYSTEM      = 0,
    CAT_SECURITY    = 1,
    CAT_NETWORK     = 2,
    CAT_FILES       = 3,
    CAT_DEV         = 4,
    CAT_TOOLS       = 5,
    CAT_OFFICE      = 6,
    CAT_MEDIA       = 7,
} AppCategory;

/* Colour accent per category */
static inline uint32_t neon_cat_colour(AppCategory cat) {
    switch (cat) {
        case CAT_SYSTEM:   return NEON_CYAN;
        case CAT_SECURITY: return NEON_PINK;
        case CAT_NETWORK:  return NEON_PURPLE;
        case CAT_FILES:    return NEON_ORANGE;
        case CAT_DEV:      return NEON_GREEN;
        case CAT_TOOLS:    return NEON_CYAN;
        case CAT_OFFICE:   return 0xFF00AAFF;
        case CAT_MEDIA:    return 0xFFFF44AA;
        default:           return NEON_CYAN;
    }
}

/* ─────────────────────────────────────────────────
 *  APP DESCRIPTOR
 * ───────────────────────────────────────────────── */
#define APP_ID_LEN   32
#define APP_NAME_LEN 64
#define APP_CMD_LEN  256
#define APP_ICON_LEN 8    /* 2–3 char abbreviation for auto-icon */

typedef struct {
    char         id[APP_ID_LEN];
    char         name[APP_NAME_LEN];
    char         exec[APP_CMD_LEN];
    char         icon_abbr[APP_ICON_LEN];  /* e.g. "NS", "FG" */
    char         icon_path[256];           /* custom icon path or "" */
    AppCategory  category;
    bool         pinned_dock;
    bool         pinned_launcher;
} AppDescriptor;

/* ─────────────────────────────────────────────────
 *  SECURITY STATUS  (fed from security core)
 * ───────────────────────────────────────────────── */
typedef enum {
    SEC_SAFE    = 0,
    SEC_WARNING = 1,
    SEC_DANGER  = 2,
} SecurityLevel;

typedef struct {
    SecurityLevel level;
    char          message[128];
    uint32_t      threat_count;
    bool          firewall_on;
    bool          ids_on;
    uint32_t      trust_score;   /* 0–100 */
} SecurityStatus;

/* ─────────────────────────────────────────────────
 *  SYSTEM METRICS  (updated every second)
 * ───────────────────────────────────────────────── */
typedef struct {
    float    cpu_pct;
    float    ram_pct;
    float    net_pct;
    uint32_t bat_pct;
    bool     bat_charging;
    uint32_t uptime_secs;
    uint32_t process_count;
} SysMetrics;

/* ─────────────────────────────────────────────────
 *  NOTIFICATION
 * ───────────────────────────────────────────────── */
typedef struct {
    char     title[64];
    char     body[256];
    uint32_t colour;          /* accent colour */
    uint32_t timeout_ms;      /* 0 = persistent */
    bool     closeable;
} Notification;

/* ─────────────────────────────────────────────────
 *  FORWARD DECLARATIONS
 * ───────────────────────────────────────────────── */
struct NeonWindow;
struct NeonWM;
struct NeonPanel;
struct NeonLauncher;

/* ─────────────────────────────────────────────────
 *  GLOBAL DAEMON HANDLE  (set by neond at startup)
 * ───────────────────────────────────────────────── */
typedef struct {
    int          ipc_fd;         /* UNIX socket fd  */
    PowerState   power_state;
    SysMetrics   metrics;
    SecurityStatus security;
} NeonDaemon;

extern NeonDaemon g_daemon;

#endif /* NEON_DESKTOP_H */
