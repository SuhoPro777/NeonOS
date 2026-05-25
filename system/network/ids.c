/*
 * NeonOS Intrusion Detection System (IDS)
 * =========================================
 * Signature-based + anomaly-based threat detection.
 * Real-time alert generation, auto-response integration.
 */

#include "ids.h"
#include "firewall.h"
#include "../../kernel/core/kernel.h"
#include "../../kernel/memory/heap.h"

#define MAX_SIGNATURES  512
#define IDS_LOG_SIZE    8192
#define ALERT_QUEUE     256
#define RATE_WINDOW_SEC 60

/* Signature categories */
typedef enum {
    SIG_PORT_SCAN    = 1,
    SIG_BRUTE_FORCE  = 2,
    SIG_EXPLOIT      = 3,
    SIG_MALWARE      = 4,
    SIG_DOS          = 5,
    SIG_RECON        = 6,
    SIG_LATERAL      = 7,
    SIG_EXFIL        = 8,
} sig_category_t;

typedef struct {
    uint32_t        id;
    char            name[64];
    sig_category_t  category;
    uint8_t         severity;   /* 1-10 */
    /* Match conditions */
    uint16_t        dst_port;
    uint8_t         proto;
    uint32_t        threshold;  /* Packets/connections per window */
    uint8_t         payload_pattern[32];
    uint8_t         pattern_len;
    /* Response */
    bool            auto_block;
    bool            alert;
    uint64_t        hit_count;
} ids_signature_t;

typedef struct {
    uint64_t  timestamp;
    uint32_t  src_ip;
    uint32_t  dst_ip;
    uint16_t  src_port;
    uint16_t  dst_port;
    uint32_t  sig_id;
    uint8_t   severity;
    char      message[128];
} ids_alert_t;

/* Rate tracking per IP */
typedef struct ip_rate {
    uint32_t        ip;
    uint32_t        pkt_count;
    uint32_t        conn_count;
    uint32_t        port_count;
    uint32_t        unique_ports[64];
    int             port_idx;
    uint64_t        window_start;
    struct ip_rate *next;
} ip_rate_t;

static ids_signature_t sigs[MAX_SIGNATURES];
static int             sig_count  = 0;
static ids_alert_t     alert_queue[ALERT_QUEUE];
static int             alert_head = 0, alert_tail = 0;
static ip_rate_t      *rate_table[256];

/* Built-in signature database */
static void load_default_signatures(void) {
    /* Port scan detection */
    sigs[sig_count++] = (ids_signature_t){
        .id=1001, .name="PORT_SCAN_FAST",
        .category=SIG_PORT_SCAN, .severity=6,
        .threshold=50, .auto_block=true, .alert=true,
    };

    /* SSH brute force */
    sigs[sig_count++] = (ids_signature_t){
        .id=1002, .name="SSH_BRUTE_FORCE",
        .category=SIG_BRUTE_FORCE, .severity=8,
        .dst_port=22, .proto=6,
        .threshold=10, .auto_block=true, .alert=true,
    };

    /* FTP brute force */
    sigs[sig_count++] = (ids_signature_t){
        .id=1003, .name="FTP_BRUTE_FORCE",
        .category=SIG_BRUTE_FORCE, .severity=7,
        .dst_port=21, .proto=6,
        .threshold=8, .auto_block=true, .alert=true,
    };

    /* Metasploit default port */
    sigs[sig_count++] = (ids_signature_t){
        .id=2001, .name="METASPLOIT_DEFAULT_PORT",
        .category=SIG_MALWARE, .severity=9,
        .dst_port=4444, .proto=6,
        .threshold=1, .auto_block=true, .alert=true,
    };

    /* SYN flood (DoS) */
    sigs[sig_count++] = (ids_signature_t){
        .id=3001, .name="SYN_FLOOD",
        .category=SIG_DOS, .severity=8,
        .threshold=500, .auto_block=true, .alert=true,
    };

    /* NMAP OS detection */
    sigs[sig_count++] = (ids_signature_t){
        .id=4001, .name="NMAP_OS_DETECT",
        .category=SIG_RECON, .severity=5,
        .threshold=20, .auto_block=false, .alert=true,
    };

    /* Large outbound transfer (exfiltration) */
    sigs[sig_count++] = (ids_signature_t){
        .id=5001, .name="LARGE_OUTBOUND",
        .category=SIG_EXFIL, .severity=7,
        .threshold=100 * 1024 * 1024,  /* 100MB */
        .auto_block=false, .alert=true,
    };

    kprintf("[IDS] Loaded %d signatures\n", sig_count);
}

static void ids_emit_alert(uint32_t src_ip, uint32_t dst_ip,
                            uint16_t src_port, uint16_t dst_port,
                            ids_signature_t *sig) {
    /* Queue the alert */
    ids_alert_t *a = &alert_queue[alert_head % ALERT_QUEUE];
    a->timestamp = kernel_uptime();
    a->src_ip    = src_ip;
    a->dst_ip    = dst_ip;
    a->src_port  = src_port;
    a->dst_port  = dst_port;
    a->sig_id    = sig->id;
    a->severity  = sig->severity;

    snprintf(a->message, sizeof(a->message),
             "[IDS] *** %s [%d/10] %u.%u.%u.%u:%u → %u.%u.%u.%u:%u ***",
             sig->name, sig->severity,
             (src_ip>>24)&0xFF, (src_ip>>16)&0xFF,
             (src_ip>>8)&0xFF,  src_ip&0xFF, src_port,
             (dst_ip>>24)&0xFF, (dst_ip>>16)&0xFF,
             (dst_ip>>8)&0xFF,  dst_ip&0xFF, dst_port);

    kprintf("%s\n", a->message);
    alert_head++;
    sig->hit_count++;

    /* Auto-block if configured */
    if (sig->auto_block) {
        /* Add block rule to firewall for this source IP */
        kprintf("[IDS] Auto-blocking %u.%u.%u.%u\n",
                (src_ip>>24)&0xFF, (src_ip>>16)&0xFF,
                (src_ip>>8)&0xFF,  src_ip&0xFF);
        firewall_add_block_ip(src_ip, sig->name);
    }
}

static ip_rate_t *get_rate_entry(uint32_t ip) {
    uint32_t h = ip % 256;
    for (ip_rate_t *e = rate_table[h]; e; e = e->next) {
        if (e->ip == ip) return e;
    }
    ip_rate_t *e = kmalloc(sizeof(ip_rate_t));
    if (!e) return NULL;
    memset(e, 0, sizeof(*e));
    e->ip           = ip;
    e->window_start = kernel_uptime();
    e->next         = rate_table[h];
    rate_table[h]   = e;
    return e;
}

/*
 * ids_inspect - Inspect a packet for threats
 */
void ids_inspect(uint32_t src_ip, uint32_t dst_ip,
                 uint16_t src_port, uint16_t dst_port,
                 uint8_t proto, const uint8_t *payload, uint32_t len) {

    ip_rate_t *rate = get_rate_entry(src_ip);
    if (!rate) return;

    /* Reset window if expired */
    if (kernel_uptime() - rate->window_start > RATE_WINDOW_SEC * 1000) {
        rate->pkt_count  = 0;
        rate->conn_count = 0;
        rate->port_count = 0;
        rate->port_idx   = 0;
        rate->window_start = kernel_uptime();
    }

    rate->pkt_count++;

    /* Track unique destination ports (port scan detection) */
    bool port_seen = false;
    for (int i = 0; i < rate->port_idx; i++) {
        if (rate->unique_ports[i] == dst_port) { port_seen = true; break; }
    }
    if (!port_seen && rate->port_idx < 64) {
        rate->unique_ports[rate->port_idx++] = dst_port;
        rate->port_count++;
    }

    /* Check each signature */
    for (int i = 0; i < sig_count; i++) {
        ids_signature_t *sig = &sigs[i];

        /* Port-specific check */
        if (sig->dst_port && sig->dst_port != dst_port) continue;
        if (sig->proto    && sig->proto    != proto)    continue;

        /* Rate threshold check */
        uint32_t current_rate = 0;
        switch (sig->category) {
            case SIG_PORT_SCAN:   current_rate = rate->port_count; break;
            case SIG_BRUTE_FORCE: current_rate = rate->pkt_count;  break;
            case SIG_DOS:         current_rate = rate->pkt_count;  break;
            default:              current_rate = rate->pkt_count;  break;
        }

        if (current_rate >= sig->threshold) {
            if (sig->alert) {
                ids_emit_alert(src_ip, dst_ip, src_port, dst_port, sig);
            }
        }

        /* Payload pattern matching */
        if (sig->pattern_len > 0 && payload && len >= sig->pattern_len) {
            for (uint32_t j = 0; j <= len - sig->pattern_len; j++) {
                if (memcmp(payload + j, sig->payload_pattern,
                           sig->pattern_len) == 0) {
                    ids_emit_alert(src_ip, dst_ip, src_port, dst_port, sig);
                    break;
                }
            }
        }
    }
}

void ids_init(void) {
    memset(sigs,       0, sizeof(sigs));
    memset(rate_table, 0, sizeof(rate_table));
    load_default_signatures();
    kprintf("[IDS] NeonOS IDS initialized\n");
}

int ids_get_alert_count(void) { return alert_head - alert_tail; }
ids_alert_t *ids_pop_alert(void) {
    if (alert_head == alert_tail) return NULL;
    return &alert_queue[alert_tail++ % ALERT_QUEUE];
}
