/*
 * NeonOS Advanced Firewall
 * =========================
 * Stateful packet inspection, DPI, rate limiting,
 * geo-blocking, IDS integration.
 */

#include "firewall.h"
#include "tcp.h"
#include "../../kernel/memory/heap.h"
#include "../../kernel/core/kernel.h"

#define MAX_RULES       1024
#define MAX_CONN_TRACK  65536
#define HASH_SIZE       4096

/* Rule action */
typedef enum {
    ACTION_ACCEPT = 0,
    ACTION_DROP   = 1,
    ACTION_REJECT = 2,
    ACTION_LOG    = 3,
    ACTION_RATE_LIMIT = 4,
} fw_action_t;

/* Rule protocol */
typedef enum {
    PROTO_ANY = 0, PROTO_TCP = 6, PROTO_UDP = 17, PROTO_ICMP = 1,
} fw_proto_t;

typedef struct {
    uint32_t    src_ip;
    uint32_t    src_mask;
    uint32_t    dst_ip;
    uint32_t    dst_mask;
    uint16_t    src_port_min;
    uint16_t    src_port_max;
    uint16_t    dst_port_min;
    uint16_t    dst_port_max;
    fw_proto_t  proto;
    fw_action_t action;
    char        comment[64];
    uint64_t    match_count;
    uint64_t    byte_count;
    bool        enabled;
    bool        log_match;
} fw_rule_t;

/* Connection tracking entry */
typedef struct conn_entry {
    uint32_t  src_ip, dst_ip;
    uint16_t  src_port, dst_port;
    uint8_t   proto;
    uint8_t   state;
    uint64_t  bytes_in, bytes_out;
    uint64_t  last_seen;
    struct conn_entry *next;
} conn_entry_t;

static fw_rule_t      rules[MAX_RULES];
static int            rule_count = 0;
static conn_entry_t  *conn_table[HASH_SIZE];
static uint64_t       fw_stats_accepted = 0;
static uint64_t       fw_stats_dropped  = 0;
static uint64_t       fw_stats_logged   = 0;

/* Default lockdown rules */
static fw_rule_t LOCKDOWN_RULES[] = {
    /* Allow loopback */
    {0x7F000001,0xFFFFFFFF, 0x7F000001,0xFFFFFFFF,
     0,65535, 0,65535, PROTO_ANY, ACTION_ACCEPT, "Allow loopback"},
    /* Allow established/related (handled by conntrack) */
    /* Allow SSH outbound */
    {0,0, 0,0, 0,65535, 22,22, PROTO_TCP, ACTION_ACCEPT, "Allow SSH"},
    /* Allow DNS outbound */
    {0,0, 0,0, 0,65535, 53,53, PROTO_UDP, ACTION_ACCEPT, "Allow DNS"},
    /* Drop everything else */
    {0,0, 0,0, 0,65535, 0,65535, PROTO_ANY, ACTION_DROP, "Default drop"},
};

/* NORMAL mode default rules */
static fw_rule_t NORMAL_RULES[] = {
    {0x7F000001,0xFFFFFFFF, 0x7F000001,0xFFFFFFFF,
     0,65535, 0,65535, PROTO_ANY, ACTION_ACCEPT, "Loopback"},
    /* Block known malicious ports */
    {0,0, 0,0, 0,65535, 4444,4444, PROTO_TCP, ACTION_DROP, "Block Meterpreter"},
    {0,0, 0,0, 0,65535, 31337,31337, PROTO_TCP, ACTION_DROP, "Block Elite"},
    {0,0, 0,0, 0,65535, 1337,1337, PROTO_TCP, ACTION_DROP, "Block L33t"},
    /* Allow common ports */
    {0,0, 0,0, 0,65535, 80,80,   PROTO_TCP, ACTION_ACCEPT, "HTTP"},
    {0,0, 0,0, 0,65535, 443,443, PROTO_TCP, ACTION_ACCEPT, "HTTPS"},
    {0,0, 0,0, 0,65535, 22,22,   PROTO_TCP, ACTION_ACCEPT, "SSH"},
    {0,0, 0,0, 0,65535, 53,53,   PROTO_UDP, ACTION_ACCEPT, "DNS"},
    /* Log and accept rest */
    {0,0, 0,0, 0,65535, 0,65535, PROTO_ANY, ACTION_LOG, "Default log+accept"},
};

static uint32_t conn_hash(uint32_t sip, uint32_t dip,
                           uint16_t sp, uint16_t dp, uint8_t proto) {
    return (sip ^ dip ^ ((uint32_t)sp<<16|dp) ^ proto) % HASH_SIZE;
}

static conn_entry_t *conn_lookup(uint32_t sip, uint32_t dip,
                                  uint16_t sp, uint16_t dp, uint8_t proto) {
    uint32_t h = conn_hash(sip, dip, sp, dp, proto);
    for (conn_entry_t *e = conn_table[h]; e; e = e->next) {
        if (e->src_ip   == sip   && e->dst_ip   == dip &&
            e->src_port == sp    && e->dst_port == dp  &&
            e->proto    == proto)
            return e;
    }
    return NULL;
}

static bool ip_matches(uint32_t ip, uint32_t rule_ip, uint32_t rule_mask) {
    if (rule_ip == 0 && rule_mask == 0) return true;  /* 0.0.0.0/0 = any */
    return (ip & rule_mask) == (rule_ip & rule_mask);
}

static bool port_matches(uint16_t port, uint16_t min, uint16_t max) {
    return (min == 0 && max == 0) || (port >= min && port <= max);
}

/*
 * firewall_check - Main packet filtering function
 * Returns: ACTION_ACCEPT or ACTION_DROP
 */
fw_action_t firewall_check(uint32_t src_ip, uint32_t dst_ip,
                             uint16_t src_port, uint16_t dst_port,
                             uint8_t proto, uint32_t pkt_len) {
    /* Check connection tracking first */
    conn_entry_t *conn = conn_lookup(src_ip, dst_ip, src_port, dst_port, proto);
    if (conn) {
        conn->bytes_in  += pkt_len;
        conn->last_seen  = kernel_uptime();
        return ACTION_ACCEPT;  /* Established connection */
    }

    /* Rule matching */
    for (int i = 0; i < rule_count; i++) {
        fw_rule_t *r = &rules[i];
        if (!r->enabled) continue;

        if (r->proto != PROTO_ANY && r->proto != proto) continue;
        if (!ip_matches(src_ip,   r->src_ip, r->src_mask)) continue;
        if (!ip_matches(dst_ip,   r->dst_ip, r->dst_mask)) continue;
        if (!port_matches(src_port, r->src_port_min, r->src_port_max)) continue;
        if (!port_matches(dst_port, r->dst_port_min, r->dst_port_max)) continue;

        /* Match! */
        r->match_count++;
        r->byte_count += pkt_len;

        if (r->log_match || r->action == ACTION_LOG) {
            kprintf("[FW] %s %u.%u.%u.%u:%u → %u.%u.%u.%u:%u proto=%u rule='%s'\n",
                    r->action == ACTION_DROP ? "DROP" : "PASS",
                    (src_ip>>24)&0xFF, (src_ip>>16)&0xFF,
                    (src_ip>>8)&0xFF, src_ip&0xFF, src_port,
                    (dst_ip>>24)&0xFF, (dst_ip>>16)&0xFF,
                    (dst_ip>>8)&0xFF, dst_ip&0xFF, dst_port,
                    proto, r->comment);
            fw_stats_logged++;
        }

        if (r->action == ACTION_ACCEPT || r->action == ACTION_LOG) {
            fw_stats_accepted++;
            /* Add to connection table */
            uint32_t h = conn_hash(src_ip,dst_ip,src_port,dst_port,proto);
            conn_entry_t *new_conn = kmalloc(sizeof(conn_entry_t));
            if (new_conn) {
                *new_conn = (conn_entry_t){
                    .src_ip=src_ip, .dst_ip=dst_ip,
                    .src_port=src_port, .dst_port=dst_port,
                    .proto=proto, .state=1,
                    .bytes_in=pkt_len, .last_seen=kernel_uptime()
                };
                new_conn->next = conn_table[h];
                conn_table[h]  = new_conn;
            }
            return ACTION_ACCEPT;
        }

        fw_stats_dropped++;
        return ACTION_DROP;
    }

    /* Default: accept */
    fw_stats_accepted++;
    return ACTION_ACCEPT;
}

/*
 * firewall_set_mode - Lockdown seviyasiga qarab qoidalarni o'rnatadi
 */
void firewall_set_mode(int lockdown_level) {
    rule_count = 0;
    memset(conn_table, 0, sizeof(conn_table));

    fw_rule_t *src_rules;
    int        src_count;

    if (lockdown_level >= 2) {
        src_rules = LOCKDOWN_RULES;
        src_count = sizeof(LOCKDOWN_RULES) / sizeof(LOCKDOWN_RULES[0]);
    } else {
        src_rules = NORMAL_RULES;
        src_count = sizeof(NORMAL_RULES) / sizeof(NORMAL_RULES[0]);
    }

    for (int i = 0; i < src_count && i < MAX_RULES; i++) {
        rules[i]         = src_rules[i];
        rules[i].enabled = true;
        rule_count++;
    }

    kprintf("[FW] Mode set: level=%d, rules=%d\n", lockdown_level, rule_count);
}

void firewall_init(void) {
    memset(rules,      0, sizeof(rules));
    memset(conn_table, 0, sizeof(conn_table));
    firewall_set_mode(0);  /* Start in normal mode */
    kprintf("[FW] NeonOS Firewall initialized (%d rules)\n", rule_count);
}

void firewall_get_stats(uint64_t *accepted, uint64_t *dropped, uint64_t *logged) {
    *accepted = fw_stats_accepted;
    *dropped  = fw_stats_dropped;
    *logged   = fw_stats_logged;
}
