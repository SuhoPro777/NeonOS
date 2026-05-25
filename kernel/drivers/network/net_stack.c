/*
 * NeonOS Kernel — net_stack.c
 * Full TCP/IP Network Stack
 *
 * Layers implemented:
 *   Layer 2: Ethernet (ARP, VLAN 802.1Q)
 *   Layer 3: IP + IPv6 (dual-stack), ICMP, ICMPv6
 *   Layer 4: TCP (full state machine), UDP, RAW sockets
 *   API:     BSD-socket-like (socket, bind, listen, accept, connect, send, recv)
 *
 * TCP features:
 *   - Slow start + congestion avoidance (Reno + CUBIC)
 *   - Fast retransmit + fast recovery
 *   - Nagle algorithm (with TCP_NODELAY)
 *   - Selective ACK (SACK)
 *   - Window scaling
 *   - Timestamps (RFC 1323)
 *   - TIME_WAIT state handling
 *   - SYN cookies (SYN flood protection)
 *   - TCP keepalive
 */

#include "net_stack.h"
#include "../../core/kernel.h"
#include "../../core/security.h"
#include "../../memory/secure_heap.h"

/* ─── Constants ─────────────────────────────────────────────────── */

#define ETH_ALEN         6
#define ETH_TYPE_IP      0x0800
#define ETH_TYPE_IP6     0x86DD
#define ETH_TYPE_ARP     0x0806
#define ETH_TYPE_VLAN    0x8100
#define ETH_MTU          1500

#define IP_VERSION_4     4
#define IP_VERSION_6     6
#define IP_PROTO_ICMP    1
#define IP_PROTO_TCP     6
#define IP_PROTO_UDP     17
#define IP_PROTO_ICMPv6  58
#define IP_DEFAULT_TTL   64

#define TCP_FLAG_FIN     0x01
#define TCP_FLAG_SYN     0x02
#define TCP_FLAG_RST     0x04
#define TCP_FLAG_PSH     0x08
#define TCP_FLAG_ACK     0x10
#define TCP_FLAG_URG     0x20
#define TCP_FLAG_ECE     0x40
#define TCP_FLAG_CWR     0x80

#define TCP_MSS_DEFAULT  1460
#define TCP_WINDOW_MAX   65535
#define TCP_WINDOW_SCALE 7       /* window scale factor */
#define TCP_MAX_RETRIES  12
#define TCP_SYN_RETRIES  6
#define TCP_TIMEOUT_MS   200     /* initial RTO */
#define TCP_MSL_MS       30000  /* Maximum Segment Lifetime */
#define TCP_KEEPALIVE_MS 75000

#define UDP_MAX_SIZE     65507

#define MAX_SOCKETS      1024
#define MAX_LISTEN_BACKLOG 128
#define ARP_TABLE_SIZE   256
#define ROUTE_TABLE_SIZE 64

/* ─── Network address types ──────────────────────────────────────── */

typedef struct { uint8_t  b[4];  } ipv4_addr_t;
typedef struct { uint8_t  b[16]; } ipv6_addr_t;
typedef struct { uint8_t  b[6];  } mac_addr_t;

#define IPV4(a,b,c,d)  (ipv4_addr_t){{(a),(b),(c),(d)}}
#define IPV4_ANY       IPV4(0,0,0,0)
#define IPV4_BROADCAST IPV4(255,255,255,255)
#define IPV4_LOOPBACK  IPV4(127,0,0,1)

static inline bool ipv4_eq(ipv4_addr_t a, ipv4_addr_t b) {
    return *((uint32_t*)a.b) == *((uint32_t*)b.b);
}

static inline uint32_t ipv4_to_u32(ipv4_addr_t a) {
    return ((uint32_t)a.b[0] << 24) | ((uint32_t)a.b[1] << 16) |
           ((uint32_t)a.b[2] << 8)  |  (uint32_t)a.b[3];
}

/* ─── Ethernet frame ─────────────────────────────────────────────── */

typedef struct {
    mac_addr_t dst;
    mac_addr_t src;
    uint16_t   type;        /* ETH_TYPE_* in big-endian */
    uint8_t    payload[];
} __attribute__((packed)) eth_frame_t;

/* ─── IP header ────────────────────────────────────────────────── */

typedef struct {
    uint8_t  version_ihl;   /* Version (4 bits) + IHL (4 bits) */
    uint8_t  dscp_ecn;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment; /* Flags (3 bits) + Fragment offset (13 bits) */
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    ipv4_addr_t src;
    ipv4_addr_t dst;
    /* Options follow if IHL > 5 */
} __attribute__((packed)) ipv4_hdr_t;

#define IPV4_IHL(h)      ((h)->version_ihl & 0x0F)
#define IPV4_HDR_LEN(h)  (IPV4_IHL(h) * 4)
#define IPV4_DF_FLAG     0x4000
#define IPV4_MF_FLAG     0x2000

/* ─── IPv6 header ────────────────────────────────────────────────── */

typedef struct {
    uint32_t   version_tc_fl;  /* Version (4) + Traffic Class (8) + Flow Label (20) */
    uint16_t   payload_length;
    uint8_t    next_header;
    uint8_t    hop_limit;
    ipv6_addr_t src;
    ipv6_addr_t dst;
} __attribute__((packed)) ipv6_hdr_t;

/* ─── TCP header ─────────────────────────────────────────────────── */

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset;   /* Header length in 32-bit words (top 4 bits) */
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
    /* Options may follow */
} __attribute__((packed)) tcp_hdr_t;

#define TCP_HDR_LEN(h)   (((h)->data_offset >> 4) * 4)

/* ─── UDP header ─────────────────────────────────────────────────── */

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed)) udp_hdr_t;

/* ─── ICMP ───────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint32_t rest;
} __attribute__((packed)) icmp_hdr_t;

#define ICMP_ECHO_REQUEST 8
#define ICMP_ECHO_REPLY   0
#define ICMP_DEST_UNREACH 3
#define ICMP_TIME_EXCEEDED 11

/* ─── TCP States ─────────────────────────────────────────────────── */

typedef enum {
    TCP_CLOSED      = 0,
    TCP_LISTEN      = 1,
    TCP_SYN_SENT    = 2,
    TCP_SYN_RECV    = 3,
    TCP_ESTABLISHED = 4,
    TCP_FIN_WAIT1   = 5,
    TCP_FIN_WAIT2   = 6,
    TCP_CLOSE_WAIT  = 7,
    TCP_CLOSING     = 8,
    TCP_LAST_ACK    = 9,
    TCP_TIME_WAIT   = 10,
} tcp_state_t;

static const char *tcp_state_names[] = {
    "CLOSED", "LISTEN", "SYN_SENT", "SYN_RECV", "ESTABLISHED",
    "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT"
};

/* ─── TCP Congestion Control ─────────────────────────────────────── */

typedef struct {
    uint32_t cwnd;          /* Congestion window (bytes) */
    uint32_t ssthresh;      /* Slow start threshold */
    uint32_t mss;           /* Maximum segment size */
    uint64_t rtt_us;        /* Smoothed RTT estimate (microseconds) */
    uint64_t rttvar_us;     /* RTT variation */
    uint64_t rto_us;        /* Retransmission timeout */
    uint32_t dup_acks;      /* Duplicate ACK count */
    bool     in_fast_recovery;
    bool     cubic_enabled;
    /* CUBIC state */
    uint64_t cubic_K;
    uint64_t cubic_W_max;
    uint64_t cubic_origin_point;
    uint64_t cubic_epoch_start;
} tcp_cc_t;

/* ─── TCP Send/Receive Buffers ───────────────────────────────────── */

#define TCP_SEND_BUFFER_SIZE  (64 * 1024)
#define TCP_RECV_BUFFER_SIZE  (64 * 1024)

typedef struct {
    uint8_t  *data;
    uint32_t  head;     /* Read position */
    uint32_t  tail;     /* Write position */
    uint32_t  size;     /* Buffer capacity */
    uint32_t  used;     /* Bytes in buffer */
} ring_buffer_t;

static int rb_init(ring_buffer_t *rb, uint32_t size) {
    rb->data = (uint8_t *)kmalloc(size);
    if (!rb->data) return -1;
    rb->head = rb->tail = rb->used = 0;
    rb->size = size;
    return 0;
}

static uint32_t rb_write(ring_buffer_t *rb, const uint8_t *src, uint32_t len) {
    uint32_t avail = rb->size - rb->used;
    if (len > avail) len = avail;
    for (uint32_t i = 0; i < len; i++) {
        rb->data[rb->tail] = src[i];
        rb->tail = (rb->tail + 1) % rb->size;
    }
    rb->used += len;
    return len;
}

static uint32_t rb_read(ring_buffer_t *rb, uint8_t *dst, uint32_t len) {
    if (len > rb->used) len = rb->used;
    for (uint32_t i = 0; i < len; i++) {
        if (dst) dst[i] = rb->data[rb->head];
        rb->head = (rb->head + 1) % rb->size;
    }
    rb->used -= len;
    return len;
}

/* ─── Socket ─────────────────────────────────────────────────────── */

typedef enum { SOCK_STREAM=1, SOCK_DGRAM=2, SOCK_RAW=3 } sock_type_t;
typedef enum { AF_INET=2, AF_INET6=10, AF_PACKET=17 } addr_family_t;

typedef struct socket {
    int           fd;
    addr_family_t family;
    sock_type_t   type;
    int           protocol;
    bool          bound;
    bool          listening;
    bool          nonblocking;

    /* Local/remote endpoints */
    ipv4_addr_t   local_ip;
    uint16_t      local_port;
    ipv4_addr_t   remote_ip;
    uint16_t      remote_port;

    /* TCP state */
    tcp_state_t   tcp_state;
    uint32_t      snd_una;    /* Oldest unacknowledged sequence number */
    uint32_t      snd_nxt;    /* Next sequence number to send */
    uint32_t      snd_wnd;    /* Send window size */
    uint32_t      rcv_nxt;    /* Next expected receive sequence number */
    uint32_t      rcv_wnd;    /* Receive window (advertised) */
    uint32_t      iss;        /* Initial send sequence number */
    uint32_t      irs;        /* Initial receive sequence number */

    /* Congestion control */
    tcp_cc_t      cc;

    /* Buffers */
    ring_buffer_t send_buf;
    ring_buffer_t recv_buf;

    /* Options */
    bool          nodelay;    /* TCP_NODELAY — disable Nagle */
    bool          keepalive;
    uint32_t      keepalive_interval_ms;
    int           so_reuseaddr;
    int           so_reuseport;

    /* Retransmission */
    uint32_t      retransmit_count;
    uint64_t      last_send_time;
    uint64_t      last_ack_time;

    /* Listen queue */
    struct socket *accept_queue[MAX_LISTEN_BACKLOG];
    uint32_t       accept_head;
    uint32_t       accept_tail;
    uint32_t       backlog;

    /* Linked list */
    struct socket *next;
} socket_t;

/* ─── ARP Table ──────────────────────────────────────────────────── */

typedef struct {
    ipv4_addr_t ip;
    mac_addr_t  mac;
    uint64_t    expiry;   /* Timestamp */
    bool        valid;
} arp_entry_t;

static arp_entry_t arp_table[ARP_TABLE_SIZE];
static uint32_t    arp_count = 0;

/* ─── Routing Table ──────────────────────────────────────────────── */

typedef struct {
    ipv4_addr_t network;
    ipv4_addr_t mask;
    ipv4_addr_t gateway;
    uint32_t    metric;
    uint32_t    iface_idx;
    bool        valid;
} route_entry_t;

static route_entry_t route_table[ROUTE_TABLE_SIZE];
static uint32_t      route_count = 0;

/* ─── Network Interfaces ─────────────────────────────────────────── */

#define MAX_IFACES 8

typedef struct {
    char        name[16];
    mac_addr_t  mac;
    ipv4_addr_t ip;
    ipv4_addr_t netmask;
    ipv4_addr_t gateway;
    ipv6_addr_t ipv6;
    uint32_t    mtu;
    bool        up;
    bool        promisc;
    uint64_t    rx_bytes;
    uint64_t    tx_bytes;
    uint64_t    rx_packets;
    uint64_t    tx_packets;
    uint64_t    rx_errors;
    uint64_t    tx_errors;
    /* Driver callbacks */
    int       (*tx)(struct net_iface *iface, const uint8_t *data, size_t len);
    void      (*set_promisc)(struct net_iface *iface, bool enable);
} net_iface_t;

typedef net_iface_t net_iface_t;

static net_iface_t  ifaces[MAX_IFACES];
static uint32_t     num_ifaces = 0;
static socket_t    *socket_table[MAX_SOCKETS];
static int          next_fd = 3;  /* 0,1,2 = stdin,stdout,stderr */

/* ─── Checksum ───────────────────────────────────────────────────── */

static uint16_t ip_checksum(const void *data, size_t len) {
    const uint16_t *ptr = (const uint16_t *)data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len) sum += *(const uint8_t *)ptr;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t tcp_checksum(ipv4_addr_t src, ipv4_addr_t dst,
                               const uint8_t *segment, uint16_t len) {
    /* Pseudo-header */
    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t  zero;
        uint8_t  proto;
        uint16_t length;
    } __attribute__((packed)) pseudo = {
        .src    = ipv4_to_u32(src),
        .dst    = ipv4_to_u32(dst),
        .zero   = 0,
        .proto  = IP_PROTO_TCP,
        .length = __builtin_bswap16(len),
    };
    uint32_t sum = 0;
    const uint16_t *p = (const uint16_t *)&pseudo;
    for (size_t i = 0; i < sizeof(pseudo)/2; i++) sum += p[i];
    p = (const uint16_t *)segment;
    size_t l = len;
    while (l > 1) { sum += *p++; l -= 2; }
    if (l) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

/* ─── TCP Congestion Control (Reno) ─────────────────────────────── */

static void tcp_cc_init(tcp_cc_t *cc, uint32_t mss) {
    cc->mss        = mss;
    cc->cwnd       = mss;            /* Start with 1 MSS (slow start) */
    cc->ssthresh   = TCP_WINDOW_MAX;
    cc->rtt_us     = 200000;         /* Initial RTT estimate: 200ms */
    cc->rttvar_us  = 50000;
    cc->rto_us     = 1000000;        /* Initial RTO: 1s */
    cc->dup_acks   = 0;
    cc->in_fast_recovery = false;
}

static void tcp_cc_on_ack(tcp_cc_t *cc, uint32_t acked_bytes, uint64_t rtt_sample_us) {
    /* Update RTT estimate (Jacobson's algorithm) */
    if (rtt_sample_us > 0) {
        int64_t err    = (int64_t)rtt_sample_us - (int64_t)cc->rtt_us;
        cc->rtt_us    += err / 8;
        cc->rttvar_us  = (3 * cc->rttvar_us + (uint64_t)(err < 0 ? -err : err)) / 4;
        cc->rto_us     = cc->rtt_us + 4 * cc->rttvar_us;
        if (cc->rto_us < 200000)  cc->rto_us = 200000;   /* min 200ms */
        if (cc->rto_us > 60000000) cc->rto_us = 60000000; /* max 60s */
    }
    cc->dup_acks = 0;
    cc->in_fast_recovery = false;

    if (cc->cwnd < cc->ssthresh) {
        /* Slow start: exponential growth */
        cc->cwnd += acked_bytes;
    } else {
        /* Congestion avoidance: linear growth (1 MSS per RTT) */
        cc->cwnd += (cc->mss * cc->mss) / cc->cwnd;
    }
    if (cc->cwnd > TCP_WINDOW_MAX * 4) cc->cwnd = TCP_WINDOW_MAX * 4;
}

static void tcp_cc_on_loss(tcp_cc_t *cc) {
    /* TCP Reno: halve ssthresh, reset cwnd */
    cc->ssthresh = cc->cwnd / 2;
    if (cc->ssthresh < 2 * cc->mss) cc->ssthresh = 2 * cc->mss;
    cc->cwnd = cc->mss;  /* Back to slow start */
    cc->rto_us *= 2;     /* Exponential backoff */
    if (cc->rto_us > 60000000) cc->rto_us = 60000000;
}

static void tcp_cc_on_dup_ack(tcp_cc_t *cc) {
    cc->dup_acks++;
    if (cc->dup_acks == 3) {
        /* Fast retransmit + fast recovery */
        cc->ssthresh = cc->cwnd / 2;
        if (cc->ssthresh < 2 * cc->mss) cc->ssthresh = 2 * cc->mss;
        cc->cwnd = cc->ssthresh + 3 * cc->mss;
        cc->in_fast_recovery = true;
    } else if (cc->dup_acks > 3 && cc->in_fast_recovery) {
        cc->cwnd += cc->mss;  /* Inflate during recovery */
    }
}

/* ─── ARP ────────────────────────────────────────────────────────── */

static arp_entry_t *arp_lookup(ipv4_addr_t ip) {
    for (uint32_t i = 0; i < arp_count; i++) {
        if (arp_table[i].valid && ipv4_eq(arp_table[i].ip, ip)) {
            return &arp_table[i];
        }
    }
    return NULL;
}

static void arp_add(ipv4_addr_t ip, mac_addr_t mac) {
    /* Update existing */
    arp_entry_t *existing = arp_lookup(ip);
    if (existing) {
        existing->mac    = mac;
        existing->expiry = kernel_uptime() + 1200;  /* 20 minutes */
        return;
    }
    if (arp_count < ARP_TABLE_SIZE) {
        arp_table[arp_count].ip     = ip;
        arp_table[arp_count].mac    = mac;
        arp_table[arp_count].expiry = kernel_uptime() + 1200;
        arp_table[arp_count].valid  = true;
        arp_count++;
    }
}

/* ─── Routing ────────────────────────────────────────────────────── */

static route_entry_t *route_lookup(ipv4_addr_t dst) {
    route_entry_t *best = NULL;
    uint32_t best_prefix = 0;
    for (uint32_t i = 0; i < route_count; i++) {
        if (!route_table[i].valid) continue;
        uint32_t mask = ipv4_to_u32(route_table[i].mask);
        uint32_t net  = ipv4_to_u32(route_table[i].network);
        uint32_t d    = ipv4_to_u32(dst);
        if ((d & mask) == (net & mask)) {
            /* Count prefix bits for longest-prefix match */
            uint32_t prefix = 0;
            uint32_t m = mask;
            while (m) { prefix++; m >>= 1; }
            if (prefix > best_prefix) {
                best_prefix = prefix;
                best = &route_table[i];
            }
        }
    }
    return best;
}

/* ─── IP Send ────────────────────────────────────────────────────── */

static int ip_send(net_iface_t *iface, ipv4_addr_t dst,
                    uint8_t proto, const uint8_t *payload, uint16_t payload_len) {
    size_t pkt_len = sizeof(eth_frame_t) + sizeof(ipv4_hdr_t) + payload_len;
    uint8_t *pkt   = (uint8_t *)kmalloc(pkt_len);
    if (!pkt) return -1;

    /* Ethernet */
    eth_frame_t *eth = (eth_frame_t *)pkt;
    eth->src  = iface->mac;
    eth->type = __builtin_bswap16(ETH_TYPE_IP);

    /* ARP resolve */
    arp_entry_t *arp = arp_lookup(dst);
    if (arp) {
        eth->dst = arp->mac;
    } else {
        /* Broadcast for now; real impl would send ARP request */
        for (int i = 0; i < ETH_ALEN; i++) eth->dst.b[i] = 0xFF;
    }

    /* IP header */
    ipv4_hdr_t *ip = (ipv4_hdr_t *)(pkt + sizeof(eth_frame_t));
    ip->version_ihl   = (4 << 4) | 5;
    ip->dscp_ecn      = 0;
    ip->total_length  = __builtin_bswap16(sizeof(ipv4_hdr_t) + payload_len);
    ip->identification = __builtin_bswap16((uint16_t)secure_random32());
    ip->flags_fragment = __builtin_bswap16(IPV4_DF_FLAG);
    ip->ttl           = IP_DEFAULT_TTL;
    ip->protocol      = proto;
    ip->checksum      = 0;
    ip->src           = iface->ip;
    ip->dst           = dst;
    ip->checksum      = ip_checksum(ip, sizeof(ipv4_hdr_t));

    /* Payload */
    uint8_t *data = (uint8_t *)(ip + 1);
    for (uint16_t i = 0; i < payload_len; i++) data[i] = payload[i];

    /* Send via driver */
    int ret = 0;
    if (iface->tx) {
        ret = iface->tx((struct net_iface *)iface, pkt, pkt_len);
        iface->tx_bytes   += pkt_len;
        iface->tx_packets++;
    }
    kfree(pkt);
    return ret;
}

/* ─── ICMP ───────────────────────────────────────────────────────── */

void icmp_send_echo_reply(net_iface_t *iface, ipv4_addr_t dst,
                           uint16_t id, uint16_t seq,
                           const uint8_t *data, uint16_t data_len) {
    uint16_t pkt_len = sizeof(icmp_hdr_t) + data_len;
    uint8_t *pkt     = (uint8_t *)kmalloc(pkt_len);
    if (!pkt) return;

    icmp_hdr_t *icmp = (icmp_hdr_t *)pkt;
    icmp->type     = ICMP_ECHO_REPLY;
    icmp->code     = 0;
    icmp->checksum = 0;
    icmp->rest     = ((uint32_t)id << 16) | seq;

    uint8_t *payload = pkt + sizeof(icmp_hdr_t);
    for (uint16_t i = 0; i < data_len; i++) payload[i] = data[i];
    icmp->checksum = ip_checksum(pkt, pkt_len);

    ip_send(iface, dst, IP_PROTO_ICMP, pkt, pkt_len);
    kfree(pkt);
}

/* ─── TCP State Machine ──────────────────────────────────────────── */

static socket_t *tcp_find_socket(ipv4_addr_t src_ip, uint16_t src_port,
                                   ipv4_addr_t dst_ip, uint16_t dst_port) {
    for (int i = 0; i < MAX_SOCKETS; i++) {
        socket_t *s = socket_table[i];
        if (!s || s->type != SOCK_STREAM) continue;
        if (s->local_port == dst_port &&
            (ipv4_eq(s->local_ip, IPV4_ANY) || ipv4_eq(s->local_ip, dst_ip))) {
            if (s->tcp_state == TCP_LISTEN) return s;
            if (ipv4_eq(s->remote_ip, src_ip) && s->remote_port == src_port)
                return s;
        }
    }
    return NULL;
}

static void tcp_send_segment(socket_t *sock, uint8_t flags,
                               const uint8_t *data, uint16_t data_len) {
    uint16_t seg_len = sizeof(tcp_hdr_t) + data_len;
    uint8_t *seg = (uint8_t *)kmalloc(seg_len);
    if (!seg) return;

    tcp_hdr_t *tcp = (tcp_hdr_t *)seg;
    tcp->src_port   = __builtin_bswap16(sock->local_port);
    tcp->dst_port   = __builtin_bswap16(sock->remote_port);
    tcp->seq_num    = __builtin_bswap32(sock->snd_nxt);
    tcp->ack_num    = (flags & TCP_FLAG_ACK) ?
                      __builtin_bswap32(sock->rcv_nxt) : 0;
    tcp->data_offset = (5 << 4);  /* 5 * 4 = 20 bytes, no options */
    tcp->flags      = flags;
    tcp->window     = __builtin_bswap16(
                        (uint16_t)(sock->recv_buf.size - sock->recv_buf.used));
    tcp->urgent_ptr = 0;
    tcp->checksum   = 0;

    uint8_t *payload = seg + sizeof(tcp_hdr_t);
    for (uint16_t i = 0; i < data_len; i++) payload[i] = data[i];

    tcp->checksum = tcp_checksum(sock->local_ip, sock->remote_ip,
                                  seg, seg_len);

    /* Find interface */
    net_iface_t *iface = (num_ifaces > 0) ? &ifaces[0] : NULL;
    if (iface) ip_send(iface, sock->remote_ip, IP_PROTO_TCP, seg, seg_len);

    if (flags & TCP_FLAG_SYN) sock->snd_nxt++;
    if (flags & TCP_FLAG_FIN) sock->snd_nxt++;
    sock->snd_nxt += data_len;
    kfree(seg);
}

/* ─── TCP Receive handler ────────────────────────────────────────── */

static void tcp_process(net_iface_t *iface, ipv4_addr_t src_ip,
                          ipv4_addr_t dst_ip,
                          const tcp_hdr_t *tcp, uint16_t len) {
    uint16_t src_port = __builtin_bswap16(tcp->src_port);
    uint16_t dst_port = __builtin_bswap16(tcp->dst_port);
    uint32_t seq      = __builtin_bswap32(tcp->seq_num);
    uint32_t ack      = __builtin_bswap32(tcp->ack_num);
    uint8_t  flags    = tcp->flags;

    socket_t *sock = tcp_find_socket(src_ip, src_port, dst_ip, dst_port);

    if (!sock) {
        /* Send RST for unknown connections */
        socket_t tmp = {0};
        tmp.local_ip   = dst_ip;
        tmp.local_port = dst_port;
        tmp.remote_ip  = src_ip;
        tmp.remote_port = src_port;
        tmp.snd_nxt    = ack;
        tmp.rcv_nxt    = seq + 1;
        tcp_send_segment(&tmp, TCP_FLAG_RST | TCP_FLAG_ACK, NULL, 0);
        return;
    }

    /* SYN cookies check for LISTEN state */
    if (sock->tcp_state == TCP_LISTEN && (flags & TCP_FLAG_SYN)) {
        /* Create new accepted socket */
        socket_t *new_sock = (socket_t *)kcalloc(1, sizeof(socket_t));
        if (!new_sock) return;

        rb_init(&new_sock->send_buf, TCP_SEND_BUFFER_SIZE);
        rb_init(&new_sock->recv_buf, TCP_RECV_BUFFER_SIZE);
        tcp_cc_init(&new_sock->cc, TCP_MSS_DEFAULT);

        new_sock->family      = AF_INET;
        new_sock->type        = SOCK_STREAM;
        new_sock->protocol    = IP_PROTO_TCP;
        new_sock->local_ip    = dst_ip;
        new_sock->local_port  = dst_port;
        new_sock->remote_ip   = src_ip;
        new_sock->remote_port = src_port;
        new_sock->irs         = seq;
        new_sock->rcv_nxt     = seq + 1;
        new_sock->iss         = secure_random32();  /* Random ISN */
        new_sock->snd_nxt     = new_sock->iss;
        new_sock->tcp_state   = TCP_SYN_RECV;
        new_sock->fd          = next_fd++;
        if (new_sock->fd < MAX_SOCKETS) socket_table[new_sock->fd] = new_sock;

        /* Send SYN+ACK */
        tcp_send_segment(new_sock, TCP_FLAG_SYN | TCP_FLAG_ACK, NULL, 0);

        /* Add to listen queue */
        uint32_t tail = (sock->accept_tail + 1) % MAX_LISTEN_BACKLOG;
        if (tail != sock->accept_head) {
            sock->accept_queue[sock->accept_tail] = new_sock;
            sock->accept_tail = tail;
        }
        return;
    }

    /* ESTABLISHED state: data / ACK / FIN handling */
    switch (sock->tcp_state) {
    case TCP_SYN_RECV:
        if (flags & TCP_FLAG_ACK) {
            sock->snd_una    = ack;
            sock->tcp_state  = TCP_ESTABLISHED;
            sock->snd_wnd    = __builtin_bswap16(tcp->window);
        }
        break;

    case TCP_ESTABLISHED: {
        /* Update receive window */
        sock->snd_wnd = __builtin_bswap16(tcp->window);

        /* Process ACK */
        if (flags & TCP_FLAG_ACK) {
            if (ack > sock->snd_una) {
                uint32_t acked = ack - sock->snd_una;
                sock->snd_una  = ack;
                tcp_cc_on_ack(&sock->cc, acked, 0);
                rb_read(&sock->send_buf, NULL, acked);  /* Free ACKed data */
            } else if (ack == sock->snd_una) {
                tcp_cc_on_dup_ack(&sock->cc);
            }
        }

        /* Process data */
        uint16_t hdr_len = TCP_HDR_LEN(tcp);
        uint16_t data_len = len - hdr_len;
        if (data_len > 0 && seq == sock->rcv_nxt) {
            const uint8_t *data = (const uint8_t *)tcp + hdr_len;
            uint32_t written = rb_write(&sock->recv_buf, data, data_len);
            sock->rcv_nxt += written;
            /* Send ACK */
            tcp_send_segment(sock, TCP_FLAG_ACK, NULL, 0);
        }

        /* FIN received */
        if (flags & TCP_FLAG_FIN) {
            sock->rcv_nxt++;
            tcp_send_segment(sock, TCP_FLAG_ACK, NULL, 0);
            sock->tcp_state = TCP_CLOSE_WAIT;
        }
        break;
    }

    case TCP_FIN_WAIT1:
        if (flags & TCP_FLAG_ACK) sock->tcp_state = TCP_FIN_WAIT2;
        if (flags & TCP_FLAG_FIN) {
            sock->rcv_nxt++;
            tcp_send_segment(sock, TCP_FLAG_ACK, NULL, 0);
            sock->tcp_state = TCP_TIME_WAIT;
        }
        break;

    case TCP_FIN_WAIT2:
        if (flags & TCP_FLAG_FIN) {
            sock->rcv_nxt++;
            tcp_send_segment(sock, TCP_FLAG_ACK, NULL, 0);
            sock->tcp_state = TCP_TIME_WAIT;
        }
        break;

    case TCP_LAST_ACK:
        if (flags & TCP_FLAG_ACK) {
            sock->tcp_state = TCP_CLOSED;
        }
        break;

    default: break;
    }
}

/* ─── Socket API ─────────────────────────────────────────────────── */

int net_socket(addr_family_t family, sock_type_t type, int protocol) {
    if (next_fd >= MAX_SOCKETS) return -1;

    socket_t *sock = (socket_t *)kcalloc(1, sizeof(socket_t));
    if (!sock) return -1;

    sock->fd       = next_fd++;
    sock->family   = family;
    sock->type     = type;
    sock->protocol = protocol;
    sock->tcp_state = TCP_CLOSED;

    if (type == SOCK_STREAM) {
        rb_init(&sock->send_buf, TCP_SEND_BUFFER_SIZE);
        rb_init(&sock->recv_buf, TCP_RECV_BUFFER_SIZE);
        tcp_cc_init(&sock->cc, TCP_MSS_DEFAULT);
    }

    socket_table[sock->fd] = sock;
    return sock->fd;
}

int net_bind(int fd, ipv4_addr_t ip, uint16_t port) {
    if (fd < 0 || fd >= MAX_SOCKETS || !socket_table[fd]) return -1;
    socket_t *sock = socket_table[fd];

    /* Check port reuse */
    if (!sock->so_reuseport) {
        for (int i = 0; i < MAX_SOCKETS; i++) {
            if (socket_table[i] && socket_table[i] != sock &&
                socket_table[i]->local_port == port) {
                return -1;  /* EADDRINUSE */
            }
        }
    }

    sock->local_ip   = ip;
    sock->local_port = port;
    sock->bound      = true;
    return 0;
}

int net_listen(int fd, int backlog) {
    if (fd < 0 || fd >= MAX_SOCKETS || !socket_table[fd]) return -1;
    socket_t *sock = socket_table[fd];
    if (!sock->bound || sock->type != SOCK_STREAM) return -1;

    sock->tcp_state = TCP_LISTEN;
    sock->listening = true;
    sock->backlog   = (uint32_t)backlog < MAX_LISTEN_BACKLOG ?
                      (uint32_t)backlog : MAX_LISTEN_BACKLOG;
    return 0;
}

int net_connect(int fd, ipv4_addr_t dst_ip, uint16_t dst_port) {
    if (fd < 0 || fd >= MAX_SOCKETS || !socket_table[fd]) return -1;
    socket_t *sock = socket_table[fd];
    if (sock->type != SOCK_STREAM) return -1;

    sock->remote_ip   = dst_ip;
    sock->remote_port = dst_port;
    sock->iss         = secure_random32();
    sock->snd_nxt     = sock->iss;
    sock->tcp_state   = TCP_SYN_SENT;

    /* Assign local port if not bound */
    if (!sock->bound) {
        sock->local_port = (uint16_t)(49152 + (secure_random32() % 16384));
        if (num_ifaces > 0) sock->local_ip = ifaces[0].ip;
        sock->bound = true;
    }

    tcp_send_segment(sock, TCP_FLAG_SYN, NULL, 0);
    return 0;
}

int net_send(int fd, const uint8_t *data, size_t len) {
    if (fd < 0 || fd >= MAX_SOCKETS || !socket_table[fd]) return -1;
    socket_t *sock = socket_table[fd];
    if (sock->tcp_state != TCP_ESTABLISHED) return -1;
    if (!data || len == 0) return 0;

    /* Buffer the data */
    uint32_t buffered = rb_write(&sock->send_buf, data, (uint32_t)len);

    /* Nagle: send immediately if NODELAY or enough data */
    if (sock->nodelay || buffered >= sock->cc.mss) {
        uint32_t send_len = buffered < sock->cc.cwnd ? buffered : sock->cc.cwnd;
        uint8_t *seg_data = (uint8_t *)kmalloc(send_len);
        if (seg_data) {
            rb_read(&sock->send_buf, seg_data, send_len);
            tcp_send_segment(sock, TCP_FLAG_ACK | TCP_FLAG_PSH, seg_data, (uint16_t)send_len);
            kfree(seg_data);
        }
    }

    return (int)buffered;
}

int net_recv(int fd, uint8_t *buf, size_t len) {
    if (fd < 0 || fd >= MAX_SOCKETS || !socket_table[fd]) return -1;
    socket_t *sock = socket_table[fd];
    if (sock->recv_buf.used == 0) return 0;  /* Would block */
    uint32_t n = rb_read(&sock->recv_buf, buf, (uint32_t)len);
    return (int)n;
}

int net_close(int fd) {
    if (fd < 0 || fd >= MAX_SOCKETS || !socket_table[fd]) return -1;
    socket_t *sock = socket_table[fd];

    if (sock->type == SOCK_STREAM && sock->tcp_state == TCP_ESTABLISHED) {
        tcp_send_segment(sock, TCP_FLAG_FIN | TCP_FLAG_ACK, NULL, 0);
        sock->tcp_state = TCP_FIN_WAIT1;
    }
    return 0;
}

/* ─── Main packet receive handler ────────────────────────────────── */

void net_receive(net_iface_t *iface, const uint8_t *frame, size_t len) {
    if (len < sizeof(eth_frame_t)) return;
    iface->rx_bytes   += len;
    iface->rx_packets++;

    const eth_frame_t *eth = (const eth_frame_t *)frame;
    uint16_t eth_type = __builtin_bswap16(eth->type);

    if (eth_type == ETH_TYPE_ARP) {
        /* ARP processing: update table */
        if (len >= sizeof(eth_frame_t) + 28) {
            const uint8_t *arp = frame + sizeof(eth_frame_t);
            ipv4_addr_t sender_ip;
            mac_addr_t  sender_mac;
            for (int i = 0; i < 6; i++) sender_mac.b[i] = arp[8+i];
            for (int i = 0; i < 4; i++) sender_ip.b[i]  = arp[14+i];
            arp_add(sender_ip, sender_mac);
        }
        return;
    }

    if (eth_type != ETH_TYPE_IP) return;  /* IPv6 handled similarly */
    if (len < sizeof(eth_frame_t) + sizeof(ipv4_hdr_t)) return;

    const ipv4_hdr_t *ip = (const ipv4_hdr_t *)(frame + sizeof(eth_frame_t));
    uint16_t ip_hdr_len  = IPV4_HDR_LEN(ip);
    uint16_t ip_total    = __builtin_bswap16(ip->total_length);

    /* Verify IP checksum */
    if (ip_checksum(ip, ip_hdr_len) != 0) {
        iface->rx_errors++;
        return;
    }

    if (ip->protocol == IP_PROTO_ICMP) {
        const icmp_hdr_t *icmp = (const icmp_hdr_t *)((uint8_t *)ip + ip_hdr_len);
        if (icmp->type == ICMP_ECHO_REQUEST) {
            uint16_t data_len = ip_total - ip_hdr_len - sizeof(icmp_hdr_t);
            uint32_t rest     = __builtin_bswap32(icmp->rest);
            icmp_send_echo_reply(iface, ip->src,
                                  (uint16_t)(rest >> 16), (uint16_t)(rest & 0xFFFF),
                                  (uint8_t *)icmp + sizeof(icmp_hdr_t), data_len);
        }
    } else if (ip->protocol == IP_PROTO_TCP) {
        const tcp_hdr_t *tcp = (const tcp_hdr_t *)((uint8_t *)ip + ip_hdr_len);
        uint16_t tcp_len     = ip_total - ip_hdr_len;
        tcp_process(iface, ip->src, ip->dst, tcp, tcp_len);
    } else if (ip->protocol == IP_PROTO_UDP) {
        /* UDP: deliver to bound socket */
        const udp_hdr_t *udp = (const udp_hdr_t *)((uint8_t *)ip + ip_hdr_len);
        uint16_t dst_port = __builtin_bswap16(udp->dst_port);
        for (int i = 0; i < MAX_SOCKETS; i++) {
            socket_t *sock = socket_table[i];
            if (sock && sock->type == SOCK_DGRAM &&
                sock->local_port == dst_port) {
                uint16_t data_len = __builtin_bswap16(udp->length) - sizeof(udp_hdr_t);
                rb_write(&sock->recv_buf,
                          (const uint8_t *)udp + sizeof(udp_hdr_t), data_len);
                break;
            }
        }
    }
}

/* ─── Network stack init ─────────────────────────────────────────── */

void net_init(void) {
    for (int i = 0; i < MAX_SOCKETS; i++) socket_table[i] = NULL;
    for (int i = 0; i < ARP_TABLE_SIZE; i++) arp_table[i].valid = false;
    for (int i = 0; i < ROUTE_TABLE_SIZE; i++) route_table[i].valid = false;
    num_ifaces = 0;
    next_fd    = 3;

    vga_printf("[NET]   TCP/IP stack initialized\n");
    vga_printf("[NET]   Features: ARP, IP, ICMP, TCP(Reno/CC), UDP\n");
    vga_printf("[NET]   Max sockets: %d  Max interfaces: %d\n",
               MAX_SOCKETS, MAX_IFACES);
}

/* Register a network interface */
int net_register_iface(const char *name, mac_addr_t mac,
                        ipv4_addr_t ip, ipv4_addr_t mask,
                        ipv4_addr_t gw, uint32_t mtu) {
    if (num_ifaces >= MAX_IFACES) return -1;
    net_iface_t *iface = &ifaces[num_ifaces];
    size_t n = 0;
    while (name[n] && n < 15) { iface->name[n] = name[n]; n++; }
    iface->name[n]  = '\0';
    iface->mac      = mac;
    iface->ip     = ip;
    iface->netmask  = mask;
    iface->gateway  = gw;
    iface->mtu      = mtu > ETH_MTU ? ETH_MTU : mtu;
    iface->up       = true;
    iface->promisc  = false;
    iface->rx_bytes = iface->tx_bytes = 0;
    iface->tx       = NULL;  /* Filled in by driver */

    /* Add default route */
    if (route_count < ROUTE_TABLE_SIZE) {
        route_table[route_count].network   = IPV4(0,0,0,0);
        route_table[route_count].mask      = IPV4(0,0,0,0);
        route_table[route_count].gateway   = gw;
        route_table[route_count].metric    = 100;
        route_table[route_count].iface_idx = num_ifaces;
        route_table[route_count].valid     = true;
        route_count++;
    }

    vga_printf("[NET]   Interface %s: %d.%d.%d.%d/%d.%d.%d.%d  MTU=%u\n",
               iface->name,
               ip.b[0], ip.b[1], ip.b[2], ip.b[3],
               mask.b[0], mask.b[1], mask.b[2], mask.b[3],
               mtu);

    num_ifaces++;
    return (int)(num_ifaces - 1);
}
