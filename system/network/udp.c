/*
 * NeonOS UDP Stack Implementation
 * RFC 768 compliant
 */

#include "udp.h"
#include "stack.h"
#include "../../kernel/memory/heap.h"
#include "../../kernel/core/kernel.h"

#define UDP_MAX_SOCKETS 1024

typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} udp_header_t;

typedef struct udp_socket {
    uint16_t         local_port;
    uint32_t         local_ip;
    bool             bound;
    uint8_t         *recv_buf;
    size_t           recv_buf_size;
    size_t           recv_buf_used;
    void           (*on_recv)(struct udp_socket *, uint32_t, uint16_t, void *, size_t);
    struct udp_socket *next;
} udp_socket_t;

static udp_socket_t *sockets = NULL;
static uint16_t next_ephemeral = 49152;

static uint16_t udp_checksum(uint32_t src_ip, uint32_t dst_ip,
                               udp_header_t *udp, uint16_t len) {
    uint32_t sum = 0;
    sum += (src_ip >> 16) & 0xFFFF;
    sum += src_ip & 0xFFFF;
    sum += (dst_ip >> 16) & 0xFFFF;
    sum += dst_ip & 0xFFFF;
    sum += htons(17);           /* UDP protocol */
    sum += htons(len);

    uint16_t *ptr = (uint16_t *)udp;
    uint16_t  rem = len;
    while (rem > 1) { sum += *ptr++; rem -= 2; }
    if (rem) sum += *(uint8_t *)ptr;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~sum;
}

udp_socket_t *udp_socket_create(void) {
    udp_socket_t *sock = kmalloc(sizeof(udp_socket_t));
    if (!sock) return NULL;
    sock->local_port    = next_ephemeral++;
    sock->local_ip      = 0;
    sock->bound         = false;
    sock->recv_buf_size = 65536;
    sock->recv_buf      = kmalloc(sock->recv_buf_size);
    sock->recv_buf_used = 0;
    sock->on_recv       = NULL;
    sock->next          = sockets;
    sockets             = sock;
    return sock;
}

int udp_bind(udp_socket_t *sock, uint32_t ip, uint16_t port) {
    if (!sock) return -EINVAL;
    sock->local_ip   = ip;
    sock->local_port = port;
    sock->bound      = true;
    return 0;
}

int udp_sendto(udp_socket_t *sock, const void *data, size_t len,
               uint32_t dst_ip, uint16_t dst_port) {
    if (!sock || !data) return -EINVAL;
    if (len > 65507) return -EMSGSIZE;

    size_t total = sizeof(udp_header_t) + len;
    uint8_t *pkt = kmalloc(total);
    if (!pkt) return -ENOMEM;

    udp_header_t *udp = (udp_header_t *)pkt;
    udp->src_port = htons(sock->local_port);
    udp->dst_port = htons(dst_port);
    udp->length   = htons(total);
    udp->checksum = 0;

    memcpy(pkt + sizeof(udp_header_t), data, len);

    /* Compute checksum (optional for UDP, but good practice) */
    uint32_t src_ip = sock->local_ip ? sock->local_ip : get_local_ip();
    udp->checksum = udp_checksum(src_ip, dst_ip, udp, total);

    int ret = ip_send(dst_ip, 17, pkt, total);
    kfree(pkt);
    return ret < 0 ? ret : (int)len;
}

void udp_input(uint32_t src_ip, udp_header_t *udp, uint16_t total_len) {
    uint16_t dst_port = ntohs(udp->dst_port);
    uint16_t src_port = ntohs(udp->src_port);
    uint16_t data_len = ntohs(udp->length) - sizeof(udp_header_t);
    uint8_t *data     = (uint8_t *)udp + sizeof(udp_header_t);

    /* Find matching socket */
    for (udp_socket_t *sock = sockets; sock; sock = sock->next) {
        if (sock->local_port == dst_port) {
            if (sock->on_recv) {
                sock->on_recv(sock, src_ip, src_port, data, data_len);
            } else {
                /* Buffer the data */
                size_t space = sock->recv_buf_size - sock->recv_buf_used;
                size_t copy  = data_len < space ? data_len : space;
                memcpy(sock->recv_buf + sock->recv_buf_used, data, copy);
                sock->recv_buf_used += copy;
            }
            return;
        }
    }
    /* No socket: silently discard (no ICMP port unreachable for now) */
}

void udp_init(void) {
    sockets = NULL;
    ip_register_protocol(17, (void *)udp_input);
    kprintf("[UDP] Stack initialized\n");
}
