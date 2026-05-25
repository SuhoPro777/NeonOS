/*
 * NeonOS Network Driver
 * ======================
 * virtio-net + e1000 support, DMA ring buffers.
 */

#include "net.h"
#include "../../core/kernel.h"
#include "../../memory/heap.h"
#include "../../../system/network/stack.h"

#define VIRTIO_NET_F_MAC     0x20
#define E1000_REG_CTRL       0x0000
#define E1000_REG_STATUS     0x0008
#define E1000_REG_RCTL       0x0100
#define E1000_REG_TCTL       0x0400
#define E1000_REG_RDBAL      0x2800
#define E1000_REG_TDBAL      0x3800

#define RX_DESC_COUNT        256
#define TX_DESC_COUNT        256
#define PACKET_BUF_SIZE      2048

/* E1000 transmit descriptor */
typedef struct __attribute__((packed)) {
    uint64_t buffer_addr;
    uint16_t length;
    uint8_t  checksum_offset;
    uint8_t  cmd;
    uint8_t  status;
    uint8_t  checksum_start;
    uint16_t special;
} e1000_tx_desc_t;

/* E1000 receive descriptor */
typedef struct __attribute__((packed)) {
    uint64_t buffer_addr;
    uint16_t length;
    uint16_t checksum;
    uint8_t  status;
    uint8_t  errors;
    uint16_t special;
} e1000_rx_desc_t;

typedef struct {
    uint32_t       mmio_base;
    uint8_t        mac[6];
    e1000_tx_desc_t *tx_ring;
    e1000_rx_desc_t *rx_ring;
    uint8_t       **rx_buffers;
    uint32_t       tx_tail;
    uint32_t       rx_tail;
    uint64_t       rx_packets;
    uint64_t       tx_packets;
    uint64_t       rx_bytes;
    uint64_t       tx_bytes;
    uint64_t       rx_errors;
} e1000_dev_t;

static e1000_dev_t *e1000 = NULL;

static void e1000_write(e1000_dev_t *dev, uint32_t reg, uint32_t val) {
    volatile uint32_t *addr = (volatile uint32_t *)(uint64_t)(dev->mmio_base + reg);
    *addr = val;
}

static uint32_t e1000_read(e1000_dev_t *dev, uint32_t reg) {
    volatile uint32_t *addr = (volatile uint32_t *)(uint64_t)(dev->mmio_base + reg);
    return *addr;
}

int e1000_send_packet(e1000_dev_t *dev, const void *data, uint16_t len) {
    if (!dev || !data || len == 0) return -EINVAL;
    if (len > PACKET_BUF_SIZE) return -EMSGSIZE;

    uint32_t idx = dev->tx_tail % TX_DESC_COUNT;
    e1000_tx_desc_t *desc = &dev->tx_ring[idx];

    /* Copy data to DMA buffer */
    memcpy((void *)desc->buffer_addr, data, len);
    desc->length  = len;
    desc->cmd     = 0x0F;   /* EOP, IFCS, RS, IDE */
    desc->status  = 0;

    dev->tx_tail++;
    e1000_write(dev, 0x3818, dev->tx_tail % TX_DESC_COUNT);  /* TDT */

    /* Wait for transmission */
    int timeout = 10000;
    while (!(desc->status & 0xFF) && timeout-- > 0) {
        __asm__ volatile("pause");
    }

    if (!timeout) {
        dev->rx_errors++;
        return -ETIMEDOUT;
    }

    dev->tx_packets++;
    dev->tx_bytes += len;
    return len;
}

void e1000_poll_rx(e1000_dev_t *dev) {
    while (true) {
        uint32_t idx = dev->rx_tail % RX_DESC_COUNT;
        e1000_rx_desc_t *desc = &dev->rx_ring[idx];

        if (!(desc->status & 0x01)) break;  /* No packet ready */

        uint16_t len = desc->length;
        void    *data = dev->rx_buffers[idx];

        if (!(desc->errors)) {
            dev->rx_packets++;
            dev->rx_bytes += len;
            /* Pass to network stack */
            net_receive_packet(data, len);
        } else {
            dev->rx_errors++;
        }

        /* Reset descriptor */
        desc->status = 0;
        dev->rx_tail++;
        e1000_write(dev, 0x2818, dev->rx_tail % RX_DESC_COUNT);  /* RDT */
    }
}

int net_init(void) {
    /* Find network card via PCI */
    uint32_t mmio = pci_find_device_mmio(0x8086, 0x100E);  /* Intel e1000 */
    if (!mmio) {
        /* Try virtio-net */
        mmio = pci_find_device_mmio(0x1AF4, 0x1000);
        if (!mmio) {
            kprintf("[NET] No supported network card found\n");
            return -ENODEV;
        }
        kprintf("[NET] VirtIO-net found\n");
    } else {
        kprintf("[NET] Intel e1000 found at MMIO 0x%x\n", mmio);
    }

    e1000 = kmalloc(sizeof(e1000_dev_t));
    if (!e1000) return -ENOMEM;
    memset(e1000, 0, sizeof(*e1000));
    e1000->mmio_base = mmio;

    /* Read MAC address */
    uint32_t low  = e1000_read(e1000, 0x5400);
    uint32_t high = e1000_read(e1000, 0x5404);
    e1000->mac[0] = low & 0xFF;
    e1000->mac[1] = (low >> 8) & 0xFF;
    e1000->mac[2] = (low >> 16) & 0xFF;
    e1000->mac[3] = (low >> 24) & 0xFF;
    e1000->mac[4] = high & 0xFF;
    e1000->mac[5] = (high >> 8) & 0xFF;

    kprintf("[NET] MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
            e1000->mac[0], e1000->mac[1], e1000->mac[2],
            e1000->mac[3], e1000->mac[4], e1000->mac[5]);

    /* Allocate DMA rings */
    e1000->tx_ring = kmalloc(TX_DESC_COUNT * sizeof(e1000_tx_desc_t));
    e1000->rx_ring = kmalloc(RX_DESC_COUNT * sizeof(e1000_rx_desc_t));
    e1000->rx_buffers = kmalloc(RX_DESC_COUNT * sizeof(void *));
    if (!e1000->tx_ring || !e1000->rx_ring || !e1000->rx_buffers)
        return -ENOMEM;

    /* Allocate RX buffers */
    for (int i = 0; i < RX_DESC_COUNT; i++) {
        e1000->rx_buffers[i] = kmalloc(PACKET_BUF_SIZE);
        e1000->rx_ring[i].buffer_addr = (uint64_t)e1000->rx_buffers[i];
        e1000->rx_ring[i].status = 0;
    }

    /* Allocate TX buffers */
    for (int i = 0; i < TX_DESC_COUNT; i++) {
        e1000->tx_ring[i].buffer_addr = (uint64_t)kmalloc(PACKET_BUF_SIZE);
        e1000->tx_ring[i].status = 0xFF;  /* Done */
    }

    /* Configure RX/TX rings in hardware */
    e1000_write(e1000, E1000_REG_RDBAL, (uint32_t)(uint64_t)e1000->rx_ring);
    e1000_write(e1000, 0x2804, RX_DESC_COUNT * sizeof(e1000_rx_desc_t));
    e1000_write(e1000, E1000_REG_TDBAL, (uint32_t)(uint64_t)e1000->tx_ring);
    e1000_write(e1000, 0x3804, TX_DESC_COUNT * sizeof(e1000_tx_desc_t));

    /* Enable RX and TX */
    e1000_write(e1000, E1000_REG_RCTL, 0x04008002);
    e1000_write(e1000, E1000_REG_TCTL, 0x4010A);

    /* Register IRQ handler */
    register_irq_handler(11, (void (*)(void))e1000_irq_handler, "e1000");

    kprintf("[NET] e1000 driver initialized\n");
    return 0;
}
