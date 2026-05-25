/*
 * NeonOS IRQ Management
 * ======================
 * PIC (8259A) + APIC support, IRQ routing, shared IRQs.
 */

#include "irq.h"
#include "idt.h"
#include "../core/kernel.h"

#define PIC1_CMD    0x20
#define PIC1_DATA   0x21
#define PIC2_CMD    0xA0
#define PIC2_DATA   0xA1
#define PIC_EOI     0x20
#define IRQ_COUNT   16
#define IRQ_OFFSET  32       /* Remap IRQs to 32-47 */

typedef struct irq_handler {
    void (*handler)(void);
    const char *name;
    struct irq_handler *next;
} irq_handler_t;

static irq_handler_t *irq_handlers[IRQ_COUNT];
static uint64_t       irq_counts[IRQ_COUNT];
static bool           apic_enabled = false;

static void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0,%1" :: "a"(val),"Nd"(port));
}
static uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile("inb %1,%0" : "=a"(val) : "Nd"(port));
    return val;
}

static void pic_send_eoi(uint8_t irq) {
    if (irq >= 8) outb(PIC2_CMD, PIC_EOI);
    outb(PIC1_CMD, PIC_EOI);
}

/*
 * pic_init - Initialize 8259A PICs and remap IRQs
 */
static void pic_init(void) {
    /* Save masks */
    uint8_t mask1 = inb(PIC1_DATA);
    uint8_t mask2 = inb(PIC2_DATA);

    /* Start initialization sequence */
    outb(PIC1_CMD,  0x11);  /* ICW1: edge-triggered, cascade */
    outb(PIC2_CMD,  0x11);
    /* ICW2: interrupt vector offsets */
    outb(PIC1_DATA, IRQ_OFFSET);      /* PIC1 → 32-39 */
    outb(PIC2_DATA, IRQ_OFFSET + 8);  /* PIC2 → 40-47 */
    /* ICW3 */
    outb(PIC1_DATA, 0x04);  /* PIC1: slave on IRQ2 */
    outb(PIC2_DATA, 0x02);  /* PIC2: cascade identity */
    /* ICW4 */
    outb(PIC1_DATA, 0x01);  /* 8086 mode */
    outb(PIC2_DATA, 0x01);

    /* Restore masks */
    outb(PIC1_DATA, mask1);
    outb(PIC2_DATA, mask2);

    kprintf("[IRQ] 8259A PIC initialized (IRQs mapped to %d-%d)\n",
            IRQ_OFFSET, IRQ_OFFSET + 15);
}

/*
 * irq_mask / irq_unmask - Enable/disable specific IRQs
 */
void irq_mask(uint8_t irq) {
    uint16_t port = (irq < 8) ? PIC1_DATA : PIC2_DATA;
    uint8_t  bit  = (irq < 8) ? irq : (irq - 8);
    outb(port, inb(port) | (1 << bit));
}

void irq_unmask(uint8_t irq) {
    uint16_t port = (irq < 8) ? PIC1_DATA : PIC2_DATA;
    uint8_t  bit  = (irq < 8) ? irq : (irq - 8);
    outb(port, inb(port) & ~(1 << bit));
}

/*
 * register_irq_handler - Register a handler for an IRQ
 */
int register_irq_handler(uint8_t irq, void (*handler)(void), const char *name) {
    if (irq >= IRQ_COUNT) return -EINVAL;

    irq_handler_t *h = kmalloc(sizeof(irq_handler_t));
    if (!h) return -ENOMEM;

    h->handler = handler;
    h->name    = name;
    h->next    = irq_handlers[irq];
    irq_handlers[irq] = h;

    irq_unmask(irq);
    kprintf("[IRQ] Handler '%s' registered for IRQ%d\n", name, irq);
    return 0;
}

void unregister_irq_handler(uint8_t irq, void (*handler)(void)) {
    if (irq >= IRQ_COUNT) return;
    irq_handler_t **pp = &irq_handlers[irq];
    while (*pp) {
        if ((*pp)->handler == handler) {
            irq_handler_t *h = *pp;
            *pp = h->next;
            kfree(h);
            return;
        }
        pp = &(*pp)->next;
    }
    /* Re-mask if no handlers */
    if (!irq_handlers[irq]) irq_mask(irq);
}

/*
 * irq_dispatch - Called from assembly ISR stubs
 */
void irq_dispatch(uint8_t irq) {
    irq_counts[irq]++;

    /* Call all registered handlers */
    bool handled = false;
    for (irq_handler_t *h = irq_handlers[irq]; h; h = h->next) {
        h->handler();
        handled = true;
    }

    if (!handled && irq != 7 && irq != 15) {
        /* Spurious IRQ */
        kprintf("[IRQ] Spurious IRQ%d\n", irq);
    }

    pic_send_eoi(irq);
}

void irq_init(void) {
    memset(irq_handlers, 0, sizeof(irq_handlers));
    memset(irq_counts,   0, sizeof(irq_counts));
    pic_init();
    /* Mask all IRQs initially */
    outb(PIC1_DATA, 0xFF);
    outb(PIC2_DATA, 0xFF);
    /* Unmask cascade (IRQ2) */
    irq_unmask(2);
    kprintf("[IRQ] IRQ subsystem initialized\n");
}
