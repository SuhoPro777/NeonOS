/*
 * NeonOS Serial (UART 16550) Driver
 * COM1: 0x3F8  COM2: 0x2F8
 * Used for early debug output before VGA is ready
 */

#include <stdint.h>
#include "../../core/kernel.h"

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

/* UART register offsets */
#define UART_DATA        0   /* Transmitter Holding / Receiver Buffer */
#define UART_IER         1   /* Interrupt Enable Register */
#define UART_FCR         2   /* FIFO Control Register */
#define UART_LCR         3   /* Line Control Register */
#define UART_MCR         4   /* Modem Control Register */
#define UART_LSR         5   /* Line Status Register */
#define UART_LSR_THRE    0x20 /* Transmitter Holding Register Empty */
#define UART_LCR_DLAB    0x80 /* Divisor Latch Access Bit */

static uint16_t serial_port = 0;

void serial_init(uint16_t port) {
    serial_port = port;

    outb(port + UART_IER,  0x00); /* Disable interrupts        */
    outb(port + UART_LCR,  UART_LCR_DLAB); /* Enable DLAB      */
    outb(port + UART_DATA, 0x01); /* Divisor lo: 115200 baud   */
    outb(port + UART_IER,  0x00); /* Divisor hi                */
    outb(port + UART_LCR,  0x03); /* 8N1, disable DLAB         */
    outb(port + UART_FCR,  0xC7); /* Enable FIFO, clear, 14-B  */
    outb(port + UART_MCR,  0x03); /* RTS + DTR                 */
}

static int serial_is_ready(void) {
    return serial_port && (inb(serial_port + UART_LSR) & UART_LSR_THRE);
}

void serial_write_char(char c) {
    if (!serial_port) return;
    while (!serial_is_ready())
        __asm__ volatile("pause");
    outb(serial_port + UART_DATA, (uint8_t)c);
    if (c == '\n')
        serial_write_char('\r'); /* CRLF for terminals */
}

void serial_write_str(const char *str) {
    if (!str) return;
    while (*str)
        serial_write_char(*str++);
}
