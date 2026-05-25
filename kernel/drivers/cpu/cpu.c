/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — CPU Driver                                   ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include "cpu.h"
#include <stdint.h>

void cpu_halt(void) { __asm__ volatile("hlt"); }
void cpu_pause(void) { __asm__ volatile("pause"); }
void cpu_cli(void)  { __asm__ volatile("cli"); }
void cpu_sti(void)  { __asm__ volatile("sti"); }

void cpu_outb(uint16_t port, uint8_t val)
{ __asm__ volatile("outb %0, %1" :: "a"(val), "Nd"(port)); }

uint8_t cpu_inb(uint16_t port)
{
    uint8_t ret;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

void cpu_memory_barrier(void)
{ __asm__ volatile("mfence" ::: "memory"); }
