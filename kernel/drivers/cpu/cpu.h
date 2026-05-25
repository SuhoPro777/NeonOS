#ifndef NEON_CPU_H
#define NEON_CPU_H
#include <stdint.h>
void    cpu_halt(void);
void    cpu_pause(void);
void    cpu_cli(void);
void    cpu_sti(void);
void    cpu_outb(uint16_t port, uint8_t val);
uint8_t cpu_inb(uint16_t port);
void    cpu_memory_barrier(void);
#endif
