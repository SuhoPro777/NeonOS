#ifndef NEONDBG_H
#define NEONDBG_H
#include <stdint.h>
#include <stddef.h>
void neondbg_init(void);
int  neondbg_set_breakpoint(uintptr_t addr, const char *name);
int  neondbg_clear_breakpoint(int id);
int  neondbg_set_watchpoint(uintptr_t addr, size_t size, int rw);
void neondbg_dump_regs(void);
void neondbg_hexdump(uintptr_t addr, size_t len);
void neondbg_stack_trace(int depth);
void neondbg_console(void);
#endif
