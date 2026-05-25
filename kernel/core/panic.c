#include "kernel.h"

void kernel_panic(const char *msg, const char *file, int line) {
    cli();
    kprint("\n\n");
    kprint("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
    kprint("!!!         NEONOS KERNEL PANIC           !!!\n");
    kprint("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
    kprint("Message : ");
    kprint(msg);
    kprint("\nFile    : ");
    kprint(file);
    kprint("\nLine    : ");
    kprint_dec(line);
    kprint("\n");
    kprint("System halted. Please reboot.\n");
    for(;;) hlt();
}

#define PANIC(msg) kernel_panic(msg, __FILE__, __LINE__)
#define ASSERT(cond) do { if (!(cond)) PANIC("Assertion failed: " #cond); } while(0)
