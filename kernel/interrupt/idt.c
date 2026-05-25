/*
 * NeonOS Interrupt Descriptor Table
 * Handles CPU exceptions, hardware IRQs, and software interrupts
 */

#include "idt.h"
#include "irq.h"
#include "../core/kernel.h"

#define IDT_ENTRIES 256
#define IDT_INTERRUPT_GATE 0x8E
#define IDT_TRAP_GATE      0x8F
#define IDT_CALL_GATE      0x8C

/* IDT entry structure */
typedef struct {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t zero;
} __attribute__((packed)) idt_entry_t;

typedef struct {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed)) idt_ptr_t;

static idt_entry_t idt[IDT_ENTRIES];
static idt_ptr_t   idt_ptr;

/* Exception names */
static const char *exception_names[] = {
    "Division by Zero",
    "Debug",
    "Non-Maskable Interrupt",
    "Breakpoint",
    "Overflow",
    "Bound Range Exceeded",
    "Invalid Opcode",
    "Device Not Available",
    "Double Fault",
    "Coprocessor Segment Overrun",
    "Invalid TSS",
    "Segment Not Present",
    "Stack-Segment Fault",
    "General Protection Fault",
    "Page Fault",
    "Reserved",
    "x87 Floating Point Exception",
    "Alignment Check",
    "Machine Check",
    "SIMD Floating Point Exception",
    "Virtualization Exception",
    "Control Protection Exception"
};

/*
 * idt_set_gate - Set an IDT entry
 */
static void idt_set_gate(uint8_t num, uint64_t handler,
                          uint16_t selector, uint8_t type) {
    idt[num].offset_low  = handler & 0xFFFF;
    idt[num].offset_mid  = (handler >> 16) & 0xFFFF;
    idt[num].offset_high = (handler >> 32) & 0xFFFFFFFF;
    idt[num].selector    = selector;
    idt[num].type_attr   = type;
    idt[num].ist         = 0;
    idt[num].zero        = 0;
}

/* External ISR stubs (defined in isr.asm) */
extern void isr0(void);  extern void isr1(void);  extern void isr2(void);
extern void isr3(void);  extern void isr4(void);  extern void isr5(void);
extern void isr6(void);  extern void isr7(void);  extern void isr8(void);
extern void isr13(void); extern void isr14(void);
extern void irq0(void);  extern void irq1(void);  extern void irq8(void);
extern void syscall_handler(void);

/*
 * idt_init - Initialize the IDT
 */
void idt_init(void) {
    /* Set up exception handlers (0-31) */
    idt_set_gate(0,  (uint64_t)isr0,  0x08, IDT_TRAP_GATE);
    idt_set_gate(1,  (uint64_t)isr1,  0x08, IDT_TRAP_GATE);
    idt_set_gate(2,  (uint64_t)isr2,  0x08, IDT_INTERRUPT_GATE);
    idt_set_gate(3,  (uint64_t)isr3,  0x08, IDT_TRAP_GATE);
    idt_set_gate(4,  (uint64_t)isr4,  0x08, IDT_TRAP_GATE);
    idt_set_gate(5,  (uint64_t)isr5,  0x08, IDT_TRAP_GATE);
    idt_set_gate(6,  (uint64_t)isr6,  0x08, IDT_TRAP_GATE);
    idt_set_gate(7,  (uint64_t)isr7,  0x08, IDT_TRAP_GATE);
    idt_set_gate(8,  (uint64_t)isr8,  0x08, IDT_INTERRUPT_GATE);
    idt_set_gate(13, (uint64_t)isr13, 0x08, IDT_TRAP_GATE);
    idt_set_gate(14, (uint64_t)isr14, 0x08, IDT_INTERRUPT_GATE);

    /* IRQ handlers (32-47) */
    idt_set_gate(32, (uint64_t)irq0, 0x08, IDT_INTERRUPT_GATE); /* Timer */
    idt_set_gate(33, (uint64_t)irq1, 0x08, IDT_INTERRUPT_GATE); /* Keyboard */
    idt_set_gate(40, (uint64_t)irq8, 0x08, IDT_INTERRUPT_GATE); /* RTC */

    /* System call (int 0x80) */
    idt_set_gate(0x80, (uint64_t)syscall_handler, 0x08,
                 IDT_TRAP_GATE | 0x60); /* DPL=3 for userspace */

    /* Load IDT */
    idt_ptr.limit = sizeof(idt) - 1;
    idt_ptr.base  = (uint64_t)&idt;
    __asm__ volatile("lidt %0" : : "m"(idt_ptr));
}

/*
 * exception_handler - Generic CPU exception handler
 */
void exception_handler(uint8_t num, uint64_t error_code,
                        registers_t *regs) {
    const char *name = (num < 22) ? exception_names[num] : "Unknown";

    if (num == 14) {
        /* Page fault - get CR2 (fault address) */
        uint64_t fault_addr;
        __asm__ volatile("mov %%cr2, %0" : "=r"(fault_addr));
        page_fault_handler(error_code, fault_addr);
        return;
    }

    if (num == 3) {
        /* Breakpoint - notify debugger */
        debugger_breakpoint(regs);
        return;
    }

    /* Fatal exception */
    char msg[512];
    snprintf(msg, sizeof(msg),
             "Exception #%d: %s\n"
             "Error Code: 0x%llx\n"
             "RIP: 0x%llx  RSP: 0x%llx\n"
             "RAX: 0x%llx  RBX: 0x%llx\n"
             "RCX: 0x%llx  RDX: 0x%llx\n"
             "CR3: 0x%llx",
             num, name, error_code,
             regs->rip, regs->rsp,
             regs->rax, regs->rbx,
             regs->rcx, regs->rdx,
             read_cr3());

    kernel_panic(msg);
}
