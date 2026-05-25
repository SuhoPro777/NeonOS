/* NeonOS Kernel Linker Script */
/* Links kernel to higher half: 0xFFFFFFFF80000000 */

ENTRY(kernel_main)

KERNEL_PHYS_BASE = 0x100000;
KERNEL_VIRT_BASE = 0xFFFFFFFF80000000;
KERNEL_OFFSET    = KERNEL_VIRT_BASE - KERNEL_PHYS_BASE;

SECTIONS {
    /* Boot section (physical address, before paging) */
    . = KERNEL_PHYS_BASE;

    .boot : AT(KERNEL_PHYS_BASE) {
        *(.multiboot)
        *(.boot*)
        KEEP(*(.boot*))
    }

    /* Main kernel sections (virtual address) */
    . += KERNEL_OFFSET;

    .text ALIGN(4096) : AT(ADDR(.text) - KERNEL_OFFSET) {
        _text_start = .;
        *(.text)
        *(.text.*)
        _text_end = .;
    }

    .rodata ALIGN(4096) : AT(ADDR(.rodata) - KERNEL_OFFSET) {
        _rodata_start = .;
        *(.rodata)
        *(.rodata.*)
        _rodata_end = .;
    }

    .data ALIGN(4096) : AT(ADDR(.data) - KERNEL_OFFSET) {
        _data_start = .;
        *(.data)
        *(.data.*)
        _data_end = .;
    }

    .bss ALIGN(4096) : AT(ADDR(.bss) - KERNEL_OFFSET) {
        _bss_start = .;
        *(.bss)
        *(COMMON)
        _bss_end = .;
    }

    /* Kernel symbol table for stack traces */
    .symtab ALIGN(4096) : {
        *(.symtab)
    }
    .strtab : {
        *(.strtab)
    }

    /* Stack */
    .stack ALIGN(4096) : {
        . += 0x20000;    /* 128KB kernel stack */
        _stack_top = .;
    }

    _kernel_end = .;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame)
        *(.note*)
    }
}
