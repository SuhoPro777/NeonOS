; NeonOS Stage 2 Bootloader
; Switches to protected mode, loads kernel
[BITS 16]
[ORG 0x7E00]

KERNEL_LOAD_ADDR equ 0x100000

start16:
    mov si, msg_stage2
    call print16

    ; Enable A20 line
    in al, 0x92
    or al, 2
    out 0x92, al

    ; Load GDT
    lgdt [gdt_descriptor]

    ; Switch to protected mode
    mov eax, cr0
    or eax, 1
    mov cr0, eax

    jmp CODE_SEG:start32

[BITS 32]
start32:
    mov ax, DATA_SEG
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x90000

    ; Load kernel from disk using BIOS (simplified)
    call load_kernel

    ; Jump to kernel
    jmp KERNEL_LOAD_ADDR

load_kernel:
    ; In real implementation: load kernel ELF from disk
    ret

print16:
    lodsb
    or al, al
    jz .done
    mov ah, 0x0E
    int 0x10
    jmp print16
.done:
    ret

; GDT
gdt_start:
gdt_null:
    dd 0, 0
gdt_code:
    dw 0xFFFF, 0x0000
    db 0x00, 10011010b, 11001111b, 0x00
gdt_data:
    dw 0xFFFF, 0x0000
    db 0x00, 10010010b, 11001111b, 0x00
gdt_end:

gdt_descriptor:
    dw gdt_end - gdt_start - 1
    dd gdt_start

CODE_SEG equ gdt_code - gdt_start
DATA_SEG equ gdt_data - gdt_start

msg_stage2 db 'NeonOS Stage2: Entering Protected Mode...', 13, 10, 0
