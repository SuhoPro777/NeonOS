; NeonOS Global Descriptor Table
[BITS 32]

; GDT Entry structure:
; [Limit 0:15][Base 0:15][Base 16:23][Access][Flags+Limit 16:19][Base 24:31]

section .data

global gdt_start, gdt_end, gdt_descriptor
global CODE_SEG, DATA_SEG, TSS_SEG

gdt_start:
; Null descriptor
gdt_null:
    dd 0x00000000
    dd 0x00000000

; Kernel Code Segment (Ring 0)
gdt_kernel_code:
    dw 0xFFFF       ; Limit low
    dw 0x0000       ; Base low
    db 0x00         ; Base mid
    db 10011010b    ; Access: present, ring0, code, exec/read
    db 11001111b    ; Flags: 4KB, 32-bit + Limit high
    db 0x00         ; Base high

; Kernel Data Segment (Ring 0)
gdt_kernel_data:
    dw 0xFFFF
    dw 0x0000
    db 0x00
    db 10010010b    ; Access: present, ring0, data, read/write
    db 11001111b
    db 0x00

; User Code Segment (Ring 3)
gdt_user_code:
    dw 0xFFFF
    dw 0x0000
    db 0x00
    db 11111010b    ; Access: present, ring3, code, exec/read
    db 11001111b
    db 0x00

; User Data Segment (Ring 3)
gdt_user_data:
    dw 0xFFFF
    dw 0x0000
    db 0x00
    db 11110010b    ; Access: present, ring3, data, read/write
    db 11001111b
    db 0x00

; TSS (Task State Segment)
gdt_tss:
    dw 0x0068       ; TSS size
    dw 0x0000       ; Base (filled at runtime)
    db 0x00
    db 10001001b    ; Access: present, TSS available
    db 00000000b
    db 0x00

gdt_end:

gdt_descriptor:
    dw gdt_end - gdt_start - 1
    dd gdt_start

CODE_SEG  equ gdt_kernel_code - gdt_start
DATA_SEG  equ gdt_kernel_data - gdt_start
UCODE_SEG equ gdt_user_code   - gdt_start
UDATA_SEG equ gdt_user_data   - gdt_start
TSS_SEG   equ gdt_tss         - gdt_start

section .text
global gdt_install

gdt_install:
    lgdt [gdt_descriptor]
    ; Reload segment registers
    mov ax, DATA_SEG
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    jmp CODE_SEG:.flush
.flush:
    ret
