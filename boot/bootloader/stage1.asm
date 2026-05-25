; NeonOS Stage 1 Bootloader
; Loads stage2 from disk, sets up minimal environment
[BITS 16]
[ORG 0x7C00]

STAGE2_LOAD_ADDR equ 0x7E00
STAGE2_SECTORS   equ 16

start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti

    mov [boot_drive], dl

    ; Print boot message
    mov si, msg_boot
    call print_string

    ; Load stage2
    mov ah, 0x02
    mov al, STAGE2_SECTORS
    mov ch, 0
    mov cl, 2
    mov dh, 0
    mov dl, [boot_drive]
    mov bx, STAGE2_LOAD_ADDR
    int 0x13
    jc disk_error

    ; Jump to stage2
    jmp STAGE2_LOAD_ADDR

disk_error:
    mov si, msg_disk_err
    call print_string
    hlt

print_string:
    lodsb
    or al, al
    jz .done
    mov ah, 0x0E
    int 0x10
    jmp print_string
.done:
    ret

msg_boot     db 'NeonOS Bootloader v1.0 Loading...', 13, 10, 0
msg_disk_err db 'Disk Error! System Halted.', 13, 10, 0
boot_drive   db 0

times 510 - ($ - $$) db 0
dw 0xAA55
