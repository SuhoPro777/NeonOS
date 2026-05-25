; NeonOS Kernel Entry Point
; Multiboot2 header + 64-bit long mode setup
; NASM syntax, x86_64

bits 32

; ── Multiboot2 header ────────────────────────────────────────────
MULTIBOOT2_MAGIC    equ 0xE85250D6
MULTIBOOT2_ARCH     equ 0           ; i386
MULTIBOOT2_HDRLEN   equ (mb2_end - mb2_start)
MULTIBOOT2_CHECKSUM equ -(MULTIBOOT2_MAGIC + MULTIBOOT2_ARCH + MULTIBOOT2_HDRLEN)

section .multiboot
align 8
mb2_start:
    dd MULTIBOOT2_MAGIC
    dd MULTIBOOT2_ARCH
    dd MULTIBOOT2_HDRLEN
    dd MULTIBOOT2_CHECKSUM
    ; Framebuffer tag (request text mode 80x25)
    dw 5        ; type = framebuffer
    dw 0        ; flags
    dd 20       ; size
    dd 0        ; width  (0 = no preference)
    dd 0        ; height
    dd 0        ; depth
    align 8
    ; End tag
    dw 0        ; type = end
    dw 0        ; flags
    dd 8        ; size
mb2_end:

; ── Kernel stack ─────────────────────────────────────────────────
section .bss
align 16
stack_bottom:
    resb 32768          ; 32 KB initial kernel stack
stack_top:

; ── Page tables (identity + higher-half) ─────────────────────────
align 4096
pml4_table:   resb 4096
pdpt_low:     resb 4096
pdpt_high:    resb 4096
pd_table:     resb 4096

; ── Entry ────────────────────────────────────────────────────────
section .boot
global _start
_start:
    ; eax = multiboot magic, ebx = multiboot info pointer
    cli
    mov  esp, stack_top - 0xC0000000   ; temporary low stack

    ; Save multiboot args before we trash registers
    push ebx    ; mbi pointer
    push eax    ; magic

    ; ── Set up page tables ──────────────────────────────────────
    ; PML4[0] → pdpt_low  (identity map first 1 GB)
    ; PML4[511] → pdpt_high (higher half, kernel)
    mov edi, pml4_table - 0xC0000000
    xor eax, eax
    mov ecx, 4096
    rep stosd                           ; zero all page tables

    ; PML4[0]   = pdpt_low  | P | RW
    mov eax, (pdpt_low   - 0xC0000000) | 0x03
    mov dword [pml4_table - 0xC0000000], eax

    ; PML4[511] = pdpt_high | P | RW
    mov eax, (pdpt_high  - 0xC0000000) | 0x03
    mov dword [pml4_table - 0xC0000000 + 511*8], eax

    ; pdpt_low[0] = pd_table | P | RW
    mov eax, (pd_table   - 0xC0000000) | 0x03
    mov dword [pdpt_low  - 0xC0000000], eax

    ; pdpt_high[510] = pd_table | P | RW  (maps 0xFFFFFFFF80000000)
    mov eax, (pd_table   - 0xC0000000) | 0x03
    mov dword [pdpt_high - 0xC0000000 + 510*8], eax

    ; pd_table: map first 512×2MB = 1 GB with 2 MB pages (PS bit)
    mov ecx, 0
.fill_pd:
    mov eax, ecx
    shl eax, 21            ; 2 MB per entry
    or  eax, 0x83          ; P | RW | PS (2 MB page)
    mov dword [pd_table - 0xC0000000 + ecx*8], eax
    inc ecx
    cmp ecx, 512
    jl  .fill_pd

    ; ── Load PML4, enable PAE ───────────────────────────────────
    mov eax, (pml4_table - 0xC0000000)
    mov cr3, eax

    mov eax, cr4
    or  eax, (1 << 5)      ; PAE
    mov cr4, eax

    ; ── Enable long mode (EFER.LME) ─────────────────────────────
    mov ecx, 0xC0000080    ; IA32_EFER MSR
    rdmsr
    or  eax, (1 << 8)      ; LME
    wrmsr

    ; ── Enable paging ───────────────────────────────────────────
    mov eax, cr0
    or  eax, (1 << 31) | (1 << 16)   ; PG | WP
    mov cr0, eax

    ; ── Load 64-bit GDT, jump to 64-bit code ────────────────────
    lgdt [gdt64_ptr - 0xC0000000]
    jmp  0x08:.long_mode

bits 64
.long_mode:
    ; Reload data segments with 64-bit descriptors
    mov  ax, 0x10
    mov  ds, ax
    mov  es, ax
    mov  fs, ax
    mov  gs, ax
    mov  ss, ax

    ; Switch to the higher-half kernel stack
    mov  rsp, stack_top

    ; Retrieve multiboot args (were saved on old stack, now access via identity map)
    ; rbx already has mbi ptr from bootloader (32-bit compat), zero-extend
    pop  rdi    ; magic  → first arg (uint32_t magic)
    pop  rsi    ; mbi    → second arg (multiboot_info_t *)
    and  rdi, 0xFFFFFFFF
    and  rsi, 0xFFFFFFFF

    ; Call kernel_main(uint32_t magic, multiboot_info_t *mbi)
    extern kernel_main
    call kernel_main

    ; Should never return — halt
.halt:
    cli
    hlt
    jmp .halt

; ── Minimal 64-bit GDT ──────────────────────────────────────────
section .rodata
align 8
gdt64:
    dq 0                                ; null descriptor
    dq 0x00AF9A000000FFFF               ; code64: P DPL=0 L=1 G=1
    dq 0x00AF92000000FFFF               ; data64: P DPL=0 W   G=1
gdt64_end:

gdt64_ptr:
    dw gdt64_end - gdt64 - 1
    dq gdt64 - 0xC0000000              ; physical address for pre-paging load
