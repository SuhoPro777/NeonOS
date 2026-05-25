# NeonOS v2.0.0 "Phantom" — Master Makefile
ARCH     ?= x86_64
TARGET   := $(ARCH)-elf
CC       := $(TARGET)-gcc
AS       := nasm
LD       := $(TARGET)-ld
OBJCOPY  := $(TARGET)-objcopy
PYTHON   := python3

CFLAGS := -std=gnu11 -O2 -Wall -Wextra -ffreestanding -fno-omit-frame-pointer \
    -mcmodel=kernel -mno-red-zone -mno-mmx -mno-sse -mno-sse2 \
    -nostdinc -nostdlib -fstack-protector-strong \
    -DKASLR_ENABLED -DSECURITY_HARDENED -DNEON_VERSION=\"2.0.0\"

ifeq ($(DEBUG),1)
    CFLAGS := $(filter-out -O2,$(CFLAGS)) -g -DDEBUG -O0
endif

LDFLAGS  := -T build/linker.ld -nostdlib -z max-page-size=0x1000 -z noexecstack
ASFLAGS  := -f elf64
BUILD_DIR:= build/obj

# ── ASM sources ──────────────────────────────────────────────────
KERNEL_ASM_SRCS := \
    kernel/arch/x86_64/boot.asm

KERNEL_ASM_OBJS := $(patsubst %.asm,$(BUILD_DIR)/%.o,$(KERNEL_ASM_SRCS))

# ── C sources ────────────────────────────────────────────────────
KERNEL_C_SRCS := \
    kernel/core/kernel.c kernel/core/kernel_main.c kernel/core/panic.c \
    kernel/core/security.c \
    kernel/memory/paging.c kernel/memory/heap.c \
    kernel/memory/secure_heap.c \
    kernel/process/scheduler.c kernel/process/scheduler_advanced.c \
    kernel/interrupt/idt.c \
    kernel/drivers/vga/vga.c \
    kernel/drivers/serial/serial.c \
    kernel/drivers/disk/disk.c kernel/drivers/disk/vfs.c \
    kernel/drivers/keyboard/keyboard.c \
    kernel/drivers/network/net_stack.c \
    lib/libc/string.c

KERNEL_C_OBJS  := $(patsubst %.c,$(BUILD_DIR)/%.o,$(KERNEL_C_SRCS))
KERNEL_BIN     := build/neonos.bin
ISO_FILE       := build/neonos.iso

.PHONY: all kernel iso run clean check security-check help

all: kernel iso

kernel: $(KERNEL_BIN)

# Link: boot.asm obj MUST be first so multiboot header lands at beginning
$(KERNEL_BIN): $(KERNEL_ASM_OBJS) $(KERNEL_C_OBJS)
	@echo "[LD] Linking kernel..."
	@mkdir -p $(dir $@)
	$(LD) $(LDFLAGS) -o $@ $^

# Compile ASM
$(BUILD_DIR)/%.o: %.asm
	@mkdir -p $(dir $@)
	@echo "[AS] $<"
	$(AS) $(ASFLAGS) $< -o $@

# Compile C
$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	@echo "[CC] $<"
	$(CC) $(CFLAGS) -c $< -o $@

iso: kernel
	@mkdir -p build/isoroot/boot/grub
	@cp $(KERNEL_BIN) build/isoroot/boot/neonos.bin
	@cp iso/grub.cfg  build/isoroot/boot/grub/grub.cfg
	grub-mkrescue -o $(ISO_FILE) build/isoroot

run: iso
	qemu-system-x86_64 -cdrom $(ISO_FILE) -m 512M -smp 4 -cpu host \
	    -enable-kvm -serial stdio -net nic,model=e1000 -net user

security-check: kernel
	@echo "[SEC] W^X check:"; readelf -S $(KERNEL_BIN) | grep -E "WX" && \
	    echo "WARNING: W^X violation" || echo "OK"
	@echo "[SEC] Stack canary:"; nm $(KERNEL_BIN) | grep -q "__stack_chk" && \
	    echo "OK" || echo "WARNING: missing"

check-python:
	@find security_tools office_tools -name "*.py" | xargs -I{} $(PYTHON) -m py_compile {}
	@echo "All Python files OK"

clean:
	@rm -rf $(BUILD_DIR) build/neonos.bin build/isoroot $(ISO_FILE)
	@find . -name "*.pyc" -delete

help:
	@echo "NeonOS v2.0.0 Build Targets:"
	@echo "  make all            Build kernel + ISO"
	@echo "  make run            Run in QEMU (KVM)"
	@echo "  make security-check Security analysis"
	@echo "  make check-python   Verify Python tools"
	@echo "  make clean          Remove build files"
	@echo "  DEBUG=1             Enable debug build"
