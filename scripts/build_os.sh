#!/bin/bash
# NeonOS Build Script
# Builds kernel, userland, and creates bootable ISO

set -e
GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

echo -e "${CYAN}[*] NeonOS Build System${NC}"
echo -e "${CYAN}[*] Building NeonOS 'Phantom'${NC}"

# Check dependencies
for tool in gcc nasm ld grub-mkrescue; do
    if ! command -v $tool &>/dev/null; then
        echo "[-] Missing: $tool - install with: sudo apt install build-essential nasm grub-pc-bin"
        exit 1
    fi
done

echo -e "${GREEN}[+] All build dependencies found${NC}"

# Build
cd "$(dirname "$0")/.."
make -j$(nproc) all 2>&1 | tail -20

echo -e "\n${GREEN}╔══════════════════════════════════════╗"
echo     "║   NeonOS build complete!              ║"
echo     "║   ISO: build/neonos-2.0.0-x86_64.iso ║"
echo     "║   Run: make run (requires QEMU)       ║"
echo -e  "╚══════════════════════════════════════╝${NC}"
