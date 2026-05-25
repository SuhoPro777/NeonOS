# ╔══════════════════════════════════════════════════════════╗
# ║   NeonOS v2.0.0 "Phantom" — Top-Level Makefile          ║
# ║   make all | make iso | make run | make test            ║
# ╚══════════════════════════════════════════════════════════╝
#
# BUG FIX: README 'make all' deydigan edi, lekin root Makefile
# yo'q edi. Bu fayl README va scripts/build_os.sh bilan sinxron.

NEONOS_VERSION := 2.0.0
ARCH           ?= x86_64
BUILD_DIR      := build

.PHONY: all kernel iso run clean test lint pqc-test help

# ── Asosiy maqsadlar ────────────────────────────────────────────────────────

all: kernel iso
	@echo ""
	@echo "  ✅ NeonOS $(NEONOS_VERSION) build muvaffaqiyatli!"
	@echo "  📦 ISO: $(BUILD_DIR)/neonos.iso"
	@echo ""

kernel:
	@echo "[1/3] Kernel va PQC moduli yig'ilmoqda..."
	@$(MAKE) -f $(BUILD_DIR)/Makefile all NEONOS_VERSION=$(NEONOS_VERSION)

iso: kernel
	@echo "[2/3] ISO yaratilmoqda..."
	@$(MAKE) -f $(BUILD_DIR)/Makefile iso

run: iso
	@echo "[3/3] QEMU da ishga tushirilmoqda..."
	@$(MAKE) -f $(BUILD_DIR)/Makefile run

# ── Test ─────────────────────────────────────────────────────────────────────

test:
	@echo "[TEST] Test suite ishga tushirilmoqda..."
	@python3 tests/run_tests.py
	@echo "[TEST] Kernel testlar..."
	@if command -v gcc > /dev/null 2>&1; then \
	    gcc -O2 -Wall tests/kernel_tests/test_kernel.c -o /tmp/neon_ktest && \
	    /tmp/neon_ktest && rm /tmp/neon_ktest; \
	fi
	@echo "[TEST] Xavfsizlik testlar..."
	@if command -v gcc > /dev/null 2>&1; then \
	    gcc -O2 -Wall tests/security_tests/test_pqc.c -o /tmp/neon_sectest && \
	    /tmp/neon_sectest && rm /tmp/neon_sectest; \
	fi
	@echo "[TEST] Xotira testlar..."
	@if command -v gcc > /dev/null 2>&1; then \
	    gcc -O2 -Wall tests/memory_tests/test_memory.c -o /tmp/neon_memtest && \
	    /tmp/neon_memtest && rm /tmp/neon_memtest; \
	fi
	@echo "[TEST] FS testlar..."
	@if command -v gcc > /dev/null 2>&1; then \
	    gcc -O2 -Wall tests/fs_tests/test_fs.c -o /tmp/neon_fstest && \
	    /tmp/neon_fstest && rm /tmp/neon_fstest; \
	fi

pqc-test:
	@echo "[PQC] Post-Quantum Kriptografiya testlari..."
	@if command -v gcc > /dev/null 2>&1; then \
	    gcc -O2 -Wall tests/security_tests/test_pqc.c -o /tmp/neon_pqctest && \
	    /tmp/neon_pqctest && rm /tmp/neon_pqctest; \
	fi

lint:
	@echo "[LINT] Python sintaksis tekshiruvi..."
	@find . -name "*.py" -not -path "./__pycache__/*" \
	    -exec python3 -m py_compile {} \; -print 2>&1 | \
	    grep -v "^\./" || echo "  Barcha Python fayllari toza."

clean:
	@echo "[CLEAN] Tozalanmoqda..."
	@$(MAKE) -f $(BUILD_DIR)/Makefile clean 2>/dev/null || true
	@find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name "*.pyc" -delete 2>/dev/null || true
	@echo "  Toza."

# ── Versiya tekshiruvi ────────────────────────────────────────────────────────

version-check:
	@echo "[VERSION] Versiya muvofiqligi tekshirilmoqda..."
	@echo "  Root Makefile: $(NEONOS_VERSION)"
	@grep -h "NEONOS_VERSION\|v[0-9]\.[0-9]" \
	    scripts/build_os.sh README.md \
	    kernel/core/kernel_main.c 2>/dev/null | head -10

help:
	@echo ""
	@echo "  NeonOS $(NEONOS_VERSION) Build Tizimi"
	@echo "  ─────────────────────────────────────"
	@echo "  make all        — kernel + ISO"
	@echo "  make kernel     — faqat kernel"
	@echo "  make iso        — ISO imaj"
	@echo "  make run        — QEMU da ishga tushirish"
	@echo "  make test       — barcha testlar"
	@echo "  make pqc-test   — PQC kriptografiya testlari"
	@echo "  make lint       — Python sintaksis"
	@echo "  make clean      — tozalash"
	@echo "  make help       — shu yordam"
	@echo ""
	@echo "  Muhandislik parametrlari:"
	@echo "  ARCH=x86_64     — arxitektura (x86_64 | arm64)"
	@echo "  DEBUG=1         — debug rejimi"
	@echo ""
