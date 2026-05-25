# NeonOS Desktop — Makefile
#
# Talab: GTK4, Cairo, pkg-config, pthread
# Build: make
# Run:   ./neond
# Clean: make clean

CC      := gcc
PKGS    := gtk4 cairo libsodium
CFLAGS  := -O2 -Wall -Wextra -std=c11 \
            -D_GNU_SOURCE \
            $(shell pkg-config --cflags $(PKGS))
LDFLAGS := $(shell pkg-config --libs $(PKGS)) \
            -lpthread -lm

TARGET  := neond

SRCS := \
    neond.c \
    wm/wm.c \
    compositor/compositor.c \
    panel/panel.c \
    launcher/launcher.c \
    power/power.c \
    theme/theme.c \
    ipc/ipc_server.c \
    ipc/ipc_secure.c \
    security/neon_crypto.c \
    widgets/sysmon.c

OBJS := $(SRCS:.c=.o)

# ─────────────────────────────────────────────────
.PHONY: all clean install uninstall run

all: $(TARGET)

$(TARGET): $(OBJS)
	@echo "  LD  $@"
	@$(CC) $(OBJS) $(LDFLAGS) -o $@
	@echo "  ⚡  Build complete: $@"

%.o: %.c
	@echo "  CC  $<"
	@$(CC) $(CFLAGS) -c $< -o $@

clean:
	@rm -f $(OBJS) $(TARGET)
	@echo "  ✓   Cleaned"

install: $(TARGET)
	@install -Dm755 $(TARGET) /usr/local/bin/$(TARGET)
	@install -Dm644 neond.service /etc/systemd/user/neond.service 2>/dev/null || true
	@echo "  ✓   Installed to /usr/local/bin/$(TARGET)"

uninstall:
	@rm -f /usr/local/bin/$(TARGET)
	@echo "  ✓   Uninstalled"

run: $(TARGET)
	@./$(TARGET)

# ─────────────────────────────────────────────────
# Standalone crypto test (GTK kerak emas)
# make crypto_test && ./crypto_test
crypto_test: security/neon_crypto.c ipc/ipc_secure.c security/test_crypto.c
	@echo "  CC  crypto_test"
	@$(CC) -O2 -Wall -std=c11 -D_GNU_SOURCE \
	    security/neon_crypto.c ipc/ipc_secure.c security/test_crypto.c \
	    $(shell pkg-config --libs libsodium) -lpthread \
	    -o crypto_test
	@echo "  ⚡  crypto_test ready"

# Dependency tracking
-include $(OBJS:.o=.d)
%.o: %.c
	@$(CC) $(CFLAGS) -MMD -MP -c $< -o $@
