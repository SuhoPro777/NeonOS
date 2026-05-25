# userland/comms/Makefile — NeonOS Communication Suite
# NeonOS Communication OS: Presence, Rooms, Circles,
#   Memory, Vault, Sync, IdentityLayers, Link

CC      = gcc
CFLAGS  = -O2 -Wall -Wextra -std=c11 \
           -I../../desktop \
           -Icore \
           $(shell pkg-config --cflags libsodium)
LIBS    = $(shell pkg-config --libs libsodium)

.PHONY: all clean test

OBJS = \
  core/neonid.o \
  messenger/messenger.o \
  call/neoncall.o \
  contacts/contacts.o \
  presence/neon_presence.o \
  rooms/neon_rooms.o \
  circles/neon_circles.o \
  memory/neon_memory.o \
  vault/neon_vault.o \
  sync/neon_sync.o \
  identity_layers/neon_identity_layers.o \
  link/neon_link.o

all: libneoncomm.a

core/neonid.o: core/neonid.c core/neonid.h
	$(CC) $(CFLAGS) -c $< -o $@

messenger/messenger.o: messenger/messenger.c messenger/messenger.h
	$(CC) $(CFLAGS) -c $< -o $@

call/neoncall.o: call/neoncall.c call/neoncall.h
	$(CC) $(CFLAGS) -c $< -o $@

contacts/contacts.o: contacts/contacts.c contacts/contacts.h
	$(CC) $(CFLAGS) -c $< -o $@

presence/neon_presence.o: presence/neon_presence.c presence/neon_presence.h
	$(CC) $(CFLAGS) -c $< -o $@

rooms/neon_rooms.o: rooms/neon_rooms.c rooms/neon_rooms.h
	$(CC) $(CFLAGS) -c $< -o $@

circles/neon_circles.o: circles/neon_circles.c circles/neon_circles.h
	$(CC) $(CFLAGS) -c $< -o $@

memory/neon_memory.o: memory/neon_memory.c memory/neon_memory.h
	$(CC) $(CFLAGS) -c $< -o $@

vault/neon_vault.o: vault/neon_vault.c vault/neon_vault.h
	$(CC) $(CFLAGS) -c $< -o $@

sync/neon_sync.o: sync/neon_sync.c sync/neon_sync.h
	$(CC) $(CFLAGS) -c $< -o $@

identity_layers/neon_identity_layers.o: \
  identity_layers/neon_identity_layers.c \
  identity_layers/neon_identity_layers.h
	$(CC) $(CFLAGS) -c $< -o $@

link/neon_link.o: link/neon_link.c link/neon_link.h
	$(CC) $(CFLAGS) -c $< -o $@

libneoncomm.a: $(OBJS)
	ar rcs $@ $^
	@echo "[AR] libneoncomm.a tayyor — NeonOS Communication OS"

test_comms: $(OBJS)
	$(CC) $(CFLAGS) -DNEONID_DEBUG $(OBJS) -o $@ $(LIBS)

clean:
	rm -f $(OBJS) libneoncomm.a test_comms
