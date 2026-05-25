/*
 * userland/comms/neon_comms_os.h — NeonOS Communication Layer
 *
 * "Yangi turdagi kommunikatsiya OS"
 *
 * Bu oddiy messenger emas.
 * Bu — communication operating system.
 *
 * ═══════════════════════════════════════════════════════════
 *  MODULLAR
 * ═══════════════════════════════════════════════════════════
 *
 *  🟣 NeonPresence    — nozik holat tizimi
 *     "Typing emas" → "o'ylayapti"
 *     "Online" → available / focus / thinking / deep_work
 *
 *  🔵 NeonRooms       — doimiy audio fazolar
 *     Har doim ochiq xonalar — kirib chiqasiz
 *     dev_room / study_room / chill_room
 *
 *  🟢 NeonCircles     — kichik yopiq tarmoqlar (3-10 kishi)
 *     Har Circle = alohida encryption key + qoidalar
 *     family / project / secret
 *
 *  🟡 NeonMemory      — kommunikatsiya bilim qatlami
 *     "Sen kecha nima haqida gapirganding?"
 *     Personal AI layer — faqat local, faqat siz uchun
 *
 *  🔴 NeonVault       — maxfiy suhbat rejimi
 *     Self-destruct + screenshot block + sealed sender
 *     Signal dan ham kuchliroq
 *
 *  ⚪ NeonSync        — qurilmalar orasida uzluksiz aloqa
 *     Telefon → PC → wearable — hech narsa uzilmaydi
 *
 *  🟤 NeonIdentityLayers — shaxs qatlamlari
 *     work / private / anonymous — har biri alohida kalit
 *
 *  ⚡ NeonLink        — qo'ng'iroqsiz ultra-tez aloqa
 *     "Kelayapman" "Ha" "Tez yordam" — 128 bayt, < 100ms
 *
 *  📡 NeonMessenger   — E2EE xabar almashish (mavjud)
 *  📞 NeonCall        — E2EE audio/video qo'ng'iroq (mavjud)
 *  🪪 NeonID          — kriptografik identifikatsiya (mavjud)
 *
 * ═══════════════════════════════════════════════════════════
 *  XAVFSIZLIK ARXITEKTURASI
 * ═══════════════════════════════════════════════════════════
 *
 *  Post-Quantum Kriptografiya (NIST standartlari):
 *    • CRYSTALS-Kyber-1024  (ML-KEM, FIPS 203) — kalit almashuvi
 *    • CRYSTALS-Dilithium-5 (ML-DSA, FIPS 204) — imzolash
 *    • SPHINCS+-SHA2-256f   (SLH-DSA, FIPS 205) — zaxira imzo
 *
 *  Klassik kriptografiya (ham ishlatiladi — hybrid):
 *    • X25519 + Kyber-1024  → Hybrid KEM (ikki qatlam)
 *    • Ed25519              → Identity imzosi
 *    • XChaCha20-Poly1305   → Symmetric encryption
 *    • BLAKE3               → Kriptografik hashing
 *
 *  Protokol xavfsizligi:
 *    • Perfect Forward Secrecy — har sessiya yangi kalit
 *    • Sealed sender          — kimdan ekani yashiriladi
 *    • Metadata encryption    — kim kimga yozdi — ham sir
 *    • Replay protection      — monotonic sequence + nonce cache
 *    • Timing attack himoya   — constant-time operatsiyalar
 *
 * ═══════════════════════════════════════════════════════════
 */

#ifndef NEON_COMMS_OS_H
#define NEON_COMMS_OS_H

/* Asosiy protokol */
#include "core/neonid.h"
#include "core/neon_comm.h"

/* Mavjud modullar */
#include "messenger/messenger.h"
#include "call/neoncall.h"
#include "contacts/contacts.h"

/* Yangi modullar — NeonOS Communication Layer */
#include "presence/neon_presence.h"
#include "rooms/neon_rooms.h"
#include "circles/neon_circles.h"
#include "memory/neon_memory.h"
#include "vault/neon_vault.h"
#include "sync/neon_sync.h"
#include "identity_layers/neon_identity_layers.h"
#include "link/neon_link.h"

/* ─────────────────────────────────────────────────
 *  BIRLASHTIRUVCHI KONTEKST
 *  Barcha modullar bitta joydan boshqariladi
 * ───────────────────────────────────────────────── */
typedef struct {
    NeonIDStr             my_id;

    /* Asosiy modullar */
    NeonMessenger         messenger;
    NeonCall              call;

    /* Yangi modullar */
    NeonPresenceCtx       presence;
    NeonRoomsCtx          rooms;
    NeonCirclesCtx        circles;
    NeonMemoryCtx         memory;
    NeonVaultCtx          vault;
    NeonSyncCtx           sync;
    NeonIdentityLayersCtx identity;
    NeonLinkCtx           link;

    /* Global sozlamalar */
    bool initialized;
} NeonCommsOS;

/* ─────────────────────────────────────────────────
 *  ASOSIY API
 * ───────────────────────────────────────────────── */

/* Barcha modullarni ishga tushirish */
int  neon_comms_os_init(NeonCommsOS *os, NeonIDStr my_id,
                          const char *server_host, uint16_t server_port,
                          const char *storage_path,
                          const uint8_t master_key[32]);

/* Barcha modullarni to'xtatish */
void neon_comms_os_destroy(NeonCommsOS *os);

/* Bosh event loop — barcha modullar uchun */
int  neon_comms_os_poll(NeonCommsOS *os);

/* Vaqt tick — barcha modullar uchun (timer/TTL) */
void neon_comms_os_tick(NeonCommsOS *os, uint64_t now_ms);

#endif /* NEON_COMMS_OS_H */
