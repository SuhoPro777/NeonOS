/*
 * userland/comms/contacts/contacts.h — NeonOS Contacts
 *
 * NeonID asosida kontaktlar boshqaruvi.
 * Kontaktlar shifrlangan holda diskda saqlanadi.
 *
 * Xavfsizlik:
 *   ✔ Kontaktlar ro'yxati AES-256-GCM bilan shifrlangan (neon_file_encrypt)
 *   ✔ Identity public keylar kontaktga bog'langan — spoofing himoyasi
 *   ✔ Sinxronizatsiya serverda shifrlangan
 */

#ifndef NEON_CONTACTS_H
#define NEON_CONTACTS_H

#include "../core/neon_comm.h"

/* ─────────────────────────────────────────────────
 *  API
 * ───────────────────────────────────────────────── */

typedef struct {
    NeonContact  list[NEON_MAX_CONTACTS];
    int          count;
    NeonFileKey  storage_key;   /* disk shifrlash kaliti */
} NeonContacts;

/* Initializatsiya (storage_password bilan disk shifrlash) */
int  contacts_init(NeonContacts *ct, const char *storage_password);
void contacts_destroy(NeonContacts *ct);

/* CRUD */
int  contacts_add(NeonContacts *ct, NeonID id, const char *name);
int  contacts_remove(NeonContacts *ct, NeonID id);
NeonContact *contacts_find(NeonContacts *ct, NeonID id);
int  contacts_set_favorite(NeonContacts *ct, NeonID id, bool fav);
int  contacts_block(NeonContacts *ct, NeonID id, bool block);
int  contacts_update_status(NeonContacts *ct, NeonID id, NeonStatus status);

/* Identity key (E2EE uchun) */
int  contacts_set_identity_key(NeonContacts *ct, NeonID id,
                                const uint8_t pub[NEON_PUBKEY_LEN]);
int  contacts_get_identity_key(NeonContacts *ct, NeonID id,
int  contacts_verify_peer(NeonContacts *ct, NeonID id);
                                uint8_t out_pub[NEON_PUBKEY_LEN]);

/* Diskka saqlash / yuklash (shifrlangan) */
int  contacts_save(NeonContacts *ct, const char *path);
int  contacts_load(NeonContacts *ct, const char *path);

/* Qulay ko'rsatish */
void contacts_print(const NeonContacts *ct);

#endif /* NEON_CONTACTS_H */
