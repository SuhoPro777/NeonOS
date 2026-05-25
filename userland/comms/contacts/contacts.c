/*
 * userland/comms/contacts/contacts.c — NeonOS Contacts
 */

#include "contacts.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sodium.h>

int contacts_init(NeonContacts *ct, const char *storage_password) {
    if (sodium_init() < 0) return NCOMM_ERR_CRYPTO;
    memset(ct, 0, sizeof(*ct));

    /* Disk shifrlash kaliti: paroldan Argon2id bilan */
    uint8_t salt[32];
    neon_random_bytes(salt, sizeof(salt));
    return neon_file_key_derive(&ct->storage_key, storage_password, salt);
}

int contacts_add(NeonContacts *ct, NeonID id, const char *name) {
    if (!neonid_valid_str(id.str)) return NCOMM_ERR_INVALID_ID;
    if (ct->count >= NEON_MAX_CONTACTS) return NCOMM_ERR_FULL;
    if (contacts_find(ct, id)) return NCOMM_ERR_FULL; /* allaqachon bor */

    NeonContact *c = &ct->list[ct->count++];
    memset(c, 0, sizeof(*c));
    c->id     = id;
    c->status = NEON_STATUS_OFFLINE;
    strncpy(c->name, name, NEON_CONTACT_NAME_MAX - 1);
    return NCOMM_OK;
}

int contacts_remove(NeonContacts *ct, NeonID id) {
    for (int i = 0; i < ct->count; i++) {
        if (neonid_equal(&ct->list[i].id, &id)) {
            neon_secure_zero(&ct->list[i], sizeof(NeonContact));
            /* O'chirish: oxirgisi bilan almashtirish */
            if (i < ct->count - 1)
                memmove(&ct->list[i], &ct->list[i + 1],
                        sizeof(NeonContact) * (ct->count - i - 1));
            ct->count--;
            return NCOMM_OK;
        }
    }
    return NCOMM_ERR_NOT_FOUND;
}

NeonContact *contacts_find(NeonContacts *ct, NeonID id) {
    for (int i = 0; i < ct->count; i++)
        if (neonid_equal(&ct->list[i].id, &id)) return &ct->list[i];
    return NULL;
}

int contacts_set_favorite(NeonContacts *ct, NeonID id, bool fav) {
    NeonContact *c = contacts_find(ct, id);
    if (!c) return NCOMM_ERR_NOT_FOUND;
    c->favorite = fav;
    return NCOMM_OK;
}

int contacts_block(NeonContacts *ct, NeonID id, bool block) {
    NeonContact *c = contacts_find(ct, id);
    if (!c) return NCOMM_ERR_NOT_FOUND;
    c->blocked = block;
    return NCOMM_OK;
}

int contacts_update_status(NeonContacts *ct, NeonID id, NeonStatus status) {
    NeonContact *c = contacts_find(ct, id);
    if (!c) return NCOMM_ERR_NOT_FOUND;
    c->status    = status;
    c->last_seen = (uint64_t)time(NULL);
    return NCOMM_OK;
}

/*
 * NeonID: identity_key → peer_info.identity_pk
 * contacts_set_identity_key / contacts_get_identity_key
 * funksiyalari NeonPeerInfo orqali ishlaydi.
 */
int contacts_set_identity_key(NeonContacts *ct, NeonID id,
                               const uint8_t pub[NEONID_PUBKEY_LEN]) {
    NeonContact *c = contacts_find(ct, id);
    if (!c) return NCOMM_ERR_NOT_FOUND;
    memcpy(c->peer_info.identity_pk, pub, NEONID_PUBKEY_LEN);
    neonid_compute_fingerprint(pub, c->peer_info.fingerprint);
    neonid_copy(&c->peer_info.id, &id);
    return NCOMM_OK;
}

int contacts_get_identity_key(NeonContacts *ct, NeonID id,
                               uint8_t out_pub[NEONID_PUBKEY_LEN]) {
    NeonContact *c = contacts_find(ct, id);
    if (!c) return NCOMM_ERR_NOT_FOUND;
    /* Kalit yo'q (hali almashmagan) */
    uint8_t zero[NEONID_PUBKEY_LEN] = {0};
    if (memcmp(c->peer_info.identity_pk, zero, NEONID_PUBKEY_LEN) == 0)
        return NCOMM_ERR_NOT_FOUND;
    memcpy(out_pub, c->peer_info.identity_pk, NEONID_PUBKEY_LEN);
    return NCOMM_OK;
}

/*
 * contacts_verify_peer — kontaktning kriptografik identifikatsiyasini
 * foydalanuvchi qo'lda tasdiqladi (QR yoki fingerprint orqali)
 */
int contacts_verify_peer(NeonContacts *ct, NeonID id) {
    NeonContact *c = contacts_find(ct, id);
    if (!c) return NCOMM_ERR_NOT_FOUND;
    c->peer_info.verified = true;
    return NCOMM_OK;
}

int contacts_save(NeonContacts *ct, const char *path) {
    /* Kontaktlar ro'yxatini shifrlangan holda yozish */
    size_t   plain_len = sizeof(int) + sizeof(NeonContact) * ct->count;
    uint8_t *plain     = malloc(plain_len);
    if (!plain) return -ENOMEM;

    memcpy(plain, &ct->count, sizeof(int));
    memcpy(plain + sizeof(int), ct->list,
           sizeof(NeonContact) * ct->count);

    size_t   enc_len = plain_len + NEON_FRAME_OVERHEAD;
    uint8_t *enc     = malloc(enc_len);
    int rc = NCOMM_ERR_CRYPTO;
    if (enc) {
        rc = neon_file_encrypt(&ct->storage_key, plain, plain_len,
                                enc, &enc_len);
        if (rc == 0) {
            FILE *f = fopen(path, "wb");
            if (f) {
                fwrite(enc, 1, enc_len, f);
                fclose(f);
            } else rc = NCOMM_ERR_NETWORK;
        }
        free(enc);
    }
    neon_secure_zero(plain, plain_len);
    free(plain);
    return rc;
}

int contacts_load(NeonContacts *ct, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NCOMM_ERR_NOT_FOUND;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    rewind(f);
    if (fsize <= 0 || fsize > 4 * 1024 * 1024) { fclose(f); return NCOMM_ERR_NETWORK; }

    uint8_t *enc = malloc((size_t)fsize);
    if (!enc) { fclose(f); return -ENOMEM; }
    fread(enc, 1, (size_t)fsize, f);
    fclose(f);

    size_t   plain_cap = (size_t)fsize;
    uint8_t *plain     = malloc(plain_cap);
    int rc = NCOMM_ERR_CRYPTO;
    if (plain) {
        size_t plain_len = 0;
        rc = neon_file_decrypt(&ct->storage_key, enc, (size_t)fsize,
                                plain, &plain_len);
        if (rc == 0 && plain_len >= sizeof(int)) {
            int count;
            memcpy(&count, plain, sizeof(int));
            if (count >= 0 && count <= NEON_MAX_CONTACTS) {
                ct->count = count;
                memcpy(ct->list, plain + sizeof(int),
                       sizeof(NeonContact) * count);
            } else rc = NCOMM_ERR_NETWORK;
        }
        neon_secure_zero(plain, plain_cap);
        free(plain);
    }
    free(enc);
    return rc;
}

void contacts_print(const NeonContacts *ct) {
    const char *status_str[] = { "offline", "online", "away", "dnd" };
    printf("┌── Kontaktlar (%d) ───────────────────┐\n", ct->count);
    for (int i = 0; i < ct->count; i++) {
        const NeonContact *c = &ct->list[i];
        printf("│ %-8s  %-20s  %-7s  %s%s\n",
               c->id.str, c->name,
               status_str[c->status < 4 ? c->status : 0],
               c->favorite ? "⭐ " : "",
               c->blocked  ? "[bloklangan]" : "");
    }
    printf("└─────────────────────────────────────┘\n");
}

void contacts_destroy(NeonContacts *ct) {
    neon_secure_zero(ct->list, sizeof(ct->list));
    neon_secure_zero(&ct->storage_key, sizeof(ct->storage_key));
    ct->count = 0;
}
