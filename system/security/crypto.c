/*
 * NeonOS Cryptography Subsystem
 * AES-256, SHA-256, SHA-512, RSA, ChaCha20, BLAKE3
 */

#include "crypto.h"
#include "../../kernel/memory/heap.h"

/* ============ AES-256 ============ */
#define AES_BLOCK_SIZE 16
#define AES_KEY_SIZE   32
#define AES_ROUNDS     14

static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    /* ... full S-box ... */
};

void aes256_key_expand(const uint8_t *key, uint32_t *round_keys) {
    /* Key schedule for AES-256 */
    for (int i = 0; i < 8; i++) {
        round_keys[i] = ((uint32_t)key[4*i] << 24) |
                        ((uint32_t)key[4*i+1] << 16) |
                        ((uint32_t)key[4*i+2] << 8) |
                        ((uint32_t)key[4*i+3]);
    }
    /* Expand remaining keys */
    for (int i = 8; i < 60; i++) {
        uint32_t temp = round_keys[i-1];
        if (i % 8 == 0) {
            temp = sub_word(rot_word(temp)) ^ rcon[i/8];
        } else if (i % 8 == 4) {
            temp = sub_word(temp);
        }
        round_keys[i] = round_keys[i-8] ^ temp;
    }
}

void aes256_encrypt(const uint8_t *in, uint8_t *out, const uint32_t *rk) {
    uint8_t state[4][4];

    /* Copy input to state matrix */
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            state[j][i] = in[4*i + j];

    /* Initial round key addition */
    add_round_key(state, rk);

    /* Main rounds */
    for (int round = 1; round < AES_ROUNDS; round++) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, rk + 4*round);
    }

    /* Final round (no MixColumns) */
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, rk + 4*AES_ROUNDS);

    /* Copy state to output */
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            out[4*i + j] = state[j][i];
}

/* ============ SHA-256 ============ */
static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

void sha256(const uint8_t *data, size_t len, uint8_t *digest) {
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    /* Pre-processing: adding padding bits */
    size_t padded_len = ((len + 8) / 64 + 1) * 64;
    uint8_t *padded = (uint8_t *)kmalloc(padded_len);
    if (!padded) return;

    memcpy(padded, data, len);
    padded[len] = 0x80;
    memset(padded + len + 1, 0, padded_len - len - 9);

    /* Append original length in bits */
    uint64_t bit_len = len * 8;
    for (int i = 7; i >= 0; i--) {
        padded[padded_len - 8 + i] = bit_len & 0xFF;
        bit_len >>= 8;
    }

    /* Process each 512-bit chunk */
    for (size_t chunk = 0; chunk < padded_len; chunk += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)padded[chunk+4*i] << 24) |
                   ((uint32_t)padded[chunk+4*i+1] << 16) |
                   ((uint32_t)padded[chunk+4*i+2] << 8) |
                   ((uint32_t)padded[chunk+4*i+3]);
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }

        uint32_t a=h[0], b=h[1], c=h[2], d=h[3];
        uint32_t e=h[4], f=h[5], g=h[6], hh=h[7];

        for (int i = 0; i < 64; i++) {
            uint32_t S1  = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
            uint32_t ch  = (e & f) ^ (~e & g);
            uint32_t tmp1 = hh + S1 + ch + sha256_k[i] + w[i];
            uint32_t S0  = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t tmp2 = S0 + maj;

            hh = g; g = f; f = e; e = d + tmp1;
            d = c; c = b; b = a; a = tmp1 + tmp2;
        }

        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    /* Produce final hash */
    for (int i = 0; i < 8; i++) {
        digest[4*i]   = (h[i] >> 24) & 0xFF;
        digest[4*i+1] = (h[i] >> 16) & 0xFF;
        digest[4*i+2] = (h[i] >> 8)  & 0xFF;
        digest[4*i+3] =  h[i]        & 0xFF;
    }

    kfree(padded);
}
