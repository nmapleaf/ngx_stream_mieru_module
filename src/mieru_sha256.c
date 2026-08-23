/* FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 2898 PBKDF2-HMAC-SHA256.
 * Pure libc; no nginx headers, no libsodium. */
#include "mieru_sha256.h"

#include <string.h>

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHR(x, n)  ((x) >> (n))

#define BSIG0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ SHR(x, 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ SHR(x, 10))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* Wipe key material: volatile pointer defeats compiler elision. */
static void mieru_wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static void sha256_compress(mieru_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) |
               ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) |
               ((uint32_t)block[4 * i + 3]);
    }
    for (i = 16; i < 64; i++) {
        w[i] = SSIG1(w[i - 2]) + w[i - 7] + SSIG0(w[i - 15]) + w[i - 16];
    }

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        uint32_t t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
        uint32_t t2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;

    mieru_wipe(w, sizeof(w));
}

void mieru_sha256_init(mieru_sha256_ctx_t *ctx) {
    static const uint32_t H0[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    memcpy(ctx->state, H0, sizeof(H0));
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

void mieru_sha256_update(mieru_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->bitlen += (uint64_t)len * 8;

    if (ctx->buflen > 0) {
        size_t need = 64 - ctx->buflen;
        if (need > len) {
            need = len;
        }
        memcpy(ctx->buf + ctx->buflen, data, need);
        ctx->buflen += need;
        data += need;
        len -= need;
        if (ctx->buflen == 64) {
            sha256_compress(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (len >= 64) {
        sha256_compress(ctx, data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

void mieru_sha256_final(mieru_sha256_ctx_t *ctx, uint8_t out[MIERU_SHA256_LEN]) {
    uint64_t bitlen = ctx->bitlen;
    size_t i;

    ctx->buf[ctx->buflen++] = 0x80;
    if (ctx->buflen > 56) {
        while (ctx->buflen < 64) {
            ctx->buf[ctx->buflen++] = 0;
        }
        sha256_compress(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56) {
        ctx->buf[ctx->buflen++] = 0;
    }
    for (i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(bitlen >> (56 - 8 * i));
    }
    sha256_compress(ctx, ctx->buf);

    for (i = 0; i < 8; i++) {
        out[4 * i]     = (uint8_t)(ctx->state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[4 * i + 3] = (uint8_t)(ctx->state[i]);
    }

    mieru_wipe(ctx, sizeof(*ctx));
}

void mieru_sha256(const uint8_t *data, size_t len, uint8_t out[MIERU_SHA256_LEN]) {
    mieru_sha256_ctx_t ctx;
    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, data, len);
    mieru_sha256_final(&ctx, out);
}

void mieru_hmac_sha256(const uint8_t *key, size_t keylen,
                       const uint8_t *msg, size_t msglen,
                       uint8_t out[MIERU_SHA256_LEN]) {
    uint8_t k[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[MIERU_SHA256_LEN];
    mieru_sha256_ctx_t ctx;
    size_t i;

    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        mieru_sha256(key, keylen, k);
    } else if (keylen > 0) {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, ipad, 64);
    mieru_sha256_update(&ctx, msg, msglen);
    mieru_sha256_final(&ctx, inner);

    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, opad, 64);
    mieru_sha256_update(&ctx, inner, MIERU_SHA256_LEN);
    mieru_sha256_final(&ctx, out);

    mieru_wipe(k, sizeof(k));
    mieru_wipe(ipad, sizeof(ipad));
    mieru_wipe(opad, sizeof(opad));
    mieru_wipe(inner, sizeof(inner));
}

int mieru_pbkdf2_sha256(const uint8_t *password, size_t passlen,
                        const uint8_t *salt, size_t saltlen,
                        uint32_t iterations,
                        uint8_t *out, size_t outlen) {
    uint8_t u[MIERU_SHA256_LEN];
    uint8_t t[MIERU_SHA256_LEN];
    uint32_t block_index = 1;
    size_t produced = 0;

    if (iterations == 0 || out == NULL || outlen == 0) {
        return -1;
    }
    if (salt == NULL && saltlen > 0) {
        return -1;
    }
    if (password == NULL && passlen > 0) {
        return -1;
    }

    while (produced < outlen) {
        /* U_1 = PRF(P, S || INT_32_BE(block_index)) */
        mieru_sha256_ctx_t ctx;
        uint8_t ctr[4];
        size_t i;
        uint32_t iter;

        ctr[0] = (uint8_t)(block_index >> 24);
        ctr[1] = (uint8_t)(block_index >> 16);
        ctr[2] = (uint8_t)(block_index >> 8);
        ctr[3] = (uint8_t)(block_index);

        /* HMAC(password, salt || ctr) via streaming to avoid a salt+4 copy. */
        {
            uint8_t k[64];
            uint8_t pad[64];
            memset(k, 0, sizeof(k));
            if (passlen > 64) {
                mieru_sha256(password, passlen, k);
            } else if (passlen > 0) {
                memcpy(k, password, passlen);
            }
            for (i = 0; i < 64; i++) {
                pad[i] = k[i] ^ 0x36;
            }
            mieru_sha256_init(&ctx);
            mieru_sha256_update(&ctx, pad, 64);
            mieru_sha256_update(&ctx, salt, saltlen);
            mieru_sha256_update(&ctx, ctr, 4);
            mieru_sha256_final(&ctx, u);
            for (i = 0; i < 64; i++) {
                pad[i] = k[i] ^ 0x5c;
            }
            mieru_sha256_init(&ctx);
            mieru_sha256_update(&ctx, pad, 64);
            mieru_sha256_update(&ctx, u, MIERU_SHA256_LEN);
            mieru_sha256_final(&ctx, u);
            mieru_wipe(k, sizeof(k));
            mieru_wipe(pad, sizeof(pad));
        }

        memcpy(t, u, MIERU_SHA256_LEN);
        for (iter = 1; iter < iterations; iter++) {
            mieru_hmac_sha256(password, passlen, u, MIERU_SHA256_LEN, u);
            for (i = 0; i < MIERU_SHA256_LEN; i++) {
                t[i] ^= u[i];
            }
        }

        for (i = 0; i < MIERU_SHA256_LEN && produced < outlen; i++) {
            out[produced++] = t[i];
        }
        block_index++;
    }

    mieru_wipe(u, sizeof(u));
    mieru_wipe(t, sizeof(t));
    return 0;
}
