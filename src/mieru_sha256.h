/* FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 2898 PBKDF2-HMAC-SHA256.
 * Pure libc; no nginx headers, no libsodium. */
#ifndef MIERU_SHA256_H
#define MIERU_SHA256_H
#include <stddef.h>
#include <stdint.h>

#define MIERU_SHA256_LEN 32

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} mieru_sha256_ctx_t;

void mieru_sha256_init(mieru_sha256_ctx_t *ctx);
void mieru_sha256_update(mieru_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void mieru_sha256_final(mieru_sha256_ctx_t *ctx, uint8_t out[MIERU_SHA256_LEN]);
void mieru_sha256(const uint8_t *data, size_t len, uint8_t out[MIERU_SHA256_LEN]);

void mieru_hmac_sha256(const uint8_t *key, size_t keylen,
                       const uint8_t *msg, size_t msglen,
                       uint8_t out[MIERU_SHA256_LEN]);

/* 对齐 Go pbkdf2.Key(password, salt, 64, 32, sha256.New) 的语义 */
int mieru_pbkdf2_sha256(const uint8_t *password, size_t passlen,
                        const uint8_t *salt, size_t saltlen,
                        uint32_t iterations,
                        uint8_t *out, size_t outlen);
#endif
