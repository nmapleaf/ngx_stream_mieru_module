/* mieru 密钥派生：HashPassword / saltFromTime / PBKDF2。
 * 对齐 mieru v3.36 上游（pkg/cipher）。纯 libc + mieru_sha256.h。 */
#include <string.h>
#include "mieru_key.h"

/* Wipe key material: volatile pointer defeats compiler elision. */
static void mieru_wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

void mieru_hash_password(const char *username, const char *password,
                         uint8_t out[MIERU_SHA256_LEN]) {
    static const uint8_t sep = 0x00;
    mieru_sha256_ctx_t ctx;
    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, (const uint8_t *)password, strlen(password));
    mieru_sha256_update(&ctx, &sep, 1);
    mieru_sha256_update(&ctx, (const uint8_t *)username, strlen(username));
    mieru_sha256_final(&ctx, out);
    mieru_wipe(&ctx, sizeof(ctx));
}

void mieru_time_salts(uint64_t unix_sec, uint8_t salts[3][MIERU_SHA256_LEN]) {
    uint64_t remainder;
    uint64_t rounded;
    int i;

    if (unix_sec > MIERU_MAX_GO_UNIX_SEC) {
        unix_sec = MIERU_MAX_GO_UNIX_SEC;
    }
    /* Go time.Round(2min)：先减余数再按半窗进位，避免 now+60 回绕。 */
    remainder = unix_sec % MIERU_KEY_REFRESH_SEC;
    rounded = unix_sec - remainder;
    if (remainder >= MIERU_KEY_REFRESH_SEC / 2) {
        rounded += MIERU_KEY_REFRESH_SEC;
    }
    for (i = 0; i < 3; i++) {
        uint8_t be[8];
        uint64_t t = rounded + (uint64_t)(i - 1) * MIERU_KEY_REFRESH_SEC;
        int b;
        for (b = 0; b < 8; b++) {
            be[b] = (uint8_t)(t >> (56 - 8 * b));
        }
        mieru_sha256(be, sizeof(be), salts[i]);
    }
}

void mieru_derive_key(const uint8_t hashed[MIERU_SHA256_LEN],
                      const uint8_t salt[MIERU_SHA256_LEN],
                      uint8_t key[MIERU_KEY_LEN]) {
    mieru_pbkdf2_sha256(hashed, MIERU_SHA256_LEN, salt, MIERU_SHA256_LEN,
                        MIERU_KEY_ITER, key, MIERU_KEY_LEN);
}
