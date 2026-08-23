/* mieru 密钥派生：HashPassword / saltFromTime / PBKDF2。
 * 对齐 mieru v3.36 上游（pkg/cipher）。纯 libc + mieru_sha256.h；
 * 不 include nginx 头，不链接 libsodium。 */
#ifndef MIERU_KEY_H
#define MIERU_KEY_H

#include <stdint.h>
#include "mieru_sha256.h"

#define MIERU_KEY_LEN 32
#define MIERU_KEY_ITER 64
#define MIERU_KEY_REFRESH_SEC 120

/* hashedPassword = SHA256(password || 0x00 || username)。 */
void mieru_hash_password(const char *username, const char *password,
                         uint8_t out[MIERU_SHA256_LEN]);

/* 对齐 saltFromTime：Go time.Round 就近舍入（t%120 < 60 向下，>=60 向上），
 * rounded = ((t + 60) / 120) * 120；输出 rounded-120, rounded, rounded+120
 * 三个盐，各为 SHA256(bigendian_uint64(unix_sec))。 */
void mieru_time_salts(uint64_t unix_sec, uint8_t salts[3][MIERU_SHA256_LEN]);

/* key = PBKDF2-HMAC-SHA256(hashed, salt, iter=64, dkLen=32)。 */
void mieru_derive_key(const uint8_t hashed[MIERU_SHA256_LEN],
                      const uint8_t salt[MIERU_SHA256_LEN],
                      uint8_t key[MIERU_KEY_LEN]);

#endif /* MIERU_KEY_H */
