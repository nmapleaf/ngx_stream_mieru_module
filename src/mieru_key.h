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
/* Largest nonnegative Unix second whose rounded center and next key window
 * both fit Go's signed Unix-second representation. Larger inputs are clamped
 * to this public upper bound before salt derivation. */
#define MIERU_MAX_GO_UNIX_SEC \
    ((uint64_t)INT64_MAX - (3U * MIERU_KEY_REFRESH_SEC) / 2U)

/* hashedPassword = SHA256(password || 0x00 || username)。 */
void mieru_hash_password(const char *username, const char *password,
                         uint8_t out[MIERU_SHA256_LEN]);

/* 对齐 saltFromTime：Go time.Round 就近舍入（t%120 < 60 向下，>=60 向上）；
 * 输出 rounded-120, rounded, rounded+120 三个盐，各为
 * SHA256(bigendian_uint64(unix_sec))。输入大于 MIERU_MAX_GO_UNIX_SEC 时钳制，
 * 避免 now+60 回绕并将公开范围限制在 Go 可表示的 Unix 秒内。 */
void mieru_time_salts(uint64_t unix_sec, uint8_t salts[3][MIERU_SHA256_LEN]);

/* key = PBKDF2-HMAC-SHA256(hashed, salt, iter=64, dkLen=32)。 */
void mieru_derive_key(const uint8_t hashed[MIERU_SHA256_LEN],
                      const uint8_t salt[MIERU_SHA256_LEN],
                      uint8_t key[MIERU_KEY_LEN]);

#endif /* MIERU_KEY_H */
