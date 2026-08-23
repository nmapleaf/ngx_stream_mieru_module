/* 黄金向量类型声明（手写文件，勿由 goldvec 覆盖）。
 *
 * 数据定义在 key_vectors.c / cipher_vectors.c，均为 static const，
 * 由测试源文件直接 #include 使用（如 tests/test_key.c、tests/test_cipher.c）。
 *
 * 字段语义均对齐 mieru v3.36 上游实现（/tmp/mieru @ v3.36.0，pkg/cipher），
 * 见 docs/superpowers/plans/2026-08-23-ngx-stream-mieru-module.md
 * 的"关键协议事实"表。
 */
#ifndef MIERU_GOLDVEC_VECTORS_H
#define MIERU_GOLDVEC_VECTORS_H

#include <stddef.h>
#include <stdint.h>

#define GV_KEY_LEN             32 /* PBKDF2 派生 key（cipher.DefaultKeyLen） */
#define GV_HASHED_PASSWORD_LEN 32 /* SHA-256 输出 */
#define GV_TIME_SALT_LEN       32 /* SHA-256 输出 */
#define GV_NUM_TIME_SALTS      3  /* {t-2m, t, t+2m} */
#define GV_NONCE_LEN           24 /* XChaCha20 nonce（cipher.DefaultNonceSize） */
#define GV_TAG_LEN             16 /* Poly1305 tag（cipher.DefaultOverhead） */
#define GV_HINT_PREFIX_LEN     16 /* cipher.NoncePrefixLenForUserHint */
#define GV_HINT_SUFFIX_LEN     4  /* cipher.NonceSuffixLenForUserHint */

/* key 向量：一组（用户名， 密码）在固定 unixTime 下的派生结果。 */
typedef struct {
    const char *username; /* C 字符串；非 ASCII 字节以 "\xNN" 转义拼接表示 */
    const char *password;
    /* hashed_password = SHA256(password || 0x00 || username) */
    uint8_t hashed_password[GV_HASHED_PASSWORD_LEN];
    /* keys[i] = PBKDF2-HMAC-SHA256(hashed_password, time_salts[i], 64, 32) */
    uint8_t keys[GV_NUM_TIME_SALTS][GV_KEY_LEN];
} gv_key_vector_t;

/* 时间盐向量：钉住 Go time.Time.Round(2min) 语义（就近取整、半程进上），
 * salts[i] = SHA256(bigendian_uint64((rounded + (i-1)*120) 的 unix 秒))。 */
typedef struct {
    uint64_t unix_time; /* 输入 unix 秒 */
    uint64_t rounded;   /* Round(2min) 后的 unix 秒 */
    uint8_t salts[GV_NUM_TIME_SALTS][GV_TIME_SALT_LEN];
} gv_time_salt_vector_t;

/* 显式 nonce AEAD 加解密对：
 * ciphertext = XChaCha20-Poly1305.Seal(key, nonce, plaintext)，
 * 不含 nonce 前缀，ciphertext_len = plaintext_len + GV_TAG_LEN。 */
typedef struct {
    uint8_t nonce[GV_NONCE_LEN];
    const uint8_t *plaintext; /* 可为 NULL（plaintext_len == 0） */
    size_t plaintext_len;
    const uint8_t *ciphertext;
    size_t ciphertext_len;
} gv_aead_vector_t;

/* implicit nonce 序列的一段：ciphertext 不含 nonce 前缀。
 * 线序：首段 = first_nonce || segments[0].ciphertext；
 * 第 i>=1 段 = segments[i].ciphertext（nonce 由对端大端 +1 推进）。 */
typedef struct {
    const uint8_t *plaintext; /* 可为 NULL（plaintext_len == 0） */
    size_t plaintext_len;
    const uint8_t *ciphertext;
    size_t ciphertext_len;
} gv_implicit_segment_t;

/* user hint 替换前/后期望值：
 * post_nonce[20:24] = SHA256(username || pre_nonce[0:16])[:4]，其余字节不变。
 * 注意：上游用 hint 后的 nonce 做 AEAD seal/open。 */
typedef struct {
    const char *username;
    uint8_t pre_nonce[GV_NONCE_LEN];
    uint8_t post_nonce[GV_NONCE_LEN];
} gv_user_hint_vector_t;

#endif /* MIERU_GOLDVEC_VECTORS_H */
