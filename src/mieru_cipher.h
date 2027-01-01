/* mieru AEAD cipher：XChaCha20-Poly1305，TCP implicit nonce 模式 + user hint。
 * 对齐 mieru v3.36 上游（pkg/cipher/cipher.go）。libc + libsodium +
 * mieru_sha256.h（经 mieru_key.h）；不 include nginx 头。
 *
 * 线序（implicit nonce 模式）：首段 = nonce(24) || AEAD(pt)，
 * 第 i>=1 段 = AEAD(pt)，nonce 由通信双方各自大端 +1 推进。
 * user hint：username 非空时，首段 nonce[20:24] 被替换为
 * SHA256(username || nonce[0:16])[:4]，并用改写后的 nonce 做 Seal；
 * 解密侧直接使用线路上读到的 nonce（hint 已在其中），不再重复计算。 */
#ifndef MIERU_CIPHER_H
#define MIERU_CIPHER_H

#include <stddef.h>
#include <stdint.h>
#include "mieru_key.h" /* MIERU_KEY_LEN */
#include "mieru_traffic_pattern.h"

#define MIERU_NONCE_LEN 24
#define MIERU_TAG_LEN 16
#define MIERU_HINT_PREFIX_LEN 16
#define MIERU_HINT_SUFFIX_LEN 4
#define MIERU_MAX_USERNAME_LEN 64

typedef struct {
    uint8_t  key[MIERU_KEY_LEN];
    uint8_t  implicit_nonce[MIERU_NONCE_LEN];
    int      has_implicit_nonce;   /* 0 = 下次加/解密先从数据里读 nonce */
    char     username[MIERU_MAX_USERNAME_LEN + 1];  /* 空串 = 不加 hint */
    const mieru_traffic_pattern_t *traffic_pattern; /* 只读借用，默认 NULL */
    uint8_t  stateless_nonce;       /* 1 = 每次加密生成并写出新随机 nonce */
    uint8_t  nonce_pattern_applied; /* 是否已应用过一次 nonce 前缀改写 */
} mieru_cipher_t;

/* 初始化。返回 0 成功；-1：sodium_init() 失败，或 username 超过
 * MIERU_MAX_USERNAME_LEN 字节（对齐 Go addUserHintToNonce 对超长用户名
 * 的拒绝行为，不做静默截断）。失败时 c 保持原状、未被写入。 */
int  mieru_cipher_init(mieru_cipher_t *c, const uint8_t key[MIERU_KEY_LEN],
                       const char *username);
/* TCP implicit nonce 模式：首段从 in 读取 24B nonce，之后自动 increaseNonce。
 * 返回 0 ok / -1 AEAD 失败或 sodium_init() 失败；失败时不写 out/outlen。 */
int  mieru_cipher_decrypt(mieru_cipher_t *c, const uint8_t *in, size_t inlen,
                          uint8_t *out, size_t *outlen);
/* 首段写出 nonce。返回 0 ok / -1：sodium_init() 失败、长度预检失败
 * （首段要求 inlen <= SIZE_MAX-40，后续段 <= SIZE_MAX-16，且均不得超过
 * crypto_aead_xchacha20poly1305_ietf_messagebytes_max()）或 AEAD 失败；
 * 失败时 nonce 状态不变且不设置 *outlen。 */
int  mieru_cipher_encrypt(mieru_cipher_t *c, const uint8_t *in, size_t inlen,
                          uint8_t *out, size_t *outlen);
/* UDP/无状态：in = nonce(24) || AEAD(pt)。v1 仅存根测试，接线在 v2。
 * 返回 0 ok / -1 AEAD 失败或 sodium_init() 失败。 */
int  mieru_cipher_decrypt_with_nonce(const uint8_t key[MIERU_KEY_LEN],
                                     const uint8_t *in, size_t inlen,
                                     uint8_t *out, size_t *outlen);
/* UDP packet 层专用：payload 复用 metadata nonce 的无状态加密，与 TCP 链式 nonce 无关。
 * out = ciphertext || tag; caller reserves inlen+16 bytes. No cipher state
 * is read or advanced. Returns -1 on invalid arguments/length/init failure;
 * outlen is assigned only on success. */
int mieru_cipher_encrypt_with_explicit_nonce(
    const uint8_t key[MIERU_KEY_LEN], const uint8_t nonce[MIERU_NONCE_LEN],
    const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen);
/* hint = SHA256(username || nonce_prefix[16])[:4]，对齐 addUserHintToNonce。
 * 前置条件：strlen(username) <= MIERU_MAX_USERNAME_LEN（本 helper 不做
 * 检查，长度约束由 mieru_cipher_init 拒绝超长用户名保证）。 */
void mieru_cipher_nonce_user_hint(const char *username, const uint8_t nonce_prefix[16],
                                  uint8_t hint[4]);
/* 用后清零 key/nonce/username 等敏感材料（volatile，防编译器消除）。 */
void mieru_cipher_clean(mieru_cipher_t *c);
/* 设置出站 nonce 前缀改写配置（只读借用 tp，不拷贝；NULL 表示不改写）并
 * 重置 nonce_pattern_applied = 0。c == NULL 时为空操作。 */
void mieru_cipher_set_nonce_pattern(mieru_cipher_t *c,
                                    const mieru_traffic_pattern_t *tp);

#endif /* MIERU_CIPHER_H */
