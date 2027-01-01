/* mieru AEAD cipher：XChaCha20-Poly1305，implicit nonce + user hint。
 * 对齐 mieru v3.36 上游（pkg/cipher/cipher.go）。
 * 依赖：libc + libsodium + mieru_sha256.h（经 mieru_key.h）。 */
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "mieru_cipher.h"

/* Wipe key material: volatile pointer defeats compiler elision. */
static void mieru_wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

/* 对齐上游 pkg/common Common64Set（64 字节，索引取 b[i] & 0x3F）。 */
static const char COMMON64_SET[] =
    "WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0";
_Static_assert(sizeof(COMMON64_SET) - 1 == 64, "Common64Set must be 64 bytes");

/* 对齐 Go increaseNonce：大端 +1，从末字节起进位。
 * for i := 23; i >= 0; i-- { nonce[i]++; if nonce[i] != 0 { break } } */
static void increase_nonce(uint8_t nonce[MIERU_NONCE_LEN]) {
    int i;
    for (i = MIERU_NONCE_LEN - 1; i >= 0; i--) {
        nonce[i]++;
        if (nonce[i] != 0) {
            break;
        }
    }
}

/* username 非空时按 addUserHintToNonce 改写 nonce[20:24]，原地生效。 */
static void apply_user_hint(const mieru_cipher_t *c,
                            uint8_t nonce[MIERU_NONCE_LEN]) {
    uint8_t hint[MIERU_HINT_SUFFIX_LEN];
    if (c->username[0] == '\0') {
        return;
    }
    mieru_cipher_nonce_user_hint(c->username, nonce, hint);
    memcpy(nonce + MIERU_NONCE_LEN - MIERU_HINT_SUFFIX_LEN, hint,
           MIERU_HINT_SUFFIX_LEN);
    mieru_wipe(hint, sizeof(hint));
}

static size_t nonce_rewrite_len(const mieru_traffic_pattern_t *tp) {
    size_t min_len = tp->nonce_min_len;
    size_t max_len = tp->nonce_max_len;
    if (max_len > MIERU_NONCE_LEN) {
        max_len = MIERU_NONCE_LEN;
    }
    if (min_len > max_len) {
        min_len = max_len;
    }
    if (min_len == max_len) {
        return min_len;
    }
    return min_len + (size_t)randombytes_uniform(
                         (uint32_t)(max_len - min_len + 1));
}

/* 在生成随机 nonce 之后、addUserHintToNonce 之前执行前缀改写。
 * nonce_pattern_applied 由调用方在 Seal 成功后提交。
 * 返回 0 成功（或未启用/本次跳过），-1 表示 effective 配置非法。 */
static int apply_nonce_pattern(mieru_cipher_t *c, uint8_t *nonce) {
    const mieru_traffic_pattern_t *tp = c->traffic_pattern;
    size_t i, rewrite_len;

    if (tp == NULL || !tp->enabled) {
        return 0;
    }
    if (mieru_traffic_pattern_validate_effective(tp) != 0) {
        return -1;
    }
    if (c->stateless_nonce && c->nonce_pattern_applied &&
        !tp->nonce_apply_to_all_udp) {
        return 0;
    }
    switch (tp->nonce_type) {
    case MIERU_NONCE_TYPE_RANDOM:
        break;
    case MIERU_NONCE_TYPE_PRINTABLE:
        rewrite_len = nonce_rewrite_len(tp);
        for (i = 0; i < rewrite_len; i++) {
            uint8_t b = nonce[i];
            uint8_t low;
            if (b >= 0x20 && b <= 0x7E) {
                continue;
            }
            low = (uint8_t)(b & 0x7F);
            if ((b & 0x80) != 0 && low >= 0x20 && low <= 0x7E) {
                nonce[i] = low;
            } else {
                nonce[i] = (uint8_t)(0x20 + randombytes_uniform(95));
            }
        }
        break;
    case MIERU_NONCE_TYPE_PRINTABLE_SUBSET:
        rewrite_len = nonce_rewrite_len(tp);
        for (i = 0; i < rewrite_len; i++) {
            nonce[i] = (uint8_t)COMMON64_SET[nonce[i] & 0x3F];
        }
        break;
    case MIERU_NONCE_TYPE_FIXED:
        if (tp->nonce_n_fixed > 0 &&
            tp->nonce_n_fixed <= MIERU_TP_MAX_CUSTOM_HEX_ITEMS) {
            uint32_t idx = randombytes_uniform((uint32_t)tp->nonce_n_fixed);
            const mieru_nonce_prefix_t *prefix = &tp->nonce_fixed[idx];
            size_t copy_len = prefix->len;
            if (copy_len > sizeof(prefix->bytes)) {
                copy_len = sizeof(prefix->bytes);
            }
            if (copy_len > MIERU_NONCE_LEN) {
                copy_len = MIERU_NONCE_LEN;
            }
            memcpy(nonce, prefix->bytes, copy_len);
        }
        break;
    default:
        break;
    }
    return 0;
}

/* AEAD Open 到临时缓冲区，仅成功时拷贝到 out：失败不得写出明文。 */
static int open_into(const uint8_t key[MIERU_KEY_LEN],
                     const uint8_t nonce[MIERU_NONCE_LEN],
                     const uint8_t *ct, size_t ctlen,
                     uint8_t *out, size_t *outlen) {
    static const uint8_t empty;
    unsigned long long mlen;
    uint8_t *tmp;
    int rc;

    if (ctlen < MIERU_TAG_LEN) {
        return -1;
    }
    if (ct == NULL) {
        ct = &empty;
    }
    tmp = malloc(ctlen - MIERU_TAG_LEN > 0 ? ctlen - MIERU_TAG_LEN : 1);
    if (tmp == NULL) {
        return -1;
    }
    rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        tmp, &mlen, NULL, ct, ctlen, NULL, 0, nonce, key);
    if (rc != 0) {
        mieru_wipe(tmp, ctlen - MIERU_TAG_LEN);
        free(tmp);
        return -1;
    }
    memcpy(out, tmp, (size_t)mlen);
    *outlen = (size_t)mlen;
    mieru_wipe(tmp, ctlen - MIERU_TAG_LEN);
    free(tmp);
    return 0;
}

/* 修复轮 1：返回 int。拒绝超长用户名（对齐 Go panic，不静默截断）；
 * sodium_init() 失败明确上报。两项检查都在任何状态写入之前完成。 */
int mieru_cipher_init(mieru_cipher_t *c, const uint8_t key[MIERU_KEY_LEN],
                      const char *username) {
    size_t ulen;

    if (sodium_init() < 0) {
        return -1;
    }
    if (username == NULL) {
        username = "";
    }
    ulen = strlen(username);
    if (ulen > MIERU_MAX_USERNAME_LEN) {
        return -1;
    }
    memcpy(c->key, key, MIERU_KEY_LEN);
    memset(c->implicit_nonce, 0, MIERU_NONCE_LEN);
    c->has_implicit_nonce = 0;
    c->traffic_pattern = NULL;
    c->stateless_nonce = 0;
    c->nonce_pattern_applied = 0;
    memcpy(c->username, username, ulen + 1);
    return 0;
}

int mieru_cipher_decrypt(mieru_cipher_t *c, const uint8_t *in, size_t inlen,
                         uint8_t *out, size_t *outlen) {
    const uint8_t *ct;
    size_t ctlen;

    if (sodium_init() < 0) {
        return -1; /* 幂等检查；须在 nonce 状态变化前返回 */
    }
    if (!c->has_implicit_nonce) {
        /* 首段：从线路读取 24B nonce（hint 已含其中，直接用）。 */
        if (inlen < MIERU_NONCE_LEN + MIERU_TAG_LEN) {
            return -1;
        }
        memcpy(c->implicit_nonce, in, MIERU_NONCE_LEN);
        c->has_implicit_nonce = 1;
        ct = in + MIERU_NONCE_LEN;
        ctlen = inlen - MIERU_NONCE_LEN;
    } else {
        increase_nonce(c->implicit_nonce);
        ct = in;
        ctlen = inlen;
    }
    return open_into(c->key, c->implicit_nonce, ct, ctlen, out, outlen);
}

int mieru_cipher_encrypt(mieru_cipher_t *c, const uint8_t *in, size_t inlen,
                         uint8_t *out, size_t *outlen) {
    static const uint8_t empty;
    unsigned long long clen;
    uint8_t nonce[MIERU_NONCE_LEN];
    uint8_t *dst = out;
    int send_nonce = 0;
    size_t overhead;
    int rc;

    if (sodium_init() < 0) {
        return -1; /* 幂等检查；须在 nonce 状态变化前返回 */
    }
    /* 长度预检（先于 nonce 生成/递增与任何写输出）：
     * 首段输出 24 + inlen + 16 字节，要求 inlen <= SIZE_MAX-40；
     * 后续段输出 inlen + 16 字节，要求 inlen <= SIZE_MAX-16；
     * 两者均不得超过 libsodium MESSAGEBYTES_MAX（否则 sodium_misuse()）。 */
    overhead = (c->has_implicit_nonce && !c->stateless_nonce)
                   ? MIERU_TAG_LEN
                   : (size_t)MIERU_NONCE_LEN + MIERU_TAG_LEN;
    if (inlen > SIZE_MAX - overhead) {
        return -1;
    }
    if (inlen > crypto_aead_xchacha20poly1305_ietf_messagebytes_max()) {
        return -1;
    }

    if (!c->has_implicit_nonce || c->stateless_nonce) {
        /* 新 nonce：随机 → nonce 前缀改写 → 加 hint → 写出并 Seal。 */
        randombytes_buf(nonce, MIERU_NONCE_LEN);
        if (apply_nonce_pattern(c, nonce) != 0) {
            mieru_wipe(nonce, sizeof(nonce));
            return -1; /* 非法 traffic pattern：失败不改写 out、不推进状态 */
        }
        apply_user_hint(c, nonce);
        send_nonce = 1;
    } else {
        memcpy(nonce, c->implicit_nonce, MIERU_NONCE_LEN);
        increase_nonce(nonce);
    }
    if (send_nonce) {
        memcpy(out, nonce, MIERU_NONCE_LEN);
        dst += MIERU_NONCE_LEN;
    }
    if (in == NULL) {
        in = &empty;
    }
    rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        dst, &clen, in, inlen, NULL, 0, NULL, nonce, c->key);
    if (rc != 0) {
        mieru_wipe(nonce, sizeof(nonce));
        return -1; /* 失败不设置 *outlen、不推进 nonce 状态 */
    }
    if (!c->stateless_nonce) {
        memcpy(c->implicit_nonce, nonce, MIERU_NONCE_LEN);
        c->has_implicit_nonce = 1;
    }
    c->nonce_pattern_applied = 1;
    mieru_wipe(nonce, sizeof(nonce));
    *outlen = (size_t)(dst - out) + (size_t)clen;
    return 0;
}

void mieru_cipher_set_nonce_pattern(mieru_cipher_t *c,
                                    const mieru_traffic_pattern_t *tp) {
    if (c == NULL) {
        return;
    }
    c->traffic_pattern = tp;
    c->nonce_pattern_applied = 0;
}

int mieru_cipher_decrypt_with_nonce(const uint8_t key[MIERU_KEY_LEN],
                                    const uint8_t *in, size_t inlen,
                                    uint8_t *out, size_t *outlen) {
    if (sodium_init() < 0) {
        return -1;
    }
    if (inlen < MIERU_NONCE_LEN + MIERU_TAG_LEN) {
        return -1;
    }
    return open_into(key, in, in + MIERU_NONCE_LEN,
                     inlen - MIERU_NONCE_LEN, out, outlen);
}

void mieru_cipher_nonce_user_hint(const char *username,
                                  const uint8_t nonce_prefix[MIERU_HINT_PREFIX_LEN],
                                  uint8_t hint[MIERU_HINT_SUFFIX_LEN]) {
    mieru_sha256_ctx_t ctx;
    uint8_t digest[MIERU_SHA256_LEN];

    mieru_sha256_init(&ctx);
    mieru_sha256_update(&ctx, (const uint8_t *)username, strlen(username));
    mieru_sha256_update(&ctx, nonce_prefix, MIERU_HINT_PREFIX_LEN);
    mieru_sha256_final(&ctx, digest);
    memcpy(hint, digest, MIERU_HINT_SUFFIX_LEN);
    mieru_wipe(digest, sizeof(digest));
    mieru_wipe(&ctx, sizeof(ctx));
}

int mieru_cipher_encrypt_with_explicit_nonce(
    const uint8_t key[MIERU_KEY_LEN], const uint8_t nonce[MIERU_NONCE_LEN],
    const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) {
    static const uint8_t empty;
    unsigned long long clen;
    if (!key || !nonce || !out || !outlen || (!in && inlen) ||
        inlen > SIZE_MAX - MIERU_TAG_LEN || sodium_init() < 0 ||
        inlen > crypto_aead_xchacha20poly1305_ietf_messagebytes_max()) {
        return -1;
    }
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(out, &clen,
            in ? in : &empty, inlen, NULL, 0, NULL, nonce, key) != 0) {
        return -1;
    }
    *outlen = (size_t)clen;
    return 0;
}

void mieru_cipher_clean(mieru_cipher_t *c) {
    mieru_wipe(c, sizeof(*c));
}
