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
    overhead = c->has_implicit_nonce
                   ? MIERU_TAG_LEN
                   : (size_t)MIERU_NONCE_LEN + MIERU_TAG_LEN;
    if (inlen > SIZE_MAX - overhead) {
        return -1;
    }
    if (inlen > crypto_aead_xchacha20poly1305_ietf_messagebytes_max()) {
        return -1;
    }

    if (!c->has_implicit_nonce) {
        /* 首段：随机 nonce → 加 hint → 写出 nonce，并以改写后的 nonce Seal。 */
        randombytes_buf(c->implicit_nonce, MIERU_NONCE_LEN);
        apply_user_hint(c, c->implicit_nonce);
        c->has_implicit_nonce = 1;
        send_nonce = 1;
    } else {
        increase_nonce(c->implicit_nonce);
    }
    if (send_nonce) {
        memcpy(out, c->implicit_nonce, MIERU_NONCE_LEN);
        dst += MIERU_NONCE_LEN;
    }
    if (in == NULL) {
        in = &empty;
    }
    rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        dst, &clen, in, inlen, NULL, 0, NULL, c->implicit_nonce, c->key);
    if (rc != 0) {
        return -1; /* 失败不设置 *outlen */
    }
    *outlen = (size_t)(dst - out) + (size_t)clen;
    return 0;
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
