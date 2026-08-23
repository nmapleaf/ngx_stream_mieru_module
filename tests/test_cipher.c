/* Tests for src/mieru_cipher.c against goldvec cipher vectors.
 * 覆盖：显式 nonce 加解密对、implicit 5 段序列（大端 +1、跨字节进位）、
 * user hint（先写入 nonce 再以改写后的 nonce Seal）、错误 tag。
 * main() returns non-zero on failure. */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "vectors/vectors.h"
#include "../src/mieru_cipher.h"

#include "vectors/cipher_vectors.c"

static int failures = 0;

/* Wipe key material after use: volatile pointer defeats compiler elision. */
static void wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        size_t i;
        printf("FAIL %s\n  got  ", name);
        for (i = 0; i < len; i++) printf("%02x", got[i]);
        printf("\n  want ");
        for (i = 0; i < len; i++) printf("%02x", want[i]);
        printf("\n");
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_size(const char *name, size_t got, size_t want) {
    if (got != want) {
        printf("FAIL %s: got %zu want %zu\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_int(const char *name, int got, int want) {
    if (got != want) {
        printf("FAIL %s: got %d want %d\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

/* 期望的 implicit nonce 推进序列：first_nonce 大端 +i。
 * first_nonce 末 3 字节 00 ff ff → 第 2 段触发跨两字节进位（...01 00 00）。
 * 末 3 字节逐字硬编码，不调用被测的 increaseNonce，避免循环论证。 */
static const uint8_t expected_nonce_tail[5][3] = {
    {0x00, 0xff, 0xff}, /* seg 0: first_nonce 本身 */
    {0x01, 0x00, 0x00}, /* seg 1: 跨两字节进位 */
    {0x01, 0x00, 0x01},
    {0x01, 0x00, 0x02},
    {0x01, 0x00, 0x03},
};

static void expected_implicit_nonce(size_t seg, uint8_t out[GV_NONCE_LEN]) {
    memcpy(out, goldvec_implicit_first_nonce, GV_NONCE_LEN);
    memcpy(out + GV_NONCE_LEN - 3, expected_nonce_tail[seg], 3);
}

/* 显式 nonce 加解密对（无状态路径）。 */
static void test_aead_explicit(void) {
    size_t i;
    char name[128];
    for (i = 0; i < 3; i++) {
        const gv_aead_vector_t *v = &goldvec_aead_vectors[i];
        uint8_t ct[512];
        unsigned long long ctlen;
        uint8_t wire[GV_NONCE_LEN + 512];
        uint8_t pt[512];
        size_t ptlen;

        /* encrypt 方向：钉死 libsodium Seal(key, nonce, pt) == 向量 ct。 */
        crypto_aead_xchacha20poly1305_ietf_encrypt(
            ct, &ctlen, v->plaintext, v->plaintext_len,
            NULL, 0, NULL, v->nonce, goldvec_cipher_key);
        snprintf(name, sizeof(name), "aead_explicit[%zu] encrypt", i);
        check_bytes(name, ct, v->ciphertext, v->ciphertext_len);
        snprintf(name, sizeof(name), "aead_explicit[%zu] encrypt len", i);
        check_size(name, (size_t)ctlen, v->ciphertext_len);

        /* decrypt 方向：wire = nonce || ct，走 mieru_cipher_decrypt_with_nonce。 */
        memcpy(wire, v->nonce, GV_NONCE_LEN);
        memcpy(wire + GV_NONCE_LEN, v->ciphertext, v->ciphertext_len);
        memset(pt, 0xA5, sizeof(pt));
        snprintf(name, sizeof(name), "aead_explicit[%zu] decrypt rc", i);
        check_int(name,
                  mieru_cipher_decrypt_with_nonce(
                      goldvec_cipher_key, wire,
                      GV_NONCE_LEN + v->ciphertext_len, pt, &ptlen),
                  0);
        snprintf(name, sizeof(name), "aead_explicit[%zu] decrypt len", i);
        check_size(name, ptlen, v->plaintext_len);
        if (v->plaintext_len > 0) {
            snprintf(name, sizeof(name), "aead_explicit[%zu] decrypt", i);
            check_bytes(name, pt, v->plaintext, v->plaintext_len);
        }
        wipe(ct, sizeof(ct));
        wipe(wire, sizeof(wire));
        wipe(pt, sizeof(pt));
    }
}

/* 错误 tag：返回 -1 且不写出明文。 */
static void test_aead_bad_tag(void) {
    const gv_aead_vector_t *v = &goldvec_aead_vectors[1];
    static const uint8_t sentinel[13] = {
        0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
        0xA5, 0xA5, 0xA5,
    };
    uint8_t wire[GV_NONCE_LEN + 64];
    uint8_t pt[64];
    size_t ptlen = 999;

    memcpy(wire, v->nonce, GV_NONCE_LEN);
    memcpy(wire + GV_NONCE_LEN, v->ciphertext, v->ciphertext_len);
    wire[GV_NONCE_LEN + v->ciphertext_len - 1] ^= 0x01; /* 破坏 tag */
    memset(pt, 0xA5, sizeof(pt));
    check_int("bad_tag rc",
              mieru_cipher_decrypt_with_nonce(
                  goldvec_cipher_key, wire, GV_NONCE_LEN + v->ciphertext_len,
                  pt, &ptlen),
              -1);
    check_bytes("bad_tag out untouched", pt, sentinel, sizeof(sentinel));

    /* 输入太短（< nonce + tag）同样拒绝。 */
    check_int("short input rc",
              mieru_cipher_decrypt_with_nonce(
                  goldvec_cipher_key, wire, GV_NONCE_LEN + GV_TAG_LEN - 1,
                  pt, &ptlen),
              -1);
    wipe(wire, sizeof(wire));
    wipe(pt, sizeof(pt));
}

/* implicit nonce 解密序列：5 段连续解密逐字节一致，nonce 大端 +1 推进。 */
static void test_implicit_decrypt(void) {
    mieru_cipher_t c;
    size_t i;
    char name[128];
    uint8_t want_nonce[GV_NONCE_LEN];

    mieru_cipher_init(&c, goldvec_cipher_key, "");
    for (i = 0; i < 5; i++) {
        const gv_implicit_segment_t *s = &goldvec_implicit_segments[i];
        uint8_t wire[GV_NONCE_LEN + 512];
        size_t wirelen;
        uint8_t pt[512];
        size_t ptlen = 0;

        if (i == 0) {
            memcpy(wire, goldvec_implicit_first_nonce, GV_NONCE_LEN);
            memcpy(wire + GV_NONCE_LEN, s->ciphertext, s->ciphertext_len);
            wirelen = GV_NONCE_LEN + s->ciphertext_len;
        } else {
            memcpy(wire, s->ciphertext, s->ciphertext_len);
            wirelen = s->ciphertext_len;
        }
        snprintf(name, sizeof(name), "implicit decrypt[%zu] rc", i);
        check_int(name, mieru_cipher_decrypt(&c, wire, wirelen, pt, &ptlen), 0);
        snprintf(name, sizeof(name), "implicit decrypt[%zu] len", i);
        check_size(name, ptlen, s->plaintext_len);
        if (s->plaintext_len > 0) {
            snprintf(name, sizeof(name), "implicit decrypt[%zu] pt", i);
            check_bytes(name, pt, s->plaintext, s->plaintext_len);
        }
        expected_implicit_nonce(i, want_nonce);
        snprintf(name, sizeof(name), "implicit nonce after[%zu]", i);
        check_bytes(name, c.implicit_nonce, want_nonce, GV_NONCE_LEN);
        wipe(wire, sizeof(wire));
        wipe(pt, sizeof(pt));
    }

    /* 错误 tag（第 2 段语境）：返回 -1 且不写出明文。 */
    {
        const gv_implicit_segment_t *s = &goldvec_implicit_segments[1];
        static const uint8_t sentinel[32] = {
            0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
            0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
            0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
            0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
        };
        uint8_t wire[64];
        uint8_t pt[64];
        size_t ptlen = 999;

        memcpy(wire, s->ciphertext, s->ciphertext_len);
        wire[s->ciphertext_len - 1] ^= 0x01;
        memset(pt, 0xA5, sizeof(pt));
        check_int("implicit bad_tag rc",
                  mieru_cipher_decrypt(&c, wire, s->ciphertext_len, pt, &ptlen),
                  -1);
        check_bytes("implicit bad_tag out untouched", pt, sentinel,
                    sizeof(sentinel));
        wipe(wire, sizeof(wire));
        wipe(pt, sizeof(pt));
    }
    mieru_cipher_clean(&c);
}

/* implicit nonce 加密序列：预设 first_nonce-1 状态，5 段密文逐字节一致。
 * 逐字节钉死 increaseNonce 大端 +1 与跨字节进位（...00 ff fe → ...00 ff ff
 * → ...01 00 00）。 */
static void test_implicit_encrypt(void) {
    mieru_cipher_t c;
    size_t i;
    char name[128];

    mieru_cipher_init(&c, goldvec_cipher_key, "");
    memcpy(c.implicit_nonce, goldvec_implicit_first_nonce, GV_NONCE_LEN);
    c.implicit_nonce[GV_NONCE_LEN - 1] = 0xfe; /* first_nonce - 1 */
    c.has_implicit_nonce = 1;
    for (i = 0; i < 5; i++) {
        const gv_implicit_segment_t *s = &goldvec_implicit_segments[i];
        uint8_t out[512];
        size_t outlen = 0;
        uint8_t want_nonce[GV_NONCE_LEN];

        snprintf(name, sizeof(name), "implicit encrypt[%zu] rc", i);
        check_int(name,
                  mieru_cipher_encrypt(&c, s->plaintext, s->plaintext_len,
                                       out, &outlen),
                  0);
        snprintf(name, sizeof(name), "implicit encrypt[%zu] len", i);
        check_size(name, outlen, s->ciphertext_len); /* 无 nonce 前缀 */
        snprintf(name, sizeof(name), "implicit encrypt[%zu] ct", i);
        check_bytes(name, out, s->ciphertext, s->ciphertext_len);
        expected_implicit_nonce(i, want_nonce);
        snprintf(name, sizeof(name), "implicit encrypt nonce after[%zu]", i);
        check_bytes(name, c.implicit_nonce, want_nonce, GV_NONCE_LEN);
        wipe(out, sizeof(out));
    }
    mieru_cipher_clean(&c);
}

/* 首段线序 = hint 后 nonce || AEAD(pt)：hint 先写入 nonce，再用改写后的
 * nonce Seal（解密侧直接用它 Open 成功即证）。 */
static void test_encrypt_first_wire_hint(void) {
    mieru_cipher_t enc, dec;
    const gv_implicit_segment_t *s = &goldvec_implicit_segments[0];
    uint8_t out[512];
    size_t outlen = 0;
    uint8_t hint[GV_HINT_SUFFIX_LEN];
    uint8_t pt[512];
    size_t ptlen = 0;

    mieru_cipher_init(&enc, goldvec_cipher_key, "alice");
    check_int("hint encrypt[0] rc",
              mieru_cipher_encrypt(&enc, s->plaintext, s->plaintext_len,
                                   out, &outlen),
              0);
    check_size("hint encrypt[0] wire len", outlen,
               GV_NONCE_LEN + s->plaintext_len + GV_TAG_LEN);
    /* nonce[20:24] == SHA256("alice" || nonce[0:16])[:4]；内部状态一致。 */
    mieru_cipher_nonce_user_hint("alice", out, hint);
    check_bytes("hint encrypt[0] wire nonce hint",
                out + GV_NONCE_LEN - GV_HINT_SUFFIX_LEN, hint,
                GV_HINT_SUFFIX_LEN);
    check_bytes("hint encrypt[0] state nonce == wire nonce",
                enc.implicit_nonce, out, GV_NONCE_LEN);

    /* 第二段起不再带 nonce 前缀。 */
    {
        uint8_t out2[512];
        size_t outlen2 = 0;
        check_int("hint encrypt[1] rc",
                  mieru_cipher_encrypt(&enc, s->plaintext, s->plaintext_len,
                                       out2, &outlen2),
                  0);
        check_size("hint encrypt[1] wire len", outlen2,
                   s->plaintext_len + GV_TAG_LEN);
        wipe(out2, sizeof(out2));
    }

    /* 解密侧（空用户名）直接用线路 nonce Open：hint 后 nonce 参与 Seal 才
     * 能解出原文。 */
    mieru_cipher_init(&dec, goldvec_cipher_key, "");
    check_int("hint decrypt rc",
              mieru_cipher_decrypt(&dec, out, outlen, pt, &ptlen), 0);
    check_size("hint decrypt len", ptlen, s->plaintext_len);
    check_bytes("hint decrypt pt", pt, s->plaintext, s->plaintext_len);

    wipe(out, sizeof(out));
    wipe(hint, sizeof(hint));
    wipe(pt, sizeof(pt));
    mieru_cipher_clean(&enc);
    mieru_cipher_clean(&dec);
}

/* user hint 前/后向量（含 64 字节用户名边界）。 */
static void test_user_hint_vectors(void) {
    size_t i;
    char name[128];
    for (i = 0; i < 2; i++) {
        const gv_user_hint_vector_t *v = &goldvec_user_hint_vectors[i];
        uint8_t hint[GV_HINT_SUFFIX_LEN];
        uint8_t nonce[GV_NONCE_LEN];

        mieru_cipher_nonce_user_hint(v->username, v->pre_nonce, hint);
        snprintf(name, sizeof(name), "user_hint[%zu] suffix", i);
        check_bytes(name, hint,
                    v->post_nonce + GV_NONCE_LEN - GV_HINT_SUFFIX_LEN,
                    GV_HINT_SUFFIX_LEN);

        /* 完整 nonce：前 20 字节不变，后 4 字节被 hint 替换。 */
        memcpy(nonce, v->pre_nonce, GV_NONCE_LEN);
        memcpy(nonce + GV_NONCE_LEN - GV_HINT_SUFFIX_LEN, hint,
               GV_HINT_SUFFIX_LEN);
        snprintf(name, sizeof(name), "user_hint[%zu] full nonce", i);
        check_bytes(name, nonce, v->post_nonce, GV_NONCE_LEN);
        wipe(hint, sizeof(hint));
        wipe(nonce, sizeof(nonce));
    }
}

int main(void) {
    test_aead_explicit();
    test_aead_bad_tag();
    test_implicit_decrypt();
    test_implicit_encrypt();
    test_encrypt_first_wire_hint();
    test_user_hint_vectors();

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
