/* Tests for src/mieru_cipher.c against goldvec cipher vectors.
 * 覆盖：显式 nonce 加解密对、implicit 5 段序列（大端 +1、跨字节进位）、
 * user hint（先写入 nonce 再以改写后的 nonce Seal）、错误 tag。
 * main() returns non-zero on failure. */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "vectors/vectors.h"
#include "../src/mieru_cipher.h"
#include "../src/mieru_traffic_pattern.h"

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

/* mieru_cipher_init 返回 int（修复轮 1）：包装为带断言的调用。 */
static void mieru_cipher_init_rc(const char *username, const char *name,
                                 mieru_cipher_t *c) {
    check_int(name, mieru_cipher_init(c, goldvec_cipher_key, username), 0);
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

    mieru_cipher_init_rc("", "implicit decrypt init", &c);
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

    mieru_cipher_init_rc("", "implicit encrypt init", &c);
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

    mieru_cipher_init_rc("alice", "hint enc init", &enc);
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
    mieru_cipher_init_rc("", "hint dec init", &dec);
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

/* 修复轮 1 发现 2：超长用户名 init 拒绝（-1），不静默截断；
 * 恰好 64B 边界仍可接受。 */
static void test_username_length(void) {
    mieru_cipher_t c;
    char name65[66];
    char name64[65];
    uint8_t before[sizeof(mieru_cipher_t)];

    memset(name65, 'u', 65);
    name65[65] = '\0';
    memset(name64, 'v', 64);
    name64[64] = '\0';

    memset(&c, 0xA5, sizeof(c));
    memcpy(before, &c, sizeof(c));
    check_int("init 65B username rc",
              mieru_cipher_init(&c, goldvec_cipher_key, name65), -1);
    check_bytes("init 65B username state untouched", (const uint8_t *)&c,
                before, sizeof(c));
    check_int("init 64B username rc",
              mieru_cipher_init(&c, goldvec_cipher_key, name64), 0);
    mieru_cipher_clean(&c);
}

/* 修复轮 1 发现 1：encrypt 长度预检在 nonce 状态变化与写输出之前。
 * 拒绝后 rc=-1、*outlen 不动、nonce/has_implicit_nonce 不变。 */
static void test_encrypt_length_reject(void) {
    mieru_cipher_t c;
    uint8_t in[16] = {0};
    uint8_t out[64];
    size_t outlen;
    uint8_t nonce_before[GV_NONCE_LEN];
    size_t msgmax = crypto_aead_xchacha20poly1305_ietf_messagebytes_max();

    /* 首段语境：inlen > SIZE_MAX-40 拒绝，has_implicit_nonce 仍为 0。 */
    mieru_cipher_init_rc("", "len reject first init", &c);
    outlen = 0xDEAD;
    check_int("len reject first rc",
              mieru_cipher_encrypt(&c, in, SIZE_MAX - 39, out, &outlen), -1);
    check_size("len reject first outlen untouched", outlen, 0xDEAD);
    check_int("len reject first has_nonce unchanged", c.has_implicit_nonce, 0);

    /* 后续段语境：inlen > SIZE_MAX-16 拒绝，nonce 不递增。 */
    memset(c.implicit_nonce, 0x11, GV_NONCE_LEN);
    c.has_implicit_nonce = 1;
    memcpy(nonce_before, c.implicit_nonce, GV_NONCE_LEN);
    outlen = 0xBEEF;
    check_int("len reject later rc",
              mieru_cipher_encrypt(&c, in, SIZE_MAX - 15, out, &outlen), -1);
    check_size("len reject later outlen untouched", outlen, 0xBEEF);
    check_bytes("len reject later nonce unchanged", c.implicit_nonce,
                nonce_before, GV_NONCE_LEN);

    /* 超过 libsodium MESSAGEBYTES_MAX 同样拒绝（不触碰 in/out）。 */
    outlen = 0xCAFE;
    check_int("len reject msgmax rc",
              mieru_cipher_encrypt(&c, in, msgmax + 1, out, &outlen), -1);
    check_size("len reject msgmax outlen untouched", outlen, 0xCAFE);
    check_bytes("len reject msgmax nonce unchanged", c.implicit_nonce,
                nonce_before, GV_NONCE_LEN);
    mieru_cipher_clean(&c);
}

/* 修复轮 1 Minor：全 0xff nonce 递增翻转为全 0x00。 */
static void test_nonce_wraparound(void) {
    mieru_cipher_t c;
    uint8_t in[4] = {1, 2, 3, 4};
    uint8_t out[64];
    size_t outlen = 0;
    uint8_t zeros[GV_NONCE_LEN];

    memset(zeros, 0, sizeof(zeros));
    mieru_cipher_init_rc("", "nonce wrap init", &c);
    memset(c.implicit_nonce, 0xFF, GV_NONCE_LEN);
    c.has_implicit_nonce = 1;
    check_int("nonce wrap encrypt rc",
              mieru_cipher_encrypt(&c, in, sizeof(in), out, &outlen), 0);
    check_size("nonce wrap encrypt len", outlen, sizeof(in) + GV_TAG_LEN);
    check_bytes("nonce wrap ff->00", c.implicit_nonce, zeros, GV_NONCE_LEN);
    mieru_cipher_clean(&c);
}

/* 修复轮 1 Minor：mieru_cipher_clean() 后结构体全零。 */
static void test_clean_zeroed(void) {
    mieru_cipher_t c;
    uint8_t zeros[sizeof(mieru_cipher_t)];
    uint8_t in[4] = {9, 8, 7, 6};
    uint8_t out[64];
    size_t outlen = 0;

    memset(zeros, 0, sizeof(zeros));
    mieru_cipher_init_rc("carol", "clean init", &c);
    check_int("clean encrypt rc",
              mieru_cipher_encrypt(&c, in, sizeof(in), out, &outlen), 0);
    mieru_cipher_clean(&c);
    check_bytes("clean all zero", (const uint8_t *)&c, zeros, sizeof(c));
}


static void check_true(const char *name, int condition) {
    check_int(name, condition, 1);
}

static void test_nonce_pattern_tcp(void) {
    static const char common64[] =
        "WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0";
    static const uint8_t prefix12[12] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
    };
    static const char *msgs[4] = { "", "short", "twelve-bytes", "a-longer-payload-for-implicit-nonce-check" };
    mieru_traffic_pattern_t tp;
    int types[3] = { MIERU_NONCE_TYPE_RANDOM, MIERU_NONCE_TYPE_PRINTABLE,
                     MIERU_NONCE_TYPE_PRINTABLE_SUBSET };

    for (size_t t = 0; t < 3; t++) {
        mieru_cipher_t enc, dec;
        uint8_t first_nonce[MIERU_NONCE_LEN];
        char label[96];

        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = (uint8_t)types[t];
        tp.nonce_min_len = 12;
        tp.nonce_max_len = 12;

        mieru_cipher_init_rc("alice", "tp tcp enc init", &enc);
        mieru_cipher_init_rc("alice", "tp tcp dec init", &dec);
        mieru_cipher_set_nonce_pattern(&enc, &tp);
        check_true("set_nonce_pattern stores borrowed pointer and resets applied",
                   enc.traffic_pattern == &tp && enc.nonce_pattern_applied == 0);

        for (size_t s = 0; s < 4; s++) {
            uint8_t wire[256], plain[256];
            size_t wire_len = 0, pt_len = 0, mlen = strlen(msgs[s]);
            snprintf(label, sizeof(label), "tcp pattern type=%d seg=%zu enc", types[t], s);
            check_int(label, mieru_cipher_encrypt(&enc, (const uint8_t *)msgs[s],
                                                 mlen, wire, &wire_len), 0);
            snprintf(label, sizeof(label), "tcp pattern type=%d seg=%zu wire size", types[t], s);
            check_size(label, wire_len, mlen + MIERU_TAG_LEN + (s == 0 ? MIERU_NONCE_LEN : 0));
            snprintf(label, sizeof(label), "tcp pattern type=%d seg=%zu dec", types[t], s);
            check_int(label, mieru_cipher_decrypt(&dec, wire, wire_len, plain, &pt_len), 0);
            snprintf(label, sizeof(label), "tcp pattern type=%d seg=%zu pt", types[t], s);
            check_true(label, pt_len == mlen && memcmp(plain, msgs[s], mlen) == 0);
            if (s == 0) {
                uint8_t want_hint[4];
                memcpy(first_nonce, wire, MIERU_NONCE_LEN);
                if (tp.nonce_type == MIERU_NONCE_TYPE_PRINTABLE) {
                    int printable = 1;
                    for (int k = 0; k < 12; k++)
                        if (wire[k] < 0x20 || wire[k] > 0x7E) printable = 0;
                    check_true("PRINTABLE first 12 nonce bytes all printable", printable);
                } else if (tp.nonce_type == MIERU_NONCE_TYPE_PRINTABLE_SUBSET) {
                    int in_set = 1;
                    for (int k = 0; k < 12; k++)
                        if (memchr(common64, wire[k], 64) == NULL) in_set = 0;
                    check_true("PRINTABLE_SUBSET first 12 bytes from Common64Set", in_set);
                }
                mieru_cipher_nonce_user_hint("alice", wire, want_hint);
                check_bytes("hint computed after prefix rewrite",
                            wire + MIERU_NONCE_LEN - 4, want_hint, 4);
            } else {
                uint8_t expected_nonce[MIERU_NONCE_LEN];
                memcpy(expected_nonce, first_nonce, MIERU_NONCE_LEN);
                for (size_t step = 0; step < s; step++) {
                    for (int k = MIERU_NONCE_LEN - 1; k >= 0; k--) {
                        expected_nonce[k]++;
                        if (expected_nonce[k] != 0) break;
                    }
                }
                check_bytes("implicit nonce advanced by +s after first rewrite",
                            enc.implicit_nonce, expected_nonce, MIERU_NONCE_LEN);
            }
        }
        mieru_cipher_clean(&enc);
        mieru_cipher_clean(&dec);
    }

    /* FIXED nonce prefix: single 12-byte entry and multi-entry selection. */
    for (int multi = 0; multi < 2; multi++) {
        mieru_cipher_t enc, dec;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
        tp.nonce_n_fixed = multi ? 2 : 1;
        memcpy(tp.nonce_fixed[0].bytes, prefix12, 12);
        tp.nonce_fixed[0].len = 12;
        tp.nonce_fixed[1].len = 4;
        tp.nonce_fixed[1].bytes[0] = 0xde;
        tp.nonce_fixed[1].bytes[1] = 0xad;
        tp.nonce_fixed[1].bytes[2] = 0xbe;
        tp.nonce_fixed[1].bytes[3] = 0xef;

        mieru_cipher_init_rc("", "fixed tcp enc", &enc);
        mieru_cipher_init_rc("", "fixed tcp dec", &dec);
        mieru_cipher_set_nonce_pattern(&enc, &tp);
        for (int s = 0; s < 12; s++) {
            uint8_t wire[128], plain[128];
            size_t wlen = 0, plen = 0;
            check_int("fixed enc", mieru_cipher_encrypt(&enc, (const uint8_t *)"abc", 3,
                                                       wire, &wlen), 0);
            check_int("fixed dec", mieru_cipher_decrypt(&dec, wire, wlen, plain, &plen), 0);
            if (s == 0) {
                if (!multi) {
                    check_bytes("FIXED single prefix first 12 bytes exact",
                                wire, prefix12, 12);
                } else {
                    int match = (memcmp(wire, prefix12, 12) == 0) ||
                                (wire[0] == 0xde && wire[1] == 0xad &&
                                 wire[2] == 0xbe && wire[3] == 0xef);
                    check_true("FIXED multi prefix chosen from configured list", match);
                }
            }
        }
        mieru_cipher_clean(&enc);
        mieru_cipher_clean(&dec);
    }

    /* min_len > max_len clamps to max_len for PRINTABLE: verify rewritten
     * character range AND full round-trip decryption over multiple segments. */
    {
        mieru_cipher_t enc, dec;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_PRINTABLE;
        tp.nonce_min_len = 10;
        tp.nonce_max_len = 4;
        mieru_cipher_init_rc("clampuser", "clamp enc", &enc);
        mieru_cipher_init_rc("clampuser", "clamp dec", &dec);
        mieru_cipher_set_nonce_pattern(&enc, &tp);
        for (int s = 0; s < 6; s++) {
            static const char msg[] = "clamp-roundtrip-body";
            uint8_t wire[128], plain[128];
            size_t wlen = 0, plen = 0, off = s == 0 ? 24 : 0;
            check_int("clamped rewrite encrypt",
                      mieru_cipher_encrypt(&enc, (const uint8_t *)msg, sizeof(msg), wire, &wlen), 0);
            check_size("clamped rewrite wire size", wlen, sizeof(msg) + 16 + off);
            if (s == 0) {
                int printable = 1;
                for (int k = 0; k < 4; k++)
                    if (wire[k] < 0x20 || wire[k] > 0x7E) printable = 0;
                check_true("clamped rewrite first 4 nonce bytes printable", printable);
            }
            check_int("clamped rewrite decrypt roundtrip",
                      mieru_cipher_decrypt(&dec, wire, wlen, plain, &plen), 0);
            check_size("clamped rewrite plaintext size", plen, sizeof(msg));
            check_bytes("clamped rewrite plaintext match", plain, (const uint8_t *)msg, sizeof(msg));
        }
        mieru_cipher_clean(&enc);
        mieru_cipher_clean(&dec);
    }

    /* Explicit min_len=0, max_len=0: zero-byte rewrite still encrypts validly. */
    {
        mieru_cipher_t enc, dec;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_PRINTABLE;
        tp.nonce_min_len = 0;
        tp.nonce_max_len = 0;
        mieru_cipher_init_rc("zero", "zero-len enc", &enc);
        mieru_cipher_init_rc("zero", "zero-len dec", &dec);
        mieru_cipher_set_nonce_pattern(&enc, &tp);
        for (int s = 0; s < 4; s++) {
            uint8_t wire[96], plain[96];
            size_t wlen = 0, plen = 0;
            check_int("zero-len PRINTABLE encrypt",
                      mieru_cipher_encrypt(&enc, (const uint8_t *)"abc", 3, wire, &wlen), 0);
            check_int("zero-len PRINTABLE decrypt",
                      mieru_cipher_decrypt(&dec, wire, wlen, plain, &plen), 0);
            check_true("zero-len PRINTABLE roundtrip",
                       plen == 3 && memcmp(plain, "abc", 3) == 0);
        }
        mieru_cipher_clean(&enc);
        mieru_cipher_clean(&dec);
    }

    /* M3 invalid FIXED effective prefix len 13 and 24 rejected safely without
     * modifying output, outlen or cipher state. */
    for (int bad_len_idx = 0; bad_len_idx < 2; bad_len_idx++) {
        uint8_t lens[2] = {13, 24};
        mieru_cipher_t c, before;
        uint8_t out[128], out_before[128];
        size_t outlen = 0x77;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
        tp.nonce_n_fixed = 1;
        tp.nonce_fixed[0].len = lens[bad_len_idx];
        memset(tp.nonce_fixed[0].bytes, 0x42, sizeof(tp.nonce_fixed[0].bytes));
        mieru_cipher_init_rc("", "bad fixed len", &c);
        mieru_cipher_set_nonce_pattern(&c, &tp);
        before = c;
        memset(out, 0xA5, sizeof(out));
        memcpy(out_before, out, sizeof(out));
        check_int("invalid FIXED prefix len encrypt returns -1",
                  mieru_cipher_encrypt(&c, (const uint8_t *)"data", 4, out, &outlen), -1);
        check_true("invalid FIXED prefix len leaves out/outlen untouched",
                   outlen == 0x77 && memcmp(out, out_before, sizeof(out)) == 0);
        check_true("invalid FIXED prefix len leaves cipher state unchanged",
                   memcmp(&c, &before, sizeof(c)) == 0);
        /* Also rejected in stateless UDP mode. */
        c.stateless_nonce = 1;
        before = c;
        check_int("invalid FIXED prefix len stateless returns -1",
                  mieru_cipher_encrypt(&c, (const uint8_t *)"data", 4, out, &outlen), -1);
        check_true("invalid FIXED prefix len stateless leaves state unchanged",
                   memcmp(&c, &before, sizeof(c)) == 0);
        mieru_cipher_clean(&c);
    }

    /* Failure must not commit nonce_pattern_applied, has_implicit_nonce or nonce. */
    {
        mieru_cipher_t c, before;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
        tp.nonce_n_fixed = 1;
        tp.nonce_fixed[0].len = 12;
        memcpy(tp.nonce_fixed[0].bytes, prefix12, 12);
        mieru_cipher_init_rc("", "fail-state", &c);
        mieru_cipher_set_nonce_pattern(&c, &tp);
        c.stateless_nonce = 1;
        before = c;
        size_t outlen = 0x1234;
        uint8_t out[64];
        check_int("precheck failure returns -1 in stateless mode",
                  mieru_cipher_encrypt(&c, (const uint8_t *)"x", SIZE_MAX, out, &outlen), -1);
        check_true("precheck failure preserves cipher state and outlen",
                   outlen == 0x1234 && memcmp(&c, &before, sizeof(c)) == 0);

        mieru_cipher_init_rc("", "clean check", &c);
        check_true("mieru_cipher_init resets traffic pattern fields",
                   c.traffic_pattern == NULL && c.stateless_nonce == 0 &&
                   c.nonce_pattern_applied == 0);
    }

    /* NULL tp clears nonce pattern; min=max=0 rewrites nothing. */
    {
        mieru_cipher_t c;
        mieru_cipher_init_rc("", "null tp", &c);
        mieru_cipher_set_nonce_pattern(&c, &tp);
        mieru_cipher_set_nonce_pattern(&c, NULL);
        check_true("set_nonce_pattern(NULL) clears pointer and applied flag",
                   c.traffic_pattern == NULL && c.nonce_pattern_applied == 0);
        mieru_cipher_set_nonce_pattern(NULL, &tp); /* NULL-safe */
        mieru_cipher_clean(&c);
    }
}

static void test_nonce_pattern_udp_stateless(void) {
    static const uint8_t prefix12[12] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98
    };
    mieru_traffic_pattern_t tp;
    mieru_cipher_t enc;
    uint8_t w1[128], w2[128], w3[128], plain[128];
    size_t l1 = 0, l2 = 0, l3 = 0, plen = 0;

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
    tp.nonce_apply_to_all_udp = 0;
    tp.nonce_n_fixed = 1;
    tp.nonce_fixed[0].len = 12;
    memcpy(tp.nonce_fixed[0].bytes, prefix12, 12);

    /* apply_to_all_udp = 0: only first packet rewritten. */
    mieru_cipher_init_rc("", "udp stateless", &enc);
    enc.stateless_nonce = 1;
    mieru_cipher_set_nonce_pattern(&enc, &tp);
    check_int("udp pkt1 enc", mieru_cipher_encrypt(&enc, (const uint8_t *)"first", 5, w1, &l1), 0);
    check_int("udp pkt2 enc", mieru_cipher_encrypt(&enc, (const uint8_t *)"second", 6, w2, &l2), 0);
    check_size("udp pkt1 wire len", l1, 24 + 5 + 16);
    check_size("udp pkt2 wire len", l2, 24 + 6 + 16);
    check_bytes("udp pkt1 fixed prefix applied", w1, prefix12, 12);
    check_true("udp pkt2 falls back to unmodified random nonce prefix",
               memcmp(w2, prefix12, 12) != 0);
    check_true("udp stateless nonces differ across packets",
               memcmp(w1, w2, MIERU_NONCE_LEN) != 0);
    check_int("udp stateless does not set has_implicit_nonce", enc.has_implicit_nonce, 0);
    check_int("udp stateless commits nonce_pattern_applied", enc.nonce_pattern_applied, 1);
    check_int("udp pkt1 stateless decrypt",
              mieru_cipher_decrypt_with_nonce(enc.key, w1, l1, plain, &plen), 0);
    check_true("udp pkt1 plaintext", plen == 5 && memcmp(plain, "first", 5) == 0);
    check_int("udp pkt2 stateless decrypt",
              mieru_cipher_decrypt_with_nonce(enc.key, w2, l2, plain, &plen), 0);
    check_true("udp pkt2 plaintext", plen == 6 && memcmp(plain, "second", 6) == 0);
    mieru_cipher_clean(&enc);

    /* apply_to_all_udp = 1: every packet rewritten with fresh random nonces. */
    tp.nonce_apply_to_all_udp = 1;
    mieru_cipher_init_rc("", "udp stateless all", &enc);
    enc.stateless_nonce = 1;
    mieru_cipher_set_nonce_pattern(&enc, &tp);
    check_int("udp all pkt1", mieru_cipher_encrypt(&enc, (const uint8_t *)"aaa", 3, w1, &l1), 0);
    check_int("udp all pkt2", mieru_cipher_encrypt(&enc, (const uint8_t *)"bbb", 3, w2, &l2), 0);
    check_int("udp all pkt3", mieru_cipher_encrypt(&enc, (const uint8_t *)"ccc", 3, w3, &l3), 0);
    check_bytes("udp all pkt1 prefix", w1, prefix12, 12);
    check_bytes("udp all pkt2 prefix", w2, prefix12, 12);
    check_bytes("udp all pkt3 prefix", w3, prefix12, 12);
    check_true("udp all nonces remain pairwise random",
               memcmp(w1, w2, 24) != 0 && memcmp(w2, w3, 24) != 0 &&
               memcmp(w1, w3, 24) != 0);
    check_int("udp all pkt3 decrypt",
              mieru_cipher_decrypt_with_nonce(enc.key, w3, l3, plain, &plen), 0);
    check_true("udp all pkt3 plaintext", plen == 3 && memcmp(plain, "ccc", 3) == 0);
    mieru_cipher_clean(&enc);

    /* FIXED with zero custom prefixes behaves as RANDOM (no rewrite). */
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
    tp.nonce_n_fixed = 0;
    mieru_cipher_init_rc("", "udp fixed empty", &enc);
    enc.stateless_nonce = 1;
    mieru_cipher_set_nonce_pattern(&enc, &tp);
    check_int("fixed empty prefixes encrypt",
              mieru_cipher_encrypt(&enc, (const uint8_t *)"zz", 2, w1, &l1), 0);
    check_int("fixed empty prefixes decrypt",
              mieru_cipher_decrypt_with_nonce(enc.key, w1, l1, plain, &plen), 0);
    check_true("fixed empty prefixes roundtrip", plen == 2 && memcmp(plain, "zz", 2) == 0);
    mieru_cipher_clean(&enc);
}

int main(void) {
    /* 在任何 libsodium 调用之前完成 sodium_init()（修复轮 1 Minor）。 */
    if (sodium_init() < 0) {
        fprintf(stderr, "sodium_init failed\n");
        return 1;
    }
    test_aead_explicit();
    test_aead_bad_tag();
    test_implicit_decrypt();
    test_implicit_encrypt();
    test_encrypt_first_wire_hint();
    test_user_hint_vectors();
    test_username_length();
    test_encrypt_length_reject();
    test_nonce_wraparound();
    test_clean_zeroed();
    test_nonce_pattern_tcp();
    test_nonce_pattern_udp_stateless();

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
