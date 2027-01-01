/* Unit tests for src/mieru_traffic_pattern.c. Pure C + libc. */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "../src/mieru_traffic_pattern.h"
#include "../src/mieru_segment.h"

static int failures = 0;

static void check_true(const char *name, int cond) {
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static void check_long(const char *name, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld want %ld\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

typedef struct {
    mieru_nonce_prefix_t prefix;
    uint8_t guard[16];
} prefix_guarded_t;

typedef struct {
    mieru_traffic_pattern_t value;
    uint8_t guard[32];
} tp_guarded_t;

typedef struct {
    mieru_traffic_pattern_raw_t value;
    uint8_t guard[32];
} raw_guarded_t;

static void fill_guard(uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) p[i] = 0xA5;
}

static int guard_intact(const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != 0xA5) return 0;
    }
    return 1;
}

static void test_init_and_hex(void) {
    mieru_traffic_pattern_t tp;
    prefix_guarded_t pg, snap;
    uint8_t expect_de[] = {0xde, 0xad, 0xbe, 0xef};
    uint8_t expect_max[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
    };
    static const char *bad_hex[] = {
        "0", "abc", "0x00", "gg", " 0", "0\n", "0g",
        "00112233445566778899aabbcc"
    };
    size_t i;

    mieru_traffic_pattern_init_default(&tp);
    check_long("init enabled", tp.enabled, 0);
    check_long("init nonce_type", tp.nonce_type, MIERU_NONCE_TYPE_RANDOM);
    check_long("init max_middle", tp.max_middle_padding_len, 255);
    check_long("init max_end", tp.max_end_padding_len, 255);
    check_long("init low_entropy_enabled", tp.low_entropy_enabled, 0);
    check_long("init passes effective validate",
               mieru_traffic_pattern_validate_effective(&tp), 0);
    mieru_traffic_pattern_init_default(NULL);

    memset(&pg, 0, sizeof(pg));
    fill_guard(pg.guard, sizeof(pg.guard));
    check_long("hex empty len", mieru_nonce_pattern_decode_hex("", 0, &pg.prefix), 0);
    check_long("hex empty decoded len", pg.prefix.len, 0);
    check_long("hex A5", mieru_nonce_pattern_decode_hex("A5", 2, &pg.prefix), 0);
    check_long("hex A5 len", pg.prefix.len, 1);
    check_long("hex A5 byte", pg.prefix.bytes[0], 0xa5);
    check_long("hex mixed case",
               mieru_nonce_pattern_decode_hex("DeadBeEF", 8, &pg.prefix), 0);
    check_true("hex mixed case bytes",
               pg.prefix.len == 4 && memcmp(pg.prefix.bytes, expect_de, 4) == 0);
    check_long("hex 12 bytes max",
               mieru_nonce_pattern_decode_hex("00112233445566778899AaBb", 24,
                                              &pg.prefix), 0);
    check_true("hex 12 bytes content",
               pg.prefix.len == 12 &&
               memcmp(pg.prefix.bytes, expect_max, 12) == 0);
    check_true("hex guard intact", guard_intact(pg.guard, sizeof(pg.guard)));

    for (i = 0; i < sizeof(bad_hex) / sizeof(bad_hex[0]); i++) {
        memset(&snap, 0x3C, sizeof(snap));
        pg = snap;
        check_long("hex invalid rejected",
                   mieru_nonce_pattern_decode_hex(bad_hex[i],
                                                  strlen(bad_hex[i]),
                                                  &pg.prefix), -1);
        check_true("hex failure leaves out unchanged",
                   memcmp(&pg, &snap, sizeof(pg)) == 0);
    }
    pg = snap;
    check_long("hex NULL with len>0 rejected",
               mieru_nonce_pattern_decode_hex(NULL, 2, &pg.prefix), -1);
    check_true("hex NULL failure unchanged",
               memcmp(&pg, &snap, sizeof(pg)) == 0);

}

static void test_validate(void) {
    mieru_traffic_pattern_raw_t raw;
    char err[256];
    int v;

    memset(&raw, 0, sizeof(raw));
    check_long("validate empty raw", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    check_long("validate NULL raw", mieru_traffic_pattern_validate(NULL, err, sizeof(err)), -1);
    check_long("validate NULL errbuf ok",
               mieru_traffic_pattern_validate(&raw, NULL, 0), 0);

    /* Unset has_* flags ignore out-of-range backing values. */
    raw.nonce.type = 99;
    raw.low_entropy.mode = 5;
    raw.low_entropy.mask_rotation = 77;
    check_long("validate ignores fields without has_*",
               mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    memset(&raw, 0, sizeof(raw));

    /* Valid boundaries. */
    for (v = 0; v <= 3; v++) {
        raw.nonce.has_type = 1;
        raw.nonce.type = v;
        check_long("validate nonce type 0..3",
                   mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    }
    raw.nonce.has_min_len = 1;
    raw.nonce.min_len = 0;
    raw.nonce.has_max_len = 1;
    raw.nonce.max_len = 12;
    raw.padding.has_max_middle_len = 1;
    raw.padding.max_middle_len = 0;
    raw.padding.has_max_end_len = 1;
    raw.padding.max_end_len = 255;
    raw.nonce.n_custom_prefixes = 32;
    for (v = 0; v < 32; v++) raw.nonce.custom_prefixes[v].len = 12;
    raw.low_entropy.has_mask_rotation = 1;
    for (v = 0; v <= 15; v++) {
        raw.low_entropy.mask_rotation = v;
        if (mieru_traffic_pattern_validate(&raw, err, sizeof(err)) != 0) break;
    }
    check_long("validate rotations 0..15 all pass", v, 16);
    for (v = 16; v <= 240; v += 16) {
        raw.low_entropy.mask_rotation = v;
        if (mieru_traffic_pattern_validate(&raw, err, sizeof(err)) != 0) break;
    }
    check_long("validate rotations 16..240 step 16 all pass", v, 256);
    raw.low_entropy.has_mode = 1;
    for (v = 0; v <= 4; v++) {
        raw.low_entropy.mode = v;
        if (mieru_traffic_pattern_validate(&raw, err, sizeof(err)) != 0) break;
    }
    check_long("validate low entropy modes 0..4 pass", v, 5);
    memset(&raw, 0, sizeof(raw));

#define EXPECT_INVALID(label, stmt) do {        \
        stmt;                                   \
        memset(err, 0, sizeof(err));            \
        check_long(label, mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1); \
        check_true(label " sets errbuf", err[0] != '\0'); \
        memset(&raw, 0, sizeof(raw));           \
    } while (0)

    EXPECT_INVALID("reject nonce type -1",
                   raw.nonce.has_type = 1; raw.nonce.type = -1);
    EXPECT_INVALID("reject nonce type 4",
                   raw.nonce.has_type = 1; raw.nonce.type = 4);
    EXPECT_INVALID("reject min_len -1",
                   raw.nonce.has_min_len = 1; raw.nonce.min_len = -1);
    EXPECT_INVALID("reject min_len 13",
                   raw.nonce.has_min_len = 1; raw.nonce.min_len = 13);
    EXPECT_INVALID("reject max_len -1",
                   raw.nonce.has_max_len = 1; raw.nonce.max_len = -1);
    EXPECT_INVALID("reject max_len 13",
                   raw.nonce.has_max_len = 1; raw.nonce.max_len = 13);
    EXPECT_INVALID("reject min > max",
                   raw.nonce.has_min_len = 1; raw.nonce.min_len = 7;
                   raw.nonce.has_max_len = 1; raw.nonce.max_len = 6);
    EXPECT_INVALID("reject 33 custom prefixes",
                   raw.nonce.n_custom_prefixes = 33);
    EXPECT_INVALID("reject custom prefix len 13",
                   raw.nonce.n_custom_prefixes = 1;
                   raw.nonce.custom_prefixes[0].len = 13);
    EXPECT_INVALID("reject middle padding -1",
                   raw.padding.has_max_middle_len = 1;
                   raw.padding.max_middle_len = -1);
    EXPECT_INVALID("reject middle padding 256",
                   raw.padding.has_max_middle_len = 1;
                   raw.padding.max_middle_len = 256);
    EXPECT_INVALID("reject end padding -1",
                   raw.padding.has_max_end_len = 1;
                   raw.padding.max_end_len = -1);
    EXPECT_INVALID("reject end padding 256",
                   raw.padding.has_max_end_len = 1;
                   raw.padding.max_end_len = 256);
    EXPECT_INVALID("reject low entropy mode -1",
                   raw.low_entropy.has_mode = 1; raw.low_entropy.mode = -1);
    EXPECT_INVALID("reject low entropy mode 6",
                   raw.low_entropy.has_mode = 1; raw.low_entropy.mode = 6);
    EXPECT_INVALID("reject mask_rotation -16",
                   raw.low_entropy.has_mask_rotation = 1;
                   raw.low_entropy.mask_rotation = -16);
    EXPECT_INVALID("reject mask_rotation 17",
                   raw.low_entropy.has_mask_rotation = 1;
                   raw.low_entropy.mask_rotation = 17);
    EXPECT_INVALID("reject mask_rotation 241",
                   raw.low_entropy.has_mask_rotation = 1;
                   raw.low_entropy.mask_rotation = 241);
    EXPECT_INVALID("reject mask_rotation 255",
                   raw.low_entropy.has_mask_rotation = 1;
                   raw.low_entropy.mask_rotation = 255);

    raw.low_entropy.has_mode = 1;
    raw.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_ASCII;
    memset(err, 0, sizeof(err));
    check_long("reject LOW_ENTROPY_MODE_ASCII",
               mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
    check_true("ASCII rejection message mentions v3 and mode name",
               strstr(err, "LOW_ENTROPY_MODE_ASCII") != NULL &&
               strstr(err, "protocol v3") != NULL);
#undef EXPECT_INVALID
}

static void check_resolved_for_seed(int32_t seed, int unlock_all,
                                   int want_type, int want_apply,
                                   int want_min, int want_max,
                                   int want_mid, int want_end,
                                   int want_le_mode, int want_rot) {
    mieru_traffic_pattern_raw_t raw;
    mieru_traffic_pattern_t tp;
    char err[128];
    char label[128];

    memset(&raw, 0, sizeof(raw));
    raw.has_seed = 1;
    raw.seed = seed;
    raw.has_unlock_all = 1;
    raw.unlock_all = unlock_all;
    check_long("resolve seeded rc", mieru_traffic_pattern_resolve(
                   &raw, &tp, err, sizeof(err)), 0);
    snprintf(label, sizeof(label), "seed=%d unlock=%d fields", seed, unlock_all);
    check_true(label, tp.enabled == 1 &&
               tp.nonce_type == want_type &&
               tp.nonce_apply_to_all_udp == want_apply &&
               tp.nonce_min_len == want_min &&
               tp.nonce_max_len == want_max &&
               tp.max_middle_padding_len == want_mid &&
               tp.max_end_padding_len == want_end &&
               tp.low_entropy_mode == want_le_mode &&
               tp.low_entropy_enabled == (want_le_mode != 0) &&
               tp.low_entropy_mask_rotation == want_rot);
}

static void test_resolve(void) {
    mieru_traffic_pattern_raw_t raw;
    tp_guarded_t guard, snap;
    mieru_traffic_pattern_t tp;
    char err[128];
    int i;

    /* Expected values computed independently with Python hashlib.sha256. */
    check_resolved_for_seed(42, 0, 1, 0, 12, 12, 82, 255, 0, 240);
    check_resolved_for_seed(42, 1, 2, 0, 9, 12, 82, 115, 3, 240);
    check_resolved_for_seed(7, 0, 1, 1, 11, 12, 108, 255, 0, 112);
    check_resolved_for_seed(123456, 1, 1, 1, 5, 7, 0, 48, 2, 8);
    check_resolved_for_seed(-99, 0, 2, 1, 9, 9, 0, 255, 0, 48);

    /* Default seed path uses FixedIntVH(INT32_MAX, "3.41.0"). */
    {
        mieru_traffic_pattern_t def_seed_tp, explicit_seed_tp;
        memset(&raw, 0, sizeof(raw));
        raw.has_unlock_all = 1;
        raw.unlock_all = 1;
        check_long("resolve implicit host seed rc",
                   mieru_traffic_pattern_resolve(&raw, &def_seed_tp, err, sizeof(err)), 0);
        memset(&raw, 0, sizeof(raw));
        raw.has_seed = 1;
        raw.seed = (int32_t)mieru_fixed_int_vh_ver(INT32_MAX, "3.41.0");
        raw.has_unlock_all = 1;
        raw.unlock_all = 1;
        check_long("resolve explicit host seed rc",
                   mieru_traffic_pattern_resolve(&raw, &explicit_seed_tp, err, sizeof(err)), 0);
        check_true("default seed equals explicit FixedIntVH(3.41.0) seed",
                   memcmp(&def_seed_tp, &explicit_seed_tp, sizeof(tp)) == 0);
    }

    /* M1 independent golden vector: SHA256("example 3.41.0") -> 467270972. */
    check_long("FixedIntV(3.41.0) INT32_MAX example == 467270972",
               mieru_fixed_int_v_ver(INT32_MAX, "example", "3.41.0"), 467270972);
    check_long("legacy FixedIntV(3.36.0) INT32_MAX example unchanged (independent)",
               mieru_fixed_int_v(INT32_MAX, "example"), 678156448);
    check_long("FixedIntV_ver 3.36.0 matches legacy FixedIntV",
               mieru_fixed_int_v_ver(INT32_MAX, "example", "3.36.0"), 678156448);
    check_long("FixedIntV_ver n<=0 returns 0",
               mieru_fixed_int_v_ver(0, "example", "3.41.0"), 0);
    {
        mieru_traffic_pattern_t tp371;
        char rerr[128];
        memset(&raw, 0, sizeof(raw));
        raw.has_seed = 1;
        raw.seed = 467270972;
        check_long("resolve with seed 467270972 rc",
                   mieru_traffic_pattern_resolve(&raw, &tp371, rerr, sizeof(rerr)), 0);
        check_long("seed 467270972 default nonce_type is PRINTABLE(1)",
                   tp371.nonce_type, MIERU_NONCE_TYPE_PRINTABLE);
        check_long("seed 467270972 default min_len is 11", tp371.nonce_min_len, 11);
        check_long("seed 467270972 apply_to_all_udp is 1",
                   tp371.nonce_apply_to_all_udp, 1);
    }

    /* Explicit fields are never overwritten by implicit generation. */
    memset(&raw, 0, sizeof(raw));
    raw.has_seed = 1;
    raw.seed = 42;
    raw.has_unlock_all = 1;
    raw.unlock_all = 1;
    raw.nonce.has_type = 1;
    raw.nonce.type = MIERU_NONCE_TYPE_FIXED;
    raw.nonce.has_apply_to_all_udp = 1;
    raw.nonce.apply_to_all_udp = 1;
    raw.nonce.has_min_len = 1;
    raw.nonce.min_len = 4;
    raw.nonce.has_max_len = 1;
    raw.nonce.max_len = 4;
    raw.nonce.n_custom_prefixes = 2;
    raw.nonce.custom_prefixes[0].len = 2;
    raw.nonce.custom_prefixes[0].bytes[0] = 0xaa;
    raw.nonce.custom_prefixes[0].bytes[1] = 0xbb;
    raw.nonce.custom_prefixes[1].len = 0; /* empty hex string prefix */
    raw.padding.has_max_middle_len = 1;
    raw.padding.max_middle_len = 0;
    raw.padding.has_max_end_len = 1;
    raw.padding.max_end_len = 255;
    raw.low_entropy.has_mode = 1;
    raw.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_48;
    raw.low_entropy.has_mask_rotation = 1;
    raw.low_entropy.mask_rotation = 32;
    check_long("resolve explicit fields rc",
               mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
    check_true("resolve explicit fields preserved",
               tp.enabled == 1 && tp.nonce_type == MIERU_NONCE_TYPE_FIXED &&
               tp.nonce_apply_to_all_udp == 1 && tp.nonce_min_len == 4 &&
               tp.nonce_max_len == 4 && tp.nonce_n_fixed == 2 &&
               tp.nonce_fixed[0].len == 2 &&
               tp.nonce_fixed[0].bytes[0] == 0xaa &&
               tp.nonce_fixed[0].bytes[1] == 0xbb &&
               tp.nonce_fixed[1].len == 0 &&
               tp.max_middle_padding_len == 0 && tp.max_end_padding_len == 255 &&
               tp.low_entropy_enabled == 1 && tp.low_entropy_mode == 3 &&
               tp.low_entropy_mask_rotation == 32);

    /* Explicit deprecated 56 normalizes to 48. */
    raw.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_56;
    check_long("resolve explicit mode 56 rc",
               mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
    check_long("resolve explicit mode 56 normalized to 48", tp.low_entropy_mode, 3);
    check_long("resolve mode 56 still enables LE", tp.low_entropy_enabled, 1);

    /* Only max_len explicitly set and below implicit min_len clamps min_len. */
    for (i = 0; i < 32; i++) {
        memset(&raw, 0, sizeof(raw));
        raw.has_seed = 1;
        raw.seed = i;
        raw.nonce.has_max_len = 1;
        raw.nonce.max_len = 4;
        if (mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)) != 0 ||
            tp.nonce_min_len != 4 || tp.nonce_max_len != 4) {
            break;
        }
    }
    check_long("only max_len=4 clamps implicit min_len to max_len (seeds 0..31)", i, 32);

    /* Failure never modifies out and never overflows trailing guard. */
    memset(&guard, 0, sizeof(guard));
    memset(&guard.value, 0x5A, sizeof(guard.value));
    fill_guard(guard.guard, sizeof(guard.guard));
    snap = guard;
    memset(&raw, 0, sizeof(raw));
    raw.low_entropy.has_mode = 1;
    raw.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_ASCII;
    check_long("resolve ASCII fails", mieru_traffic_pattern_resolve(
                   &raw, &guard.value, err, sizeof(err)), -1);
    check_true("resolve failure leaves out untouched and guard intact",
               memcmp(&guard, &snap, sizeof(guard)) == 0);
    check_long("resolve NULL raw fails",
               mieru_traffic_pattern_resolve(NULL, &guard.value, err, sizeof(err)), -1);
    check_long("resolve NULL out fails cleanly",
               mieru_traffic_pattern_resolve(&raw, NULL, err, sizeof(err)), -1);

    /* Sweep 2000 seeds x unlock_all to prove implicit ranges. */
    for (i = 0; i < 2000; i++) {
        int ua;
        for (ua = 0; ua <= 1; ua++) {
            memset(&raw, 0, sizeof(raw));
            raw.has_seed = 1;
            raw.seed = (int32_t)(i * 7919 - 500000);
            raw.has_unlock_all = 1;
            raw.unlock_all = ua;
            if (mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)) != 0 ||
                tp.nonce_type > 2 /* never implicit FIXED */ ||
                tp.nonce_min_len > 12 || tp.nonce_max_len > 12 ||
                tp.nonce_min_len > tp.nonce_max_len ||
                (ua == 0 && (tp.nonce_min_len < 6 || tp.nonce_min_len > 12)) ||
                (ua == 0 && tp.nonce_type == 0) ||
                tp.low_entropy_mode > 3 ||
                (ua == 0 && (tp.low_entropy_mode != 0 || tp.low_entropy_enabled != 0)) ||
                (ua == 0 && tp.max_end_padding_len != 255)) {
                break;
            }
        }
        if (ua <= 1) break;
    }
    check_long("2000 seeds implicit ranges never emit FIXED/56/ASCII or invalid bounds", i, 2000);
}

static void test_validate_effective(void) {
    mieru_traffic_pattern_t tp;

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 2;
    check_long("effective enabled=2 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.enabled = 1;
    tp.max_middle_padding_len = 10;
    tp.max_end_padding_len = 20;
    tp.nonce_type = 4;
    check_long("effective nonce_type=4 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.nonce_type = 1;
    tp.nonce_min_len = 13;
    check_long("effective nonce_min_len=13 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.nonce_min_len = 4;
    tp.nonce_max_len = 12;
    tp.nonce_n_fixed = 33;
    check_long("effective nonce_n_fixed=33 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.nonce_n_fixed = 1;
    tp.nonce_fixed[0].len = 13;
    check_long("effective custom prefix len 13 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.nonce_fixed[0].len = 4;
    tp.low_entropy_enabled = 1;
    tp.low_entropy_mode = 5;
    check_long("effective LE mode 5 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.low_entropy_mode = 2;
    tp.low_entropy_mask_rotation = 17;
    check_long("effective bad rotation rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.low_entropy_mask_rotation = 240;
    check_long("effective valid config accepted",
               mieru_traffic_pattern_validate_effective(&tp), 0);
    /* M2 strict low_entropy_mode coupling. */
    tp.low_entropy_enabled = 0;
    tp.low_entropy_mode = 0;
    check_long("effective disabled LE with mode 0 accepted",
               mieru_traffic_pattern_validate_effective(&tp), 0);
    tp.low_entropy_mode = 1;
    check_long("effective disabled LE with nonzero mode rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.low_entropy_enabled = 1;
    tp.low_entropy_mode = 4;
    check_long("effective enabled LE with unnormalized mode 4 rejected",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.low_entropy_mode = 5;
    check_long("effective enabled LE with mode 5 rejected again",
               mieru_traffic_pattern_validate_effective(&tp), -1);
    for (int m = 1; m <= 3; m++) {
        tp.low_entropy_mode = (uint8_t)m;
        check_long("effective enabled LE modes 1..3 accepted",
                   mieru_traffic_pattern_validate_effective(&tp), 0);
    }
}

/* Independent protobuf wire + Base64 builder for wire-level edge cases. */
static size_t put_varint(uint8_t *out, uint64_t v) {
    size_t n = 0;
    do {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0) b |= 0x80u;
        out[n++] = b;
    } while (v != 0);
    return n;
}

static int encode_b64(const uint8_t *data, size_t len, char *out, size_t out_max) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, pos = 0;

    for (i = 0; i < len; i += 3) {
        size_t rem = len - i;
        uint32_t v = (uint32_t)data[i] << 16;
        if (rem > 1) v |= (uint32_t)data[i + 1] << 8;
        if (rem > 2) v |= data[i + 2];
        if (pos + 4 + 1 > out_max) return -1;
        out[pos++] = tbl[(v >> 18) & 63];
        out[pos++] = tbl[(v >> 12) & 63];
        out[pos++] = rem > 1 ? tbl[(v >> 6) & 63] : '=';
        out[pos++] = rem > 2 ? tbl[v & 63] : '=';
    }
    out[pos] = '\0';
    return (int)pos;
}

static void expect_b64_fail(const char *label, const char *b64, size_t b64_len) {
    raw_guarded_t g, snap;
    int frag = 7;

    memset(&g.value, 0x2B, sizeof(g.value));
    fill_guard(g.guard, sizeof(g.guard));
    snap = g;
    check_long(label, mieru_traffic_pattern_decode_base64(
                   b64, b64_len, &g.value, &frag, NULL, 0), -1);
    check_true("decode failure leaves out/frag unchanged and guard intact",
               memcmp(&g.value, &snap.value, sizeof(g.value)) == 0 &&
               memcmp(g.guard, snap.guard, sizeof(g.guard)) == 0 &&
               frag == 7);
}

static void expect_msg_fail(const char *label, const uint8_t *msg, size_t msg_len) {
    char b64[2048];
    check_long("encode test b64", encode_b64(msg, msg_len, b64, sizeof(b64)) >= 0, 1);
    expect_b64_fail(label, b64, strlen(b64));
}

static void test_decode_base64(void) {
    static const char complex_b64[] =
        "CMef/////////wEQARoECAEQKiIuCAMQARgCIAwqACoIZGVhZEJFRUYqGDAwMTEy"
        "MjMzNDQ1NTY2Nzc4ODk5YWFiYioECBEQADIFCAMQ8AGQA+cHmQMBAQEBAQEBAaID"
        "CHVua25vd24hrQMCAgIC";
    static const uint8_t expected_p3[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
    };
    static const char too_many_hex_b64[] =
        "IoQBKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAwKgIwMCoCMDAqAjAw";
    mieru_traffic_pattern_raw_t raw, expected_raw;
    mieru_traffic_pattern_t tp;
    char b64[2048], err[256];
    uint8_t msg[512];
    size_t mlen, i;
    int frag;

    check_long("decode complex python-generated protobuf+b64",
               mieru_traffic_pattern_decode_base64(
                   complex_b64, strlen(complex_b64), &raw, &frag, err, sizeof(err)), 0);
    check_long("complex seed has_seed", raw.has_seed, 1);
    check_long("complex seed value (-12345)", raw.seed, -12345);
    check_long("complex unlockAll", raw.unlock_all, 1);
    check_long("complex tcpFragment.enable -> frag flag", frag, 1);
    check_true("complex nonce fields", raw.nonce.has_type &&
               raw.nonce.type == 3 && raw.nonce.has_apply_to_all_udp &&
               raw.nonce.apply_to_all_udp == 1 && raw.nonce.has_min_len &&
               raw.nonce.min_len == 2 && raw.nonce.has_max_len &&
               raw.nonce.max_len == 12 && raw.nonce.n_custom_prefixes == 3);
    check_long("complex prefix[0] empty string", raw.nonce.custom_prefixes[0].len, 0);
    check_true("complex prefix[1] deadBEEF",
               raw.nonce.custom_prefixes[1].len == 4 &&
               raw.nonce.custom_prefixes[1].bytes[0] == 0xde &&
               raw.nonce.custom_prefixes[1].bytes[3] == 0xef);
    check_true("complex prefix[2] 12 bytes",
               raw.nonce.custom_prefixes[2].len == 12 &&
               memcmp(raw.nonce.custom_prefixes[2].bytes, expected_p3, 12) == 0);
    check_true("complex padding explicit 17 / 0", raw.padding.has_max_middle_len &&
               raw.padding.max_middle_len == 17 && raw.padding.has_max_end_len &&
               raw.padding.max_end_len == 0);
    check_true("complex lowEntropy mode 3 rotation 240",
               raw.low_entropy.has_mode && raw.low_entropy.mode == 3 &&
               raw.low_entropy.has_mask_rotation &&
               raw.low_entropy.mask_rotation == 240);
    check_long("complex decoded raw passes validate",
               mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    check_long("complex decoded raw resolves",
               mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
    check_true("complex resolved honors explicit 0 end padding & custom fields",
               tp.nonce_type == 3 && tp.max_middle_padding_len == 17 &&
               tp.max_end_padding_len == 0 && tp.nonce_n_fixed == 3 &&
               tp.low_entropy_mode == 3 && tp.low_entropy_mask_rotation == 240);

    /* tcp_fragment_enabled == NULL is allowed. */
    check_long("decode with NULL tcp_fragment_enabled",
               mieru_traffic_pattern_decode_base64(
                   "GgIIAQ==", 8, &raw, NULL, NULL, 0), 0);
    frag = 0;
    check_long("decode tcpFragment.enable=true with frag ptr",
               mieru_traffic_pattern_decode_base64(
                   "GgIIAQ==", 8, &raw, &frag, NULL, 0), 0);
    check_long("decode tcpFragment.enable=true sets frag=1", frag, 1);

    /* Empty base64 -> empty raw message -> resolves with defaults. */
    frag = 1;
    memset(&raw, 0xFF, sizeof(raw));
    check_long("decode empty base64", mieru_traffic_pattern_decode_base64(
                   "", 0, &raw, &frag, NULL, 0), 0);
    check_long("empty raw has_seed=0 frag=0", raw.has_seed || frag, 0);
    check_long("empty raw resolves",
               mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
    check_long("empty raw resolves enabled", tp.enabled, 1);

    check_long("decode unknown_only_b64",
               mieru_traffic_pattern_decode_base64("kAMB", 4, &raw, &frag, NULL, 0), 0);
    check_long("unknown_only has_seed=0", raw.has_seed, 0);

    /* Known field number with wrong (but skippable) wire type is skipped. */
    {
        uint8_t wrong_wt[] = {0x0A, 0x02, 0x01, 0x02}; /* field 1 wire type 2 */
        encode_b64(wrong_wt, sizeof(wrong_wt), b64, sizeof(b64));
        check_long("seed field with wire type 2 skipped",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw,
                                                       &frag, NULL, 0), 0);
        check_long("wrong wire type skipped has_seed=0", raw.has_seed, 0);
    }

    /* ASCII mode 5 decodes on wire but fails validate. */
    check_long("decode ascii_b64 wire ok",
               mieru_traffic_pattern_decode_base64("MgIIBQ==", 8, &raw, NULL, NULL, 0), 0);
    check_long("ascii_b64 mode decoded as 5", raw.low_entropy.mode, 5);
    check_long("ascii_b64 fails validate",
               mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);

    /* Over-32 custom hex strings rejected at decode time. */
    expect_b64_fail("reject 33 customHexStrings in protobuf",
                    too_many_hex_b64, strlen(too_many_hex_b64));

    /* Strict base64 failures. */
    expect_b64_fail("reject len%4 != 0", "AAA", 3);
    expect_b64_fail("reject leading =", "=AAA", 4);
    expect_b64_fail("reject interior =", "A=AA", 4);
    expect_b64_fail("reject interior padding with data after", "AA==AAAA", 8);
    expect_b64_fail("reject three =", "A===", 4);
    expect_b64_fail("reject url-safe -", "AA-A", 4);
    expect_b64_fail("reject url-safe _", "AA_A", 4);
    expect_b64_fail("reject newline", "AA\nA", 4);
    expect_b64_fail("reject space", "AA A", 4);
    expect_b64_fail("reject NULL with len 4", NULL, 4);

    /* Malformed protobuf wire encodings. */
    {
        uint8_t zero_tag[] = {0x00};
        uint8_t wt3[] = {0x1B, 0x00};              /* field 3 wire type 3 */
        uint8_t wt4[] = {0x0C};                    /* wire type 4 */
        uint8_t wt6[] = {0x0E};                    /* wire type 6 */
        uint8_t wt7[] = {0x0F};                    /* wire type 7 */
        uint8_t unterm[] = {0x08, 0x80};           /* truncated varint */
        uint8_t overflow_varint[] = {0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                     0xFF, 0xFF, 0xFF, 0x02}; /* 10th byte 2 */
        uint8_t long_varint12[] = {0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
                                    0x80, 0x80, 0x80, 0x80, 0x00};
        uint8_t len_oob[] = {0x1A, 0x0A, 0x01, 0x02}; /* outer len 10, 2 avail */
        uint8_t sub_len_oob[] = {0x22, 0x05, 0x08, 0x01}; /* nonce len 5 > outer */
        uint8_t fixed64_trunc[] = {0x09, 0x01, 0x02, 0x03};
        uint8_t fixed32_trunc[] = {0x0D, 0x01};

        expect_msg_fail("reject field number 0", zero_tag, sizeof(zero_tag));
        expect_msg_fail("reject wire type 3 (group)", wt3, sizeof(wt3));
        expect_msg_fail("reject wire type 4 (end group)", wt4, sizeof(wt4));
        expect_msg_fail("reject wire type 6", wt6, sizeof(wt6));
        expect_msg_fail("reject wire type 7", wt7, sizeof(wt7));
        expect_msg_fail("reject truncated varint", unterm, sizeof(unterm));
        expect_msg_fail("reject overflowing varint 10th byte > 1",
                        overflow_varint, sizeof(overflow_varint));
        expect_msg_fail("reject 12-byte varint", long_varint12, sizeof(long_varint12));
        expect_msg_fail("reject length-delimited length past end", len_oob, sizeof(len_oob));
        expect_msg_fail("reject nested message length past outer", sub_len_oob, sizeof(sub_len_oob));
        expect_msg_fail("reject truncated fixed64", fixed64_trunc, sizeof(fixed64_trunc));
        expect_msg_fail("reject truncated fixed32", fixed32_trunc, sizeof(fixed32_trunc));
    }

    /* Invalid customHexStrings inside valid wire envelope. */
    {
        static const char *bad_hex[] = {"a", "zz", "0x00", "00112233445566778899aabbcc"};
        size_t k;
        for (k = 0; k < sizeof(bad_hex) / sizeof(bad_hex[0]); k++) {
            const char *hx = bad_hex[k];
            size_t hl = strlen(hx);
            /* NoncePattern field 5 (len-delimited string) */
            uint8_t nonce_sub[64];
            size_t nl = 0;
            nonce_sub[nl++] = (uint8_t)((5 << 3) | 2);
            nl += put_varint(nonce_sub + nl, hl);
            memcpy(nonce_sub + nl, hx, hl);
            nl += hl;
            mlen = 0;
            msg[mlen++] = 0x22; /* TrafficPattern field 4 */
            mlen += put_varint(msg + mlen, nl);
            memcpy(msg + mlen, nonce_sub, nl);
            mlen += nl;
            snprintf(err, sizeof(err), "decode rejects hex item %s", hx);
            expect_msg_fail(err, msg, mlen);
        }
    }

    /* tcpFragment.enable=false after true inside separate submessages: first
     * true sets flag; explicit false alone leaves flag 0. */
    {
        /* field 3 msg: {field 1 = 0, field 2 maxSleepMs = 5} */
        uint8_t tpf_only_false[] = {0x1A, 0x04, 0x08, 0x00, 0x10, 0x05};
        encode_b64(tpf_only_false, sizeof(tpf_only_false), b64, sizeof(b64));
        frag = 0;
        check_long("tcpFragment.enable=false decodes ok",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw,
                                                       &frag, NULL, 0), 0);
        check_long("tcpFragment.enable=false leaves frag=0", frag, 0);
    }

    /* M4 field number > 2^29-1 and 64-bit tag truncation collision. */
    expect_b64_fail("reject field number 2^32+1 truncation collision (iICAgIABKg==)",
                    "iICAgIABKg==", strlen("iICAgIABKg=="));
    {
        uint8_t msgbuf[64];
        size_t ml;
        /* fnum = 0x20000000 (2^29), wire type 0 varint 1 -> reject. */
        ml = 0;
        ml += put_varint(msgbuf + ml, (UINT64_C(0x20000000) << 3) | 0);
        msgbuf[ml++] = 0x01;
        expect_msg_fail("reject fnum 2^29 (just above max)", msgbuf, ml);
        /* Nested NoncePattern submessage with overflowing field number. */
        {
            uint8_t sub[32];
            size_t sl = 0, outer = 0;
            sl += put_varint(sub + sl, (UINT64_C(0x20000000) << 3) | 0);
            sub[sl++] = 0x01;
            msgbuf[outer++] = 0x22; /* field 4 len-delimited */
            outer += put_varint(msgbuf + outer, sl);
            memcpy(msgbuf + outer, sub, sl);
            outer += sl;
            expect_msg_fail("reject nested NoncePattern field number 2^29", msgbuf, outer);
            /* Nested field number 2^32 + 1 truncation collision. */
            sl = 0; outer = 0;
            sl += put_varint(sub + sl, ((UINT64_C(1) << 32) + 1) * 8);
            sub[sl++] = 0x03;
            msgbuf[outer++] = 0x22;
            outer += put_varint(msgbuf + outer, sl);
            memcpy(msgbuf + outer, sub, sl);
            outer += sl;
            expect_msg_fail("reject nested fnum 2^32+1 collision", msgbuf, outer);
        }
        /* Boundary fnum = 2^29 - 1 (0x1fffffff) is legal unknown field -> accept. */
        ml = 0;
        ml += put_varint(msgbuf + ml, (UINT64_C(0x1fffffff) << 3) | 0);
        msgbuf[ml++] = 0x01;
        encode_b64(msgbuf, ml, b64, sizeof(b64));
        check_long("max legal field number 2^29-1 unknown field accepted",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw,
                                                       &frag, NULL, 0), 0);
        check_long("unknown max field number does not set has_seed", raw.has_seed, 0);
    }

    /* L2 empty base64 with NULL pointer and b64_len 0 (and pre-set frag=1). */
    memset(&raw, 0xAB, sizeof(raw));
    frag = 1;
    check_long("decode NULL b64 with len 0 succeeds without NULL arithmetic",
               mieru_traffic_pattern_decode_base64(NULL, 0, &raw, &frag, NULL, 0), 0);
    check_long("decode NULL/0 raw has_seed cleared and frag reset to 0",
               raw.has_seed || frag, 0);

    /* L3 tcpFragment.enable last-one-wins across submessages and within one. */
    frag = 99;
    check_long("decode true-then-false tcpFragment",
               mieru_traffic_pattern_decode_base64("GgIIARoCCAA=", strlen("GgIIARoCCAA="), &raw, &frag, NULL, 0), 0);
    check_long("tcpFragment true then false -> frag 0", frag, 0);
    check_long("decode false-then-true tcpFragment",
               mieru_traffic_pattern_decode_base64("GgIIABoCCAE=", strlen("GgIIABoCCAE="), &raw, &frag, NULL, 0), 0);
    check_long("tcpFragment false then true -> frag 1", frag, 1);
    {
        uint8_t tf_sub[] = {0x1A, 0x04, 0x08, 0x01, 0x08, 0x00};
        encode_b64(tf_sub, sizeof(tf_sub), b64, sizeof(b64));
        frag = 7;
        check_long("decode duplicate enable inside one TCPFragment",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
        check_long("duplicate enable inside submessage last-one-wins 0", frag, 0);
        uint8_t tf_sub2[] = {0x1A, 0x04, 0x08, 0x00, 0x08, 0x01};
        encode_b64(tf_sub2, sizeof(tf_sub2), b64, sizeof(b64));
        frag = 0;
        check_long("decode duplicate enable reverse inside one TCPFragment",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
        check_long("duplicate enable inside submessage last-one-wins 1", frag, 1);
    }

    /* Truncation sweep of complex wire message: never crash, never mutate on
     * error, and canary guard stays intact (ASan/UBSan checked). */
    {
        int trunc_ok = 1;
        int accepted_prefixes = 0;
        mlen = 0;
        msg[mlen++] = 0x08;
        mlen += put_varint(msg + mlen, (uint64_t)(int64_t)(-12345));
        msg[mlen++] = 0x10; msg[mlen++] = 0x01;
        msg[mlen++] = 0x1A; msg[mlen++] = 0x02; msg[mlen++] = 0x08; msg[mlen++] = 0x01;
        msg[mlen++] = 0x22; msg[mlen++] = 0x03; msg[mlen++] = 0x08; msg[mlen++] = 0x03;
        msg[mlen++] = 0x18; msg[mlen++] = 0x07;
        for (i = 0; i < mlen; i++) {
            encode_b64(msg, i, b64, sizeof(b64));
            memset(&raw, 0x44, sizeof(raw));
            expected_raw = raw;
            if (mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw,
                                                    &frag, err, sizeof(err)) != 0) {
                if (memcmp(&raw, &expected_raw, sizeof(raw)) != 0) trunc_ok = 0;
            } else {
                accepted_prefixes++;
            }
        }
        check_true("all truncated prefixes leave out unchanged on error", trunc_ok);
        check_long("clean field-boundary prefixes accepted as valid protobuf",
                   accepted_prefixes >= 2, 1);
    }
}

static void test_tcp_fragment_validate_and_effective(void) {
    mieru_traffic_pattern_raw_t raw;
    mieru_traffic_pattern_t tp;
    char err[128];
    int v;

    mieru_traffic_pattern_init_default(&tp);
    check_long("init tcp_fragment_enabled=0", tp.tcp_fragment_enabled, 0);
    check_long("init tcp_fragment_target=0", tp.tcp_fragment_target, 0);
    check_long("init tcp_fragment_max_sleep_ms=0", tp.tcp_fragment_max_sleep_ms, 0);
    check_long("init tcp_fragment_max_fragments=0", tp.tcp_fragment_max_fragments, 0);
    check_long("init tcp_fragment_min_len=0", tp.tcp_fragment_min_len, 0);
    check_long("init tcp_fragment_max_len=0", tp.tcp_fragment_max_len, 0);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_enable = 1;
    raw.tcp_fragment.enable = 1;
    raw.tcp_fragment.max_sleep_ms = -1;
    raw.tcp_fragment.target = 99;
    raw.tcp_fragment.min_len = 9999;
    raw.tcp_fragment.max_len = -5;
    raw.tcp_fragment.max_fragments = 1;
    check_long("raw unset tcp fields ignore backing",
               mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_max_sleep_ms = 1;
    raw.tcp_fragment.max_sleep_ms = 0;
    check_long("raw max_sleep_ms 0 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.max_sleep_ms = 100;
    check_long("raw max_sleep_ms 100 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.max_sleep_ms = -1;
    check_long("raw max_sleep_ms -1 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
    raw.tcp_fragment.max_sleep_ms = 101;
    check_long("raw max_sleep_ms 101 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_target = 1;
    raw.tcp_fragment.target = 0;
    check_long("raw target 0 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.target = 1;
    check_long("raw target 1 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.target = 2;
    check_long("raw target 2 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
    raw.tcp_fragment.target = -1;
    check_long("raw target -1 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_min_len = 1;
    raw.tcp_fragment.min_len = 0;
    check_long("raw min_len 0 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.min_len = 1024;
    check_long("raw min_len 1024 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.min_len = -1;
    check_long("raw min_len -1 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
    raw.tcp_fragment.min_len = 1025;
    check_long("raw min_len 1025 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_max_len = 1;
    raw.tcp_fragment.max_len = 0;
    check_long("raw max_len 0 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.max_len = 1024;
    check_long("raw max_len 1024 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.max_len = -1;
    check_long("raw max_len -1 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
    raw.tcp_fragment.max_len = 1025;
    check_long("raw max_len 1025 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_min_len = 1;
    raw.tcp_fragment.has_max_len = 1;
    raw.tcp_fragment.min_len = 100;
    raw.tcp_fragment.max_len = 100;
    check_long("raw min==max 100 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.min_len = 101;
    check_long("raw min 101 > max 100 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
    raw.tcp_fragment.min_len = 100;
    raw.tcp_fragment.max_len = 0;
    check_long("raw min 100 max 0 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);
    raw.tcp_fragment.min_len = 0;
    raw.tcp_fragment.max_len = 100;
    check_long("raw min 0 max 100 ok", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), 0);

    memset(&raw, 0, sizeof(raw));
    raw.tcp_fragment.has_max_fragments = 1;
    for (v = 0; v <= 17; v++) {
        int want = (v == 0 || (v >= 2 && v <= 16)) ? 0 : -1;
        raw.tcp_fragment.max_fragments = v;
        if (mieru_traffic_pattern_validate(&raw, err, sizeof(err)) != want) {
            check_long("raw max_fragments range failed at v", v, want);
            break;
        }
    }
    check_long("raw max_fragments 0..17 checked", v, 18);
    raw.tcp_fragment.max_fragments = -1;
    check_long("raw max_fragments -1 rejected", mieru_traffic_pattern_validate(&raw, err, sizeof(err)), -1);
}


static void test_tcp_fragment_effective(void) {
    mieru_traffic_pattern_t tp;

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = 1;
    tp.tcp_fragment_max_sleep_ms = 50;
    tp.tcp_fragment_min_len = 8;
    tp.tcp_fragment_max_len = 64;
    tp.tcp_fragment_max_fragments = 4;
    check_long("eff valid tcp fields accepted",
               mieru_traffic_pattern_validate_effective(&tp), 0);

    tp.tcp_fragment_enabled = 2;
    check_long("eff tcp enabled 2 rejected", mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.tcp_fragment_enabled = 1;

    tp.tcp_fragment_target = 2;
    check_long("eff tcp target 2 rejected", mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.tcp_fragment_target = 0;
    check_long("eff tcp target 0 accepted", mieru_traffic_pattern_validate_effective(&tp), 0);
    tp.tcp_fragment_target = 1;

    tp.tcp_fragment_max_sleep_ms = 100;
    check_long("eff max_sleep 100 accepted", mieru_traffic_pattern_validate_effective(&tp), 0);
    tp.tcp_fragment_max_sleep_ms = 101;
    check_long("eff max_sleep 101 rejected", mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.tcp_fragment_max_sleep_ms = 50;

    tp.tcp_fragment_min_len = 1024;
    tp.tcp_fragment_max_len = 1024;
    check_long("eff min/max 1024 accepted", mieru_traffic_pattern_validate_effective(&tp), 0);
    tp.tcp_fragment_min_len = 1025;
    check_long("eff min 1025 rejected", mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.tcp_fragment_min_len = 8;

    tp.tcp_fragment_max_len = 1025;
    check_long("eff max 1025 rejected", mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.tcp_fragment_max_len = 64;

    tp.tcp_fragment_min_len = 100;
    tp.tcp_fragment_max_len = 50;
    check_long("eff min>max both>0 rejected", mieru_traffic_pattern_validate_effective(&tp), -1);
    tp.tcp_fragment_max_len = 0;
    check_long("eff min>0 max=0 accepted", mieru_traffic_pattern_validate_effective(&tp), 0);
    tp.tcp_fragment_min_len = 0;
    tp.tcp_fragment_max_len = 50;
    check_long("eff min=0 max>0 accepted", mieru_traffic_pattern_validate_effective(&tp), 0);
    tp.tcp_fragment_min_len = 8;
}

static void check_tf_resolved(int32_t seed, int ua, int en, int ms, int target,
                              int min_l, int max_l, int max_f) {
    mieru_traffic_pattern_raw_t raw;
    mieru_traffic_pattern_t tp;
    char err[128];
    char label[128];

    memset(&raw, 0, sizeof(raw));
    raw.has_seed = 1;
    raw.seed = seed;
    raw.has_unlock_all = 1;
    raw.unlock_all = ua;
    check_long("resolve tf rc", mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
    snprintf(label, sizeof(label), "tf golden seed=%d ua=%d", (int)seed, ua);
    check_true(label, tp.tcp_fragment_enabled == en &&
               tp.tcp_fragment_max_sleep_ms == ms &&
               tp.tcp_fragment_target == target &&
               tp.tcp_fragment_min_len == min_l &&
               tp.tcp_fragment_max_len == max_l &&
               tp.tcp_fragment_max_fragments == max_f);
}

static void test_tcp_fragment_resolve(void) {
    /* Expected tuples independently computed with Python hashlib.sha256. */
    check_tf_resolved(42, 0, 0, 0, 1, 0, 0, 0);
    check_tf_resolved(42, 1, 1, 55, 1, 50, 62, 5);
    check_tf_resolved(7, 0, 0, 0, 1, 0, 0, 0);
    check_tf_resolved(7, 1, 1, 92, 1, 29, 38, 3);
    check_tf_resolved(123456, 1, 1, 2, 1, 47, 88, 5);
    check_tf_resolved(-99, 1, 1, 59, 1, 47, 57, 0);

    /* Explicit max_len=10 clamps implicit min_len upper bound to 10. */
    {
        mieru_traffic_pattern_raw_t raw;
        mieru_traffic_pattern_t tp;
        char err[128];
        int i, max_seen = -1;
        for (i = 0; i < 200; i++) {
            memset(&raw, 0, sizeof(raw));
            raw.has_seed = 1;
            raw.seed = i;
            raw.has_unlock_all = 1;
            raw.unlock_all = 1;
            raw.tcp_fragment.has_max_len = 1;
            raw.tcp_fragment.max_len = 10;
            if (mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)) != 0) {
                check_long("resolve with explicit max_len=10 rc", 1, 0);
                return;
            }
            if (tp.tcp_fragment_min_len > 10 || tp.tcp_fragment_max_len != 10) {
                check_long("explicit max_len=10 bound violated at seed", i, -1);
                return;
            }
            if ((int)tp.tcp_fragment_min_len > max_seen) max_seen = tp.tcp_fragment_min_len;
        }
        check_true("explicit max_len=10 reaches varied min_len values", max_seen >= 5);
    }
    /* Explicit max_len=10 Python exact tuple. */
    {
        mieru_traffic_pattern_raw_t raw;
        mieru_traffic_pattern_t tp;
        char err[128];
        memset(&raw, 0, sizeof(raw));
        raw.has_seed = 1; raw.seed = 42;
        raw.has_unlock_all = 1; raw.unlock_all = 1;
        raw.tcp_fragment.has_max_len = 1; raw.tcp_fragment.max_len = 10;
        check_long("resolve seed 42 max_len=10 rc",
                   mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
        check_true("seed 42 max_len=10 tuple matches Python (1,55,1,3,10,5)",
                   tp.tcp_fragment_enabled == 1 && tp.tcp_fragment_max_sleep_ms == 55 &&
                   tp.tcp_fragment_target == 1 && tp.tcp_fragment_min_len == 3 &&
                   tp.tcp_fragment_max_len == 10 && tp.tcp_fragment_max_fragments == 5);
    }

    /* Explicit min_len=200 raises implicit max_len upper bound to 400. */
    {
        mieru_traffic_pattern_raw_t raw;
        mieru_traffic_pattern_t tp;
        char err[128];
        int i;
        for (i = 0; i < 200; i++) {
            memset(&raw, 0, sizeof(raw));
            raw.has_seed = 1;
            raw.seed = i;
            raw.has_unlock_all = 1;
            raw.unlock_all = 1;
            raw.tcp_fragment.has_min_len = 1;
            raw.tcp_fragment.min_len = 200;
            if (mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)) != 0 ||
                tp.tcp_fragment_min_len != 200 || tp.tcp_fragment_max_len < 200 ||
                tp.tcp_fragment_max_len > 400) {
                check_long("explicit min_len=200 implicit max bound violated at seed", i, -1);
                return;
            }
        }
        check_long("explicit min_len=200 implicit max in [200,400] 200 seeds", i, 200);

        raw.seed = 42;
        check_long("resolve seed 42 min_len=200 rc",
                   mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
        check_long("seed 42 min_len=200 implicit max_len matches Python 386",
                   tp.tcp_fragment_max_len, 386);

        raw.seed = 7;
        raw.tcp_fragment.min_len = 1000;
        check_long("resolve seed 7 min_len=1000 rc",
                   mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
        check_true("seed 7 min_len=1000 implicit max_len clamped to [1000,1024] (Python 1011)",
                   tp.tcp_fragment_min_len == 1000 && tp.tcp_fragment_max_len == 1011);
    }

    /* Explicit fields preserved with unlock_all=0; sweep 2000 seeds for ranges. */
    {
        mieru_traffic_pattern_raw_t raw;
        mieru_traffic_pattern_t tp;
        char err[128];
        int i, ua, saw_mf_zero = 0, saw_mf_nonzero = 0;
        memset(&raw, 0, sizeof(raw));
        raw.has_seed = 1; raw.seed = 5;
        raw.has_unlock_all = 1; raw.unlock_all = 0;
        raw.tcp_fragment.has_enable = 1; raw.tcp_fragment.enable = 1;
        raw.tcp_fragment.has_max_sleep_ms = 1; raw.tcp_fragment.max_sleep_ms = 25;
        raw.tcp_fragment.has_target = 1; raw.tcp_fragment.target = 0;
        raw.tcp_fragment.has_min_len = 1; raw.tcp_fragment.min_len = 10;
        raw.tcp_fragment.has_max_len = 1; raw.tcp_fragment.max_len = 20;
        raw.tcp_fragment.has_max_fragments = 1; raw.tcp_fragment.max_fragments = 4;
        check_long("resolve explicit tcp fields rc",
                   mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)), 0);
        check_true("explicit tcp fields preserved under unlock_all=0",
                   tp.tcp_fragment_enabled == 1 && tp.tcp_fragment_max_sleep_ms == 25 &&
                   tp.tcp_fragment_target == 0 && tp.tcp_fragment_min_len == 10 &&
                   tp.tcp_fragment_max_len == 20 && tp.tcp_fragment_max_fragments == 4);

        for (i = 0; i < 2000; i++) {
            for (ua = 0; ua <= 1; ua++) {
                memset(&raw, 0, sizeof(raw));
                raw.has_seed = 1;
                raw.seed = (int32_t)(i * 6151 - 900000);
                raw.has_unlock_all = 1;
                raw.unlock_all = ua;
                if (mieru_traffic_pattern_resolve(&raw, &tp, err, sizeof(err)) != 0 ||
                    mieru_traffic_pattern_validate_effective(&tp) != 0 ||
                    tp.tcp_fragment_target != 1 ||
                    (ua == 0 && (tp.tcp_fragment_enabled != 0 || tp.tcp_fragment_max_sleep_ms != 0 ||
                                 tp.tcp_fragment_min_len != 0 || tp.tcp_fragment_max_len != 0 ||
                                 tp.tcp_fragment_max_fragments != 0)) ||
                    (ua == 1 && (tp.tcp_fragment_max_sleep_ms < 1 || tp.tcp_fragment_max_sleep_ms > 100 ||
                                 tp.tcp_fragment_min_len > 64 || tp.tcp_fragment_min_len > tp.tcp_fragment_max_len ||
                                 tp.tcp_fragment_max_len > 1024 ||
                                 !(tp.tcp_fragment_max_fragments == 0 ||
                                   (tp.tcp_fragment_max_fragments >= 2 && tp.tcp_fragment_max_fragments <= 8))))) {
                    printf("FAIL sweep tcp implicit seed=%d unlock_all=%d out of range\n",
                           (int)raw.seed, (int)ua);
                    check_true("tcp implicit 2000-seed sweep range", 0);
                    return;
                }
                if (ua == 1 && tp.tcp_fragment_max_fragments == 0) saw_mf_zero = 1;
                if (ua == 1 && tp.tcp_fragment_max_fragments != 0) saw_mf_nonzero = 1;
            }
        }
        check_true("2000 seeds x unlock_all implicit tcp ranges valid", i == 2000);
        check_true("implicit max_fragments produces both 0 and 2..8",
                   saw_mf_zero && saw_mf_nonzero);
    }
}

static void add_pb_varint_field(uint8_t *buf, size_t *pos, uint32_t field,
                                uint64_t val) {
    *pos += put_varint(buf + *pos, ((uint64_t)field << 3) | 0);
    *pos += put_varint(buf + *pos, val);
}

static size_t wrap_tf_submsg(const uint8_t *sub, size_t sub_len,
                             uint8_t *outer) {
    size_t pos = 0;
    outer[pos++] = 0x1A;
    pos += put_varint(outer + pos, sub_len);
    memcpy(outer + pos, sub, sub_len);
    return pos + sub_len;
}

static void expect_tf_submsg_fail(const char *label, const uint8_t *sub,
                                  size_t sub_len) {
    uint8_t outer[512];
    char b64[2048];
    size_t olen = wrap_tf_submsg(sub, sub_len, outer);
    encode_b64(outer, olen, b64, sizeof(b64));
    expect_b64_fail(label, b64, strlen(b64));
}

static void test_tcp_fragment_decode(void) {
    mieru_traffic_pattern_raw_t raw;
    mieru_traffic_pattern_t tp;
    uint8_t sub[512], outer[1024];
    char b64[2048];
    size_t slen = 0, olen;
    int frag = -1;

    add_pb_varint_field(sub, &slen, 1, 1);
    add_pb_varint_field(sub, &slen, 2, 77);
    add_pb_varint_field(sub, &slen, 3, 0);
    add_pb_varint_field(sub, &slen, 4, 15);
    add_pb_varint_field(sub, &slen, 5, 90);
    add_pb_varint_field(sub, &slen, 6, 3);
    olen = wrap_tf_submsg(sub, slen, outer);
    check_long("encode all-6 tf b64", encode_b64(outer, olen, b64, sizeof(b64)) >= 0, 1);
    check_long("decode all 6 tf fields rc",
               mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
    check_long("all-6 frag flag out param", frag, 1);
    check_true("all-6 raw tcp_fragment fields exact",
               raw.tcp_fragment.has_enable && raw.tcp_fragment.enable == 1 &&
               raw.tcp_fragment.has_max_sleep_ms && raw.tcp_fragment.max_sleep_ms == 77 &&
               raw.tcp_fragment.has_target && raw.tcp_fragment.target == 0 &&
               raw.tcp_fragment.has_min_len && raw.tcp_fragment.min_len == 15 &&
               raw.tcp_fragment.has_max_len && raw.tcp_fragment.max_len == 90 &&
               raw.tcp_fragment.has_max_fragments && raw.tcp_fragment.max_fragments == 3);
    check_long("all-6 raw validate ok", mieru_traffic_pattern_validate(&raw, NULL, 0), 0);
    check_long("all-6 raw resolve ok",
               mieru_traffic_pattern_resolve(&raw, &tp, NULL, 0), 0);
    check_true("all-6 resolved effective matches explicit fields",
               tp.tcp_fragment_enabled == 1 && tp.tcp_fragment_max_sleep_ms == 77 &&
               tp.tcp_fragment_target == 0 && tp.tcp_fragment_min_len == 15 &&
               tp.tcp_fragment_max_len == 90 && tp.tcp_fragment_max_fragments == 3);
}

static void test_tcp_fragment_decode_edges(void) {
    mieru_traffic_pattern_raw_t raw;
    uint8_t sub1[64], sub2[64], full[256];
    char b64[2048];
    size_t l1 = 0, l2 = 0, fl = 0;
    int frag = 0;

    add_pb_varint_field(sub1, &l1, 1, 1);
    add_pb_varint_field(sub1, &l1, 4, 7);
    add_pb_varint_field(sub1, &l1, 5, 50);
    add_pb_varint_field(sub2, &l2, 4, 20);
    add_pb_varint_field(sub2, &l2, 4, 33);
    add_pb_varint_field(sub2, &l2, 1, 0);
    add_pb_varint_field(sub2, &l2, 6, 8);
    fl = wrap_tf_submsg(sub1, l1, full);
    fl += wrap_tf_submsg(sub2, l2, full + fl);
    encode_b64(full, fl, b64, sizeof(b64));
    check_long("decode merged tf submessages rc",
               mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
    check_true("merge preserves max_len and overwrites min_len=33",
               raw.tcp_fragment.has_min_len && raw.tcp_fragment.min_len == 33 &&
               raw.tcp_fragment.has_max_len && raw.tcp_fragment.max_len == 50 &&
               raw.tcp_fragment.has_max_fragments && raw.tcp_fragment.max_fragments == 8);
    check_true("merge last enable=0 clears frag flag and enable",
               raw.tcp_fragment.has_enable && raw.tcp_fragment.enable == 0 && frag == 0);

    l2 = 0;
    add_pb_varint_field(sub2, &l2, 3, 1);
    fl = wrap_tf_submsg(sub1, l1, full);
    fl += wrap_tf_submsg(sub2, l2, full + fl);
    encode_b64(full, fl, b64, sizeof(b64));
    frag = 0;
    check_long("decode second tf submessage without enable",
               mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
    check_true("omitted enable in later submsg keeps enable=1",
               raw.tcp_fragment.enable == 1 && frag == 1 &&
               raw.tcp_fragment.target == 1);

    {
        uint8_t neg_sub[64];
        size_t nl = 0;
        add_pb_varint_field(neg_sub, &nl, 4, (uint64_t)(int64_t)-1);
        fl = wrap_tf_submsg(neg_sub, nl, full);
        encode_b64(full, fl, b64, sizeof(b64));
        check_long("decode negative minLen wire ok",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
        check_long("negative minLen stored as -1", raw.tcp_fragment.min_len, -1);
        check_long("negative minLen rejected by validate",
                   mieru_traffic_pattern_validate(&raw, NULL, 0), -1);
    }

    {
        uint8_t wt_sub[64];
        size_t wl = 0;
        wt_sub[wl++] = 0x22; /* field 4 wire type 2 */
        wt_sub[wl++] = 0x02;
        wt_sub[wl++] = 0xAA;
        wt_sub[wl++] = 0xBB;
        add_pb_varint_field(wt_sub, &wl, 5, 44);
        fl = wrap_tf_submsg(wt_sub, wl, full);
        encode_b64(full, fl, b64, sizeof(b64));
        check_long("decode wrong wire type in tf skipped",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
        check_true("wrong wire type leaves has_min_len=0 and decodes max_len",
                   raw.tcp_fragment.has_min_len == 0 &&
                   raw.tcp_fragment.has_max_len && raw.tcp_fragment.max_len == 44);
    }
    /* Malformed field numbers inside TCPFragment leave outputs unchanged. */
    {
        uint8_t bad[64];
        size_t bl;

        bl = 0;
        bad[bl++] = 0x00; /* field number 0 */
        expect_tf_submsg_fail("tcp submsg field 0 rejected", bad, bl);

        bl = 0;
        bl += put_varint(bad + bl, (UINT64_C(0x20000000) << 3) | 0);
        bad[bl++] = 0x01;
        expect_tf_submsg_fail("tcp submsg fnum 2^29 rejected", bad, bl);

        bl = 0;
        bl += put_varint(bad + bl, ((UINT64_C(1) << 32) + 1) * 8);
        bad[bl++] = 0x03;
        expect_tf_submsg_fail("tcp submsg fnum 2^32+1 collision rejected", bad, bl);

        /* Boundary max field number 0x1fffffff is a legal unknown field. */
        bl = 0;
        bl += put_varint(bad + bl, (UINT64_C(0x1fffffff) << 3) | 0);
        bad[bl++] = 0x01;
        add_pb_varint_field(bad, &bl, 1, 1);
        fl = wrap_tf_submsg(bad, bl, full);
        encode_b64(full, fl, b64, sizeof(b64));
        memset(&raw, 0, sizeof(raw));
        check_long("tcp submsg max field number 0x1fffffff accepted",
                   mieru_traffic_pattern_decode_base64(b64, strlen(b64), &raw, &frag, NULL, 0), 0);
        check_true("max unknown field skipped and enable still parsed",
                   frag == 1 && raw.tcp_fragment.has_enable);
    }
}


static void test_tcp_fragment_bounds_and_split(void) {
    mieru_traffic_pattern_t tp;
    size_t min_l = 0, max_l = 0;
    int p, fw;

    check_long("split NULL tp", mieru_tcp_fragment_should_split(NULL, 3, 1), 0);
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.tcp_fragment_enabled = 0;
    for (p = 0; p <= 11; p++) {
        for (fw = 0; fw <= 1; fw++) {
            int got = mieru_tcp_fragment_should_split(&tp, (uint8_t)p, fw);
            check_long("disabled tcp fragment got == 0", got, 0);
        }
    }
    check_long("disabled tcp fragment matrix done p", p, 12);

    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_FIRST_WRITE;
    for (p = 0; p <= 11; p++) {
        for (fw = 0; fw <= 1; fw++) {
            int got = mieru_tcp_fragment_should_split(&tp, (uint8_t)p, fw);
            check_long("FIRST_WRITE should_split got == fw", got, fw);
        }
    }
    check_long("FIRST_WRITE matrix completed 12 protocols p", p, 12);

    tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_SESSION;
    for (p = 0; p <= 11; p++) {
        for (fw = 0; fw <= 1; fw++) {
            int got = mieru_tcp_fragment_should_split(&tp, (uint8_t)p, fw);
            int want = p >= MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
                           p <= MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE ? 1 : 0;
            check_long("SESSION should_split got == want", got, want);
        }
    }
    check_long("SESSION matrix completed 12 protocols p", p, 12);

    mieru_traffic_pattern_init_default(&tp);
    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_SESSION;
    check_long("tp.enabled=0 prevents split",
               mieru_tcp_fragment_should_split(&tp, 3, 1), 0);

    mieru_tcp_fragment_bounds(72, 0, 0, &min_l, &max_l);
    check_true("bounds (0,0) on 72 = (9,36)", min_l == 9 && max_l == 36);
    mieru_tcp_fragment_bounds(1, 0, 0, &min_l, &max_l);
    check_true("bounds (0,0) on 1 = (2,2)", min_l == 2 && max_l == 2);
    mieru_tcp_fragment_bounds(100, 0, 0, &min_l, &max_l);
    check_true("bounds (0,0) on 100 = (11,50)", min_l == 11 && max_l == 50);

    mieru_tcp_fragment_bounds(72, 0, 16, &min_l, &max_l);
    check_true("bounds (0,16) on 72 = (8,16)", min_l == 8 && max_l == 16);
    mieru_tcp_fragment_bounds(800, 0, 16, &min_l, &max_l);
    check_true("bounds (0,16) on 800 = (8,16)", min_l == 8 && max_l == 16);
    mieru_tcp_fragment_bounds(72, 0, 1, &min_l, &max_l);
    check_true("bounds (0,1) on 72 = (1,1)", min_l == 1 && max_l == 1);

    mieru_tcp_fragment_bounds(72, 12, 0, &min_l, &max_l);
    check_true("bounds (12,0) on 72 = (12,36)", min_l == 12 && max_l == 36);
    mieru_tcp_fragment_bounds(72, 50, 0, &min_l, &max_l);
    check_true("bounds (50,0) on 72 = (50,50)", min_l == 50 && max_l == 50);

    mieru_tcp_fragment_bounds(72, 8, 16, &min_l, &max_l);
    check_true("bounds (8,16) on 72 = (8,16)", min_l == 8 && max_l == 16);
    mieru_tcp_fragment_bounds(72, 20, 10, &min_l, &max_l);
    check_true("bounds (20,10) clamps max up to min = (20,20)", min_l == 20 && max_l == 20);

    mieru_tcp_fragment_bounds((size_t)100000000ULL, 0, 0, &min_l, &max_l);
    check_true("sqrt golden 100000000 -> (10001,50000000)", min_l == 10001u && max_l == 50000000u);
    mieru_tcp_fragment_bounds((size_t)100020001ULL, 0, 0, &min_l, &max_l);
    check_true("sqrt golden 100020001 -> (10002,50010000)", min_l == 10002u && max_l == 50010000u);
    mieru_tcp_fragment_bounds((size_t)100019999ULL, 0, 0, &min_l, &max_l);
    check_true("sqrt golden 100019999 -> (10001,50009999)", min_l == 10001u && max_l == 50009999u);
    mieru_tcp_fragment_bounds((size_t)4294967295ULL, 0, 0, &min_l, &max_l);
    check_true("sqrt golden 4294967295 -> (65536,2147483647)", min_l == 65536u && max_l == 2147483647u);
#if SIZE_MAX > UINT32_MAX
    mieru_tcp_fragment_bounds((size_t)4294967296ULL, 0, 0, &min_l, &max_l);
    check_true("sqrt golden 4294967296 -> (65537,2147483648)", min_l == 65537u && max_l == 2147483648u);
#endif
}


typedef struct {
    mieru_tcp_fragment_plan_t plan;
    uint8_t guard[32];
} plan_guard_t;

static int check_plan_ok(const char *label, const mieru_tcp_fragment_plan_t *p,
                         size_t total, uint16_t max_sleep) {
    size_t sum = 0, i;
    if (p == NULL || p->count < 1 || p->count > MIERU_TP_MAX_TCP_FRAGMENTS) {
        check_true("plan count must be in 1..MAX before indexing", 0);
        return 0;
    }
    for (i = 0; i < p->count; i++) {
        sum += p->lens[i];
        if (p->lens[i] == 0) {
            check_true(label, 0);
            return 0;
        }
        if (i + 1 < p->count) {
            if (max_sleep == 0) {
                if (p->sleep_ms[i] != 0) { check_true(label, 0); return 0; }
            } else if (p->sleep_ms[i] < 1 || p->sleep_ms[i] > max_sleep) {
                check_true(label, 0); return 0;
            }
        }
    }
    if (p->count < 1 || p->count > MIERU_TP_MAX_TCP_FRAGMENTS ||
        sum != total || p->sleep_ms[p->count - 1] != 0) {
        check_true(label, 0);
        return 0;
    }
    return 1;
}

static void test_tcp_fragment_build_plan(void) {
    mieru_traffic_pattern_t tp;
    mieru_tcp_fragment_plan_t plan;
    plan_guard_t pg, psnap;
    int i, sizes_i;

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = 1;
    tp.tcp_fragment_max_sleep_ms = 25;
    tp.tcp_fragment_min_len = 8;
    tp.tcp_fragment_max_len = 16;
    tp.tcp_fragment_max_fragments = 2;
    check_long("build_plan base tp effective valid",
               mieru_traffic_pattern_validate_effective(&tp), 0);

    memset(&pg, 0x3C, sizeof(pg));
    fill_guard(pg.guard, sizeof(pg.guard));
    pg.plan.count = 77;
    psnap = pg;
    check_long("plan total_len 0 returns -1",
               mieru_tcp_fragment_build_plan(&tp, 0, &pg.plan), -1);
    check_true("plan total_len 0 unchanged", memcmp(&pg, &psnap, sizeof(pg)) == 0);
    check_long("plan NULL tp returns -1",
               mieru_tcp_fragment_build_plan(NULL, 100, &pg.plan), -1);
    check_long("plan NULL plan returns -1",
               mieru_tcp_fragment_build_plan(&tp, 100, NULL), -1);

    {   /* Invalid effective tp variants leave plan untouched. */
        mieru_traffic_pattern_t bad = tp;
        bad.tcp_fragment_max_sleep_ms = 101;
        check_long("plan sleep_ms 101 returns -1",
                   mieru_tcp_fragment_build_plan(&bad, 100, &pg.plan), -1);
        bad = tp; bad.tcp_fragment_max_fragments = 1;
        check_long("plan max_fragments 1 returns -1",
                   mieru_tcp_fragment_build_plan(&bad, 100, &pg.plan), -1);
        bad = tp; bad.tcp_fragment_min_len = 20; bad.tcp_fragment_max_len = 10;
        check_long("plan min>max returns -1",
                   mieru_tcp_fragment_build_plan(&bad, 100, &pg.plan), -1);
        bad = tp; bad.tcp_fragment_target = 2;
        check_long("plan target 2 returns -1",
                   mieru_tcp_fragment_build_plan(&bad, 100, &pg.plan), -1);
        check_true("plan invalid tp leaves plan and guard intact",
                   memcmp(&pg, &psnap, sizeof(pg)) == 0);
    }

    check_long("plan total_len=1 rc", mieru_tcp_fragment_build_plan(&tp, 1, &plan), 0);
    check_true("plan total_len=1 single piece", plan.count == 1 && plan.lens[0] == 1 && plan.sleep_ms[0] == 0);

    tp.tcp_fragment_enabled = 0;
    check_long("plan disabled tcp_fragment rc", mieru_tcp_fragment_build_plan(&tp, 500, &plan), 0);
    check_true("plan disabled tcp_fragment single piece", plan.count == 1 && plan.lens[0] == 500);
    tp.tcp_fragment_enabled = 1;
    tp.enabled = 0;
    check_long("plan disabled tp.enabled rc", mieru_tcp_fragment_build_plan(&tp, 500, &plan), 0);
    check_true("plan disabled tp.enabled single piece", plan.count == 1 && plan.lens[0] == 500);
    tp.enabled = 1;

    /* maxFragments=2 with explicit min/max on 800 bytes. */
    for (i = 0; i < 100; i++) {
        check_long("plan 800 rc", mieru_tcp_fragment_build_plan(&tp, 800, &plan), 0);
        if (plan.count != 2 || plan.lens[0] < 8 || plan.lens[0] > 16 ||
            plan.lens[1] != 800 - plan.lens[0] || plan.sleep_ms[1] != 0 ||
            plan.sleep_ms[0] < 1 || plan.sleep_ms[0] > 25) {
            check_long("maxFragments=2 layout wrong at iter", i, -1);
            break;
        }
    }
    check_long("maxFragments=2 100 runs exact layout", i, 100);

    /* maxSleepMs == 0 gives zero sleeps. */
    tp.tcp_fragment_max_sleep_ms = 0;
    for (i = 0; i < 20; i++) {
        mieru_tcp_fragment_build_plan(&tp, 800, &plan);
        if (!check_plan_ok("plan maxSleep=0", &plan, 800, 0)) break;
    }
    check_long("plan maxSleep=0 all sleeps zero", i, 20);

    /* maxFragments=0 default 16 pieces on 1600 / 66000 with 1..1 sizes. */
    tp.tcp_fragment_min_len = 1;
    tp.tcp_fragment_max_len = 1;
    tp.tcp_fragment_max_sleep_ms = 10;
    tp.tcp_fragment_max_fragments = 0;
    for (sizes_i = 0; sizes_i < 2; sizes_i++) {
        size_t want = sizes_i == 0 ? 1600 : 66000;
        for (i = 0; i < 20; i++) {
            mieru_tcp_fragment_build_plan(&tp, want, &plan);
            if (!check_plan_ok("plan 1-byte cap pieces", &plan, want, 10) ||
                plan.count != 16 || plan.lens[15] != want - 15) {
                check_long("plan maxFragments=0 default 16 failed", (long)want, -1);
                return;
            }
        }
    }
    check_true("default maxFragments 16 produces 16 pieces with sum==total", 1);

    /* Diverse sizes and auto/explicit bounds. */
    {
        static const size_t totals[] = {2, 5, 72, 1600, 66000};
        int ok_all = 1;
        size_t si;
        for (si = 0; si < sizeof(totals) / sizeof(totals[0]); si++) {
            for (i = 0; i < 50; i++) {
                memset(&tp, 0, sizeof(tp));
                mieru_traffic_pattern_init_default(&tp);
                tp.enabled = 1;
                tp.tcp_fragment_enabled = 1;
                tp.tcp_fragment_target = (i % 2 == 0) ? 1 : 0;
                tp.tcp_fragment_max_sleep_ms = (uint16_t)(i % 3 == 0 ? 0 : (i % 2 == 0 ? 1 : 100));
                if (i % 4 == 0) {
                    tp.tcp_fragment_min_len = 0; tp.tcp_fragment_max_len = 0;
                } else if (i % 4 == 1) {
                    tp.tcp_fragment_min_len = 0; tp.tcp_fragment_max_len = 16;
                } else if (i % 4 == 2) {
                    tp.tcp_fragment_min_len = 100; tp.tcp_fragment_max_len = 0;
                } else {
                    tp.tcp_fragment_min_len = 100; tp.tcp_fragment_max_len = 120;
                }
                tp.tcp_fragment_max_fragments = (uint8_t)(i % 5 == 0 ? 0 : (2 + (i % 15)));
                if (mieru_traffic_pattern_validate_effective(&tp) != 0 ||
                    mieru_tcp_fragment_build_plan(&tp, totals[si], &plan) != 0 ||
                    !check_plan_ok("plan matrix", &plan, totals[si], tp.tcp_fragment_max_sleep_ms)) {
                    ok_all = 0;
                }
            }
        }
        check_true("plan matrix 5 sizes x 50 configs all invariants hold", ok_all);
    }
}

static void test_tcp_fragment_size_max_bounds_and_plan(void)
{
    mieru_traffic_pattern_t tp;
    mieru_tcp_fragment_plan_t plan;
    size_t mn = 0, mx = 0, sum = 0, i;

    mieru_tcp_fragment_bounds(SIZE_MAX, 0, 0, &mn, &mx);
    check_true("bounds SIZE_MAX max == SIZE_MAX/2", mx == SIZE_MAX / 2);
#if SIZE_MAX > UINT32_MAX
    check_true("bounds SIZE_MAX auto min == 2^32", mn == (size_t)4294967296ULL);
#endif
    mieru_tcp_fragment_bounds(SIZE_MAX - 1, 0, 0, &mn, &mx);
    check_true("bounds SIZE_MAX-1 max == (SIZE_MAX-1)/2", mx == (SIZE_MAX - 1) / 2);
#if SIZE_MAX > UINT32_MAX
    check_true("bounds SIZE_MAX-1 auto min == 2^32", mn == (size_t)4294967296ULL);
#endif
    mieru_tcp_fragment_bounds(SIZE_MAX, 0, 16, &mn, &mx);
    check_true("bounds SIZE_MAX cfg_max=16 gives (8,16)", mn == 8 && mx == 16);
    mieru_tcp_fragment_bounds(SIZE_MAX - 1, 64, 128, &mn, &mx);
    check_true("bounds SIZE_MAX-1 explicit (64,128)", mn == 64 && mx == 128);

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_FIRST_WRITE;
    tp.tcp_fragment_min_len = 64;
    tp.tcp_fragment_max_len = 128;
    tp.tcp_fragment_max_fragments = 4;
    tp.tcp_fragment_max_sleep_ms = 0;
    memset(&plan, 0, sizeof(plan));
    if (mieru_tcp_fragment_build_plan(&tp, SIZE_MAX, &plan) == 0) {
        check_plan_ok("plan SIZE_MAX explicit 64..128", &plan, SIZE_MAX, 0);
        check_long("plan SIZE_MAX count == 4", (long)plan.count, 4);
        if (plan.count == 4) {
            sum = plan.lens[0] + plan.lens[1] + plan.lens[2] + plan.lens[3];
            check_true("plan SIZE_MAX sum exact and leading pieces <=128",
                       sum == SIZE_MAX && plan.lens[0] >= 64 && plan.lens[0] <= 128 &&
                       plan.lens[1] >= 64 && plan.lens[1] <= 128 &&
                       plan.lens[2] >= 64 && plan.lens[2] <= 128 &&
                       plan.lens[3] > 128 && plan.sleep_ms[3] == 0);
        }
    } else {
        check_long("plan SIZE_MAX explicit 64..128 rc", -1, 0);
    }

    /* Auto bounds on SIZE_MAX-1: leading pieces <=1024 and sum exact. */
    tp.tcp_fragment_min_len = 0;
    tp.tcp_fragment_max_len = 1024;
    tp.tcp_fragment_max_fragments = 3;
    memset(&plan, 0, sizeof(plan));
    if (mieru_tcp_fragment_build_plan(&tp, SIZE_MAX - 1, &plan) == 0) {
        check_plan_ok("plan SIZE_MAX-1 cfg_max=1024", &plan, SIZE_MAX - 1, 0);
        if (plan.count >= 1 && plan.count <= MIERU_TP_MAX_TCP_FRAGMENTS) {
            sum = 0;
            for (i = 0; i < plan.count; i++) sum += plan.lens[i];
            check_true("plan SIZE_MAX-1 count<=3, sum==SIZE_MAX-1, leading <=1024",
                       plan.count <= 3 && sum == SIZE_MAX - 1 &&
                       plan.lens[0] <= 1024 && plan.lens[plan.count - 1] > 0);
        }
    } else {
        check_long("plan SIZE_MAX-1 cfg_max=1024 rc", -1, 0);
    }
}

int main(void) {
    test_init_and_hex();
    test_validate();
    test_resolve();
    test_validate_effective();
    test_decode_base64();
    test_tcp_fragment_validate_and_effective();
    test_tcp_fragment_effective();
    test_tcp_fragment_resolve();
    test_tcp_fragment_decode();
    test_tcp_fragment_decode_edges();
    test_tcp_fragment_bounds_and_split();
    test_tcp_fragment_build_plan();
    test_tcp_fragment_size_max_bounds_and_plan();

    if (failures != 0) {
        printf("%d traffic pattern test(s) failed\n", failures);
        return 1;
    }
    printf("all traffic pattern tests passed\n");
    return 0;
}
