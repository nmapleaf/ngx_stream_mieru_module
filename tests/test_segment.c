/* Tests for src/mieru_segment.c against mieru v3.36 pkg/protocol.
 * Golden scenarios are generated through wrappers injected into a private copy
 * of the upstream package; negative cases pin validation semantics.
 * main() returns non-zero on failure. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../src/mieru_segment.h"
#include "vectors/vectors.h"
#include "vectors/segment_vectors.c"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define PADDING_SAMPLES 10000
#ifdef HOST_NAME_MAX
#define TEST_HOSTNAME_BUFFER_LEN (HOST_NAME_MAX + 1)
#else
#define TEST_HOSTNAME_BUFFER_LEN (_POSIX_HOST_NAME_MAX + 1)
#endif

static int failures = 0;

static void check_long(const char *name, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld want %ld\n", name, got, want);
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

static void check_true(const char *name, int value) {
    if (!value) {
        printf("FAIL %s\n", name);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        size_t i;
        printf("FAIL %s\n  got  ", name);
        for (i = 0; i < len; i++) {
            printf("%02x", got[i]);
        }
        printf("\n  want ");
        for (i = 0; i < len; i++) {
            printf("%02x", want[i]);
        }
        printf("\n");
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void put_u16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static mieru_data_meta_t data_meta_from_vector(
    const gv_data_meta_vector_t *v) {
    mieru_data_meta_t m;
    memset(&m, 0, sizeof(m));
    m.protocol = v->protocol;
    m.low_entropy_mode = v->low_entropy_mode;
    m.timestamp_min = v->timestamp_min;
    m.session_id = v->session_id;
    m.seq = v->seq;
    m.unack_seq = v->unack_seq;
    m.window_size = v->window_size;
    m.fragment = v->fragment;
    m.prefix_len = v->prefix_len;
    m.payload_len = v->payload_len;
    m.suffix_len = v->suffix_len;
    m.le_mask = v->le_mask;
    m.le_extracted_len = v->le_extracted_len;
    m.le_mask_rotation = v->le_mask_rotation;
    return m;
}

static void check_session_fields(const char *base,
                                 const mieru_session_meta_t *got,
                                 const gv_session_meta_vector_t *want) {
    char name[256];
#define CHECK_SESSION_FIELD(field)                                             \
    do {                                                                       \
        snprintf(name, sizeof(name), "%s " #field, base);                    \
        check_long(name, (long)got->field, (long)want->field);                \
    } while (0)
    CHECK_SESSION_FIELD(protocol);
    CHECK_SESSION_FIELD(timestamp_min);
    CHECK_SESSION_FIELD(session_id);
    CHECK_SESSION_FIELD(seq);
    CHECK_SESSION_FIELD(status_code);
    CHECK_SESSION_FIELD(payload_len);
    CHECK_SESSION_FIELD(suffix_len);
#undef CHECK_SESSION_FIELD
}

static void check_data_fields(const char *base, const mieru_data_meta_t *got,
                              const gv_data_meta_vector_t *want) {
    char name[256];
#define CHECK_DATA_FIELD(field)                                                \
    do {                                                                       \
        snprintf(name, sizeof(name), "%s " #field, base);                    \
        check_long(name, (long)got->field, (long)want->field);                \
    } while (0)
    CHECK_DATA_FIELD(protocol);
    CHECK_DATA_FIELD(low_entropy_mode);
    CHECK_DATA_FIELD(timestamp_min);
    CHECK_DATA_FIELD(session_id);
    CHECK_DATA_FIELD(seq);
    CHECK_DATA_FIELD(unack_seq);
    CHECK_DATA_FIELD(window_size);
    CHECK_DATA_FIELD(fragment);
    CHECK_DATA_FIELD(prefix_len);
    CHECK_DATA_FIELD(payload_len);
    CHECK_DATA_FIELD(suffix_len);
    CHECK_DATA_FIELD(le_mask);
    CHECK_DATA_FIELD(le_extracted_len);
    CHECK_DATA_FIELD(le_mask_rotation);
#undef CHECK_DATA_FIELD
}

static void expect_session_reject(const char *name, const uint8_t wire[32],
                                  uint32_t now_min) {
    mieru_session_meta_t got;
    mieru_session_meta_t snapshot;
    char sub[160];
    int rc;

    memset(&got, 0xa5, sizeof(got));
    memcpy(&snapshot, &got, sizeof(snapshot));
    rc = mieru_session_meta_unmarshal(wire, now_min, &got);
    snprintf(sub, sizeof(sub), "%s rc", name);
    check_long(sub, rc, -1);
    snprintf(sub, sizeof(sub), "%s output unchanged", name);
    check_long(sub, memcmp(&got, &snapshot, sizeof(got)), 0);
}

static void expect_data_reject(const char *name, const uint8_t wire[32],
                               uint32_t now_min) {
    mieru_data_meta_t got;
    mieru_data_meta_t snapshot;
    char sub[160];
    int rc;

    memset(&got, 0xa5, sizeof(got));
    memcpy(&snapshot, &got, sizeof(snapshot));
    rc = mieru_data_meta_unmarshal(wire, now_min, &got);
    snprintf(sub, sizeof(sub), "%s rc", name);
    check_long(sub, rc, -1);
    snprintf(sub, sizeof(sub), "%s output unchanged", name);
    check_long(sub, memcmp(&got, &snapshot, sizeof(got)), 0);
}

static void test_session_metadata(void) {
    size_t i;
    char name[160];

    for (i = 0; i < ARRAY_LEN(goldvec_session_meta_vectors); i++) {
        const gv_session_meta_vector_t *v = &goldvec_session_meta_vectors[i];
        mieru_session_meta_t input;
        mieru_session_meta_t decoded;
        uint8_t wire[MIERU_METADATA_LEN];

        memset(&input, 0, sizeof(input));
        input.protocol = v->protocol;
        input.timestamp_min = v->timestamp_min;
        input.session_id = v->session_id;
        input.seq = v->seq;
        input.status_code = v->status_code;
        input.payload_len = v->payload_len;
        input.suffix_len = v->suffix_len;
        memset(wire, 0xa5, sizeof(wire));
        mieru_session_meta_marshal(&input, wire);
        snprintf(name, sizeof(name), "session[%zu] %s marshal", i, v->name);
        check_bytes(name, wire, v->wire, sizeof(wire));

        memset(&decoded, 0xa5, sizeof(decoded));
        snprintf(name, sizeof(name), "session[%zu] %s unmarshal rc", i,
                 v->name);
        check_long(name, mieru_session_meta_unmarshal(
                             v->wire, v->timestamp_min, &decoded), 0);
        snprintf(name, sizeof(name), "session[%zu] %s", i, v->name);
        check_session_fields(name, &decoded, v);
    }

    {
        const gv_session_meta_vector_t *v = &goldvec_session_meta_vectors[0];
        mieru_session_meta_t decoded;
        uint8_t bad[MIERU_METADATA_LEN];

        check_long("session timestamp now=ts-1 accepted",
                   mieru_session_meta_unmarshal(v->wire,
                                                v->timestamp_min - 1,
                                                &decoded), 0);
        check_long("session timestamp now=ts+1 accepted",
                   mieru_session_meta_unmarshal(v->wire,
                                                v->timestamp_min + 1,
                                                &decoded), 0);
        expect_session_reject("session timestamp now=ts-2", v->wire,
                              v->timestamp_min - 2);
        expect_session_reject("session timestamp now=ts+2", v->wire,
                              v->timestamp_min + 2);

        memcpy(bad, v->wire, sizeof(bad));
        bad[0] = MIERU_PROTOCOL_CLOSE_CONN_REQUEST;
        expect_session_reject("session protocol 0", bad, v->timestamp_min);
        bad[0] = MIERU_PROTOCOL_CLOSE_CONN_RESPONSE;
        expect_session_reject("session protocol 1", bad, v->timestamp_min);
        bad[0] = MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER;
        expect_session_reject("session protocol 6", bad, v->timestamp_min);

        memcpy(bad, goldvec_session_meta_vectors[4].wire, sizeof(bad));
        put_u16be(bad + 15, MIERU_MAX_SESSION_OPEN_PAYLOAD + 1);
        expect_session_reject("close-session payload 1025", bad,
                              goldvec_session_meta_vectors[4].timestamp_min);
    }
}

static void test_data_metadata(void) {
    size_t i;
    char name[180];

    for (i = 0; i < ARRAY_LEN(goldvec_data_meta_vectors); i++) {
        const gv_data_meta_vector_t *v = &goldvec_data_meta_vectors[i];
        mieru_data_meta_t input = data_meta_from_vector(v);
        mieru_data_meta_t decoded;
        uint8_t wire[MIERU_METADATA_LEN];

        memset(wire, 0xa5, sizeof(wire));
        mieru_data_meta_marshal(&input, wire);
        snprintf(name, sizeof(name), "data[%zu] %s marshal", i, v->name);
        check_bytes(name, wire, v->wire, sizeof(wire));

        memset(&decoded, 0xa5, sizeof(decoded));
        snprintf(name, sizeof(name), "data[%zu] %s unmarshal rc", i,
                 v->name);
        check_long(name,
                   mieru_data_meta_unmarshal(v->wire, v->timestamp_min,
                                             &decoded),
                   0);
        snprintf(name, sizeof(name), "data[%zu] %s", i, v->name);
        check_data_fields(name, &decoded, v);
    }

    {
        const gv_data_meta_vector_t *plain = &goldvec_data_meta_vectors[2];
        const gv_data_meta_vector_t *le = &goldvec_data_meta_vectors[4];
        mieru_data_meta_t decoded;
        uint8_t bad[MIERU_METADATA_LEN];

        /* Non-LE protocols impose no payload_len maximum and ignore all LE
         * reserved bytes rather than exposing them to callers. */
        memcpy(bad, plain->wire, sizeof(bad));
        bad[1] = 0xfe;
        memset(bad + 25, 0xcc, 7);
        check_long("non-LE payload 65535 and reserved bytes accepted",
                   mieru_data_meta_unmarshal(bad, plain->timestamp_min,
                                             &decoded),
                   0);
        check_long("non-LE mode forced off", decoded.low_entropy_mode, 0);
        check_long("non-LE mask forced zero", decoded.le_mask, 0);
        check_long("non-LE extracted forced zero", decoded.le_extracted_len, 0);
        check_long("non-LE rotation forced zero", decoded.le_mask_rotation, 0);

        check_long("data timestamp now=ts-1 accepted",
                   mieru_data_meta_unmarshal(le->wire,
                                             le->timestamp_min - 1,
                                             &decoded),
                   0);
        check_long("data timestamp now=ts+1 accepted",
                   mieru_data_meta_unmarshal(le->wire,
                                             le->timestamp_min + 1,
                                             &decoded),
                   0);
        expect_data_reject("data timestamp now=ts-2", le->wire,
                           le->timestamp_min - 2);
        expect_data_reject("data timestamp now=ts+2", le->wire,
                           le->timestamp_min + 2);

        memcpy(bad, le->wire, sizeof(bad));
        bad[0] = 5;
        expect_data_reject("data protocol 5", bad, le->timestamp_min);
        bad[0] = 12;
        expect_data_reject("data protocol 12", bad, le->timestamp_min);

        memcpy(bad, le->wire, sizeof(bad));
        bad[1] = 0;
        expect_data_reject("LE mode 0", bad, le->timestamp_min);
        bad[1] = 5;
        expect_data_reject("LE mode 5", bad, le->timestamp_min);

        memcpy(bad, le->wire, sizeof(bad));
        put_u16be(bad + 22, 7);
        expect_data_reject("LE payload not multiple of 8", bad,
                           le->timestamp_min);

        memcpy(bad, le->wire, sizeof(bad));
        put_u16be(bad + 22, 8);
        expect_data_reject("LE encoded/extracted inconsistent", bad,
                           le->timestamp_min);

        memcpy(bad, le->wire, sizeof(bad));
        put_u16be(bad + 29, MIERU_MAX_PAYLOAD + 1);
        expect_data_reject("LE extracted exceeds 32768", bad,
                           le->timestamp_min);

        memcpy(bad, le->wire, sizeof(bad));
        put_u16be(bad + 29, 0);
        expect_data_reject("LE zero extracted with nonzero payload", bad,
                           le->timestamp_min);
        put_u16be(bad + 22, 0);
        check_long("LE zero extracted with zero payload accepted",
                   mieru_data_meta_unmarshal(bad, le->timestamp_min,
                                             &decoded),
                   0);

        memcpy(bad, le->wire, sizeof(bad));
        put_u32be(bad + 25, 0x0f0f0f0eU);
        expect_data_reject("LE mask popcount mismatch", bad,
                           le->timestamp_min);

        memcpy(bad, le->wire, sizeof(bad));
        bad[31] = 17;
        expect_data_reject("LE rotation 17", bad, le->timestamp_min);
        bad[31] = 255;
        expect_data_reject("LE rotation 255", bad, le->timestamp_min);
    }
}

static void expect_encode_reject(const char *name, uint8_t mode,
                                 uint32_t mask, uint8_t rotation,
                                 uint8_t padding_bit, const uint8_t *src,
                                 size_t src_len) {
    uint8_t out[64];
    uint8_t snapshot[64];
    size_t out_len = (size_t)-1;
    int rc;
    char sub[180];

    memset(out, 0xa5, sizeof(out));
    memcpy(snapshot, out, sizeof(snapshot));
    rc = mieru_low_entropy_encode(mode, mask, rotation, padding_bit, src,
                                  src_len, out, &out_len);
    snprintf(sub, sizeof(sub), "%s rc", name);
    check_long(sub, rc, -1);
    snprintf(sub, sizeof(sub), "%s outlen unchanged", name);
    check_size(sub, out_len, (size_t)-1);
    snprintf(sub, sizeof(sub), "%s output unchanged", name);
    check_long(sub, memcmp(out, snapshot, sizeof(out)), 0);
}

static void expect_decode_reject(const char *name,
                                 const mieru_data_meta_t *m,
                                 const uint8_t *encoded, size_t encoded_len) {
    uint8_t out[64];
    uint8_t snapshot[64];
    size_t out_len = (size_t)-1;
    int rc;
    char sub[180];

    memset(out, 0xa5, sizeof(out));
    memcpy(snapshot, out, sizeof(snapshot));
    rc = mieru_low_entropy_decode(m, encoded, encoded_len, out, &out_len);
    snprintf(sub, sizeof(sub), "%s rc", name);
    check_long(sub, rc, -1);
    snprintf(sub, sizeof(sub), "%s outlen unchanged", name);
    check_size(sub, out_len, (size_t)-1);
    snprintf(sub, sizeof(sub), "%s output unchanged", name);
    check_long(sub, memcmp(out, snapshot, sizeof(out)), 0);
}

static void test_low_entropy_vectors(void) {
    static const uint8_t trailing_canary[GV_TAG_LEN] = {
        0x63, 0x91, 0x2e, 0xa7, 0x54, 0xc8, 0x0d, 0xf2,
        0x39, 0xb5, 0x76, 0x1a, 0xe4, 0x80, 0x4b, 0xdd,
    };
    int coverage[5][2][2] = {{{0}}};
    int padding_bits[2] = {0, 0};
    size_t i;
    char name[180];

    for (i = 0; i < ARRAY_LEN(goldvec_low_entropy_vectors); i++) {
        const gv_low_entropy_vector_t *v = &goldvec_low_entropy_vectors[i];
        const gv_data_meta_vector_t *mv =
            &goldvec_data_meta_vectors[v->data_meta_index];
        mieru_data_meta_t m = data_meta_from_vector(mv);
        uint8_t encoded[64 + GV_TAG_LEN];
        uint8_t decoded[64];
        size_t encoded_len = (size_t)-1;
        size_t decoded_len = (size_t)-1;
        size_t capacity = (size_t)v->mode + 3;
        int direction = v->rotation <= 15 ? 0 : 1;
        int partial = v->source_len % capacity == 0 ? 0 : 1;

        memset(encoded, 0xa5, sizeof(encoded));
        memcpy(encoded + v->encoded_len, trailing_canary,
               sizeof(trailing_canary));
        snprintf(name, sizeof(name), "LE[%zu] %s encode rc", i, v->name);
        check_long(name,
                   mieru_low_entropy_encode(v->mode, v->half_mask,
                                            v->rotation, v->padding_bit,
                                            v->source, v->source_len, encoded,
                                            &encoded_len),
                   0);
        snprintf(name, sizeof(name), "LE[%zu] %s encoded len", i, v->name);
        check_size(name, encoded_len, v->encoded_len);
        snprintf(name, sizeof(name), "LE[%zu] %s encoded body", i, v->name);
        check_bytes(name, encoded, v->encoded_wire, v->encoded_len);
        snprintf(name, sizeof(name), "LE[%zu] %s trailing canary", i,
                 v->name);
        check_bytes(name, encoded + v->encoded_len, trailing_canary,
                    sizeof(trailing_canary));
        check_size("LE metadata payload_len excludes tag", m.payload_len,
                   v->encoded_len);

        memset(decoded, 0xa5, sizeof(decoded));
        snprintf(name, sizeof(name), "LE[%zu] %s decode rc", i, v->name);
        check_long(name,
                   mieru_low_entropy_decode(&m, v->encoded_wire,
                                            v->encoded_len, decoded,
                                            &decoded_len),
                   0);
        snprintf(name, sizeof(name), "LE[%zu] %s decoded len", i, v->name);
        check_size(name, decoded_len, v->source_len);
        snprintf(name, sizeof(name), "LE[%zu] %s decoded body", i, v->name);
        check_bytes(name, decoded, v->source, v->source_len);

        coverage[v->mode][direction][partial]++;
        padding_bits[v->padding_bit]++;
    }

    for (i = 1; i <= 4; i++) {
        char name2[100];
        int direction;
        int partial;
        for (direction = 0; direction < 2; direction++) {
            for (partial = 0; partial < 2; partial++) {
                snprintf(name2, sizeof(name2),
                         "LE matrix mode=%zu dir=%d partial=%d", i,
                         direction, partial);
                check_long(name2, coverage[i][direction][partial], 1);
            }
        }
    }
    check_true("LE vectors include padding bit 0", padding_bits[0] > 0);
    check_true("LE vectors include padding bit 1", padding_bits[1] > 0);
}

static void test_low_entropy_rejections(void) {
    const gv_low_entropy_vector_t *v = &goldvec_low_entropy_vectors[0];
    const gv_data_meta_vector_t *mv =
        &goldvec_data_meta_vectors[v->data_meta_index];
    mieru_data_meta_t m = data_meta_from_vector(mv);
    uint8_t mutated[64];
    static uint8_t large_source[MIERU_MAX_PAYLOAD + 1];
    static uint8_t large_encoded[65536];
    size_t out_len;
    size_t i;

    expect_encode_reject("encode mode 0 disabled", 0, v->half_mask,
                         v->rotation, 0, v->source, v->source_len);
    expect_encode_reject("encode mode 5", 5, v->half_mask, v->rotation, 0,
                         v->source, v->source_len);
    expect_encode_reject("encode wrong mask popcount", v->mode,
                         0x0f0f0f0eU, v->rotation, 0, v->source,
                         v->source_len);
    expect_encode_reject("encode rotation 17", v->mode, v->half_mask, 17, 0,
                         v->source, v->source_len);
    expect_encode_reject("encode rotation 255", v->mode, v->half_mask, 255,
                         0, v->source, v->source_len);
    expect_encode_reject("encode padding bit 2", v->mode, v->half_mask,
                         v->rotation, 2, v->source, v->source_len);
    expect_encode_reject("encode empty source", v->mode, v->half_mask,
                         v->rotation, 0, NULL, 0);
    expect_encode_reject("encode NULL source", v->mode, v->half_mask,
                         v->rotation, 0, NULL, 1);

    out_len = (size_t)-1;
    check_long("encode NULL output",
               mieru_low_entropy_encode(v->mode, v->half_mask, v->rotation,
                                        0, v->source, v->source_len, NULL,
                                        &out_len),
               -1);
    check_size("encode NULL output keeps outlen", out_len, (size_t)-1);
    check_long("encode NULL outlen",
               mieru_low_entropy_encode(v->mode, v->half_mask, v->rotation,
                                        0, v->source, v->source_len,
                                        large_encoded, NULL),
               -1);

    for (i = 0; i < sizeof(large_source); i++) {
        large_source[i] = (uint8_t)i;
    }
    out_len = (size_t)-1;
    check_long("LE32 max source 32764 encode rc",
               mieru_low_entropy_encode(1, 0x0f0f0f0fU, 0, 0,
                                        large_source,
                                        MIERU_MAX_PAYLOAD_LE32,
                                        large_encoded, &out_len),
               0);
    check_size("LE32 max source encoded len", out_len, 65528);
    out_len = (size_t)-1;
    check_long("LE32 source 32765 rejected",
               mieru_low_entropy_encode(1, 0x0f0f0f0fU, 0, 0,
                                        large_source,
                                        MIERU_MAX_PAYLOAD_LE32 + 1,
                                        large_encoded, &out_len),
               -1);
    check_size("LE32 rejection keeps outlen", out_len, (size_t)-1);

    out_len = (size_t)-1;
    check_long("LE56 max source 32768 encode rc",
               mieru_low_entropy_encode(4, 0x7f7f7f7fU, 0, 1,
                                        large_source, MIERU_MAX_PAYLOAD,
                                        large_encoded, &out_len),
               0);
    check_size("LE56 max source encoded len", out_len, 37456);
    out_len = (size_t)-1;
    check_long("LE56 source 32769 rejected",
               mieru_low_entropy_encode(4, 0x7f7f7f7fU, 0, 1,
                                        large_source,
                                        MIERU_MAX_PAYLOAD + 1,
                                        large_encoded, &out_len),
               -1);
    check_size("LE56 rejection keeps outlen", out_len, (size_t)-1);

    m.payload_len = 0;
    m.le_extracted_len = 0;
    expect_decode_reject("decode empty body mirrors Go codec", &m, NULL, 0);
    m = data_meta_from_vector(mv);
    m.protocol = MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER;
    expect_decode_reject("decode non-LE protocol", &m, v->encoded_wire,
                         v->encoded_len);
    m = data_meta_from_vector(mv);
    m.low_entropy_mode = 0;
    expect_decode_reject("decode mode 0", &m, v->encoded_wire,
                         v->encoded_len);
    m = data_meta_from_vector(mv);
    m.le_mask = 0x0f0f0f0eU;
    expect_decode_reject("decode wrong mask popcount", &m, v->encoded_wire,
                         v->encoded_len);
    m = data_meta_from_vector(mv);
    m.le_mask_rotation = 17;
    expect_decode_reject("decode rotation 17", &m, v->encoded_wire,
                         v->encoded_len);
    m = data_meta_from_vector(mv);
    m.payload_len = 8;
    expect_decode_reject("decode metadata length inconsistency", &m,
                         v->encoded_wire, v->encoded_len);
    m = data_meta_from_vector(mv);
    expect_decode_reject("decode input length mismatch", &m,
                         v->encoded_wire, v->encoded_len - 1);
    expect_decode_reject("decode tag must not be included", &m,
                         v->encoded_wire, v->wire_len);

    memcpy(mutated, v->encoded_wire, v->encoded_len);
    mutated[0] ^= 0x80; /* initial 0x0f0f... mask: bit 63 is padding */
    expect_decode_reject("decode mixed padding in first chunk", &m, mutated,
                         v->encoded_len);
    memcpy(mutated, v->encoded_wire, v->encoded_len);
    mutated[8] ^= 0x40; /* right-rotate-1 second chunk: bit 62 is padding */
    expect_decode_reject("decode padding polarity changes by chunk", &m,
                         mutated, v->encoded_len);

    out_len = (size_t)-1;
    check_long("decode NULL metadata",
               mieru_low_entropy_decode(NULL, v->encoded_wire,
                                        v->encoded_len, large_encoded,
                                        &out_len),
               -1);
    check_size("decode NULL metadata keeps outlen", out_len, (size_t)-1);
    out_len = (size_t)-1;
    check_long("decode NULL input",
               mieru_low_entropy_decode(&m, NULL, v->encoded_len,
                                        large_encoded, &out_len),
               -1);
    check_size("decode NULL input keeps outlen", out_len, (size_t)-1);
    out_len = (size_t)-1;
    check_long("decode NULL output",
               mieru_low_entropy_decode(&m, v->encoded_wire,
                                        v->encoded_len, NULL, &out_len),
               -1);
    check_size("decode NULL output keeps outlen", out_len, (size_t)-1);
    check_long("decode NULL outlen",
               mieru_low_entropy_decode(&m, v->encoded_wire,
                                        v->encoded_len, large_encoded, NULL),
               -1);
}

static size_t max_printable_run(const uint8_t *p, size_t len) {
    size_t best = 0;
    size_t current = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        if (p[i] >= 0x20 && p[i] <= 0x7e) {
            current++;
            if (current > best) {
                best = current;
            }
        } else {
            current = 0;
        }
    }
    return best;
}

static void test_fixed_rng_vectors(void) {
    char runtime_hostname[TEST_HOSTNAME_BUFFER_LEN] = {0};

    if (gethostname(runtime_hostname, sizeof(runtime_hostname)) != 0) {
        runtime_hostname[0] = '\0';
    }
    check_long(
        "FixedIntV matches Go generated-host ASCII vector",
        24L + mieru_fixed_int_v(
                  17,
                  goldvec_recommended_consecutive_ascii_len_vector.hostname),
        goldvec_recommended_consecutive_ascii_len_vector.value);
    check_long(
        "FixedIntV matches Go generated-host padding-bit vector",
        mieru_fixed_int_v(2,
                          goldvec_low_entropy_padding_bit_vector.hostname),
        goldvec_low_entropy_padding_bit_vector.value);
    check_long("FixedIntVH(17) matches runtime-host FixedIntV",
               mieru_fixed_int_vh(17),
               mieru_fixed_int_v(17, runtime_hostname));
    check_long("FixedIntVH(2) matches runtime-host FixedIntV",
               mieru_fixed_int_vh(2),
               mieru_fixed_int_v(2, runtime_hostname));
    check_long("FixedIntV nonpositive bound returns zero",
               mieru_fixed_int_v(0, "ignored"), 0);
    check_long("FixedIntVH nonpositive bound returns zero",
               mieru_fixed_int_vh(-1), 0);
}

static void test_padding_distribution(void) {
    uint8_t buf[300];
    int ascii_lengths[MIERU_MAX_PADDING_LEN + 1] = {0};
    int binary_lengths[MIERU_MAX_PADDING_LEN + 1] = {0};
    size_t min_run = 24U + (size_t)mieru_fixed_int_vh(17);
    size_t ascii_max = min_run + 32U;
    size_t ascii_capacity = ascii_max - min_run + 1U;
    size_t ascii_total_len = 0;
    size_t ascii_printable = 0;
    size_t binary_total_len = 0;
    size_t binary_printable = 0;
    size_t binary_nonzero = 0;
    size_t ascii_distinct = 0;
    size_t binary_distinct = 0;
    size_t expected_twice_mean = min_run + ascii_max;
    int i;

    for (i = 0; i < PADDING_SAMPLES; i++) {
        size_t j;
        size_t len = mieru_padding_generate(buf, ascii_max, 1);
        if (len < min_run || len > ascii_max) {
            printf("FAIL ASCII padding sample %d length %zu outside "
                   "[%zu,%zu]\n",
                   i, len, min_run, ascii_max);
            failures++;
            break;
        }
        if (max_printable_run(buf, len) < min_run) {
            printf("FAIL ASCII padding sample %d lacks %zu-byte printable "
                   "run\n",
                   i, min_run);
            failures++;
            break;
        }
        ascii_lengths[len] = 1;
        ascii_total_len += len;
        for (j = 0; j < len; j++) {
            if (buf[j] >= 0x20 && buf[j] <= 0x7e) {
                ascii_printable++;
            }
        }
    }

    for (i = 0; i < PADDING_SAMPLES; i++) {
        size_t j;
        size_t len = mieru_padding_generate(buf, 64, 0);
        if (len > 64) {
            printf("FAIL binary padding sample %d length %zu exceeds 64\n", i,
                   len);
            failures++;
            break;
        }
        binary_lengths[len] = 1;
        binary_total_len += len;
        for (j = 0; j < len; j++) {
            if (buf[j] != 0) {
                binary_nonzero++;
            }
            if (buf[j] >= 0x20 && buf[j] <= 0x7e) {
                binary_printable++;
            }
        }
    }

    for (i = 0; i <= MIERU_MAX_PADDING_LEN; i++) {
        ascii_distinct += (size_t)ascii_lengths[i];
        binary_distinct += (size_t)binary_lengths[i];
    }
    check_true("ASCII padding has broad length distribution",
               ascii_distinct + 2U >= ascii_capacity);
    check_true("ASCII distinct lengths fit interval capacity",
               ascii_distinct <= ascii_capacity);
    check_true("binary padding has broad length distribution",
               binary_distinct >= 55);
    check_true("ASCII padding mean tracks selected interval",
               ascii_total_len * 2U >=
                       (expected_twice_mean - 4U) *
                           (size_t)PADDING_SAMPLES &&
                   ascii_total_len * 2U <=
                       (expected_twice_mean + 4U) *
                           (size_t)PADDING_SAMPLES);
    check_true("binary padding mean length tracks uniform [0,64]",
               binary_total_len >= 28U * PADDING_SAMPLES &&
                   binary_total_len <= 36U * PADDING_SAMPLES);
    check_true("ASCII printable ratio is camouflage-heavy",
               ascii_printable * 100 >= ascii_total_len * 65);
    check_true("binary padding retains random printable/nonprintable mix",
               binary_printable * 100 >= binary_total_len * 30 &&
                   binary_printable * 100 <= binary_total_len * 45);
    check_true("binary padding is not all zero", binary_nonzero > 100000);

    check_size("padding maxlen=0", mieru_padding_generate(NULL, 0, 0), 0);
    memset(buf, 0, sizeof(buf));
    check_size("short ASCII padding fills maxlen",
               mieru_padding_generate(buf, 7, 1), 7);
    check_size("short ASCII padding printable run",
               max_printable_run(buf, 7), 7);
    check_true("padding caps uint8 wire length",
               mieru_padding_generate(buf, sizeof(buf), 0) <=
                   MIERU_MAX_PADDING_LEN);
}


static void test_fixed_int_and_zero_padding(void) {
    /* Expected values cross-checked with Go rng.FixedInt. */
    check_long("fixed_int abc (bit31 masked: 671 not 319)",
               mieru_fixed_int(1000, "abc"), 671);
    check_long("fixed_int empty hint", mieru_fixed_int(1000, ""), 962);
    check_long("fixed_int NULL hint equals empty",
               mieru_fixed_int(1000, NULL), 962);
    check_long("fixed_int nonce.type hint",
               mieru_fixed_int(1000, "42:nonce.type"), 856);
    check_long("fixed_int nonce.minLen hint",
               mieru_fixed_int(1000, "42:nonce.minLen"), 389);
    check_long("fixed_int rotation hint",
               mieru_fixed_int(1000, "42:lowEntropy.maskRotation"), 84);
    check_long("fixed_int n=0 returns 0", mieru_fixed_int(0, "abc"), 0);
    check_long("fixed_int n<0 returns 0", mieru_fixed_int(-7, "abc"), 0);
    check_long("fixed_int n=1 always 0", mieru_fixed_int(1, "42:nonce.type"), 0);

    int bounds_ok = 1;
    for (int i = 0; i < 500; i++) {
        char hint[32];
        snprintf(hint, sizeof(hint), "hint-%d", i);
        int v1 = mieru_fixed_int(31, hint);
        int v2 = mieru_fixed_int(31, hint);
        if (v1 < 0 || v1 >= 31 || v1 != v2) bounds_ok = 0;
    }
    check_true("fixed_int range [0,n) and deterministic", bounds_ok);

    struct {
        uint8_t pre[16];
        uint8_t body[8];
        uint8_t post[16];
    } guard;
    memset(&guard, 0xCC, sizeof(guard));
    check_size("padding maxlen=0 prefer_ascii=0 returns 0",
               mieru_padding_generate(guard.body, 0, 0), 0);
    check_size("padding maxlen=0 prefer_ascii=1 returns 0",
               mieru_padding_generate(guard.body, 0, 1), 0);
    check_size("padding NULL maxlen=0 prefer_ascii=1",
               mieru_padding_generate(NULL, 0, 1), 0);
    int untouched = 1;
    for (size_t i = 0; i < sizeof(guard); i++) {
        if (((const uint8_t *)&guard)[i] != 0xCC) untouched = 0;
    }
    check_true("padding maxlen=0 writes zero bytes into canary buffer", untouched);
}

int main(void) {
    check_true("goldvec has at least 25 segment scenarios",
               goldvec_segment_scenario_count >= 25);
    check_size("goldvec scenario count matches metadata arrays",
               goldvec_segment_scenario_count,
               ARRAY_LEN(goldvec_session_meta_vectors) +
                   ARRAY_LEN(goldvec_data_meta_vectors));
    test_session_metadata();
    test_data_metadata();
    test_low_entropy_vectors();
    test_low_entropy_rejections();
    test_fixed_rng_vectors();
    test_padding_distribution();
    test_fixed_int_and_zero_padding();

    if (failures != 0) {
        printf("%d segment test(s) failed\n", failures);
        return 1;
    }
    printf("all segment tests passed\n");
    return 0;
}
