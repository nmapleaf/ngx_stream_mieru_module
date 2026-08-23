/* Byte-level tests for one mieru v3.36 StreamUnderlay multiplexer. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/mieru_key.h"
#include "../src/mieru_mux.h"
#include "vectors/stream_vectors.c"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define TEST_WIRE_CAPACITY (MIERU_MUX_MAX_BUFFERED_BYTES + 4096U)

static int failures;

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

static void check_true(const char *name, int condition) {
    if (!condition) {
        printf("FAIL %s\n", name);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (got == NULL || want == NULL || memcmp(got, want, len) != 0) {
        printf("FAIL %s: bytes differ\n", name);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

typedef struct {
    int open_calls;
    int data_calls;
    int close_calls;
    int protocol_error_calls;
    char sequence[32];
    uint32_t event_ids[32];
    size_t sequence_len;
    mieru_socks_request_t target;
    mieru_session_t *accepted;
    size_t data_lens[8];
    uint8_t data[1024];
    size_t data_len;
    uint8_t close_status;
    size_t close_observed_sessions;
    int reenter_close;
    int reenter_close_rc;
} callback_log_t;

static void log_event(callback_log_t *log, char event, uint32_t session_id) {
    if (log->sequence_len < sizeof(log->sequence)) {
        log->sequence[log->sequence_len] = event;
        log->event_ids[log->sequence_len] = session_id;
        log->sequence_len++;
    }
}

static void on_open_session(mieru_mux_t *m, uint32_t session_id,
                            const mieru_socks_request_t *req, void *ctx) {
    callback_log_t *log = ctx;

    log->open_calls++;
    log_event(log, 'O', session_id);
    log->target = *req;
    log->accepted = mieru_mux_accept(m);
    if (log->accepted == NULL || log->accepted->id != session_id ||
        !log->accepted->has_target) {
        failures++;
        printf("FAIL open callback accept exposes committed target\n");
    } else {
        printf("ok   open callback accept exposes committed target\n");
    }
}

static void on_session_data(mieru_mux_t *m, uint32_t session_id,
                            const uint8_t *data, size_t len, void *ctx) {
    callback_log_t *log = ctx;

    (void)m;
    log_event(log, 'D', session_id);
    if ((size_t)log->data_calls < ARRAY_LEN(log->data_lens)) {
        log->data_lens[log->data_calls] = len;
    }
    log->data_calls++;
    if (len <= sizeof(log->data) - log->data_len) {
        memcpy(log->data + log->data_len, data, len);
        log->data_len += len;
    }
}

static void on_close_session(mieru_mux_t *m, uint32_t session_id,
                             uint8_t status, void *ctx) {
    callback_log_t *log = ctx;

    log->close_calls++;
    log_event(log, 'C', session_id);
    log->close_status = status;
    log->close_observed_sessions = mieru_mux_session_count(m);
    if (log->reenter_close) {
        log->reenter_close_rc = mieru_mux_close_session(m, session_id);
    }
}

static void on_protocol_error(mieru_mux_t *m, void *ctx) {
    callback_log_t *log = ctx;

    (void)m;
    log->protocol_error_calls++;
    log_event(log, 'E', 0);
}

static mieru_mux_handler_t make_handler(callback_log_t *log) {
    mieru_mux_handler_t handler;

    memset(&handler, 0, sizeof(handler));
    handler.on_open_session = on_open_session;
    handler.on_session_data = on_session_data;
    handler.on_close_session = on_close_session;
    handler.on_protocol_error = on_protocol_error;
    handler.ctx = log;
    return handler;
}

typedef struct {
    mieru_user_table_t *users;
    mieru_replay_cache_t *replay;
    mieru_mux_t *mux;
    callback_log_t log;
} fixture_t;

static int fixture_init_with_replay(fixture_t *f,
                                    mieru_replay_cache_t *replay) {
    uint8_t hashed[MIERU_SHA256_LEN];
    mieru_mux_handler_t handler;

    memset(f, 0, sizeof(*f));
    mieru_hash_password(goldvec_stream_vector.username,
                        goldvec_stream_vector.password, hashed);
    f->users = mieru_user_table_new(NULL, 0);
    if (f->users == NULL ||
        mieru_user_table_add(f->users, goldvec_stream_vector.username,
                             hashed) != 0) {
        return -1;
    }
    f->replay = replay;
    f->mux = mieru_mux_new(f->users, replay, 1,
                           goldvec_stream_vector.mtu);
    if (f->mux == NULL) {
        return -1;
    }
    handler = make_handler(&f->log);
    if (mieru_mux_set_handler(f->mux, &handler) != MIERU_MUX_OK ||
        mieru_mux_set_time(
            f->mux, goldvec_stream_vector.unix_sec,
            goldvec_stream_vector.unix_sec * UINT64_C(1000)) !=
            MIERU_MUX_OK) {
        return -1;
    }
    return 0;
}

static int fixture_init(fixture_t *f, uint64_t seed) {
    mieru_replay_cache_t *replay = mieru_replay_new(
        256, 360, goldvec_stream_vector.unix_sec, seed);

    if (replay == NULL) {
        return -1;
    }
    if (fixture_init_with_replay(f, replay) != 0) {
        mieru_replay_free(replay);
        return -1;
    }
    return 0;
}

static void fixture_destroy(fixture_t *f, int free_replay) {
    if (f == NULL) {
        return;
    }
    mieru_mux_free(f->mux);
    mieru_user_table_free(f->users);
    if (free_replay) {
        mieru_replay_free(f->replay);
    }
    memset(f, 0, sizeof(*f));
}

static int feed_random_slices(mieru_mux_t *mux, const uint8_t *wire,
                              size_t wire_len) {
    uint32_t state = UINT32_C(0x7a31c29d);
    size_t offset = 0;

    while (offset < wire_len) {
        size_t part;
        int rc;

        state = state * UINT32_C(1664525) + UINT32_C(1013904223);
        part = 1U + (size_t)(state % 37U);
        if (part > wire_len - offset) {
            part = wire_len - offset;
        }
        rc = mieru_mux_input(mux, wire + offset, part);
        if (rc != MIERU_MUX_OK) {
            return rc;
        }
        offset += part;
    }
    return MIERU_MUX_OK;
}

static void test_goldvec_random_half_packets(void) {
    fixture_t f;
    uint8_t expected_data[sizeof(f.log.data)];
    size_t expected_len = 0;
    size_t i;
    static const char expected_sequence[] = {'O', 'D', 'D', 'C'};

    check_long("goldvec fixture init", fixture_init(&f, 11), 0);
    if (f.mux == NULL) {
        return;
    }
    for (i = 0; i < goldvec_stream_vector.client_chunk_count; i++) {
        const gv_stream_chunk_t *chunk =
            &goldvec_stream_vector.client_chunks[i];
        memcpy(expected_data + expected_len, chunk->data, chunk->len);
        expected_len += chunk->len;
    }

    check_long("goldvec random half-packet input",
               feed_random_slices(f.mux,
                                  goldvec_stream_vector.client_wire,
                                  goldvec_stream_vector.client_wire_len),
               MIERU_MUX_OK);
    check_long("goldvec one open callback", f.log.open_calls, 1);
    check_long("goldvec data callback per client Write", f.log.data_calls,
               (long)goldvec_stream_vector.client_chunk_count);
    check_long("goldvec one close callback", f.log.close_calls, 1);
    check_long("goldvec no protocol error", f.log.protocol_error_calls, 0);
    check_size("goldvec callback sequence length", f.log.sequence_len,
               sizeof(expected_sequence));
    check_bytes("goldvec callback sequence",
                (const uint8_t *)f.log.sequence,
                (const uint8_t *)expected_sequence,
                sizeof(expected_sequence));
    check_long("goldvec target command", f.log.target.cmd,
               MIERU_SOCKS_CMD_CONNECT);
    check_long("goldvec target address type", f.log.target.atyp,
               MIERU_ADDR_DOMAIN);
    check_size("goldvec target host_len", f.log.target.host_len,
               goldvec_stream_vector.target_host_len);
    check_bytes("goldvec target host bytes",
                (const uint8_t *)f.log.target.host,
                (const uint8_t *)goldvec_stream_vector.target_host,
                goldvec_stream_vector.target_host_len);
    check_long("goldvec target port", f.log.target.port,
               goldvec_stream_vector.target_port);
    check_size("goldvec concatenated data length", f.log.data_len,
               expected_len);
    check_bytes("goldvec concatenated data", f.log.data,
                expected_data, expected_len);
    for (i = 0; i < goldvec_stream_vector.client_chunk_count; i++) {
        char name[96];
        snprintf(name, sizeof(name), "goldvec data callback length %zu", i);
        check_size(name, f.log.data_lens[i],
                   goldvec_stream_vector.client_chunks[i].len);
    }
    check_long("goldvec close status", f.log.close_status,
               MIERU_SESSION_STATUS_OK);
    check_size("close callback runs before delayed reclamation",
               f.log.close_observed_sessions, 1);
    check_size("closed session reclaimed after callback",
               mieru_mux_session_count(f.mux), 0);
    check_true("goldvec generated server output is pending",
               mieru_mux_pending_output_size(f.mux) > 0);
    fixture_destroy(&f, 1);
}

static void test_replay_and_direct_decrypt_failure(void) {
    mieru_replay_cache_t *shared;
    fixture_t first;
    fixture_t replayed;
    fixture_t tampered;
    uint8_t *bad_segment;
    size_t first_len = goldvec_stream_vector.segment_lengths[0];
    size_t second_len = goldvec_stream_vector.segment_lengths[1];

    shared = mieru_replay_new(256, 360,
                              goldvec_stream_vector.unix_sec, 22);
    check_true("shared replay cache init", shared != NULL);
    if (shared == NULL) {
        return;
    }
    check_long("first replay fixture init",
               fixture_init_with_replay(&first, shared), 0);
    check_long("first metadata accepted",
               mieru_mux_input(first.mux,
                               goldvec_stream_vector.client_wire,
                               first_len), MIERU_MUX_OK);
    fixture_destroy(&first, 0);

    check_long("second replay fixture init",
               fixture_init_with_replay(&replayed, shared), 0);
    check_long("replayed first metadata is protocol error",
               mieru_mux_input(replayed.mux,
                               goldvec_stream_vector.client_wire,
                               first_len), MIERU_MUX_ERR_PROTOCOL);
    check_long("replay protocol callback once",
               replayed.log.protocol_error_calls, 1);
    check_long("failed mux remains terminal",
               mieru_mux_input(replayed.mux,
                               goldvec_stream_vector.client_wire, 1),
               MIERU_MUX_ERR_PROTOCOL);
    check_long("terminal input does not repeat callback",
               replayed.log.protocol_error_calls, 1);
    fixture_destroy(&replayed, 0);
    mieru_replay_free(shared);

    check_long("tamper fixture init", fixture_init(&tampered, 33), 0);
    check_long("tamper first segment accepted",
               mieru_mux_input(tampered.mux,
                               goldvec_stream_vector.client_wire,
                               first_len), MIERU_MUX_OK);
    bad_segment = malloc(second_len);
    check_true("tamper segment allocation", bad_segment != NULL);
    if (bad_segment != NULL) {
        memcpy(bad_segment,
               goldvec_stream_vector.client_wire + first_len,
               second_len);
        bad_segment[7] ^= UINT8_C(0x80);
        check_long("subsequent metadata AEAD failure is fatal",
                   mieru_mux_input(tampered.mux, bad_segment, second_len),
                   MIERU_MUX_ERR_PROTOCOL);
        check_long("direct decrypt failure callback once",
                   tampered.log.protocol_error_calls, 1);
        check_size("protocol error discards queued response",
                   mieru_mux_pending_output_size(tampered.mux), 0);
        free(bad_segment);
    }
    fixture_destroy(&tampered, 1);
}

static int init_client_cipher(uint64_t unix_sec, mieru_cipher_t *cipher) {
    uint8_t hashed[MIERU_SHA256_LEN];
    uint8_t salts[3][MIERU_SHA256_LEN];
    uint8_t key[MIERU_KEY_LEN];
    int rc;

    mieru_hash_password(goldvec_stream_vector.username,
                        goldvec_stream_vector.password, hashed);
    mieru_time_salts(unix_sec, salts);
    mieru_derive_key(hashed, salts[1], key);
    memset(cipher, 0, sizeof(*cipher));
    rc = mieru_cipher_init(cipher, key, goldvec_stream_vector.username);
    memset(hashed, 0, sizeof(hashed));
    memset(salts, 0, sizeof(salts));
    memset(key, 0, sizeof(key));
    return rc;
}

static int append_encrypted(mieru_cipher_t *cipher,
                            const uint8_t *plain, size_t plain_len,
                            uint8_t *wire, size_t capacity,
                            size_t *wire_len) {
    size_t encrypted_len = 0;

    if (*wire_len > capacity ||
        capacity - *wire_len < plain_len + MIERU_NONCE_LEN + MIERU_TAG_LEN) {
        return -1;
    }
    if (mieru_cipher_encrypt(cipher, plain, plain_len,
                             wire + *wire_len, &encrypted_len) != 0) {
        return -1;
    }
    *wire_len += encrypted_len;
    return 0;
}

static int append_session_segment(mieru_cipher_t *cipher,
                                  uint64_t unix_sec, uint8_t protocol,
                                  uint32_t session_id, uint32_t seq,
                                  uint8_t status, const uint8_t *payload,
                                  size_t payload_len, uint8_t *wire,
                                  size_t capacity, size_t *wire_len) {
    mieru_session_meta_t meta;
    uint8_t plain_meta[MIERU_METADATA_LEN];

    if (payload_len > MIERU_MAX_SESSION_OPEN_PAYLOAD ||
        (payload_len != 0 && payload == NULL)) {
        return -1;
    }
    memset(&meta, 0, sizeof(meta));
    meta.protocol = protocol;
    meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    meta.session_id = session_id;
    meta.seq = seq;
    meta.status_code = status;
    meta.payload_len = (uint16_t)payload_len;
    mieru_session_meta_marshal(&meta, plain_meta);
    if (append_encrypted(cipher, plain_meta, sizeof(plain_meta),
                         wire, capacity, wire_len) != 0) {
        return -1;
    }
    if (payload_len != 0 &&
        append_encrypted(cipher, payload, payload_len,
                         wire, capacity, wire_len) != 0) {
        return -1;
    }
    return 0;
}

static int append_data_segment(mieru_cipher_t *cipher,
                               uint64_t unix_sec, uint8_t protocol,
                               uint32_t session_id, uint32_t seq,
                               const uint8_t *payload, size_t payload_len,
                               uint8_t *wire, size_t capacity,
                               size_t *wire_len) {
    mieru_data_meta_t meta;
    uint8_t plain_meta[MIERU_METADATA_LEN];

    if (payload_len > MIERU_MAX_PAYLOAD ||
        (payload_len != 0 && payload == NULL)) {
        return -1;
    }
    memset(&meta, 0, sizeof(meta));
    meta.protocol = protocol;
    meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    meta.session_id = session_id;
    meta.seq = seq;
    meta.window_size = 4096;
    meta.payload_len = (uint16_t)payload_len;
    mieru_data_meta_marshal(&meta, plain_meta);
    if (append_encrypted(cipher, plain_meta, sizeof(plain_meta),
                         wire, capacity, wire_len) != 0) {
        return -1;
    }
    if (payload_len != 0 &&
        append_encrypted(cipher, payload, payload_len,
                         wire, capacity, wire_len) != 0) {
        return -1;
    }
    return 0;
}

static int append_low_entropy_data_segment(
    mieru_cipher_t *cipher, uint64_t unix_sec, uint32_t session_id,
    uint32_t seq, const uint8_t *payload, size_t payload_len,
    uint8_t *wire, size_t capacity, size_t *wire_len) {
    mieru_data_meta_t meta;
    uint8_t plain_meta[MIERU_METADATA_LEN];
    uint8_t encrypted[64];
    uint8_t encoded[64];
    size_t encrypted_len = 0;
    size_t encoded_len = 0;
    const uint8_t mode = 1;
    const uint32_t mask = UINT32_C(0x0f0f0f0f);
    const uint8_t rotation = 1;

    if (payload_len == 0 || payload_len > 16 || payload == NULL) {
        return -1;
    }
    /* mode 1 carries four source bytes per eight-byte encoded chunk. */
    encoded_len = ((payload_len + 3U) / 4U) * 8U;
    memset(&meta, 0, sizeof(meta));
    meta.protocol = MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY;
    meta.low_entropy_mode = mode;
    meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    meta.session_id = session_id;
    meta.seq = seq;
    meta.window_size = 4096;
    meta.payload_len = (uint16_t)encoded_len;
    meta.le_mask = mask;
    meta.le_extracted_len = (uint16_t)payload_len;
    meta.le_mask_rotation = rotation;
    mieru_data_meta_marshal(&meta, plain_meta);
    if (append_encrypted(cipher, plain_meta, sizeof(plain_meta),
                         wire, capacity, wire_len) != 0 ||
        mieru_cipher_encrypt(cipher, payload, payload_len,
                             encrypted, &encrypted_len) != 0 ||
        encrypted_len != payload_len + MIERU_TAG_LEN ||
        mieru_low_entropy_encode(mode, mask, rotation, 1,
                                 encrypted, payload_len,
                                 encoded, &encoded_len) != 0) {
        return -1;
    }
    if (*wire_len > capacity ||
        encoded_len + MIERU_TAG_LEN > capacity - *wire_len) {
        return -1;
    }
    memcpy(wire + *wire_len, encoded, encoded_len);
    memcpy(wire + *wire_len + encoded_len,
           encrypted + payload_len, MIERU_TAG_LEN);
    *wire_len += encoded_len + MIERU_TAG_LEN;
    return 0;
}

static int build_open_then_data_wire(uint64_t unix_sec,
                                     uint32_t open_id,
                                     uint32_t data_id,
                                     uint16_t data_payload_len,
                                     uint32_t data_unack,
                                     uint8_t *wire, size_t capacity,
                                     size_t *open_wire_len,
                                     size_t *wire_len) {
    mieru_cipher_t cipher;
    mieru_session_meta_t open_meta;
    mieru_data_meta_t data_meta;
    uint8_t plain_meta[MIERU_METADATA_LEN];

    *wire_len = 0;
    if (init_client_cipher(unix_sec, &cipher) != 0) {
        return -1;
    }
    memset(&open_meta, 0, sizeof(open_meta));
    open_meta.protocol = MIERU_PROTOCOL_OPEN_SESSION_REQUEST;
    open_meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    open_meta.session_id = open_id;
    open_meta.payload_len =
        (uint16_t)goldvec_stream_vector.socks_request_len;
    mieru_session_meta_marshal(&open_meta, plain_meta);
    if (append_encrypted(&cipher, plain_meta, sizeof(plain_meta),
                         wire, capacity, wire_len) != 0 ||
        append_encrypted(&cipher, goldvec_stream_vector.socks_request,
                         goldvec_stream_vector.socks_request_len,
                         wire, capacity, wire_len) != 0) {
        mieru_cipher_clean(&cipher);
        return -1;
    }
    *open_wire_len = *wire_len;

    memset(&data_meta, 0, sizeof(data_meta));
    data_meta.protocol = MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER;
    data_meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    data_meta.session_id = data_id;
    data_meta.seq = 99;
    data_meta.unack_seq = data_unack;
    data_meta.window_size = 4096;
    data_meta.payload_len = data_payload_len;
    mieru_data_meta_marshal(&data_meta, plain_meta);
    if (append_encrypted(&cipher, plain_meta, sizeof(plain_meta),
                         wire, capacity, wire_len) != 0) {
        mieru_cipher_clean(&cipher);
        return -1;
    }
    mieru_cipher_clean(&cipher);
    return 0;
}

static void test_multiple_sessions_and_low_entropy(void) {
    static const uint8_t low_payload[] = {
        'L', 'O', 'W', '-', 'E', 'N', 'T'
    };
    static const uint8_t plain_payload[] = {'P', 'L', 'A', 'I', 'N'};
    const uint32_t first_id = UINT32_C(0x01020304);
    const uint32_t second_id = UINT32_C(0x05060708);
    fixture_t f;
    mieru_cipher_t cipher;
    uint8_t *wire;
    size_t wire_len = 0;
    size_t expected_len = sizeof(low_payload) + sizeof(plain_payload);

    check_long("multi-session fixture init", fixture_init(&f, 43), 0);
    wire = malloc(TEST_WIRE_CAPACITY);
    check_true("multi-session wire allocation", wire != NULL);
    if (f.mux == NULL || wire == NULL) {
        free(wire);
        fixture_destroy(&f, 1);
        return;
    }
    check_long("multi-session client cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec,
                                  &cipher), 0);
    check_long("append first session open",
               append_session_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                   first_id, 0, 0,
                   goldvec_stream_vector.socks_request,
                   goldvec_stream_vector.socks_request_len,
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    check_long("append second session open",
               append_session_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                   second_id, 0, 0,
                   goldvec_stream_vector.socks_request,
                   goldvec_stream_vector.socks_request_len,
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    check_long("append low-entropy data",
               append_low_entropy_data_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   second_id, 1, low_payload, sizeof(low_payload),
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    check_long("append ordinary data",
               append_data_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER,
                   first_id, 1, plain_payload, sizeof(plain_payload),
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    mieru_cipher_clean(&cipher);

    check_long("multi-session stream accepted",
               feed_random_slices(f.mux, wire, wire_len), MIERU_MUX_OK);
    check_long("two open callbacks", f.log.open_calls, 2);
    check_long("two data callbacks", f.log.data_calls, 2);
    check_long("multi-session no protocol error",
               f.log.protocol_error_calls, 0);
    check_size("two sessions registered",
               mieru_mux_session_count(f.mux), 2);
    check_long("first open callback ID", f.log.event_ids[0], first_id);
    check_long("second open callback ID", f.log.event_ids[1], second_id);
    check_long("low-entropy data dispatched to second session",
               f.log.event_ids[2], second_id);
    check_long("ordinary data dispatched to first session",
               f.log.event_ids[3], first_id);
    check_size("multi-session data length", f.log.data_len, expected_len);
    check_bytes("low-entropy payload decoded", f.log.data,
                low_payload, sizeof(low_payload));
    check_bytes("ordinary payload retained",
                f.log.data + sizeof(low_payload), plain_payload,
                sizeof(plain_payload));

    check_long("close first session only",
               mieru_mux_close_session(f.mux, first_id), MIERU_MUX_OK);
    check_size("first close leaves second session",
               mieru_mux_session_count(f.mux), 1);
    check_long("close callback identifies first session",
               f.log.event_ids[4], first_id);
    check_long("close second session",
               mieru_mux_close_session(f.mux, second_id), MIERU_MUX_OK);
    check_size("both sessions reclaimed", mieru_mux_session_count(f.mux), 0);
    check_long("close callback identifies second session",
               f.log.event_ids[5], second_id);

    free(wire);
    fixture_destroy(&f, 1);
}

static void test_payload_limit_and_unknown_session_close(void) {
    fixture_t limited;
    fixture_t unknown;
    uint8_t *wire;
    uint8_t output[1024];
    uint8_t plain_meta[MIERU_METADATA_LEN];
    mieru_cipher_t recv;
    mieru_session_meta_t first_output;
    mieru_session_meta_t orphan_close;
    size_t open_len;
    size_t wire_len;
    size_t output_len;
    size_t plain_len;
    size_t offset;
    const uint32_t known_id = UINT32_C(0x11223344);
    const uint32_t unknown_id = UINT32_C(0x55667788);

    wire = malloc(TEST_WIRE_CAPACITY);
    check_true("manual wire allocation", wire != NULL);
    if (wire == NULL) {
        return;
    }

    check_long("payload-limit fixture init", fixture_init(&limited, 44), 0);
    check_long("build oversized metadata wire",
               build_open_then_data_wire(
                   goldvec_stream_vector.unix_sec, known_id, known_id,
                   MIERU_MAX_PAYLOAD + 1U, 0, wire,
                   TEST_WIRE_CAPACITY, &open_len, &wire_len), 0);
    check_long("oversized setup open accepted",
               mieru_mux_input(limited.mux, wire, open_len), MIERU_MUX_OK);
    check_long("32769-byte payload unit rejected at metadata",
               mieru_mux_input(limited.mux, wire + open_len,
                               wire_len - open_len),
               MIERU_MUX_ERR_PROTOCOL);
    check_long("oversized payload protocol callback",
               limited.log.protocol_error_calls, 1);
    fixture_destroy(&limited, 1);

    check_long("unknown-session fixture init", fixture_init(&unknown, 55), 0);
    check_long("build unknown-session data wire",
               build_open_then_data_wire(
                   goldvec_stream_vector.unix_sec, known_id, unknown_id,
                   0, 77, wire, TEST_WIRE_CAPACITY,
                   &open_len, &wire_len), 0);
    check_long("unknown-session stream accepted",
               mieru_mux_input(unknown.mux, wire, wire_len), MIERU_MUX_OK);
    check_long("unknown-session does not close connection",
               unknown.log.protocol_error_calls, 0);
    check_size("known session remains registered",
               mieru_mux_session_count(unknown.mux), 1);
    check_true("unknown-session close request queued",
               mieru_mux_pending_output_size(unknown.mux) >=
                   MIERU_MUX_FIRST_METADATA_WIRE_LEN +
                       MIERU_MUX_METADATA_WIRE_LEN);
    output_len = sizeof(output);
    check_long("drain open response and orphan close",
               mieru_mux_drain_output(unknown.mux, output, &output_len),
               MIERU_MUX_OK);
    check_long("orphan-close decryptor init",
               init_client_cipher(goldvec_stream_vector.unix_sec, &recv), 0);
    plain_len = 0;
    check_long("decrypt immediate open response metadata",
               mieru_cipher_decrypt(
                   &recv, output, MIERU_MUX_FIRST_METADATA_WIRE_LEN,
                   plain_meta, &plain_len), 0);
    check_size("open response metadata plaintext length",
               plain_len, MIERU_METADATA_LEN);
    check_long("parse immediate open response metadata",
               mieru_session_meta_unmarshal(
                   plain_meta,
                   (uint32_t)(goldvec_stream_vector.unix_sec / 60U),
                   &first_output), 0);
    check_long("immediate output is open response",
               first_output.protocol,
               MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    offset = MIERU_MUX_FIRST_METADATA_WIRE_LEN + first_output.suffix_len;
    plain_len = 0;
    check_true("orphan close metadata fits drained wire",
               offset + MIERU_MUX_METADATA_WIRE_LEN <= output_len);
    if (offset + MIERU_MUX_METADATA_WIRE_LEN <= output_len) {
        check_long("decrypt orphan close metadata",
                   mieru_cipher_decrypt(
                       &recv, output + offset,
                       MIERU_MUX_METADATA_WIRE_LEN,
                       plain_meta, &plain_len), 0);
        check_long("parse orphan close metadata",
                   mieru_session_meta_unmarshal(
                       plain_meta,
                       (uint32_t)(goldvec_stream_vector.unix_sec / 60U),
                       &orphan_close), 0);
        check_long("unknown data replies close request",
                   orphan_close.protocol,
                   MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
        check_long("orphan close keeps unknown session ID",
                   orphan_close.session_id, unknown_id);
        check_long("orphan close seq uses incoming unack",
                   orphan_close.seq, 77);
    }
    mieru_cipher_clean(&recv);
    fixture_destroy(&unknown, 1);
    free(wire);
}

static void test_open_response_dial_order_and_silent_error(void) {
    fixture_t success;
    fixture_t failed;
    uint8_t output[1024];
    size_t output_len;
    size_t pending_before_failure;
    size_t first_len = goldvec_stream_vector.segment_lengths[0];
    static const uint8_t one_byte = 0xa5;

    check_long("dial-order fixture init", fixture_init(&success, 66), 0);
    check_long("dial-order open input",
               mieru_mux_input(success.mux,
                               goldvec_stream_vector.client_wire,
                               first_len), MIERU_MUX_OK);
    check_true("open response queued before dial",
               mieru_mux_pending_output_size(success.mux) > 0);
    output_len = sizeof(output);
    check_long("write before dial result is rejected",
               mieru_mux_session_write(
                   success.mux, goldvec_stream_vector.session_id,
                   &one_byte, 1, output, &output_len),
               MIERU_MUX_ERR_STATE);
    output_len = sizeof(output);
    check_long("drain immediate open response",
               mieru_mux_open_session_resp(
                   success.mux, goldvec_stream_vector.session_id,
                   MIERU_SESSION_STATUS_OK, output, &output_len),
               MIERU_MUX_OK);
    check_true("open response has first nonce and metadata",
               output_len >= MIERU_MUX_FIRST_METADATA_WIRE_LEN);
    check_long("successful asynchronous dial completion",
               mieru_mux_session_upstream_result(
                   success.mux, goldvec_stream_vector.session_id,
                   MIERU_SESSION_STATUS_OK), MIERU_MUX_OK);
    output_len = sizeof(output);
    check_long("write after dial result succeeds",
               mieru_mux_session_write(
                   success.mux, goldvec_stream_vector.session_id,
                   &one_byte, 1, output, &output_len), MIERU_MUX_OK);
    check_true("post-dial write emits wire", output_len > 0);
    fixture_destroy(&success, 1);

    check_long("silent-failure fixture init", fixture_init(&failed, 77), 0);
    failed.log.reenter_close = 1;
    check_long("silent-failure open input",
               mieru_mux_input(failed.mux,
                               goldvec_stream_vector.client_wire,
                               first_len), MIERU_MUX_OK);
    pending_before_failure = mieru_mux_pending_output_size(failed.mux);
    check_true("silent-failure response initially pending",
               pending_before_failure > 0);
    check_long("nonzero dial result closes silently",
               mieru_mux_session_upstream_result(
                   failed.mux, goldvec_stream_vector.session_id, 1),
               MIERU_MUX_OK);
    check_size("dial failure emits no additional wire",
               mieru_mux_pending_output_size(failed.mux),
               pending_before_failure);
    check_long("silent dial failure close callback once",
               failed.log.close_calls, 1);
    check_size("silent-failure callback sees live table entry",
               failed.log.close_observed_sessions, 1);
    check_true("reentrant close sees closed or closing session",
               failed.log.reenter_close_rc == MIERU_MUX_DROPPED ||
                   failed.log.reenter_close_rc == MIERU_MUX_ERR_STATE);
    check_size("silent-failure session reclaimed after callback",
               mieru_mux_session_count(failed.mux), 0);
    fixture_destroy(&failed, 1);
}

static int emit_server_wire(const char *path) {
    fixture_t f;
    uint8_t *wire;
    uint8_t *payload;
    size_t wire_len = 0;
    size_t capacity = 40000;
    size_t out_len;
    size_t i;
    FILE *fp;
    int rc = 1;

    if (fixture_init(&f, 88) != 0) {
        return 1;
    }
    wire = malloc(capacity);
    payload = malloc(32768U + 249U);
    if (wire == NULL || payload == NULL) {
        goto done;
    }
    for (i = 0; i < 32768U + 249U; i++) {
        payload[i] = (uint8_t)i;
    }
    if (mieru_mux_input(
            f.mux, goldvec_stream_vector.client_wire,
            goldvec_stream_vector.segment_lengths[0]) != MIERU_MUX_OK) {
        goto done;
    }
    out_len = capacity - wire_len;
    if (mieru_mux_open_session_resp(
            f.mux, goldvec_stream_vector.session_id,
            MIERU_SESSION_STATUS_OK, wire + wire_len, &out_len) !=
        MIERU_MUX_OK) {
        goto done;
    }
    wire_len += out_len;
    if (mieru_mux_session_upstream_result(
            f.mux, goldvec_stream_vector.session_id,
            MIERU_SESSION_STATUS_OK) != MIERU_MUX_OK) {
        goto done;
    }
    out_len = capacity - wire_len;
    if (mieru_mux_session_write(
            f.mux, goldvec_stream_vector.session_id,
            payload, 32768U + 249U,
            wire + wire_len, &out_len) != MIERU_MUX_OK) {
        goto done;
    }
    wire_len += out_len;
    if (mieru_mux_pending_output_size(f.mux) != 0 || wire_len == 0) {
        goto done;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        goto done;
    }
    if (fwrite(wire, 1, wire_len, fp) != wire_len || fclose(fp) != 0) {
        goto done;
    }
    printf("wrote %zu bytes of C server wire to %s\n", wire_len, path);
    rc = 0;

done:
    free(wire);
    free(payload);
    fixture_destroy(&f, 1);
    return rc;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--emit-server-wire") == 0) {
        return emit_server_wire(argv[2]);
    }
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--emit-server-wire path]\n", argv[0]);
        return 2;
    }

    test_goldvec_random_half_packets();
    test_replay_and_direct_decrypt_failure();
    test_multiple_sessions_and_low_entropy();
    test_payload_limit_and_unknown_session_close();
    test_open_response_dial_order_and_silent_error();

    if (failures != 0) {
        printf("%d mux test(s) failed\n", failures);
        return 1;
    }
    printf("all mux tests passed\n");
    return 0;
}
