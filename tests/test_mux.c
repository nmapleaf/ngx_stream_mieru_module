/* Byte-level tests for one mieru v3.36 StreamUnderlay multiplexer. */
#define _POSIX_C_SOURCE 199309L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/mieru_key.h"
#include "../src/mieru_mux.h"
#include "vectors/stream_vectors.c"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define TEST_WIRE_CAPACITY (MIERU_MUX_MAX_BUFFERED_BYTES + 4096U)
#define TEST_MONOTONIC_SEC UINT64_C(123456)

static int failures;

/* Linker wrappers keep the production clock paths real by default while
 * allowing this test to inject independent wall and monotonic clocks. Replay
 * remains the real shm facade; its wrapper only records the supplied
 * clock-domain value. */
static int fake_clocks_enabled;
static time_t fake_wall_sec;
static struct timespec fake_monotonic;
static uint64_t replay_now_values[16];
static size_t replay_now_count;

time_t __real_time(time_t *timer);
int __real_timespec_get(struct timespec *ts, int base);
int __real_clock_gettime(clockid_t clock_id, struct timespec *ts);
int __real_mieru_replay_shm_is_dup(const uint8_t key[16], uint32_t tag_hash,
                                   uint64_t now);

time_t __wrap_time(time_t *timer) {
    time_t value;

    if (!fake_clocks_enabled) {
        return __real_time(timer);
    }
    value = fake_wall_sec;
    if (timer != NULL) {
        *timer = value;
    }
    return value;
}

int __wrap_timespec_get(struct timespec *ts, int base) {
    if (!fake_clocks_enabled) {
        return __real_timespec_get(ts, base);
    }
    if (ts == NULL || base != TIME_UTC) {
        return 0;
    }
    ts->tv_sec = fake_wall_sec;
    ts->tv_nsec = 0;
    return TIME_UTC;
}

int __wrap_clock_gettime(clockid_t clock_id, struct timespec *ts) {
    if (!fake_clocks_enabled) {
        return __real_clock_gettime(clock_id, ts);
    }
    if (ts == NULL || clock_id != CLOCK_MONOTONIC) {
        return -1;
    }
    *ts = fake_monotonic;
    return 0;
}

int __wrap_mieru_replay_shm_is_dup(const uint8_t key[16], uint32_t tag_hash,
                                   uint64_t now) {
    if (fake_clocks_enabled && replay_now_count < ARRAY_LEN(replay_now_values)) {
        replay_now_values[replay_now_count++] = now;
    }
    return __real_mieru_replay_shm_is_dup(key, tag_hash, now);
}

static void set_fake_clocks(uint64_t wall_sec, uint64_t monotonic_sec) {
    fake_wall_sec = (time_t)wall_sec;
    fake_monotonic.tv_sec = (time_t)monotonic_sec;
    fake_monotonic.tv_nsec = 0;
}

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
    uint64_t upload;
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

static void on_account(void *ctx, const char *user, uint64_t up, uint64_t down) {
    callback_log_t *log = ctx;
    (void)user;
    (void)down;
    log->upload += up;
}

static mieru_mux_handler_t make_handler(callback_log_t *log) {
    mieru_mux_handler_t handler;

    memset(&handler, 0, sizeof(handler));
    handler.on_account = on_account;
    handler.on_open_session = on_open_session;
    handler.on_session_data = on_session_data;
    handler.on_close_session = on_close_session;
    handler.on_protocol_error = on_protocol_error;
    handler.ctx = log;
    return handler;
}

#define TEST_REPLAY_SHM_SIZE (1u << 20)

typedef struct {
    void *block;
    size_t size;
    mieru_replay_lock_t locks[MIERU_REPLAY_SHM_SHARDS];
    mieru_replay_shm_t *table;
} test_replay_t;

static void replay_noop_lock(void *ctx) { (void)ctx; }

static int test_replay_init(test_replay_t *r) {
    uint32_t i;

    memset(r, 0, sizeof(*r));
    r->size = TEST_REPLAY_SHM_SIZE;
    r->block = malloc(r->size);
    if (r->block == NULL) {
        return -1;
    }
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        r->locks[i].ctx = NULL;
        r->locks[i].lock = replay_noop_lock;
        r->locks[i].unlock = replay_noop_lock;
    }
    if (mieru_replay_shm_format(r->block, r->size,
                                MIERU_REPLAY_SHM_EXPIRE_SEC, 1) != 0) {
        free(r->block);
        memset(r, 0, sizeof(*r));
        return -1;
    }
    r->table = mieru_replay_shm_open(r->block, r->size, r->locks);
    if (r->table == NULL) {
        free(r->block);
        memset(r, 0, sizeof(*r));
        return -1;
    }
    mieru_replay_shm_set_default(r->table);
    return 0;
}

static void test_replay_destroy(test_replay_t *r) {
    if (r == NULL) {
        return;
    }
    mieru_replay_shm_set_default(NULL);
    mieru_replay_shm_close(r->table);
    free(r->block);
    memset(r, 0, sizeof(*r));
}

typedef struct {
    mieru_user_table_t *users;
    test_replay_t replay;
    int owns_replay;
    mieru_mux_t *mux;
    callback_log_t log;
} fixture_t;

static int fixture_init_mux(fixture_t *f, int fixed_clocks) {
    uint8_t hashed[MIERU_SHA256_LEN];
    mieru_mux_handler_t handler;

    mieru_hash_password(goldvec_stream_vector.username,
                        goldvec_stream_vector.password, hashed);
    f->users = mieru_user_table_new(NULL, 0);
    if (f->users == NULL ||
        mieru_user_table_add(f->users, goldvec_stream_vector.username,
                             hashed) != 0) {
        return -1;
    }
    f->mux = mieru_mux_new(f->users, 1, goldvec_stream_vector.mtu);
    if (f->mux == NULL) {
        return -1;
    }
    handler = make_handler(&f->log);
    if (mieru_mux_set_handler(f->mux, &handler) != MIERU_MUX_OK) {
        return -1;
    }
    if (fixed_clocks &&
        mieru_mux_set_time(
            f->mux, goldvec_stream_vector.unix_sec,
            TEST_MONOTONIC_SEC * UINT64_C(1000)) !=
            MIERU_MUX_OK) {
        return -1;
    }
    return 0;
}

static int fixture_init_with_replay_mode(fixture_t *f, int fixed_clocks) {
    memset(f, 0, sizeof(*f));
    return fixture_init_mux(f, fixed_clocks);
}

static int fixture_init_with_replay(fixture_t *f) {
    return fixture_init_with_replay_mode(f, 1);
}

static int fixture_init_with_system_clocks(fixture_t *f) {
    return fixture_init_with_replay_mode(f, 0);
}

static int fixture_init(fixture_t *f, uint64_t seed) {
    (void)seed;
    memset(f, 0, sizeof(*f));
    if (test_replay_init(&f->replay) != 0) {
        return -1;
    }
    f->owns_replay = 1;
    if (fixture_init_mux(f, 1) != 0) {
        test_replay_destroy(&f->replay);
        f->owns_replay = 0;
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
    if (free_replay && f->owns_replay) {
        test_replay_destroy(&f->replay);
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

static int feed_one_byte_at_a_time(mieru_mux_t *mux, const uint8_t *wire,
                                   size_t wire_len) {
    size_t i;

    for (i = 0; i < wire_len; i++) {
        int rc = mieru_mux_input(mux, wire + i, 1);

        if (rc != MIERU_MUX_OK) {
            return rc;
        }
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

static void test_goldvec_one_byte_feed(void) {
    fixture_t f;
    uint8_t expected_data[sizeof(f.log.data)];
    size_t expected_len = 0;
    size_t i;
    static const char expected_sequence[] = {'O', 'D', 'D', 'C'};

    check_long("one-byte fixture init", fixture_init(&f, 12), 0);
    if (f.mux == NULL) {
        return;
    }
    for (i = 0; i < goldvec_stream_vector.client_chunk_count; i++) {
        const gv_stream_chunk_t *chunk =
            &goldvec_stream_vector.client_chunks[i];

        memcpy(expected_data + expected_len, chunk->data, chunk->len);
        expected_len += chunk->len;
    }
    check_long("complete gold wire accepts one-byte feeds",
               feed_one_byte_at_a_time(
                   f.mux, goldvec_stream_vector.client_wire,
                   goldvec_stream_vector.client_wire_len),
               MIERU_MUX_OK);
    check_size("one-byte callback sequence length", f.log.sequence_len,
               sizeof(expected_sequence));
    check_bytes("one-byte callback sequence",
                (const uint8_t *)f.log.sequence,
                (const uint8_t *)expected_sequence,
                sizeof(expected_sequence));
    check_size("one-byte data length", f.log.data_len, expected_len);
    check_bytes("one-byte data", f.log.data, expected_data, expected_len);
    check_long("one-byte feed has no protocol error",
               f.log.protocol_error_calls, 0);
    check_size("one-byte feed reclaims closed session",
               mieru_mux_session_count(f.mux), 0);
    fixture_destroy(&f, 1);
}

static void test_replay_and_direct_decrypt_failure(void) {
    test_replay_t shared;
    fixture_t first;
    fixture_t replayed;
    fixture_t tampered;
    uint8_t *bad_segment;
    size_t first_len = goldvec_stream_vector.segment_lengths[0];
    size_t second_len = goldvec_stream_vector.segment_lengths[1];

    check_long("shared replay cache init", test_replay_init(&shared), 0);
    if (shared.table == NULL) {
        return;
    }
    check_long("first replay fixture init",
               fixture_init_with_replay(&first), 0);
    check_long("first metadata accepted",
               mieru_mux_input(first.mux,
                               goldvec_stream_vector.client_wire,
                               first_len), MIERU_MUX_OK);
    fixture_destroy(&first, 0);

    check_long("second replay fixture init",
               fixture_init_with_replay(&replayed), 0);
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
    test_replay_destroy(&shared);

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
                               uint32_t unack_seq,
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
    meta.unack_seq = unack_seq;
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

static void test_wall_clock_jumps_do_not_age_replay(void) {
    const uint64_t wall = goldvec_stream_vector.unix_sec;
    const uint64_t wall_forward = wall + UINT64_C(1000);
    const uint64_t wall_rollback = wall - UINT64_C(1000);
    const uint64_t monotonic = UINT64_C(5000);
    const uint32_t session_id = UINT32_C(0x31415926);
    test_replay_t shared;
    fixture_t first;
    fixture_t replayed;
    mieru_cipher_t cipher;
    uint8_t wire[256];
    size_t first_end = 0;
    size_t forward_end;
    size_t wire_len = 0;

    memset(&first, 0, sizeof(first));
    memset(&replayed, 0, sizeof(replayed));
    check_long("clock-domain client cipher init",
               init_client_cipher(wall, &cipher), 0);
    check_long("clock-domain append open",
               append_session_segment(
                   &cipher, wall, MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                   session_id, 0, 0, NULL, 0,
                   wire, sizeof(wire), &wire_len), 0);
    first_end = wire_len;
    check_long("clock-domain append forward-wall ACK",
               append_data_segment(
                   &cipher, wall_forward,
                   MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER,
                   session_id, 1, 0, NULL, 0,
                   wire, sizeof(wire), &wire_len), 0);
    forward_end = wire_len;
    check_long("clock-domain append rollback-wall ACK",
               append_data_segment(
                   &cipher, wall_rollback,
                   MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER,
                   session_id, 2, 0, NULL, 0,
                   wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    check_long("clock-domain replay cache init", test_replay_init(&shared), 0);
    if (shared.table == NULL) {
        return;
    }
    replay_now_count = 0;
    fake_clocks_enabled = 1;
    set_fake_clocks(wall, monotonic);
    check_long("clock-domain first fixture init",
               fixture_init_with_system_clocks(&first), 0);
    if (first.mux == NULL) {
        fake_clocks_enabled = 0;
        fixture_destroy(&first, 0);
        test_replay_destroy(&shared);
        return;
    }
    check_long("clock-domain initial open accepted",
               mieru_mux_input(first.mux, wire, first_end), MIERU_MUX_OK);
    set_fake_clocks(wall_forward, monotonic + 1U);
    check_long("forward wall jump ACK accepted",
               mieru_mux_input(first.mux, wire + first_end,
                               forward_end - first_end),
               MIERU_MUX_OK);
    set_fake_clocks(wall_rollback, monotonic + 2U);
    check_long("wall rollback ACK accepted",
               mieru_mux_input(first.mux, wire + forward_end,
                               wire_len - forward_end),
               MIERU_MUX_OK);
    check_size("replay receives one time per metadata unit",
               replay_now_count, 3);
    if (replay_now_count >= 3) {
        check_long("initial replay time is monotonic",
                   (long)replay_now_values[0], (long)monotonic);
        check_long("forward jump leaves replay on monotonic clock",
                   (long)replay_now_values[1], (long)(monotonic + 1U));
        check_long("rollback leaves replay nondecreasing",
                   (long)replay_now_values[2], (long)(monotonic + 2U));
    }
    fixture_destroy(&first, 0);

    set_fake_clocks(wall, monotonic + 3U);
    check_long("clock-domain replay fixture init",
               fixture_init_with_system_clocks(&replayed), 0);
    if (replayed.mux != NULL) {
        check_long("wall jumps do not expire recorded first nonce",
                   mieru_mux_input(replayed.mux, wire, first_end),
                   MIERU_MUX_ERR_PROTOCOL);
        check_long("wall-jump replay reports protocol error",
                   replayed.log.protocol_error_calls, 1);
    }
    fake_clocks_enabled = 0;
    fixture_destroy(&replayed, 0);
    test_replay_destroy(&shared);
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
    static const uint8_t third_payload[] = {'T', 'H', 'I', 'R', 'D'};
    const uint32_t first_id = UINT32_C(0x01020304);
    const uint32_t second_id = UINT32_C(0x05060708);
    const uint32_t third_id = UINT32_C(0x090a0b0c);
    fixture_t f;
    mieru_cipher_t cipher;
    uint8_t *wire;
    size_t wire_len = 0;
    size_t expected_len = sizeof(low_payload) + sizeof(plain_payload) +
                          sizeof(third_payload);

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
    check_long("append third session open",
               append_session_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                   third_id, 0, 0,
                   goldvec_stream_vector.socks_request,
                   goldvec_stream_vector.socks_request_len,
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    check_long("append second-session low-entropy data",
               append_low_entropy_data_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   second_id, 1, low_payload, sizeof(low_payload),
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    check_long("append first-session ordinary data",
               append_data_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER,
                   first_id, 1, 0, plain_payload, sizeof(plain_payload),
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    check_long("append third-session ordinary data",
               append_data_segment(
                   &cipher, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER,
                   third_id, 1, 0, third_payload, sizeof(third_payload),
                   wire, TEST_WIRE_CAPACITY, &wire_len), 0);
    mieru_cipher_clean(&cipher);

    check_long("three-session interleaved stream accepted",
               feed_random_slices(f.mux, wire, wire_len), MIERU_MUX_OK);
    check_long("three open callbacks", f.log.open_calls, 3);
    check_long("three data callbacks", f.log.data_calls, 3);
    check_long("multi-session no protocol error",
               f.log.protocol_error_calls, 0);
    check_size("three sessions registered",
               mieru_mux_session_count(f.mux), 3);
    check_long("first open callback ID", f.log.event_ids[0], first_id);
    check_long("second open callback ID", f.log.event_ids[1], second_id);
    check_long("third open callback ID", f.log.event_ids[2], third_id);
    check_long("low-entropy data dispatched to second session",
               f.log.event_ids[3], second_id);
    check_long("ordinary data dispatched to first session",
               f.log.event_ids[4], first_id);
    check_long("ordinary data dispatched to third session",
               f.log.event_ids[5], third_id);
    check_size("multi-session data length", f.log.data_len, expected_len);
    check_bytes("low-entropy payload decoded", f.log.data,
                low_payload, sizeof(low_payload));
    check_bytes("first-session payload retained",
                f.log.data + sizeof(low_payload), plain_payload,
                sizeof(plain_payload));
    check_bytes("third-session payload retained",
                f.log.data + sizeof(low_payload) + sizeof(plain_payload),
                third_payload, sizeof(third_payload));

    check_long("close middle session",
               mieru_mux_close_session(f.mux, second_id), MIERU_MUX_OK);
    check_size("middle close leaves two sessions",
               mieru_mux_session_count(f.mux), 2);
    check_long("close callback identifies middle session",
               f.log.event_ids[6], second_id);
    check_long("close third session",
               mieru_mux_close_session(f.mux, third_id), MIERU_MUX_OK);
    check_size("third close leaves first session",
               mieru_mux_session_count(f.mux), 1);
    check_long("close callback identifies third session",
               f.log.event_ids[7], third_id);
    check_long("close first session",
               mieru_mux_close_session(f.mux, first_id), MIERU_MUX_OK);
    check_size("all sessions reclaimed", mieru_mux_session_count(f.mux), 0);
    check_long("close callback identifies first session",
               f.log.event_ids[8], first_id);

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

static int decrypt_control_output(mieru_cipher_t *cipher,
                                  const uint8_t *wire, size_t wire_len,
                                  size_t *offset,
                                  mieru_session_meta_t *meta) {
    uint8_t plain[MIERU_METADATA_LEN];
    size_t metadata_wire_len = *offset == 0
                                   ? MIERU_MUX_FIRST_METADATA_WIRE_LEN
                                   : MIERU_MUX_METADATA_WIRE_LEN;
    size_t plain_len = 0;

    if (*offset > wire_len ||
        metadata_wire_len > wire_len - *offset ||
        mieru_cipher_decrypt(cipher, wire + *offset, metadata_wire_len,
                             plain, &plain_len) != 0 ||
        plain_len != sizeof(plain) ||
        mieru_session_meta_unmarshal(
            plain,
            (uint32_t)(goldvec_stream_vector.unix_sec / 60U),
            meta) != 0 ||
        meta->payload_len != 0) {
        return -1;
    }
    *offset += metadata_wire_len;
    if (meta->suffix_len > wire_len - *offset) {
        return -1;
    }
    *offset += meta->suffix_len;
    return 0;
}

static void test_connection_output_nonce_and_fifo_order(void) {
    const uint32_t known_id = UINT32_C(0x22334455);
    const uint32_t unknown_id = UINT32_C(0x66778899);
    static const uint8_t expected_protocols[] = {
        MIERU_PROTOCOL_OPEN_SESSION_RESPONSE,
        MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
        MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE,
        MIERU_PROTOCOL_CLOSE_SESSION_REQUEST
    };
    static const uint32_t expected_ids[] = {
        UINT32_C(0x22334455), UINT32_C(0x66778899),
        UINT32_C(0x22334455), UINT32_C(0x22334455)
    };
    fixture_t f;
    mieru_cipher_t client_send;
    mieru_cipher_t client_recv;
    mieru_session_meta_t outputs[ARRAY_LEN(expected_protocols)];
    uint8_t *input;
    uint8_t output[4096];
    size_t input_len = 0;
    size_t output_len = sizeof(output);
    size_t offset = 0;
    size_t i;

    check_long("FIFO-order fixture init", fixture_init(&f, 56), 0);
    input = malloc(TEST_WIRE_CAPACITY);
    check_true("FIFO-order input allocation", input != NULL);
    if (f.mux == NULL || input == NULL) {
        free(input);
        fixture_destroy(&f, 1);
        return;
    }
    check_long("FIFO-order client send cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec,
                                  &client_send), 0);
    check_long("FIFO-order append known open",
               append_session_segment(
                   &client_send, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                   known_id, 0, 0,
                   goldvec_stream_vector.socks_request,
                   goldvec_stream_vector.socks_request_len,
                   input, TEST_WIRE_CAPACITY, &input_len), 0);
    check_long("FIFO-order append unknown data",
               append_data_segment(
                   &client_send, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER,
                   unknown_id, 99, 77, NULL, 0,
                   input, TEST_WIRE_CAPACITY, &input_len), 0);
    check_long("FIFO-order append known close",
               append_session_segment(
                   &client_send, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
                   known_id, 1, MIERU_SESSION_STATUS_OK, NULL, 0,
                   input, TEST_WIRE_CAPACITY, &input_len), 0);
    mieru_cipher_clean(&client_send);

    check_long("FIFO-order mixed input accepted",
               feed_random_slices(f.mux, input, input_len), MIERU_MUX_OK);
    check_long("FIFO-order known close callback", f.log.close_calls, 1);
    check_size("FIFO-order known session reclaimed",
               mieru_mux_session_count(f.mux), 0);
    check_long("FIFO-order drain connection output",
               mieru_mux_drain_output(f.mux, output, &output_len),
               MIERU_MUX_OK);
    check_long("FIFO-order client receive cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec,
                                  &client_recv), 0);
    memset(outputs, 0, sizeof(outputs));
    for (i = 0; i < ARRAY_LEN(outputs); i++) {
        char name[96];

        snprintf(name, sizeof(name),
                 "decrypt FIFO connection output %zu", i);
        check_long(name,
                   decrypt_control_output(&client_recv, output, output_len,
                                          &offset, &outputs[i]),
                   0);
        snprintf(name, sizeof(name),
                 "FIFO connection protocol %zu", i);
        check_long(name, outputs[i].protocol, expected_protocols[i]);
        snprintf(name, sizeof(name), "FIFO connection session ID %zu", i);
        check_long(name, outputs[i].session_id, expected_ids[i]);
    }
    check_long("unknown direct close keeps incoming unack",
               outputs[1].seq, 77);
    check_size("FIFO decrypt consumes entire connection wire",
               offset, output_len);
    mieru_cipher_clean(&client_recv);
    free(input);
    fixture_destroy(&f, 1);
}

static void test_open_response_dial_order_and_silent_error(void) {
    fixture_t success;
    fixture_t failed;
    fixture_t premature;
    mieru_cipher_t client_send;
    uint8_t output[1024];
    uint8_t premature_wire[128];
    size_t output_len;
    size_t premature_wire_len = 0;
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
    output_len = sizeof(output);
    check_long("compat nonzero dial result closes silently",
               mieru_mux_open_session_resp(
                   failed.mux, goldvec_stream_vector.session_id, 1,
                   output, &output_len),
               MIERU_MUX_OK);
    check_size("compat nonzero result writes no bytes", output_len, 0);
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

    check_long("premature-result fixture init", fixture_init(&premature, 78),
               0);
    check_long("premature-result client cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec,
                                  &client_send), 0);
    check_long("append open without complete SOCKS request",
               append_session_segment(
                   &client_send, goldvec_stream_vector.unix_sec,
                   MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                   UINT32_C(0x1234abcd), 0, 0, NULL, 0,
                   premature_wire, sizeof(premature_wire),
                   &premature_wire_len), 0);
    mieru_cipher_clean(&client_send);
    check_long("open without SOCKS request accepted",
               mieru_mux_input(premature.mux, premature_wire,
                               premature_wire_len),
               MIERU_MUX_OK);
    output_len = sizeof(output);
    check_long("nonzero result before dial propagates session state error",
               mieru_mux_open_session_resp(
                   premature.mux, UINT32_C(0x1234abcd), 1,
                   output, &output_len),
               MIERU_SESSION_ERR_STATE);
    check_size("premature nonzero result writes no bytes", output_len, 0);
    fixture_destroy(&premature, 1);
}

static int emit_server_wire(const char *path) {
    fixture_t f;
    uint8_t *wire;
    uint8_t *payload;
    size_t wire_len = 0;
    size_t capacity = 65536;
    size_t client_input_len = 0;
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
    if (goldvec_stream_vector.segment_count <
        goldvec_stream_vector.client_chunk_count + 1U) {
        goto done;
    }
    /* Consume the real Go open plus every client data segment, but stop before
     * its close so the C side can send data and initiate the tested close. */
    for (i = 0; i < goldvec_stream_vector.client_chunk_count + 1U; i++) {
        client_input_len += goldvec_stream_vector.segment_lengths[i];
    }
    if (mieru_mux_input(
            f.mux, goldvec_stream_vector.client_wire,
            client_input_len) != MIERU_MUX_OK) {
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
    if (mieru_mux_close_session(
            f.mux, goldvec_stream_vector.session_id) != MIERU_MUX_OK) {
        goto done;
    }
    out_len = capacity - wire_len;
    if (mieru_mux_drain_output(
            f.mux, wire + wire_len, &out_len) != MIERU_MUX_OK ||
        out_len == 0) {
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

static void test_invalid_socks_accounting(void) {
    uint8_t invalid[] = {5, 1, 0, 99, 127, 0, 0, 1, 0, 80};
    int split;
    for (split = 0; split <= 2; ++split) {
        int fragmented = split == 1;
        fixture_t f;
        mieru_cipher_t cipher;
        uint8_t wire[1024];
        size_t len = 0;
        invalid[0] = split == 2 ? 4 : 5;
        check_long("invalid SOCKS fixture", fixture_init(&f, 97 + split), 0);
        check_long("invalid SOCKS cipher", init_client_cipher(goldvec_stream_vector.unix_sec, &cipher), 0);
        check_long("invalid SOCKS open", append_session_segment(&cipher,
            goldvec_stream_vector.unix_sec, 2, 991, 0, 0, invalid,
            fragmented ? 3 : sizeof(invalid), wire, sizeof(wire), &len), 0);
        /* Duplicate opens must not count, even while SOCKS is incomplete. */
        if (fragmented) {
            check_long("duplicate open", append_session_segment(&cipher,
                goldvec_stream_vector.unix_sec, 2, 991, 0, 0, invalid, 3,
                wire, sizeof(wire), &len), 0);
            check_long("invalid SOCKS final fragment", append_data_segment(&cipher,
                goldvec_stream_vector.unix_sec, 6, 991, 1, 0, invalid + 3,
                sizeof(invalid) - 3, wire, sizeof(wire), &len), 0);
        }
        /* Closed/unknown session data was not accepted by the application. */
        check_long("invalid SOCKS late data", append_data_segment(&cipher,
            goldvec_stream_vector.unix_sec, 6, 991, 2, 0, invalid,
            sizeof(invalid), wire, sizeof(wire), &len), 0);
        mieru_cipher_clean(&cipher);
        check_long("invalid SOCKS complete feed", feed_random_slices(f.mux, wire, len), 0);
        check_size(split == 2 ? "invalid version exact upload" :
                   fragmented ? "split invalid SOCKS exact upload" : "invalid SOCKS exact upload",
                   f.log.upload, split == 2 ? 3 : 4);
        check_long("invalid SOCKS never dials", f.log.open_calls, 0);
        fixture_destroy(&f, 1);
    }
}


static int read_server_segment(mieru_cipher_t *dec, const uint8_t *wire,
                               size_t wire_len, size_t *offset,
                               uint8_t *out_pt, size_t *out_pt_len,
                               mieru_session_meta_t *out_sm,
                               mieru_data_meta_t *out_dm) {
    size_t meta_wire_len = dec->has_implicit_nonce
                               ? MIERU_MUX_METADATA_WIRE_LEN
                               : MIERU_MUX_FIRST_METADATA_WIRE_LEN;
    uint8_t plain_meta[MIERU_METADATA_LEN];
    size_t plain_meta_len = 0;
    size_t wire_body, body_len;
    uint32_t now_min = (uint32_t)(goldvec_stream_vector.unix_sec / 60U);
    int is_le;

    if (*offset > wire_len || meta_wire_len > wire_len - *offset) return -1;
    if (mieru_cipher_decrypt(dec, wire + *offset, meta_wire_len,
                             plain_meta, &plain_meta_len) != 0 ||
        plain_meta_len != MIERU_METADATA_LEN) return -1;
    *offset += meta_wire_len;

    memset(out_sm, 0, sizeof(*out_sm));
    memset(out_dm, 0, sizeof(*out_dm));
    if (plain_meta[0] >= MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
        plain_meta[0] <= MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
        if (mieru_session_meta_unmarshal(plain_meta, now_min, out_sm) != 0)
            return -1;
        body_len = out_sm->payload_len;
        wire_body = body_len ? body_len + MIERU_TAG_LEN : 0;
        if (wire_body + out_sm->suffix_len > wire_len - *offset) return -1;
        if (body_len) {
            if (mieru_cipher_decrypt(dec, wire + *offset, wire_body,
                                     out_pt, out_pt_len) != 0) return -1;
        } else {
            *out_pt_len = 0;
        }
        *offset += wire_body + out_sm->suffix_len;
        return 0;
    }
    if (plain_meta[0] < MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER ||
        plain_meta[0] > MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY)
        return -1;
    if (mieru_data_meta_unmarshal(plain_meta, now_min, out_dm) != 0) return -1;
    wire_body = out_dm->payload_len
                    ? (size_t)out_dm->payload_len + MIERU_TAG_LEN
                    : 0;
    if ((size_t)out_dm->prefix_len + wire_body + out_dm->suffix_len >
        wire_len - *offset) return -1;
    *offset += out_dm->prefix_len;
    is_le = out_dm->protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY ||
            out_dm->protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY;
    if (out_dm->payload_len) {
        if (is_le) {
            size_t decoded_len = 0, pt_len = 0;
            size_t alloc_len = (size_t)out_dm->le_extracted_len + MIERU_TAG_LEN;
            uint8_t *reconstructed = malloc(alloc_len);
            int rc;
            if (!reconstructed) return -1;
            if (mieru_low_entropy_decode(out_dm, wire + *offset,
                                         out_dm->payload_len, reconstructed,
                                         &decoded_len) != 0 ||
                decoded_len != out_dm->le_extracted_len) {
                free(reconstructed);
                return -1;
            }
            memcpy(reconstructed + decoded_len,
                   wire + *offset + out_dm->payload_len, MIERU_TAG_LEN);
            rc = mieru_cipher_decrypt(dec, reconstructed, alloc_len,
                                      out_pt, &pt_len);
            free(reconstructed);
            if (rc != 0) return -1;
            *out_pt_len = pt_len;
        } else {
            if (mieru_cipher_decrypt(dec, wire + *offset, wire_body,
                                     out_pt, out_pt_len) != 0) return -1;
        }
    } else {
        *out_pt_len = 0;
    }
    *offset += wire_body + out_dm->suffix_len;
    return 0;
}

static void test_mux_traffic_pattern(void) {
    static const uint32_t sid = UINT32_C(0x44556677);
    static const uint8_t prefix12[12] = {
        0xca, 0xfe, 0xba, 0xbe, 0x13, 0x37,
        0x42, 0x99, 0x88, 0x77, 0x66, 0x55
    };
    static const uint8_t le_client_payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    fixture_t f;
    mieru_traffic_pattern_t tp;
    mieru_cipher_t client_send, server_recv;
    uint8_t *in_wire = malloc(512 * 1024);
    uint8_t *out_wire = malloc(1024 * 1024);
    uint8_t *out_cap = malloc(1024 * 1024);
    uint8_t *big = malloc(70000);
    uint8_t *joined = malloc(70000);
    uint8_t *seg_pt = malloc(MIERU_MAX_PAYLOAD + 64);
    char label[96];
    size_t in_len = 0, open_len = 0, drain_len, offset, total, seg_count;

    check_true("tp mux buffers allocated",
               in_wire && out_wire && out_cap && big && joined && seg_pt);
    if (!in_wire || !out_wire || !out_cap || !big || !joined || !seg_pt) {
        free(in_wire); free(out_wire); free(out_cap);
        free(big); free(joined); free(seg_pt);
        return;
    }
    for (size_t i = 0; i < 70000; i++) big[i] = (uint8_t)(i * 73u + 11u);

    /* Sub-scenario 1: FIXED nonce + zero padding + LE mode 32 switch. */
    check_long("tp mux fixture init", fixture_init(&f, 71), 0);
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
    tp.nonce_n_fixed = 1;
    tp.nonce_fixed[0].len = 12;
    memcpy(tp.nonce_fixed[0].bytes, prefix12, 12);
    tp.nonce_min_len = 12;
    tp.nonce_max_len = 12;
    tp.max_middle_padding_len = 0;
    tp.max_end_padding_len = 0;
    tp.low_entropy_enabled = 1;
    tp.low_entropy_mode = 1;
    tp.low_entropy_mask_rotation = 16;

    check_long("mux_set_traffic_pattern NULL mux invalid",
               mieru_mux_set_traffic_pattern(NULL, &tp), MIERU_MUX_ERR_INVALID);
    tp.nonce_type = 9;
    check_long("mux_set_traffic_pattern invalid nonce type rejected",
               mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_ERR_INVALID);
    tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
    check_long("mux_set_traffic_pattern valid",
               mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_OK);
    check_long("mux_set_traffic_pattern NULL restores default",
               mieru_mux_set_traffic_pattern(f.mux, NULL), MIERU_MUX_OK);
    check_long("mux_set_traffic_pattern reapply before send",
               mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_OK);

    check_long("tp client cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec, &client_send), 0);
    check_long("tp server recv cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec, &server_recv), 0);
    check_long("tp append client open",
               append_session_segment(&client_send, goldvec_stream_vector.unix_sec,
                                      MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                      0, 0, goldvec_stream_vector.socks_request,
                                      goldvec_stream_vector.socks_request_len,
                                      in_wire, 512 * 1024, &in_len), 0);
    open_len = in_len;
    check_long("tp feed open", mieru_mux_input(f.mux, in_wire, open_len),
               MIERU_MUX_OK);

    drain_len = 1024 * 1024;
    check_long("tp drain open response", mieru_mux_drain_output(f.mux, out_wire, &drain_len),
               MIERU_MUX_OK);
    offset = 0;
    {
        mieru_session_meta_t sm;
        mieru_data_meta_t dm;
        size_t pt_len = 0;
        uint8_t want_hint[4];
        check_long("tp decrypt open response",
                   read_server_segment(&server_recv, out_wire, drain_len, &offset,
                                       seg_pt, &pt_len, &sm, &dm), 0);
        check_long("tp open response protocol", sm.protocol,
                   MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
        check_long("tp open response suffix_len==0 with end padding 0",
                   sm.suffix_len, 0);
        check_size("tp open response consumed entire wire", offset, drain_len);
        check_bytes("tp server first nonce starts with FIXED prefix",
                    out_wire, prefix12, 12);
        mieru_cipher_nonce_user_hint(goldvec_stream_vector.username, out_wire, want_hint);
        check_bytes("tp server first nonce hint after pattern",
                    out_wire + MIERU_NONCE_LEN - 4, want_hint, 4);
    }
    check_long("tp dial result ok",
               mieru_mux_session_upstream_result(f.mux, sid, MIERU_SESSION_STATUS_OK),
               MIERU_MUX_OK);

    /* Before client protocol 10: ordinary protocol 7 segments. */
    {
        size_t write_cap = 1024 * 1024;
        check_long("tp pre-LE session_write",
                   mieru_mux_session_write(f.mux, sid, big, 40000, out_cap, &write_cap),
                   MIERU_MUX_OK);
        offset = 0; total = 0; seg_count = 0;
        while (offset < write_cap) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0, before_off = offset;
            snprintf(label, sizeof(label), "tp pre-LE read seg %zu", seg_count);
            if (read_server_segment(&server_recv, out_cap, write_cap, &offset,
                                    seg_pt, &pt_len, &sm, &dm) != 0) {
                check_long("tp pre-LE read_server_segment failed", 0, 1);
                break;
            }
            if (offset <= before_off || offset > write_cap) {
                check_long("tp pre-LE offset failed to advance strictly", 0, 1);
                break;
            }
            check_long("tp pre-LE protocol is 7", dm.protocol, 7);
            check_long("tp pre-LE prefix_len==0", dm.prefix_len, 0);
            check_long("tp pre-LE suffix_len==0", dm.suffix_len, 0);
            memcpy(joined + total, seg_pt, pt_len);
            total += pt_len;
            seg_count++;
        }
        check_long("tp pre-LE reassembled bytes", total, 40000);
        check_true("tp pre-LE reassembled content", memcmp(joined, big, 40000) == 0);
        check_long("mux_set_traffic_pattern after output is MIERU_MUX_ERR_STATE",
                   mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_ERR_STATE);
    }

    /* Client sends protocol 10 -> server switches to protocol 11. */
    in_len = 0;
    check_long("tp append client LE protocol 10",
               append_low_entropy_data_segment(&client_send,
                                               goldvec_stream_vector.unix_sec,
                                               sid, 1, le_client_payload,
                                               sizeof(le_client_payload),
                                               in_wire, 512 * 1024, &in_len), 0);
    check_long("tp feed client protocol 10",
               mieru_mux_input(f.mux, in_wire, in_len), MIERU_MUX_OK);
    if (mieru_mux_pending_output_size(f.mux) > 0) {
        size_t extra = 1024 * 1024;
        check_long("drain any output after client LE",
                   mieru_mux_drain_output(f.mux, out_wire, &extra), MIERU_MUX_OK);
        offset = 0;
        while (offset < extra) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0, before_off = offset;
            if (read_server_segment(&server_recv, out_wire, extra, &offset,
                                    seg_pt, &pt_len, &sm, &dm) != 0) {
                check_long("unexpected non-decryptable extra output", 0, 1);
                break;
            }
            if (offset <= before_off || offset > extra) {
                check_long("extra output offset did not advance strictly", 0, 1);
                break;
            }
        }
    }

    {
        size_t write_cap = 1024 * 1024;
        size_t le_count = 0;
        check_long("tp post-LE session_write 70000",
                   mieru_mux_session_write(f.mux, sid, big, 70000, out_cap, &write_cap),
                   MIERU_MUX_OK);
        offset = 0; total = 0;
        while (offset < write_cap) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0, before_off = offset;
            snprintf(label, sizeof(label), "tp LE32 read seg %zu", le_count);
            if (read_server_segment(&server_recv, out_cap, write_cap, &offset,
                                    seg_pt, &pt_len, &sm, &dm) != 0) {
                check_long("tp LE32 read_server_segment failed", 0, 1);
                break;
            }
            if (offset <= before_off || offset > write_cap) {
                check_long("tp LE32 offset failed to advance strictly", 0, 1);
                break;
            }
            check_long("tp post-LE protocol is 11", dm.protocol,
                       MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY);
            check_long("tp LE32 mode is 1", dm.low_entropy_mode, 1);
            check_long("tp LE32 rotation is 16", dm.le_mask_rotation, 16);
            check_long("tp LE32 wire body len is 8-aligned multiple",
                       dm.payload_len % 8, 0);
            check_true("tp LE32 pt_len <= 32764 and dm.payload_len matches encode",
                       pt_len > 0 && pt_len <= MIERU_MAX_PAYLOAD_LE32 &&
                       dm.le_extracted_len == pt_len &&
                       dm.payload_len == (pt_len + 3) / 4 * 8);
            check_long("tp LE32 prefix_len==0", dm.prefix_len, 0);
            check_long("tp LE32 suffix_len==0", dm.suffix_len, 0);
            if (total + pt_len <= 70000) memcpy(joined + total, seg_pt, pt_len);
            total += pt_len;
            le_count++;
        }
        check_size("tp LE32 consumed all wire bytes", offset, write_cap);
        check_long("tp LE32 reassembled total 70000", total, 70000);
        check_long("tp LE32 70000 in mode 32 -> 3 wire segments", le_count, 3);
        check_true("tp LE32 reassembled payload matches 70000 input",
                   memcmp(joined, big, 70000) == 0);
        check_size("tp LE32 no leftover pending wire",
                   mieru_mux_pending_output_size(f.mux), 0);
    }

    mieru_cipher_clean(&client_send);
    mieru_cipher_clean(&server_recv);
    fixture_destroy(&f, 1);

    /* Sub-scenario 2: non-LE PRINTABLE nonce + middle padding cap 5, end 0. */
    check_long("tp3 fixture init", fixture_init(&f, 73), 0);
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.nonce_type = MIERU_NONCE_TYPE_PRINTABLE;
    tp.nonce_min_len = 10;
    tp.nonce_max_len = 10;
    tp.max_middle_padding_len = 5;
    tp.max_end_padding_len = 0;
    check_long("tp3 set traffic pattern",
               mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_OK);
    check_long("tp3 feed goldvec open",
               mieru_mux_input(f.mux, goldvec_stream_vector.client_wire,
                               goldvec_stream_vector.segment_lengths[0]),
               MIERU_MUX_OK);
    drain_len = 1024 * 1024;
    check_long("tp3 drain open response",
               mieru_mux_drain_output(f.mux, out_wire, &drain_len), MIERU_MUX_OK);
    {
        int printable3 = 1;
        for (int i = 0; i < 10; i++)
            if (out_wire[i] < 0x20 || out_wire[i] > 0x7E) printable3 = 0;
        check_true("tp3 server first nonce 10-byte PRINTABLE prefix", printable3);
    }
    init_client_cipher(goldvec_stream_vector.unix_sec, &server_recv);
    {
        mieru_session_meta_t sm;
        mieru_data_meta_t dm;
        size_t off = 0, pt_len = 0;
        check_long("tp3 decrypt open response",
                   read_server_segment(&server_recv, out_wire, drain_len, &off,
                                       seg_pt, &pt_len, &sm, &dm), 0);
    }
    check_long("tp3 dial result",
               mieru_mux_session_upstream_result(
                   f.mux, goldvec_stream_vector.session_id,
                   MIERU_SESSION_STATUS_OK), MIERU_MUX_OK);
    {
        size_t write_cap = 1024 * 1024;
        check_long("tp3 session_write 20000",
                   mieru_mux_session_write(f.mux, goldvec_stream_vector.session_id,
                                           big, 20000, out_cap, &write_cap),
                   MIERU_MUX_OK);
        size_t off = 0, total = 0, nseg = 0;
        int padding_ok = 1;
        while (off < write_cap) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0, before_off = off;
            if (read_server_segment(&server_recv, out_cap, write_cap, &off,
                                    seg_pt, &pt_len, &sm, &dm) != 0) {
                padding_ok = 0;
                break;
            }
            if (off <= before_off || off > write_cap) {
                padding_ok = 0;
                break;
            }
            if (dm.protocol != 7 || dm.prefix_len > 5 || dm.suffix_len != 0) {
                padding_ok = 0;
            }
            memcpy(joined + total, seg_pt, pt_len);
            total += pt_len;
            nseg++;
        }
        check_true("tp3 all data segments have prefix<=5, suffix==0 and decrypt",
                   padding_ok && nseg > 0 && off == write_cap);
        check_long("tp3 reassembled 20000 bytes", total, 20000);
        check_true("tp3 reassembled matches input",
                   memcmp(joined, big, 20000) == 0);
    }
    mieru_cipher_clean(&server_recv);
    fixture_destroy(&f, 1);

    free(in_wire); free(out_wire); free(out_cap);
    free(big); free(joined); free(seg_pt);
}


typedef struct {
    callback_log_t log; /* first member so make_handler callbacks see log */
    mieru_traffic_pattern_t tp;
    int rc;
    int calls;
} l1_ctx_t;

static int l1_admit_reenter_tp(mieru_mux_t *m, uint32_t sid, void *ctx)
{
    l1_ctx_t *c = ctx;
    (void)sid;
    c->calls++;
    c->rc = mieru_mux_set_traffic_pattern(m, &c->tp);
    return 0;
}

static void test_mux_tp_set_state_guards(void)
{
    fixture_t f;
    mieru_mux_handler_t h;
    l1_ctx_t ctx;
    mieru_traffic_pattern_t tp;
    mieru_cipher_t cipher;
    uint8_t wire[512];
    size_t wire_len = 0;
    const uint32_t sid = UINT32_C(0x10203040);

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    memset(&ctx, 0, sizeof(ctx));
    ctx.tp = tp;
    ctx.rc = 999;

    check_long("L1 fixture init", fixture_init(&f, 101), 0);
    ctx.log = f.log;
    h = make_handler(&ctx.log);
    h.on_admit_session = l1_admit_reenter_tp;
    h.ctx = &ctx;
    check_long("L1 set handler with on_admit_session",
               mieru_mux_set_handler(f.mux, &h), MIERU_MUX_OK);

    check_long("L1 client cipher init",
               init_client_cipher(goldvec_stream_vector.unix_sec, &cipher), 0);
    check_long("L1 append open",
               append_session_segment(&cipher, goldvec_stream_vector.unix_sec,
                                      MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                      0, 0, goldvec_stream_vector.socks_request,
                                      goldvec_stream_vector.socks_request_len,
                                      wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);
    check_long("L1 input open with admission callback",
               mieru_mux_input(f.mux, wire, wire_len), MIERU_MUX_OK);
    check_long("L1 on_admit_session called once", ctx.calls, 1);
    check_long("L1 reentrant set_traffic_pattern in on_admit_session returns ERR_STATE",
               ctx.rc, MIERU_MUX_ERR_STATE);
    check_long("L1 set_traffic_pattern after session exists returns ERR_STATE",
               mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_ERR_STATE);
    fixture_destroy(&f, 1);
}

static void test_mux_seg_api_empty_and_invalid(void) {
    fixture_t f;
    uint8_t buf[64];
    size_t len = 0;
    size_t seg_len = 0;
    int sfrag = 0;
    int sdone = 0;

    check_long("empty fixture init", fixture_init(&f, 90), 0);
    check_long("peek NULL mux invalid",
               mieru_mux_peek_output_segment(NULL, &seg_len, &sfrag),
               MIERU_MUX_ERR_INVALID);
    seg_len = 1234;
    sfrag = 77;
    check_long("peek empty queue AGAIN",
               mieru_mux_peek_output_segment(f.mux, &seg_len, &sfrag),
               MIERU_MUX_AGAIN);
    check_true("peek empty queue unchanged",
               seg_len == 1234 && sfrag == 77);

    check_long("drain_seg NULL mux invalid",
               mieru_mux_drain_output_segment(NULL, buf, &len, &sfrag, &sdone),
               MIERU_MUX_ERR_INVALID);
    len = 16;
    check_long("drain_seg NULL outlen invalid",
               mieru_mux_drain_output_segment(f.mux, buf, NULL, &sfrag, &sdone),
               MIERU_MUX_ERR_INVALID);
    check_long("drain_seg cap>0 NULL out invalid",
               mieru_mux_drain_output_segment(f.mux, NULL, &len, &sfrag, &sdone),
               MIERU_MUX_ERR_INVALID);

    len = 0;
    sfrag = 9;
    sdone = 9;
    check_long("empty queue cap=0 returns OK",
               mieru_mux_drain_output_segment(f.mux, NULL, &len, &sfrag, &sdone),
               MIERU_MUX_OK);
    check_true("empty queue cap=0 outputs zero",
               len == 0 && sfrag == 0 && sdone == 0);

    len = 64;
    check_long("empty queue cap>0 returns AGAIN",
               mieru_mux_drain_output_segment(f.mux, buf, &len, &sfrag, &sdone),
               MIERU_MUX_AGAIN);
    check_long("empty queue AGAIN outlen zero", (long)len, 0);
    fixture_destroy(&f, 1);
}

static void test_mux_fragment_first_write(void) {
    const uint32_t sid = 0x44556677u;
    fixture_t f;
    mieru_traffic_pattern_t tp;
    mieru_cipher_t cs, cr;
    uint8_t *in_wire = malloc(128 * 1024);
    uint8_t *wire = malloc(512 * 1024);
    uint8_t *seg_pt = malloc(MIERU_MAX_PAYLOAD + 64);
    uint8_t *payload = malloc(40000);
    size_t in_len = 0, wire_len = 0, peek_len = 0;
    size_t first_got = 0, peek_first = 0;
    size_t off = 0, total_pt = 0, seg_count = 0;
    int sfrag = 0, sdone = 0, peek_frag = 0;
    size_t i;

    check_long("fw fixture init", fixture_init(&f, 91), 0);
    check_true("fw buffers allocated", in_wire && wire && seg_pt && payload);
    for (i = 0; i < 40000; i++) payload[i] = (uint8_t)(i * 29u + 7u);

    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_FIRST_WRITE;
    tp.tcp_fragment_min_len = 8;
    tp.tcp_fragment_max_len = 32;
    check_long("fw set tp", mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_OK);

    init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    check_long("fw append open",
               append_session_segment(&cs, goldvec_stream_vector.unix_sec,
                                      MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                      0, 0, goldvec_stream_vector.socks_request,
                                      goldvec_stream_vector.socks_request_len,
                                      in_wire, 128 * 1024, &in_len), 0);
    mieru_cipher_clean(&cs);
    check_long("fw input open", mieru_mux_input(f.mux, in_wire, in_len), MIERU_MUX_OK);
    check_long("fw upstream dial ok",
               mieru_mux_session_upstream_result(f.mux, sid, MIERU_SESSION_STATUS_OK),
               MIERU_MUX_OK);

    /* Queue [openResp(frag), Data(0), Data(0), Close(0)] before draining. */
    {
        size_t zero_cap = 0;
        check_long("fw session_write 40000 stays queued",
                   mieru_mux_session_write(f.mux, sid, payload, 40000, NULL, &zero_cap),
                   MIERU_MUX_OK);
        check_long("fw zero cap query consumed nothing", (long)zero_cap, 0);
    }
    check_long("fw close session queued", mieru_mux_close_session(f.mux, sid), MIERU_MUX_OK);

    check_long("fw peek head rc",
               mieru_mux_peek_output_segment(f.mux, &peek_len, &peek_frag), MIERU_MUX_OK);
    peek_first = peek_len;
    check_long("fw first node marked should_fragment=1", peek_frag, 1);
    check_long("fw first peek seg_len positive", peek_len > 0 ? 1 : 0, 1);

    while (first_got < peek_first) {
        size_t want = peek_first - first_got;
        size_t got_len, pending_before, pending_after;
        int rc;

        if (want > 13) want = 13;
        if (wire_len > 512 * 1024 || want > 512 * 1024 - wire_len) {
            check_true("fw partial drain target buffer has capacity", 0);
            break;
        }
        pending_before = mieru_mux_pending_output_size(f.mux);
        got_len = want;
        rc = mieru_mux_drain_output_segment(f.mux, wire + wire_len, &got_len,
                                            &sfrag, &sdone);
        pending_after = mieru_mux_pending_output_size(f.mux);
        if (rc != MIERU_MUX_OK || got_len == 0 || got_len > want ||
            got_len > 512 * 1024 - wire_len || pending_after >= pending_before) {
            check_true("fw partial drain rc/len/pending progress", 0);
            break;
        }
        first_got += got_len;
        wire_len += got_len;
        check_long("fw partial drain consumed exact bytes", (long)(pending_before - pending_after), (long)got_len);
        check_long("fw fragment piece flag=1", sfrag, 1);
        check_long("fw fragment piece length", (long)got_len, (long)want);
        check_long("fw seg_done flag matches end of node", sdone,
                   first_got == peek_first ? 1 : 0);
    }
    check_long("fw peek after first node rc",
               mieru_mux_peek_output_segment(f.mux, &peek_len, &peek_frag), MIERU_MUX_OK);
    check_long("fw second node marked should_fragment=0", peek_frag, 0);

    /* Partial read of non-fragment node: seg_done=0, then bulk merge. */
    {
        size_t small = 5;
        check_long("fw small non-frag drain rc",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &small,
                                                  &sfrag, &sdone), MIERU_MUX_OK);
        check_long("fw small non-frag flag 0 len 5", sfrag == 0 && small == 5, 1);
        check_long("fw partial non-frag seg_done=0", sdone, 0);
        wire_len += small;
    }
    for (;;) {
        size_t got_len, pending_before, pending_after;
        int rc;

        pending_before = mieru_mux_pending_output_size(f.mux);
        if (pending_before == 0) break;
        if (wire_len >= 512 * 1024) {
            check_true("fw bulk drain target buffer has capacity", 0);
            break;
        }
        size_t req_len = 512 * 1024 - wire_len;
        got_len = req_len;
        rc = mieru_mux_drain_output_segment(f.mux, wire + wire_len, &got_len,
                                            &sfrag, &sdone);
        pending_after = mieru_mux_pending_output_size(f.mux);
        if (rc != MIERU_MUX_OK || got_len == 0 || got_len > req_len ||
            pending_after >= pending_before ||
            pending_after != pending_before - got_len) {
            check_true("fw bulk drain rc/len/pending strict progress", 0);
            break;
        }
        check_true("fw bulk non-frag flag=0 done=1", sfrag == 0 && sdone == 1);
        wire_len += got_len;
    }
    check_long("fw all wire drained", (long)mieru_mux_pending_output_size(f.mux), 0);

    /* Full reassembly decrypts cleanly to open response + 40000 data + close. */
    init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
    {
        int ok = 1;
        while (off < wire_len) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0;
            if (read_server_segment(&cr, wire, wire_len, &off, seg_pt, &pt_len,
                                    &sm, &dm) != 0) {
                ok = 0;
                break;
            }
            if (seg_count == 0) {
                if (sm.protocol != MIERU_PROTOCOL_OPEN_SESSION_RESPONSE ||
                    sm.session_id != sid) ok = 0;
            } else if (dm.protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT &&
                       pt_len > 0) {
                if (total_pt + pt_len <= 40000 &&
                    memcmp(payload + total_pt, seg_pt, pt_len) != 0) ok = 0;
                total_pt += pt_len;
            } else if (sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
                if (pt_len != 0 || off != wire_len) ok = 0;
            } else {
                ok = 0;
            }
            seg_count++;
        }
        check_true("fw reassembled stream decrypts 100% in order", ok && off == wire_len);
        check_long("fw decrypted 40000 payload bytes exact", (long)total_pt, 40000);
    }
    mieru_cipher_clean(&cr);
    fixture_destroy(&f, 1);
    free(in_wire);
    free(wire);
    free(seg_pt);
    free(payload);
}

static void test_mux_fragment_session_target(void) {
    const uint32_t sid_a = 0x11223344u, sid_b = 0x55667788u;
    fixture_t f;
    mieru_traffic_pattern_t tp;
    mieru_cipher_t cs, cr;
    uint8_t *in_wire = malloc(128 * 1024);
    uint8_t *wire = malloc(1024 * 1024);
    uint8_t *seg_pt = malloc(MIERU_MAX_PAYLOAD + 64);
    size_t in_len = 0, wire_len = 0, offset = 0, qsize;
    size_t peek_len = 0, peek_a = 0, peek_b = 0, close_len = 0;
    int sfrag = 0, sdone = 0, pfrag = 0;

    check_long("sess fixture init", fixture_init(&f, 92), 0);
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.tcp_fragment_enabled = 1;
    tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_SESSION;
    check_long("sess set tp", mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_OK);
    init_client_cipher(goldvec_stream_vector.unix_sec, &cs);

    /* Open sidA -> openSessionResponse marked 1. */
    check_long("sess append open A",
               append_session_segment(&cs, goldvec_stream_vector.unix_sec,
                                      MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid_a,
                                      0, 0, goldvec_stream_vector.socks_request,
                                      goldvec_stream_vector.socks_request_len,
                                      in_wire, 128 * 1024, &in_len), 0);
    check_long("sess feed open A", mieru_mux_input(f.mux, in_wire, in_len), MIERU_MUX_OK);
    check_long("sess upstream A ok",
               mieru_mux_session_upstream_result(f.mux, sid_a, MIERU_SESSION_STATUS_OK),
               MIERU_MUX_OK);
    check_long("sess peek openRespA", mieru_mux_peek_output_segment(f.mux, &peek_len, &pfrag), MIERU_MUX_OK);
    peek_a = peek_len;
    check_long("sess openRespA marked frag=1", pfrag, 1);
    {
        size_t got_len = 1024 * 1024 - wire_len;
        check_long("sess drain openRespA rc",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &got_len, &sfrag, &sdone),
                   MIERU_MUX_OK);
        check_true("sess openRespA drained whole node flag=1 done=1",
                   sfrag == 1 && sdone == 1 && got_len == peek_a);
        wire_len += got_len;
    }

    /* Open sidB -> openSessionResponse marked 1. */
    in_len = 0;
    check_long("sess append open B",
               append_session_segment(&cs, goldvec_stream_vector.unix_sec,
                                      MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid_b,
                                      0, 0, goldvec_stream_vector.socks_request,
                                      goldvec_stream_vector.socks_request_len,
                                      in_wire, 128 * 1024, &in_len), 0);
    check_long("sess feed open B", mieru_mux_input(f.mux, in_wire, in_len), MIERU_MUX_OK);
    check_long("sess upstream B ok",
               mieru_mux_session_upstream_result(f.mux, sid_b, MIERU_SESSION_STATUS_OK),
               MIERU_MUX_OK);
    check_long("sess peek openRespB", mieru_mux_peek_output_segment(f.mux, &peek_len, &pfrag), MIERU_MUX_OK);
    check_long("sess openRespB marked frag=1", pfrag, 1);
    {
        size_t got_len = 1024 * 1024 - wire_len;
        check_long("sess drain openRespB",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &got_len, &sfrag, &sdone),
                   MIERU_MUX_OK);
        wire_len += got_len;
    }

    /* Queue [DataA(0), CloseA(1), DataB(0)]. */
    {
        size_t zero_cap = 0;
        uint8_t data_a[2000], data_b[2500];
        size_t i;
        for (i = 0; i < sizeof(data_a); i++) data_a[i] = (uint8_t)(i + 3);
        for (i = 0; i < sizeof(data_b); i++) data_b[i] = (uint8_t)(255 - (int)(i % 200));
        check_long("sess write A queued",
                   mieru_mux_session_write(f.mux, sid_a, data_a, sizeof(data_a), NULL, &zero_cap),
                   MIERU_MUX_OK);
        check_long("sess close A queued", mieru_mux_close_session(f.mux, sid_a), MIERU_MUX_OK);
        check_long("sess write B queued",
                   mieru_mux_session_write(f.mux, sid_b, data_b, sizeof(data_b), NULL, &zero_cap),
                   MIERU_MUX_OK);
    }

    /* 1) Leading Data(0) merges up to Close(1) boundary and stops. */
    check_long("sess peek DataA", mieru_mux_peek_output_segment(f.mux, &peek_a, &pfrag), MIERU_MUX_OK);
    check_long("sess DataA flag=0", pfrag, 0);
    {
        size_t got_len = 1024 * 1024 - wire_len;
        check_long("sess drain DataA rc",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &got_len, &sfrag, &sdone),
                   MIERU_MUX_OK);
        check_true("sess DataA stops at fragment node (outlen == peek_a, done=1, flag=0)",
                   got_len == peek_a && sfrag == 0 && sdone == 1);
        wire_len += got_len;
    }

    /* 2) Fragment node Close(1) partial drains, never crosses into DataB. */
    qsize = mieru_mux_pending_output_size(f.mux);
    {
        size_t zero_len = 0;
        sfrag = 9; sdone = 9;
        check_long("sess zero-cap query on fragment head OK",
                   mieru_mux_drain_output_segment(f.mux, NULL, &zero_len, &sfrag, &sdone),
                   MIERU_MUX_OK);
        check_true("sess zero-cap query reports flag=1 done=0 no consume",
                   zero_len == 0 && sfrag == 1 && sdone == 0 &&
                   mieru_mux_pending_output_size(f.mux) == qsize);
    }
    check_long("sess peek CloseA", mieru_mux_peek_output_segment(f.mux, &close_len, &pfrag), MIERU_MUX_OK);
    check_long("sess CloseA flag=1", pfrag, 1);
    {
        size_t part = 9;
        check_long("sess drain CloseA 9B rc",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &part, &sfrag, &sdone),
                   MIERU_MUX_OK);
        check_true("sess CloseA partial 9B flag=1 done=0", part == 9 && sfrag == 1 && sdone == 0);
        wire_len += part;
        check_long("sess peek remaining CloseA",
                   mieru_mux_peek_output_segment(f.mux, &peek_len, &pfrag), MIERU_MUX_OK);
        check_true("sess peek remaining equals close_len-9 flag=1",
                   peek_len == close_len - 9 && pfrag == 1);

        part = 1024 * 1024 - wire_len;
        check_long("sess drain CloseA remainder",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &part, &sfrag, &sdone),
                   MIERU_MUX_OK);
        check_true("sess CloseA remainder exact (no DataB bytes mixed)",
                   part == close_len - 9 && sfrag == 1 && sdone == 1);
        wire_len += part;
    }

    /* 3) Trailing Data(0) drains separately. */
    check_long("sess peek DataB", mieru_mux_peek_output_segment(f.mux, &peek_b, &pfrag), MIERU_MUX_OK);
    check_long("sess DataB flag=0", pfrag, 0);
    {
        size_t got_len = 1024 * 1024 - wire_len;
        check_long("sess drain DataB",
                   mieru_mux_drain_output_segment(f.mux, wire + wire_len, &got_len, &sfrag, &sdone),
                   MIERU_MUX_OK);
        check_true("sess DataB drained alone", got_len == peek_b && sfrag == 0 && sdone == 1);
        wire_len += got_len;
    }
    check_long("sess queue empty after three segments",
               (long)mieru_mux_pending_output_size(f.mux), 0);

    /* Protocol 5 closeSessionResponse also marked should_fragment=1. */
    in_len = 0;
    check_long("sess append client close B",
               append_session_segment(&cs, goldvec_stream_vector.unix_sec,
                                      MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, sid_b,
                                      1, MIERU_SESSION_STATUS_OK, NULL, 0,
                                      in_wire, 128 * 1024, &in_len), 0);
    mieru_cipher_clean(&cs);
    check_long("sess feed client close B", mieru_mux_input(f.mux, in_wire, in_len), MIERU_MUX_OK);
    {
        int all_control_frag = 1;
        size_t node_cnt = 0;
        int drain_abort = 0;
        while (!drain_abort && mieru_mux_pending_output_size(f.mux) > 0) {
            size_t rem, npos, pending_outer;
            pending_outer = mieru_mux_pending_output_size(f.mux);
            check_long("sess peek close-resp node",
                       mieru_mux_peek_output_segment(f.mux, &rem, &pfrag), MIERU_MUX_OK);
            if (!pfrag || rem == 0) {
                check_true("sess close-resp node non-empty and fragment flag", 0);
                break;
            }
            if (!pfrag) all_control_frag = 0;
            npos = 0;
            while (npos < rem) {
                size_t want = rem - npos;
                size_t got_len, pb, pa;
                int rc;
                if (want > 17) want = 17;
                if (wire_len > 1024 * 1024 || want > 1024 * 1024 - wire_len) {
                    check_true("sess close-resp drain target buffer capacity", 0);
                    drain_abort = 1;
                    break;
                }
                pb = mieru_mux_pending_output_size(f.mux);
                got_len = want;
                rc = mieru_mux_drain_output_segment(f.mux, wire + wire_len,
                                                    &got_len, &sfrag, &sdone);
                pa = mieru_mux_pending_output_size(f.mux);
                if (rc != MIERU_MUX_OK || got_len == 0 || got_len > want ||
                    got_len > 1024 * 1024 - wire_len || pa >= pb ||
                    pa < pb - got_len) {
                    check_true("sess close-resp slice strict progress", 0);
                    all_control_frag = 0;
                    drain_abort = 1;
                    break;
                }
                if (sfrag != 1 || got_len != want) all_control_frag = 0;
                npos += got_len;
                wire_len += got_len;
            }
            if (drain_abort) break;
            if (mieru_mux_pending_output_size(f.mux) >= pending_outer) {
                check_true("sess close-resp outer loop pending decreases", 0);
                break;
            }
            if (!sdone) all_control_frag = 0;
            node_cnt++;
        }
        check_true("sess close response nodes all flagged frag=1 and drained per node",
                   all_control_frag && node_cnt > 0 && !drain_abort);
    }

    /* Decrypt full wire once and verify exact protocol and payload order. */
    init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
    {
        size_t seg_idx = 0, close_ctl_seen = 0;
        int saw_proto5 = 0, ok = 1;
        while (offset < wire_len) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0;
            if (read_server_segment(&cr, wire, wire_len, &offset, seg_pt, &pt_len,
                                    &sm, &dm) != 0) {
                ok = 0;
                break;
            }
            if (seg_idx == 0 && (sm.protocol != 3 || sm.session_id != sid_a)) ok = 0;
            if (seg_idx == 1 && (sm.protocol != 3 || sm.session_id != sid_b)) ok = 0;
            if (seg_idx == 2 && (dm.protocol != 7 || dm.session_id != sid_a ||
                                 pt_len != 2000)) ok = 0;
            if (seg_idx == 3 && (sm.protocol != 4 || sm.session_id != sid_a)) ok = 0;
            if (seg_idx == 4 && (dm.protocol != 7 || dm.session_id != sid_b ||
                                 pt_len != 2500)) ok = 0;
            if (seg_idx >= 5) {
                if (pt_len != 0) ok = 0;
                if (sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) saw_proto5 = 1;
                if (sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST ||
                    sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
                    close_ctl_seen++;
                } else {
                    ok = 0;
                }
            }
            seg_idx++;
        }
        check_true("sess full wire decrypts exact [Data,Close,Data] + close control order",
                   ok && offset == wire_len && close_ctl_seen >= 1);
        check_true("sess protocol 5 closeSessionResponse present in close output", saw_proto5);
    }
    mieru_cipher_clean(&cr);
    fixture_destroy(&f, 1);
    free(in_wire);
    free(wire);
    free(seg_pt);
}

static void test_mux_fragment_disabled_merge(void) {
    const uint32_t sid = 0x77889900u;
    fixture_t f;
    mieru_traffic_pattern_t tp;
    mieru_cipher_t cs, cr;
    uint8_t *in_wire = malloc(128 * 1024);
    uint8_t *wire = malloc(1024 * 1024);
    uint8_t *seg_pt = malloc(MIERU_MAX_PAYLOAD + 64);
    uint8_t payload[5000];
    size_t in_len = 0, wire_len = 0, offset = 0, total_pt = 0, segs = 0, i;
    int sfrag = 0, sdone = 0, pfrag = 0, ok = 1;

    for (i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i * 13u + 5u);
    for (int mode = 0; mode < 2; mode++) {
        check_long("disabled merge fixture init", fixture_init(&f, 93 + mode), 0);
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = (uint8_t)(mode == 0 ? 0 : 1);
        tp.tcp_fragment_enabled = 0;
        tp.tcp_fragment_target = MIERU_TCP_FRAGMENT_TARGET_SESSION;
        check_long("disabled set tp", mieru_mux_set_traffic_pattern(f.mux, &tp), MIERU_MUX_OK);

        init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
        in_len = 0;
        check_long("disabled append open",
                   append_session_segment(&cs, goldvec_stream_vector.unix_sec,
                                          MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                          0, 0, goldvec_stream_vector.socks_request,
                                          goldvec_stream_vector.socks_request_len,
                                          in_wire, 128 * 1024, &in_len), 0);
        mieru_cipher_clean(&cs);
        check_long("disabled feed open", mieru_mux_input(f.mux, in_wire, in_len), MIERU_MUX_OK);
        check_long("disabled upstream dial ok",
                   mieru_mux_session_upstream_result(f.mux, sid, MIERU_SESSION_STATUS_OK),
                   MIERU_MUX_OK);

        for (int w = 0; w < 4; w++) {
            size_t zero_cap = 0;
            check_long("disabled queue data write",
                       mieru_mux_session_write(f.mux, sid, payload, sizeof(payload), NULL, &zero_cap),
                       MIERU_MUX_OK);
        }
        check_long("disabled queue close", mieru_mux_close_session(f.mux, sid), MIERU_MUX_OK);

        wire_len = 0;
        while (mieru_mux_pending_output_size(f.mux) > 0) {
            size_t pending_before = mieru_mux_pending_output_size(f.mux);
            size_t pending_after;
            size_t req_cap;
            size_t cap_sz;
            int rc;

            if (wire_len >= 1024 * 1024) {
                check_true("disabled drain target buffer has capacity", 0);
                ok = 0;
                break;
            }
            req_cap = 1024 * 1024 - wire_len;
            if (req_cap > 600) {
                req_cap = 600;
            }
            cap_sz = req_cap;
            if (mieru_mux_peek_output_segment(f.mux, &offset, &pfrag) != MIERU_MUX_OK || pfrag != 0) {
                check_long("disabled peek expected flag=0", pfrag, 0);
                ok = 0;
                break;
            }
            /* Drain via legacy drain_output half the time, new API otherwise. */
            if (segs % 2 == 0) {
                rc = mieru_mux_drain_output(f.mux, wire + wire_len, &cap_sz);
                check_long("disabled legacy drain chunk", rc, MIERU_MUX_OK);
            } else {
                rc = mieru_mux_drain_output_segment(f.mux, wire + wire_len, &cap_sz,
                                                    &sfrag, &sdone);
                check_long("disabled seg drain chunk", rc, MIERU_MUX_OK);
                if (sfrag != 0) {
                    check_long("disabled seg drain flag=0", sfrag, 0);
                    ok = 0;
                    break;
                }
            }
            pending_after = mieru_mux_pending_output_size(f.mux);
            if (rc != MIERU_MUX_OK || cap_sz == 0 || cap_sz > req_cap ||
                pending_after >= pending_before ||
                pending_after != pending_before - cap_sz) {
                check_true("disabled drain rc/len/pending strict progress", 0);
                ok = 0;
                break;
            }
            wire_len += cap_sz;
            segs++;
        }
        segs = 0;

        init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
        offset = 0;
        total_pt = 0;
        segs = 0;
        while (offset < wire_len) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t pt_len = 0;
            if (read_server_segment(&cr, wire, wire_len, &offset, seg_pt, &pt_len, &sm, &dm) != 0) {
                ok = 0;
                break;
            }
            if (dm.protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT) {
                for (size_t k = 0; k < pt_len && total_pt + k < 20000; k++) {
                    if (seg_pt[k] != payload[(total_pt + k) % sizeof(payload)]) ok = 0;
                }
                total_pt += pt_len;
            } else if (sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
                if (total_pt != 20000) ok = 0;
            }
            segs++;
        }
        mieru_cipher_clean(&cr);
        check_true("disabled tcpFragment merges all nodes and reassembles byte-exact",
                   ok && offset == wire_len && total_pt == 20000 && segs >= 6);
        fixture_destroy(&f, 1);
    }
    free(in_wire);
    free(wire);
    free(seg_pt);
}

int main(int argc, char **argv) {
    test_invalid_socks_accounting();
    if (argc == 3 && strcmp(argv[1], "--emit-server-wire") == 0) {
        return emit_server_wire(argv[2]);
    }
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--emit-server-wire path]\n", argv[0]);
        return 2;
    }

    test_goldvec_random_half_packets();
    test_goldvec_one_byte_feed();
    test_replay_and_direct_decrypt_failure();
    test_wall_clock_jumps_do_not_age_replay();
    test_multiple_sessions_and_low_entropy();
    test_payload_limit_and_unknown_session_close();
    test_connection_output_nonce_and_fifo_order();
    test_open_response_dial_order_and_silent_error();
    test_mux_traffic_pattern();
    test_mux_tp_set_state_guards();
    test_mux_seg_api_empty_and_invalid();
    test_mux_fragment_first_write();
    test_mux_fragment_session_target();
    test_mux_fragment_disabled_merge();

    if (failures != 0) {
        printf("%d mux test(s) failed\n", failures);
        return 1;
    }
    printf("all mux tests passed\n");
    return 0;
}
