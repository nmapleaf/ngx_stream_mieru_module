/* Pure-memory tests for the stream session state machine.
 *
 * The expected behavior follows mieru v3.36's StreamTransport path: TCP
 * already provides ordering, so data is a FIFO byte stream.  Packet-only
 * reordering, cumulative ACK, receive-window gating, heartbeat, and idle
 * timeout behavior must not leak into this component.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/mieru_session.h"
#include "../src/mieru_traffic_pattern.h"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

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
    int connect_calls;
    int data_calls;
    int close_calls;
    int error_calls;
    mieru_socks_request_t target;
    uint8_t data[256];
    size_t data_len;
    uint8_t close_status;
    int error;

    int reenter_connect;
    int reenter_data;
    int reenter_close;
    int reenter_error;
    uint64_t callback_now_ms;

    mieru_session_state_t observed_connect_state;
    int observed_connect_has_target;
    size_t observed_connect_output_count;
    int connect_pop_rc;
    uint8_t connect_pop_protocol;
    int connect_close_rc;

    mieru_session_state_t observed_data_state;
    size_t observed_data_queue_count;
    int data_pop_rc;
    uint8_t data_pop_bytes[32];
    size_t data_pop_len;
    int data_close_rc;

    mieru_session_state_t observed_close_state;
    int close_pop_rc;
    uint8_t close_pop_bytes[32];
    size_t close_pop_len;
    int close_close_rc;

    mieru_session_state_t observed_error_state;
    size_t observed_error_output_count;
    int error_pop_rc;
    int error_close_rc;
} callback_log_t;

static void on_upstream_connect(mieru_session_t *s,
                                const mieru_socks_request_t *target,
                                void *ctx) {
    callback_log_t *log = ctx;

    log->connect_calls++;
    log->target = *target;
    log->observed_connect_state = s->state;
    log->observed_connect_has_target = s->has_target;
    log->observed_connect_output_count = mieru_session_output_count(s);
    if (log->reenter_connect) {
        mieru_session_output_t out;
        memset(&out, 0, sizeof(out));
        log->connect_pop_rc = mieru_session_pop_output(
            s, &out, log->callback_now_ms);
        if (log->connect_pop_rc == MIERU_SESSION_OK) {
            log->connect_pop_protocol = out.protocol;
            mieru_session_output_release(&out);
        }
        log->connect_close_rc = mieru_session_close(
            s, MIERU_SESSION_STATUS_OK, log->callback_now_ms + 1);
    }
}

static void on_upstream_data(mieru_session_t *s, const uint8_t *data,
                             size_t len, void *ctx) {
    callback_log_t *log = ctx;

    log->data_calls++;
    if (len <= sizeof(log->data) - log->data_len) {
        memcpy(log->data + log->data_len, data, len);
        log->data_len += len;
    }
    log->observed_data_state = s->state;
    log->observed_data_queue_count = mieru_session_data_count(s);
    if (log->reenter_data) {
        mieru_session_data_t popped;
        memset(&popped, 0, sizeof(popped));
        log->data_pop_rc = mieru_session_pop_data(s, &popped);
        if (log->data_pop_rc == MIERU_SESSION_OK) {
            log->data_pop_len = popped.len;
            if (popped.len <= sizeof(log->data_pop_bytes)) {
                memcpy(log->data_pop_bytes, popped.data, popped.len);
            }
            mieru_session_data_release(&popped);
        }
        log->data_close_rc = mieru_session_close(
            s, MIERU_SESSION_STATUS_OK, log->callback_now_ms);
    }
}

static void on_upstream_close(mieru_session_t *s, uint8_t status_code,
                              void *ctx) {
    callback_log_t *log = ctx;

    log->close_calls++;
    log->close_status = status_code;
    log->observed_close_state = s->state;
    if (log->reenter_close) {
        mieru_session_data_t popped;
        memset(&popped, 0, sizeof(popped));
        log->close_pop_rc = mieru_session_pop_data(s, &popped);
        if (log->close_pop_rc == MIERU_SESSION_OK) {
            log->close_pop_len = popped.len;
            if (popped.len <= sizeof(log->close_pop_bytes)) {
                memcpy(log->close_pop_bytes, popped.data, popped.len);
            }
            mieru_session_data_release(&popped);
        }
        log->close_close_rc = mieru_session_close(
            s, status_code, log->callback_now_ms);
    }
}

static void on_session_error(mieru_session_t *s, int error, void *ctx) {
    callback_log_t *log = ctx;

    log->error_calls++;
    log->error = error;
    log->observed_error_state = s->state;
    log->observed_error_output_count = mieru_session_output_count(s);
    if (log->reenter_error) {
        mieru_session_output_t out;
        memset(&out, 0, sizeof(out));
        log->error_pop_rc = mieru_session_pop_output(
            s, &out, log->callback_now_ms);
        if (log->error_pop_rc == MIERU_SESSION_OK) {
            mieru_session_output_release(&out);
        }
        log->error_close_rc = mieru_session_close(
            s, MIERU_SESSION_STATUS_OK, log->callback_now_ms);
    }
}

static mieru_session_callbacks_t callbacks(callback_log_t *log) {
    mieru_session_callbacks_t cb;

    memset(&cb, 0, sizeof(cb));
    cb.on_upstream_connect = on_upstream_connect;
    cb.on_upstream_data = on_upstream_data;
    cb.on_upstream_close = on_upstream_close;
    cb.on_session_error = on_session_error;
    cb.ctx = log;
    return cb;
}

static mieru_session_meta_t session_meta(uint8_t protocol, uint32_t id,
                                         uint32_t seq, uint8_t status,
                                         size_t payload_len) {
    mieru_session_meta_t meta;

    memset(&meta, 0, sizeof(meta));
    meta.protocol = protocol;
    meta.session_id = id;
    meta.seq = seq;
    meta.status_code = status;
    meta.payload_len = (uint16_t)payload_len;
    return meta;
}

static mieru_data_meta_t data_meta(uint8_t protocol, uint32_t id,
                                   uint32_t seq, uint32_t unack,
                                   uint16_t window, uint8_t fragment,
                                   size_t payload_len) {
    mieru_data_meta_t meta;

    memset(&meta, 0, sizeof(meta));
    meta.protocol = protocol;
    meta.session_id = id;
    meta.seq = seq;
    meta.unack_seq = unack;
    meta.window_size = window;
    meta.fragment = fragment;
    meta.payload_len = (uint16_t)payload_len;
    if (protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY) {
        meta.le_extracted_len = (uint16_t)payload_len;
    }
    return meta;
}

static const uint8_t connect_v4[] = {
    5, 1, 0, 1, 127, 0, 0, 1, 0x01, 0xbb
};

static int init_session(mieru_session_t *s, callback_log_t *log,
                        uint32_t id, uint64_t now_ms) {
    mieru_session_callbacks_t cb;

    memset(s, 0, sizeof(*s));
    memset(log, 0, sizeof(*log));
    cb = callbacks(log);
    return mieru_session_init(s, id, now_ms, &cb);
}

static int open_session(mieru_session_t *s, const uint8_t *payload,
                        size_t payload_len, uint64_t now_ms) {
    mieru_session_meta_t open = session_meta(
        MIERU_PROTOCOL_OPEN_SESSION_REQUEST, s->id, 17, 99, payload_len);

    return mieru_session_handle_open(s, &open, payload, payload_len, now_ms);
}

static int establish_session(mieru_session_t *s, callback_log_t *log,
                             uint32_t id, uint64_t now_ms) {
    mieru_session_output_t out;
    int rc;

    rc = init_session(s, log, id, now_ms);
    if (rc != MIERU_SESSION_OK) {
        return rc;
    }
    rc = open_session(s, connect_v4, sizeof(connect_v4), now_ms + 1);
    if (rc != MIERU_SESSION_OK) {
        return rc;
    }
    rc = mieru_session_upstream_result(s, MIERU_SESSION_STATUS_OK,
                                       now_ms + 2);
    if (rc != MIERU_SESSION_OK) {
        return rc;
    }
    memset(&out, 0, sizeof(out));
    rc = mieru_session_pop_output(s, &out, now_ms + 3);
    if (rc != MIERU_SESSION_OK) {
        return rc;
    }
    if (out.protocol != MIERU_PROTOCOL_OPEN_SESSION_RESPONSE ||
        out.status_code != MIERU_SESSION_STATUS_OK) {
        mieru_session_output_release(&out);
        return MIERU_SESSION_ERR_PROTOCOL;
    }
    mieru_session_output_release(&out);
    return MIERU_SESSION_OK;
}

static void expect_silent_closed(const char *prefix, mieru_session_t *s,
                                 callback_log_t *log) {
    mieru_session_output_t out;
    char name[128];

    snprintf(name, sizeof(name), "%s state is CLOSED", prefix);
    check_long(name, s->state, MIERU_SESSION_CLOSED);
    snprintf(name, sizeof(name), "%s output queue is empty", prefix);
    check_size(name, mieru_session_output_count(s), 0);
    memset(&out, 0xa5, sizeof(out));
    snprintf(name, sizeof(name), "%s emits no protocol segment", prefix);
    check_long(name, mieru_session_pop_output(s, &out, UINT64_C(9999999)),
               MIERU_SESSION_AGAIN);
    snprintf(name, sizeof(name), "%s error callback once", prefix);
    check_long(name, log->error_calls, 1);
    snprintf(name, sizeof(name), "%s close callback once", prefix);
    check_long(name, log->close_calls, 1);
}

static void test_open_response_and_duplicate(void) {
    static const uint8_t nul_domain[] = {
        5, 1, 0, 3, 3, 'a', 0, 'b', 0, 80
    };
    static const uint8_t want_host[] = {'a', 0, 'b'};
    mieru_session_t s;
    callback_log_t log;
    mieru_session_meta_t duplicate;
    mieru_session_output_t out;
    uint32_t send_before;

    check_long("open init", init_session(&s, &log, 42, 1000),
               MIERU_SESSION_OK);
    check_long("open starts OPENING", s.state, MIERU_SESSION_OPENING);
    check_long("legal open accepted immediately",
               open_session(&s, nul_domain, sizeof(nul_domain), 1001),
               MIERU_SESSION_OK);
    check_long("open response makes session ESTABLISHED before dial", s.state,
               MIERU_SESSION_ESTABLISHED);
    check_size("open response queued before dial result",
               mieru_session_output_count(&s), 1);
    check_long("SOCKS parse starts one dial", log.connect_calls, 1);
    check_long("connect callback sees ESTABLISHED",
               log.observed_connect_state, MIERU_SESSION_ESTABLISHED);
    check_long("connect callback sees stored target",
               log.observed_connect_has_target, 1);
    check_size("connect callback sees queued response",
               log.observed_connect_output_count, 1);
    check_long("target host_len is authoritative",
               (long)log.target.host_len, 3);
    check_bytes("target preserves embedded NUL", (uint8_t *)log.target.host,
                want_host, sizeof(want_host));
    check_long("target port", log.target.port, 80);

    memset(&out, 0, sizeof(out));
    check_long("pop immediate open response",
               mieru_session_pop_output(&s, &out, 1002), MIERU_SESSION_OK);
    check_long("open response protocol", out.protocol,
               MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_long("open response status is always zero", out.status_code,
               MIERU_SESSION_STATUS_OK);
    check_long("open response sequence", out.seq, 0);
    mieru_session_output_release(&out);

    check_long("successful dial adds no protocol response",
               mieru_session_upstream_result(
                   &s, MIERU_SESSION_STATUS_OK, 1003),
               MIERU_SESSION_OK);
    check_size("dial success leaves output empty",
               mieru_session_output_count(&s), 0);

    send_before = s.send_next_seq;
    duplicate = session_meta(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, s.id,
                             UINT32_MAX, 255, 1);
    check_long("duplicate open is ignored without parsing",
               mieru_session_handle_open(
                   &s, &duplicate, (const uint8_t *)"x", 1, 1),
               MIERU_SESSION_DROPPED);
    check_long("duplicate open starts no second dial", log.connect_calls, 1);
    check_long("duplicate open allocates no response", s.send_next_seq,
               send_before);
    duplicate.payload_len = 9;
    check_long("duplicate open ignores payload validation too",
               mieru_session_handle_open(&s, &duplicate, NULL, 1, 2),
               MIERU_SESSION_DROPPED);
    check_long("duplicate open leaves state unchanged", s.state,
               MIERU_SESSION_ESTABLISHED);
    check_size("duplicate open leaves queues unchanged",
               mieru_session_output_count(&s), 0);
    mieru_session_destroy(&s);
}

static void test_open_stream_accumulation_and_timeout(void) {
    static const uint8_t tail_and_early[] = {
        0, 1, 127, 0, 0, 1, 0x01, 0xbb, 'E', 'A', 'R', 'L', 'Y'
    };
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t data;
    mieru_session_output_t out;
    mieru_session_data_t got;
    int rc;

    check_long("split open init", init_session(&s, &log, 43, 2000),
               MIERU_SESSION_OK);
    check_long("empty low-entropy open accepted",
               open_session(&s, NULL, 0, 2001), MIERU_SESSION_OK);
    check_long("empty open still establishes protocol session", s.state,
               MIERU_SESSION_ESTABLISHED);
    check_long("empty open does not dial yet", log.connect_calls, 0);
    memset(&out, 0, sizeof(out));
    check_long("response can flush before SOCKS request is complete",
               mieru_session_pop_output(&s, &out, 2002), MIERU_SESSION_OK);
    check_long("early response protocol", out.protocol,
               MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_long("early response status zero", out.status_code, 0);
    mieru_session_output_release(&out);

    data = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 900,
                     UINT32_MAX, 0, 231, 2);
    check_long("first SOCKS bytes arrive in a data segment",
               mieru_session_handle_data(
                   &s, &data, connect_v4, 2, 2003),
               MIERU_SESSION_OK);
    check_long("partial SOCKS request does not dial", log.connect_calls, 0);
    check_size("partial SOCKS bytes are not application data",
               mieru_session_data_count(&s), 0);

    data = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                     s.id, 1, 0, 0, 17, sizeof(tail_and_early));
    check_long("later data completes SOCKS request and carries early data",
               mieru_session_handle_data(
                   &s, &data, tail_and_early, sizeof(tail_and_early), 2004),
               MIERU_SESSION_OK);
    check_long("completed SOCKS request starts exactly one dial",
               log.connect_calls, 1);
    check_size("bytes after SOCKS request remain readable",
               mieru_session_data_count(&s), 1);
    memset(&got, 0, sizeof(got));
    check_long("pop early application bytes",
               mieru_session_pop_data(&s, &got), MIERU_SESSION_OK);
    check_size("early application length", got.len, 5);
    check_bytes("early application bytes", got.data,
                (const uint8_t *)"EARLY", 5);
    mieru_session_data_release(&got);
    mieru_session_destroy(&s);

    check_long("SOCKS timeout init", init_session(&s, &log, 44, 3000),
               MIERU_SESSION_OK);
    check_long("SOCKS timeout empty open",
               open_session(&s, NULL, 0, 3001), MIERU_SESSION_OK);
    check_long("SOCKS timeout not early",
               mieru_session_tick(&s, 13000), MIERU_SESSION_OK);
    check_long("SOCKS timeout session still established", s.state,
               MIERU_SESSION_ESTABLISHED);
    rc = mieru_session_tick(&s, 13001);
    check_true("SOCKS read deadline reports an error", rc < 0);
    expect_silent_closed("SOCKS timeout", &s, &log);
    mieru_session_destroy(&s);
}

static void test_protocol_and_egress_errors_are_silent(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_session_meta_t open;
    mieru_data_meta_t data;
    uint8_t bad_request[sizeof(connect_v4)];

    memcpy(bad_request, connect_v4, sizeof(bad_request));
    bad_request[1] = 2; /* BIND */
    check_long("BIND init", init_session(&s, &log, 45, 4000),
               MIERU_SESSION_OK);
    check_long("BIND is a protocol error",
               open_session(&s, bad_request, sizeof(bad_request), 4001),
               MIERU_SESSION_ERR_PROTOCOL);
    check_long("BIND starts no dial", log.connect_calls, 0);
    expect_silent_closed("BIND", &s, &log);
    mieru_session_destroy(&s);

    memcpy(bad_request, connect_v4, sizeof(bad_request));
    bad_request[0] = 4;
    check_long("malformed SOCKS init", init_session(&s, &log, 46, 5000),
               MIERU_SESSION_OK);
    check_long("malformed SOCKS is a protocol error",
               open_session(&s, bad_request, sizeof(bad_request), 5001),
               MIERU_SESSION_ERR_PROTOCOL);
    expect_silent_closed("malformed SOCKS", &s, &log);
    mieru_session_destroy(&s);

    check_long("wrong-state init", init_session(&s, &log, 47, 6000),
               MIERU_SESSION_OK);
    data = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 1,
                     0, 16, 0, 1);
    check_long("data before open is a state error",
               mieru_session_handle_data(
                   &s, &data, (const uint8_t *)"x", 1, 6001),
               MIERU_SESSION_ERR_STATE);
    expect_silent_closed("wrong-state data", &s, &log);
    mieru_session_destroy(&s);

    check_long("invalid-open-meta init", init_session(&s, &log, 48, 7000),
               MIERU_SESSION_OK);
    open = session_meta(MIERU_PROTOCOL_OPEN_SESSION_RESPONSE, s.id, 0, 0,
                        sizeof(connect_v4));
    check_long("wrong open protocol rejected silently",
               mieru_session_handle_open(
                   &s, &open, connect_v4, sizeof(connect_v4), 7001),
               MIERU_SESSION_ERR_PROTOCOL);
    expect_silent_closed("wrong open protocol", &s, &log);
    mieru_session_destroy(&s);

    check_long("dial-failure init", init_session(&s, &log, 49, 8000),
               MIERU_SESSION_OK);
    check_long("dial-failure open",
               open_session(&s, connect_v4, sizeof(connect_v4), 8001),
               MIERU_SESSION_OK);
    check_size("dial-failure initially has open response",
               mieru_session_output_count(&s), 1);
    check_true("nonzero dial result is an error",
               mieru_session_upstream_result(
                   &s, MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, 8002) < 0);
    expect_silent_closed("dial failure", &s, &log);
    mieru_session_destroy(&s);
}

static void test_stream_fifo_without_packet_mechanisms(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t meta;
    mieru_data_meta_t ack;
    mieru_session_data_t got;
    mieru_session_output_t out;

    check_long("FIFO setup", establish_session(&s, &log, 100, 10000),
               MIERU_SESSION_OK);

    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 300,
                     UINT32_MAX, 0, 200, 5);
    check_long("first arrival delivered despite seq/window/fragment fields",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"third", 5, 10004),
               MIERU_SESSION_OK);
    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 2,
                     7, 0, 0, 6);
    check_long("lower sequence is appended second",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"second", 6, 10005),
               MIERU_SESSION_OK);
    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 300,
                     8, 0, 255, 5);
    check_long("duplicate sequence is still stream data",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"again", 5, 10006),
               MIERU_SESSION_OK);
    check_long("each arrival notifies upstream", log.data_calls, 3);
    check_bytes("callback observes TCP arrival order", log.data,
                (const uint8_t *)"thirdsecondagain", 16);
    check_size("three FIFO chunks queued", mieru_session_data_count(&s), 3);

    memset(&got, 0, sizeof(got));
    check_long("pop first arrival", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_bytes("first arrival bytes", got.data,
                (const uint8_t *)"third", 5);
    mieru_session_data_release(&got);
    check_long("pop second arrival", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_bytes("second arrival bytes", got.data,
                (const uint8_t *)"second", 6);
    mieru_session_data_release(&got);
    check_long("pop duplicate-seq arrival", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_bytes("duplicate-seq bytes", got.data,
                (const uint8_t *)"again", 5);
    mieru_session_data_release(&got);

    ack = data_meta(MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER, s.id, 1,
                    UINT32_MAX, 0, 0, 0);
    check_long("stream ACK is an explicit no-op",
               mieru_session_handle_ack(&s, &ack, 10007),
               MIERU_SESSION_OK);
    check_long("queue output after peer advertises zero window",
               mieru_session_queue_upstream_data(
                   &s, (const uint8_t *)"reply", 5, 0, 10008),
               MIERU_SESSION_OK);
    memset(&out, 0, sizeof(out));
    check_long("zero peer window does not gate stream output",
               mieru_session_pop_output(&s, &out, 10009),
               MIERU_SESSION_OK);
    check_bytes("ungated stream output", out.payload,
                (const uint8_t *)"reply", 5);
    check_long("stream output has no cumulative ACK state", out.unack_seq, 0);
    check_long("stream output advertises an empty receive queue",
               out.window_size, 4096);
    mieru_session_output_release(&out);

    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 999,
                     UINT32_MAX, 0, 255, 4);
    check_long("queue one unread stream chunk for window metadata",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"held", 4, 10010),
               MIERU_SESSION_OK);
    check_long("queue output while one receive slot is occupied",
               mieru_session_queue_upstream_data(
                   &s, (const uint8_t *)"next", 4, 0, 10011),
               MIERU_SESSION_OK);
    memset(&got, 0, sizeof(got));
    check_long("drain unread chunk after output is queued",
               mieru_session_pop_data(&s, &got), MIERU_SESSION_OK);
    mieru_session_data_release(&got);
    memset(&out, 0, sizeof(out));
    check_long("pop output with receive-window snapshot",
               mieru_session_pop_output(&s, &out, 10012),
               MIERU_SESSION_OK);
    check_long("occupied stream queue still leaves unack at zero",
               out.unack_seq, 0);
    check_long("one occupied receive slot advertises window 4095",
               out.window_size, 4095);
    mieru_session_output_release(&out);

    check_long("long tick has no idle timeout or heartbeat",
               mieru_session_tick(&s, UINT64_C(1000000000)),
               MIERU_SESSION_OK);
    check_long("long tick keeps established session", s.state,
               MIERU_SESSION_ESTABLISHED);
    check_size("long tick queues no ACK", mieru_session_output_count(&s), 0);
    mieru_session_destroy(&s);
}

static void test_send_fragment_countdown_only(void) {
    static uint8_t payload[MIERU_MAX_PAYLOAD];
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t ack;
    mieru_session_output_t out;
    size_t i;

    for (i = 0; i < ARRAY_LEN(payload); i++) {
        payload[i] = (uint8_t)i;
    }
    check_long("send-fragment setup",
               establish_session(&s, &log, 101, 20000), MIERU_SESSION_OK);
    ack = data_meta(MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER, s.id, 9,
                    123, 0, 0, 0);
    check_long("zero-window ACK ignored before send",
               mieru_session_handle_ack(&s, &ack, 20004),
               MIERU_SESSION_OK);
    check_long("queue LE32-boundary plaintext",
               mieru_session_queue_upstream_data(
                   &s, payload, sizeof(payload), MIERU_MAX_PAYLOAD_LE32,
                   20005),
               MIERU_SESSION_OK);
    check_size("32768 bytes create two wire fragments",
               mieru_session_output_count(&s), 2);

    memset(&out, 0, sizeof(out));
    check_long("pop first send fragment without window gate",
               mieru_session_pop_output(&s, &out, 20006),
               MIERU_SESSION_OK);
    check_long("first fragment sequence", out.seq, 1);
    check_long("first fragment countdown", out.fragment, 1);
    check_size("first fragment length", out.payload_len,
               MIERU_MAX_PAYLOAD_LE32);
    check_bytes("first fragment bytes", out.payload, payload,
                MIERU_MAX_PAYLOAD_LE32);
    mieru_session_output_release(&out);

    check_long("pop final send fragment",
               mieru_session_pop_output(&s, &out, 20007),
               MIERU_SESSION_OK);
    check_long("final fragment sequence", out.seq, 2);
    check_long("final fragment countdown", out.fragment, 0);
    check_size("final fragment length", out.payload_len,
               MIERU_MAX_PAYLOAD - MIERU_MAX_PAYLOAD_LE32);
    check_bytes("final fragment bytes", out.payload,
                payload + MIERU_MAX_PAYLOAD_LE32,
                MIERU_MAX_PAYLOAD - MIERU_MAX_PAYLOAD_LE32);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);
}

static void test_close_state_machine(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t in;
    mieru_session_meta_t close;
    mieru_session_output_t out;
    mieru_session_data_t data;

    check_long("remote-close setup",
               establish_session(&s, &log, 102, 30000), MIERU_SESSION_OK);
    in = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 44,
                   0, 0, 99, 4);
    check_long("queue readable bytes before remote close",
               mieru_session_handle_data(
                   &s, &in, (const uint8_t *)"tail", 4, 30004),
               MIERU_SESSION_OK);
    check_long("queue first older output before remote close",
               mieru_session_queue_upstream_data(
                   &s, (const uint8_t *)"old-a", 5, 0, 30005),
               MIERU_SESSION_OK);
    check_long("queue second older output before remote close",
               mieru_session_queue_upstream_data(
                   &s, (const uint8_t *)"old-b", 5, 0, 30006),
               MIERU_SESSION_OK);
    close = session_meta(MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, s.id, 1,
                         MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, 0);
    check_long("remote close request accepted",
               mieru_session_handle_close(&s, &close, 30007),
               MIERU_SESSION_OK);
    check_long("remote request starts local graceful close", s.state,
               MIERU_SESSION_CLOSING);
    check_long("remote request notifies upstream once", log.close_calls, 1);
    check_size("response, old data, and local request are pending",
               mieru_session_output_count(&s), 4);

    memset(&out, 0, sizeof(out));
    check_long("pop best-effort close response",
               mieru_session_pop_output(&s, &out, 30008),
               MIERU_SESSION_OK);
    check_long("close response comes first", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE);
    check_long("close response status is zero", out.status_code, 0);
    check_long("response alone does not finish graceful close", s.state,
               MIERU_SESSION_CLOSING);
    mieru_session_output_release(&out);

    check_long("pop first older data after urgent response",
               mieru_session_pop_output(&s, &out, 30009),
               MIERU_SESSION_OK);
    check_long("first older output remains data", out.protocol,
               MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
    check_long("first older data keeps sequence order", out.seq, 1);
    check_bytes("first older data is preserved", out.payload,
                (const uint8_t *)"old-a", 5);
    check_long("data flush keeps session closing", s.state,
               MIERU_SESSION_CLOSING);
    mieru_session_output_release(&out);

    check_long("pop second older data after urgent response",
               mieru_session_pop_output(&s, &out, 30010),
               MIERU_SESSION_OK);
    check_long("second older output remains data", out.protocol,
               MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
    check_long("second older data keeps sequence order", out.seq, 2);
    check_bytes("second older data is preserved", out.payload,
                (const uint8_t *)"old-b", 5);
    check_long("all old data flush before local request", s.state,
               MIERU_SESSION_CLOSING);
    mieru_session_output_release(&out);

    check_long("pop local close request last",
               mieru_session_pop_output(&s, &out, 30011),
               MIERU_SESSION_OK);
    check_long("local close request follows all old data", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    check_long("flushed local request closes without waiting", s.state,
               MIERU_SESSION_CLOSED);
    check_size("graceful close leaves no output",
               mieru_session_output_count(&s), 0);
    mieru_session_output_release(&out);
    memset(&data, 0, sizeof(data));
    check_long("delivered data remains readable after close",
               mieru_session_pop_data(&s, &data), MIERU_SESSION_OK);
    check_bytes("post-close readable data", data.data,
                (const uint8_t *)"tail", 4);
    mieru_session_data_release(&data);
    mieru_session_destroy(&s);

    check_long("local-close setup",
               establish_session(&s, &log, 103, 31000), MIERU_SESSION_OK);
    check_long("local graceful close",
               mieru_session_close(&s, MIERU_SESSION_STATUS_OK, 31004),
               MIERU_SESSION_OK);
    check_long("local close enters CLOSING", s.state,
               MIERU_SESSION_CLOSING);
    check_long("second local close is idempotent",
               mieru_session_close(&s, MIERU_SESSION_STATUS_OK, 31005),
               MIERU_SESSION_DROPPED);
    check_size("idempotent close queues one request",
               mieru_session_output_count(&s), 1);
    check_long("pop local close request",
               mieru_session_pop_output(&s, &out, 31006),
               MIERU_SESSION_OK);
    check_long("local request protocol", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    check_long("local request flush completes close", s.state,
               MIERU_SESSION_CLOSED);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);

    check_long("cross-close setup",
               establish_session(&s, &log, 111, 31500), MIERU_SESSION_OK);
    check_long("cross-close queues older data",
               mieru_session_queue_upstream_data(
                   &s, (const uint8_t *)"cross", 5, 0, 31504),
               MIERU_SESSION_OK);
    check_long("cross-close starts locally",
               mieru_session_close(&s, MIERU_SESSION_STATUS_OK, 31505),
               MIERU_SESSION_OK);
    close = session_meta(MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, s.id, 9,
                         MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, 0);
    check_long("remote request crosses queued local request",
               mieru_session_handle_close(&s, &close, 31506),
               MIERU_SESSION_OK);
    check_size("cross-close keeps response, data, and request",
               mieru_session_output_count(&s), 3);

    memset(&out, 0, sizeof(out));
    check_long("cross-close pops urgent response first",
               mieru_session_pop_output(&s, &out, 31507),
               MIERU_SESSION_OK);
    check_long("cross-close first output is response", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE);
    check_long("cross-close response keeps session closing", s.state,
               MIERU_SESSION_CLOSING);
    mieru_session_output_release(&out);

    check_long("cross-close then pops older data",
               mieru_session_pop_output(&s, &out, 31508),
               MIERU_SESSION_OK);
    check_long("cross-close preserves data protocol", out.protocol,
               MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
    check_bytes("cross-close preserves accepted data", out.payload,
                (const uint8_t *)"cross", 5);
    check_long("cross-close data flush remains closing", s.state,
               MIERU_SESSION_CLOSING);
    mieru_session_output_release(&out);

    check_long("cross-close pops local request last",
               mieru_session_pop_output(&s, &out, 31509),
               MIERU_SESSION_OK);
    check_long("cross-close final output is local request", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    check_long("cross-close completes only after all output", s.state,
               MIERU_SESSION_CLOSED);
    check_size("cross-close loses no queued output",
               mieru_session_output_count(&s), 0);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);

    check_long("close-response setup",
               establish_session(&s, &log, 104, 32000), MIERU_SESSION_OK);
    close = session_meta(MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE, s.id, 9,
                         MIERU_SESSION_STATUS_OK, 0);
    check_long("unsolicited close response invokes local graceful close",
               mieru_session_handle_close(&s, &close, 32004),
               MIERU_SESSION_OK);
    check_long("close response does not bypass local flush", s.state,
               MIERU_SESSION_CLOSING);
    check_size("close response queues local request",
               mieru_session_output_count(&s), 1);
    check_long("pop response-triggered local request",
               mieru_session_pop_output(&s, &out, 32005),
               MIERU_SESSION_OK);
    check_long("response-triggered output is request", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    check_long("response-triggered request flush closes", s.state,
               MIERU_SESSION_CLOSED);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);

    check_long("close-fallback setup",
               establish_session(&s, &log, 105, 33000), MIERU_SESSION_OK);
    check_long("start close for fallback",
               mieru_session_close(&s, MIERU_SESSION_STATUS_OK, 33004),
               MIERU_SESSION_OK);
    check_long("fallback does not fire before one second",
               mieru_session_tick(&s, 34003), MIERU_SESSION_OK);
    check_long("still closing before fallback", s.state,
               MIERU_SESSION_CLOSING);
    check_long("one-second fallback closes",
               mieru_session_tick(&s, 34004), MIERU_SESSION_OK);
    check_long("fallback state CLOSED", s.state, MIERU_SESSION_CLOSED);
    check_size("fallback discards unsent output",
               mieru_session_output_count(&s), 0);
    mieru_session_destroy(&s);
}

static void test_saturated_data_queue_close(void) {
    static const uint8_t byte = 'x';
    mieru_session_t s;
    callback_log_t log;
    mieru_session_meta_t close;
    mieru_session_output_t out;
    size_t i;
    int fill_rc = MIERU_SESSION_OK;

    check_long("saturated-close setup",
               establish_session(&s, &log, 110, 35000), MIERU_SESSION_OK);
    for (i = 0; i < MIERU_SESSION_QUEUE_CAPACITY - 1U; i++) {
        fill_rc = mieru_session_queue_upstream_data(
            &s, &byte, 1, 1, 35004 + i);
        if (fill_rc != MIERU_SESSION_OK) {
            break;
        }
    }
    check_long("fill first 4095 data queue slots", fill_rc,
               MIERU_SESSION_OK);
    check_size("data queue reaches old control reservation boundary",
               mieru_session_output_count(&s), 4095);
    check_long("separate data queue accepts its final slot",
               mieru_session_queue_upstream_data(
                   &s, &byte, 1, 1,
                   35004 + MIERU_SESSION_QUEUE_CAPACITY),
               MIERU_SESSION_OK);
    check_size("data queue is fully saturated",
               mieru_session_output_count(&s), 4096);

    close = session_meta(MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, s.id, 1,
                         MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, 0);
    check_long("remote close survives saturated data queue",
               mieru_session_handle_close(&s, &close, 40000),
               MIERU_SESSION_OK);
    check_long("saturated remote close remains graceful", s.state,
               MIERU_SESSION_CLOSING);
    check_long("saturated close is not a session error", log.error_calls, 0);
    check_long("saturated close notifies upstream once", log.close_calls, 1);
    check_size("two control segments are independent of saturated data",
               mieru_session_output_count(&s), 4098);

    memset(&out, 0, sizeof(out));
    check_long("control response bypasses saturated data",
               mieru_session_pop_output(&s, &out, 40001),
               MIERU_SESSION_OK);
    check_long("saturated close response is first", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE);
    check_long("saturated close response status is zero", out.status_code,
               MIERU_SESSION_STATUS_OK);
    check_long("response keeps saturated session closing", s.state,
               MIERU_SESSION_CLOSING);
    mieru_session_output_release(&out);

    {
        size_t data_popped = 0;
        int data_fifo_ok = 1;

        for (i = 0; i < MIERU_SESSION_QUEUE_CAPACITY; i++) {
            memset(&out, 0, sizeof(out));
            if (mieru_session_pop_output(&s, &out, 40002 + i) !=
                    MIERU_SESSION_OK ||
                out.protocol != MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT ||
                out.seq != (uint32_t)(i + 1U) || out.payload_len != 1 ||
                out.payload == NULL || out.payload[0] != byte) {
                data_fifo_ok = 0;
                if (out.protocol != 0 || out.payload != NULL) {
                    mieru_session_output_release(&out);
                }
                break;
            }
            data_popped++;
            mieru_session_output_release(&out);
        }
        check_size("saturated close flushes every accepted data segment",
                   data_popped, MIERU_SESSION_QUEUE_CAPACITY);
        check_true("saturated close preserves data FIFO and sequence order",
                   data_fifo_ok);
    }
    check_long("saturated data flush keeps session CLOSING", s.state,
               MIERU_SESSION_CLOSING);
    check_size("only saturated local request remains after data flush",
               mieru_session_output_count(&s), 1);

    memset(&out, 0, sizeof(out));
    check_long("saturated local close request is last",
               mieru_session_pop_output(
                   &s, &out, 40002 + MIERU_SESSION_QUEUE_CAPACITY),
               MIERU_SESSION_OK);
    check_long("saturated local request protocol", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    check_long("saturated local request keeps remote status", out.status_code,
               MIERU_SESSION_STATUS_QUOTA_EXHAUSTED);
    check_long("fully flushed saturated close reaches CLOSED", s.state,
               MIERU_SESSION_CLOSED);
    check_size("fully flushed saturated close leaves no output",
               mieru_session_output_count(&s), 0);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);
}

static void test_callback_reentry(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t data;
    mieru_session_meta_t bad;
    mieru_session_output_t out;

    check_long("connect-reentry init", init_session(&s, &log, 106, 40000),
               MIERU_SESSION_OK);
    log.reenter_connect = 1;
    log.callback_now_ms = 40002;
    check_long("connect callback may pop and close",
               open_session(&s, connect_v4, sizeof(connect_v4), 40001),
               MIERU_SESSION_OK);
    check_long("connect callback popped response", log.connect_pop_rc,
               MIERU_SESSION_OK);
    check_long("connect callback saw response protocol",
               log.connect_pop_protocol,
               MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_long("connect callback close succeeds", log.connect_close_rc,
               MIERU_SESSION_OK);
    check_long("connect reentry leaves converged CLOSING state", s.state,
               MIERU_SESSION_CLOSING);
    check_size("connect reentry leaves only close request",
               mieru_session_output_count(&s), 1);
    memset(&out, 0, sizeof(out));
    check_long("drain reentrant close request",
               mieru_session_pop_output(&s, &out, 40003),
               MIERU_SESSION_OK);
    check_long("reentrant close request protocol", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);

    check_long("data-reentry setup",
               establish_session(&s, &log, 107, 41000), MIERU_SESSION_OK);
    log.reenter_data = 1;
    log.callback_now_ms = 41005;
    data = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 7,
                     0, 0, 42, 4);
    check_long("data callback may pop and close",
               mieru_session_handle_data(
                   &s, &data, (const uint8_t *)"body", 4, 41004),
               MIERU_SESSION_OK);
    check_long("data callback sees ESTABLISHED state",
               log.observed_data_state, MIERU_SESSION_ESTABLISHED);
    check_size("data callback sees queued chunk",
               log.observed_data_queue_count, 1);
    check_long("data callback popped its chunk", log.data_pop_rc,
               MIERU_SESSION_OK);
    check_bytes("data callback popped stable bytes", log.data_pop_bytes,
                (const uint8_t *)"body", 4);
    check_long("data callback close succeeds", log.data_close_rc,
               MIERU_SESSION_OK);
    check_long("data reentry leaves CLOSING", s.state,
               MIERU_SESSION_CLOSING);
    check_size("data queue consumed reentrantly",
               mieru_session_data_count(&s), 0);
    mieru_session_destroy(&s);

    check_long("error-reentry init", init_session(&s, &log, 108, 42000),
               MIERU_SESSION_OK);
    log.reenter_error = 1;
    log.callback_now_ms = 42002;
    bad = session_meta(MIERU_PROTOCOL_OPEN_SESSION_RESPONSE, s.id, 0, 0, 0);
    check_long("protocol error triggers callback",
               mieru_session_handle_open(&s, &bad, NULL, 0, 42001),
               MIERU_SESSION_ERR_PROTOCOL);
    check_long("error callback sees CLOSED state",
               log.observed_error_state, MIERU_SESSION_CLOSED);
    check_size("error callback sees no output",
               log.observed_error_output_count, 0);
    check_long("error callback pop sees empty queue", log.error_pop_rc,
               MIERU_SESSION_AGAIN);
    check_long("error callback close is idempotent", log.error_close_rc,
               MIERU_SESSION_DROPPED);
    mieru_session_destroy(&s);

    check_long("close-reentry setup",
               establish_session(&s, &log, 109, 43000), MIERU_SESSION_OK);
    data = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id, 1,
                     0, 0, 0, 4);
    check_long("close-reentry queue readable data",
               mieru_session_handle_data(
                   &s, &data, (const uint8_t *)"last", 4, 43004),
               MIERU_SESSION_OK);
    log.reenter_close = 1;
    log.callback_now_ms = 43006;
    check_long("local close invokes reentrant close callback",
               mieru_session_close(&s, MIERU_SESSION_STATUS_OK, 43005),
               MIERU_SESSION_OK);
    check_long("close callback sees CLOSING",
               log.observed_close_state, MIERU_SESSION_CLOSING);
    check_long("close callback may pop delivered data", log.close_pop_rc,
               MIERU_SESSION_OK);
    check_bytes("close callback popped delivered bytes",
                log.close_pop_bytes, (const uint8_t *)"last", 4);
    check_long("close inside close callback is idempotent",
               log.close_close_rc, MIERU_SESSION_DROPPED);
    mieru_session_destroy(&s);
}

static void test_invalid_initialization(void) {
    mieru_session_t s;
    mieru_session_t snapshot;
    callback_log_t log;
    mieru_session_callbacks_t cb = callbacks(&log);

    memset(&s, 0xa5, sizeof(s));
    memcpy(&snapshot, &s, sizeof(s));
    check_long("reserved session id zero rejected",
               mieru_session_init(&s, 0, 1, &cb),
               MIERU_SESSION_ERR_INVALID);
    check_long("failed init leaves object unchanged",
               memcmp(&s, &snapshot, sizeof(s)), 0);
    check_long("NULL session init rejected",
               mieru_session_init(NULL, 1, 1, &cb),
               MIERU_SESSION_ERR_INVALID);
    mieru_session_destroy(NULL);
}

static void test_rejected_command_accounting(void) {
    const uint8_t request[] = {5,2,0,1,127,0,0,1,0,80,'a','b','c','d','e','f'};
    const size_t splits[] = {0, 3, 10};
    size_t i;

    for (i = 0; i < ARRAY_LEN(splits); ++i) {
        mieru_session_t s;
        callback_log_t log;
        mieru_data_meta_t meta;
        size_t split = splits[i];
        check_long("rejected command: init", init_session(&s, &log, 99, 1),
                   MIERU_SESSION_OK);
        if (split == 0) {
            check_long("rejected command with tail: open",
                       open_session(&s, request, sizeof(request), 2),
                       MIERU_SESSION_ERR_PROTOCOL);
        } else {
            check_long("rejected command: first fragment",
                       open_session(&s, request, split, 2),
                       split == 10 ? MIERU_SESSION_ERR_PROTOCOL : MIERU_SESSION_OK);
            check_size("rejected command: first fragment counted once",
                       s.upload_consumed, split);
            meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id,
                             1, 0, 16, 0, sizeof(request) - split);
            check_true("rejected command: next fragment rejected",
                       mieru_session_handle_data(&s, &meta, request + split,
                           sizeof(request) - split, 3) != MIERU_SESSION_OK);
        }
        check_size("rejected command with tail: exactly 10 upload bytes",
                   s.upload_consumed, 10);
        check_size("rejected command: no delivered tail", mieru_session_data_count(&s), 0);
        check_long("rejected command: no connect callback", log.connect_calls, 0);
        mieru_session_destroy(&s);
    }
}

static void reject_connect(mieru_session_t *s,
                           const mieru_socks_request_t *target, void *ctx) {
    (void)target;
    (void)ctx;
    mieru_session_upstream_result(s, 1, 3);
}

static void test_rejected_connect_accounting(void) {
    const uint8_t request[] = {5,1,0,1,127,0,0,1,0,80,'a','b','c','d','e','f'};
    const size_t splits[] = {0, 3, 10};
    size_t i;

    for (i = 0; i < ARRAY_LEN(splits); ++i) {
        mieru_session_t s;
        callback_log_t log;
        mieru_data_meta_t meta;
        mieru_session_data_t data;
        size_t split = splits[i];
        size_t expected = split == 10 ? 10 : 16;
        check_long("rejected connect: init", init_session(&s, &log, 98, 1),
                   MIERU_SESSION_OK);
        s.callbacks.on_upstream_connect = reject_connect;
        if (split == 0) {
            check_true("rejected connect: open fails",
                       open_session(&s, request, sizeof(request), 2) < 0);
        } else {
            check_long("rejected connect: first fragment",
                       open_session(&s, request, split, 2),
                       split == 10 ? MIERU_SESSION_ERR_UPSTREAM : MIERU_SESSION_OK);
            check_size("rejected connect: prefix counted once", s.upload_consumed, split);
            meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, s.id,
                             1, 0, 16, 0, sizeof(request) - split);
            check_true("rejected connect: next fragment fails",
                       mieru_session_handle_data(&s, &meta, request + split,
                           sizeof(request) - split, 4) != MIERU_SESSION_OK);
        }
        check_size("rejected connect: header plus delivered tail only", s.upload_consumed, expected);
        check_size("rejected connect: delivered queue retained",
                   mieru_session_data_count(&s), expected == 16 ? 1 : 0);
        if (expected == 16) {
            check_long("rejected connect: tail readable after close",
                       mieru_session_pop_data(&s, &data), MIERU_SESSION_OK);
            check_size("rejected connect: tail length", data.len, 6);
            check_bytes("rejected connect: tail bytes", data.data, request + 10, 6);
            mieru_session_data_release(&data);
            check_size("rejected connect: pop does not recount", s.upload_consumed, expected);
        }
        mieru_session_destroy(&s);
    }
}


static void test_low_entropy_send_config_and_switch(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_session_output_t out;
    mieru_data_meta_t meta;
    uint8_t *big = malloc(70000);
    uint8_t *joined = malloc(70000);
    size_t out_count, total;

    check_true("LE test buffers allocated", big != NULL && joined != NULL);
    if (big == NULL || joined == NULL) {
        free(big);
        free(joined);
        return;
    }
    for (size_t i = 0; i < 70000; i++) big[i] = (uint8_t)(i * 131u + 7u);

    /* Validation of set_low_entropy arguments and state preservation. */
    check_long("set_low_entropy NULL session",
               mieru_session_set_low_entropy(NULL, 1, 1, 0),
               MIERU_SESSION_ERR_INVALID);
    check_long("init session for LE config", init_session(&s, &log, 301, 100),
               MIERU_SESSION_OK);
    check_long("LE mode 0 invalid when enabled",
               mieru_session_set_low_entropy(&s, 1, 0, 0),
               MIERU_SESSION_ERR_INVALID);
    check_long("LE mode 5 invalid when enabled",
               mieru_session_set_low_entropy(&s, 1, 5, 0),
               MIERU_SESSION_ERR_INVALID);
    check_long("LE rotation 17 invalid",
               mieru_session_set_low_entropy(&s, 1, 1, 17),
               MIERU_SESSION_ERR_INVALID);
    check_long("LE rotation 241 invalid",
               mieru_session_set_low_entropy(&s, 1, 1, 241),
               MIERU_SESSION_ERR_INVALID);
    check_true("failed set_low_entropy leaves config disabled",
               s.low_entropy_enabled == 0 && s.low_entropy_mode == 0 &&
               s.low_entropy_mask_rotation == 0);
    check_long("LE mode 4 normalizes to 3 on set",
               mieru_session_set_low_entropy(&s, 1, 4, 32), MIERU_SESSION_OK);
    check_true("LE mode 4 stored as mode 3 rot 32",
               s.low_entropy_enabled == 1 && s.low_entropy_mode == 3 &&
               s.low_entropy_mask_rotation == 32);
    check_long("disable LE clears fields",
               mieru_session_set_low_entropy(&s, 0, 0, 0), MIERU_SESSION_OK);
    check_true("LE fields cleared", s.low_entropy_enabled == 0 &&
               s.low_entropy_mode == 0 && s.low_entropy_mask_rotation == 0);
    mieru_session_destroy(&s);

    /* Mode 32: protocol 7 before client protocol 10, protocol 11 after. */
    check_long("establish session for LE switch",
               establish_session(&s, &log, 302, 200), MIERU_SESSION_OK);
    check_long("configure mode 32 LE rotation 16",
               mieru_session_set_low_entropy(&s, 1, 1, 16), MIERU_SESSION_OK);
    check_long("queue 40000 before client LE",
               mieru_session_queue_upstream_data(&s, big, 40000, 0, 201),
               MIERU_SESSION_OK);
    out_count = 0;
    total = 0;
    while (mieru_session_pop_output(&s, &out, 202) == MIERU_SESSION_OK) {
        check_long("pre-LE segment is ordinary protocol 7", out.protocol,
                   MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
        check_true("pre-LE segment has no LE fields",
                   out.low_entropy_mode == 0 && out.le_extracted_len == 0);
        check_true("pre-LE default fragment <= 32768",
                   out.payload_len <= MIERU_MAX_PAYLOAD);
        total += out.payload_len;
        out_count++;
        mieru_session_output_release(&out);
    }
    check_long("pre-LE total payload bytes", total, 40000);
    check_long("pre-LE 32768+7232 split count", out_count, 2);

    /* Invalid LE metadata rejected and does not set client_use_low_entropy. */
    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                     s.id, 1, 0, 4096, 0, 16);
    meta.le_extracted_len = 15; /* mismatch against 16-byte payload */
    check_long("mismatched le_extracted_len rejected",
               mieru_session_handle_data(&s, &meta, big, 16, 203),
               MIERU_SESSION_ERR_PROTOCOL);
    check_long("failed protocol 10 does not set client_use_low_entropy",
               s.client_use_low_entropy, 0);
    mieru_session_destroy(&s);

    check_long("re-establish session after invalid meta failure",
               establish_session(&s, &log, 303, 300), MIERU_SESSION_OK);
    check_long("re-configure mode 32 LE",
               mieru_session_set_low_entropy(&s, 1, 1, 16), MIERU_SESSION_OK);
    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                     s.id, 1, 0, 4096, 0, 16);
    check_long("valid client protocol 10 accepted",
               mieru_session_handle_data(&s, &meta, big, 16, 301),
               MIERU_SESSION_OK);
    check_long("client_use_low_entropy set after valid protocol 10",
               s.client_use_low_entropy, 1);

    /* max_fragment_payload = 0 clamps to LE32 32764 cap. */
    check_long("queue 70000 under LE mode 32 default fragment",
               mieru_session_queue_upstream_data(&s, big, 70000, 0, 302),
               MIERU_SESSION_OK);
    total = 0;
    out_count = 0;
    while (mieru_session_pop_output(&s, &out, 303) == MIERU_SESSION_OK) {
        check_long("post-LE segment protocol is 11", out.protocol,
                   MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY);
        check_true("LE32 fragment part_len <= 32764",
                   out.payload_len <= MIERU_MAX_PAYLOAD_LE32);
        check_true("LE32 output fields populated",
                   out.le_extracted_len == out.payload_len &&
                   out.low_entropy_mode == 1 &&
                   out.low_entropy_mask_rotation == 16);
        check_true("LE32 payload bytes match source prefix/slice",
                   memcmp(out.payload, big + total, out.payload_len) == 0);
        memcpy(joined + total, out.payload, out.payload_len);
        total += out.payload_len;
        out_count++;
        mieru_session_output_release(&out);
    }
    check_long("LE32 default 70000 total reassembled", total, 70000);
    check_long("LE32 default 70000 split into 3 fragments", out_count, 3);
    check_bytes("LE32 reassembled payload identical", joined, big, 70000);

    /* Oversized max_fragment_payload is clamped to le_cap; explicit smaller
     * max_fragment_payload still fragments and counts down per PDU. */
    check_long("queue 32764 with max_fragment 50000 clamps to 32764",
               mieru_session_queue_upstream_data(&s, big, 32764, 50000, 304),
               MIERU_SESSION_OK);
    check_long("one LE32 segment for 32764 even with 50000 hint",
               mieru_session_output_count(&s), 1);
    while (mieru_session_pop_output(&s, &out, 305) == MIERU_SESSION_OK) {
        check_long("clamped 32764 single part len", out.payload_len, 32764);
        mieru_session_output_release(&out);
    }
    check_long("queue 40000 with max_fragment 20000",
               mieru_session_queue_upstream_data(&s, big, 40000, 20000, 306),
               MIERU_SESSION_OK);
    {
        uint8_t expected_frag[3] = {1, 0, 0};
        size_t idx = 0;
        while (mieru_session_pop_output(&s, &out, 307) == MIERU_SESSION_OK) {
            if (idx < 3) {
                check_long("LE32 20000-fragment protocol 11", out.protocol, 11);
                check_long("LE32 20000-fragment countdown", out.fragment,
                           expected_frag[idx]);
                check_true("LE32 20000-fragment part <= 20000",
                           out.payload_len <= 20000);
            }
            idx++;
            mieru_session_output_release(&out);
        }
        check_long("40000 with 20000 max_fragment yields 3 parts", idx, 3);
    }
    mieru_session_destroy(&s);

    /* Mode 48 uses 32768 fragment cap. */
    check_long("establish session for LE48",
               establish_session(&s, &log, 304, 400), MIERU_SESSION_OK);
    check_long("set LE mode 48", mieru_session_set_low_entropy(&s, 1, 3, 240),
               MIERU_SESSION_OK);
    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                     s.id, 1, 0, 4096, 0, 8);
    check_long("feed protocol 10 for LE48", mieru_session_handle_data(
                   &s, &meta, big, 8, 401), MIERU_SESSION_OK);
    check_long("queue 40000 LE48", mieru_session_queue_upstream_data(
                   &s, big, 40000, 0, 402), MIERU_SESSION_OK);
    check_long("LE48 first part uses 32768", (long)mieru_session_output_count(&s), 2);
    check_long("pop LE48 part 0", mieru_session_pop_output(&s, &out, 403),
               MIERU_SESSION_OK);
    check_true("LE48 part 0 metadata",
               out.protocol == 11 && out.payload_len == MIERU_MAX_PAYLOAD &&
               out.low_entropy_mode == 3 && out.low_entropy_mask_rotation == 240 &&
               out.le_extracted_len == MIERU_MAX_PAYLOAD);
    mieru_session_output_release(&out);
    check_long("pop LE48 part 1", mieru_session_pop_output(&s, &out, 404),
               MIERU_SESSION_OK);
    check_long("LE48 part 1 size 7232", out.payload_len, 7232);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);

    free(big);
    free(joined);
}

int main(void) {
    test_rejected_connect_accounting();
    test_rejected_command_accounting();
    test_open_response_and_duplicate();
    test_open_stream_accumulation_and_timeout();
    test_protocol_and_egress_errors_are_silent();
    test_stream_fifo_without_packet_mechanisms();
    test_send_fragment_countdown_only();
    test_close_state_machine();
    test_saturated_data_queue_close();
    test_callback_reentry();
    test_invalid_initialization();

    test_low_entropy_send_config_and_switch();
    if (failures != 0) {
        printf("%d session test(s) failed\n", failures);
        return 1;
    }
    printf("all session tests passed\n");
    return 0;
}
