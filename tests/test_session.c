/* Pure-memory tests for src/mieru_session.c.
 *
 * Ground truth names point at mieru v3.36 pkg/protocol/session.go:
 * writeChunk uses increasing seq + fragment countdown, moveRecvBufToRecvQueue
 * advances nextRecv only across contiguous seq, and data/ACK unAckSeq means all
 * sequences strictly below it are acknowledged.
 */
#include <stdio.h>
#include <string.h>

#include "../src/mieru_session.h"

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

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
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
} callback_log_t;

static void on_upstream_connect(mieru_session_t *s,
                                const mieru_socks_request_t *target,
                                void *ctx) {
    callback_log_t *log = ctx;
    (void)s;
    log->connect_calls++;
    log->target = *target;
}

static void on_upstream_data(mieru_session_t *s, const uint8_t *data,
                             size_t len, void *ctx) {
    callback_log_t *log = ctx;
    (void)s;
    log->data_calls++;
    if (len <= sizeof(log->data) - log->data_len) {
        memcpy(log->data + log->data_len, data, len);
        log->data_len += len;
    }
}

static void on_upstream_close(mieru_session_t *s, uint8_t status_code,
                              void *ctx) {
    callback_log_t *log = ctx;
    (void)s;
    log->close_calls++;
    log->close_status = status_code;
}

static void on_session_error(mieru_session_t *s, int error, void *ctx) {
    callback_log_t *log = ctx;
    (void)s;
    log->error_calls++;
    log->error = error;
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
    mieru_session_callbacks_t cb = callbacks(log);
    memset(s, 0, sizeof(*s));
    memset(log, 0, sizeof(*log));
    return mieru_session_init(s, id, now_ms, &cb);
}

static int open_session(mieru_session_t *s, uint64_t now_ms) {
    mieru_session_meta_t open = session_meta(
        MIERU_PROTOCOL_OPEN_SESSION_REQUEST, s->id, 0, 0,
        sizeof(connect_v4));
    return mieru_session_handle_open(s, &open, connect_v4,
                                     sizeof(connect_v4), now_ms);
}

static int establish_session(mieru_session_t *s, callback_log_t *log,
                             uint32_t id, uint64_t now_ms) {
    mieru_session_output_t out;
    int rc;

    rc = init_session(s, log, id, now_ms);
    if (rc != MIERU_SESSION_OK) {
        return rc;
    }
    rc = open_session(s, now_ms + 1);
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
    if (out.protocol != MIERU_PROTOCOL_OPEN_SESSION_RESPONSE) {
        mieru_session_output_release(&out);
        return MIERU_SESSION_ERR_PROTOCOL;
    }
    mieru_session_output_release(&out);
    return MIERU_SESSION_OK;
}

static void test_open_lifecycle_and_connect_only(void) {
    static const uint8_t nul_domain[] = {
        5, 1, 0, 3, 3, 'a', 0, 'b', 0, 80
    };
    static const uint8_t want_host[] = {'a', 0, 'b'};
    mieru_session_t s;
    callback_log_t log;
    mieru_session_meta_t open;
    mieru_session_output_t out;
    int rc;

    check_long("open init", init_session(&s, &log, 42, 1000),
               MIERU_SESSION_OK);
    check_long("open initial state", s.state, MIERU_SESSION_OPENING);
    check_long("open initial peer window", s.peer_window,
               MIERU_SESSION_INITIAL_PEER_WINDOW);
    check_long("open initial self window", s.self_window,
               MIERU_SESSION_QUEUE_CAPACITY);

    open = session_meta(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, 42, 7, 0,
                        sizeof(nul_domain));
    rc = mieru_session_handle_open(&s, &open, nul_domain,
                                   sizeof(nul_domain), 1001);
    check_long("CONNECT open accepted", rc, MIERU_SESSION_OK);
    check_long("CONNECT starts one dial", log.connect_calls, 1);
    check_long("CONNECT remains opening while dial is pending", s.state,
               MIERU_SESSION_OPENING);
    check_long("open consumes its sequence", s.recv_next_seq, 8);
    check_long("open advances advertised unack", s.recv_unack, 8);
    check_long("callback target host_len is authoritative",
               (long)log.target.host_len, 3);
    check_bytes("callback preserves embedded NUL host bytes",
                (const uint8_t *)log.target.host, want_host,
                sizeof(want_host));
    check_long("callback target port", log.target.port, 80);

    check_long("successful upstream result",
               mieru_session_upstream_result(
                   &s, MIERU_SESSION_STATUS_OK, 1002),
               MIERU_SESSION_OK);
    check_long("successful result establishes", s.state,
               MIERU_SESSION_ESTABLISHED);
    check_long("open response allocates seq", s.send_next_seq, 1);
    memset(&out, 0, sizeof(out));
    check_long("pop open response",
               mieru_session_pop_output(&s, &out, 1003),
               MIERU_SESSION_OK);
    check_long("open response protocol", out.protocol,
               MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_long("open response session id", out.session_id, 42);
    check_long("open response seq", out.seq, 0);
    check_long("open response status", out.status_code,
               MIERU_SESSION_STATUS_OK);
    mieru_session_output_release(&out);
    mieru_session_destroy(&s);

    {
        uint8_t bind_req[sizeof(connect_v4)];
        memcpy(bind_req, connect_v4, sizeof(bind_req));
        bind_req[1] = 2;
        check_long("BIND init", init_session(&s, &log, 43, 2000),
                   MIERU_SESSION_OK);
        open = session_meta(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, 43, 0, 0,
                            sizeof(bind_req));
        check_long("BIND rejected in session layer",
                   mieru_session_handle_open(&s, &open, bind_req,
                                             sizeof(bind_req), 2001),
                   MIERU_SESSION_ERR_PROTOCOL);
        check_long("BIND does not start dial", log.connect_calls, 0);
        check_long("BIND takes session_error path", log.error_calls, 1);
        check_long("BIND error reason", log.error,
                   MIERU_SESSION_ERR_PROTOCOL);
        check_long("BIND enters closing", s.state, MIERU_SESSION_CLOSING);
        memset(&out, 0, sizeof(out));
        check_long("BIND error queues close request",
                   mieru_session_pop_output(&s, &out, 2002),
                   MIERU_SESSION_OK);
        check_long("BIND close protocol", out.protocol,
                   MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
        mieru_session_output_release(&out);
        mieru_session_destroy(&s);
    }

    {
        uint8_t early[sizeof(connect_v4) + 1];
        memcpy(early, connect_v4, sizeof(connect_v4));
        early[sizeof(connect_v4)] = 0xee;
        check_long("early-data init", init_session(&s, &log, 44, 3000),
                   MIERU_SESSION_OK);
        open = session_meta(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, 44, 0, 0,
                            sizeof(early));
        check_long("v1 rejects bytes after SOCKS target",
                   mieru_session_handle_open(&s, &open, early,
                                             sizeof(early), 3001),
                   MIERU_SESSION_ERR_PROTOCOL);
        check_long("early data takes error callback", log.error_calls, 1);
        check_long("early data does not start dial", log.connect_calls, 0);
        mieru_session_destroy(&s);
    }

    {
        check_long("truncated-open init",
                   init_session(&s, &log, 45, 4000), MIERU_SESSION_OK);
        open = session_meta(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, 45, 0, 0,
                            sizeof(connect_v4) - 1);
        check_long("NEED_MORE is fatal for complete open payload",
                   mieru_session_handle_open(&s, &open, connect_v4,
                                             sizeof(connect_v4) - 1, 4001),
                   MIERU_SESSION_ERR_PROTOCOL);
        check_long("truncated open takes error callback", log.error_calls, 1);
        mieru_session_destroy(&s);
    }

    {
        mieru_data_meta_t data = data_meta(
            MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 46, 1, 0, 16, 0, 1);
        check_long("no-early-data init",
                   init_session(&s, &log, 46, 5000), MIERU_SESSION_OK);
        check_long("no-early-data open", open_session(&s, 5001),
                   MIERU_SESSION_OK);
        check_long("data before upstream establishment rejected",
                   mieru_session_handle_data(
                       &s, &data, (const uint8_t *)"x", 1, 5002),
                   MIERU_SESSION_ERR_STATE);
        check_long("pre-establishment data enters closing", s.state,
                   MIERU_SESSION_CLOSING);
        check_long("pre-establishment data reports error", log.error_calls,
                   1);
        mieru_session_destroy(&s);
    }
}

static void test_sequence_reordering_and_duplicates(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t meta;
    mieru_session_data_t got;

    check_long("sequence setup", establish_session(&s, &log, 100, 10000),
               MIERU_SESSION_OK);

    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 100, 1, 0,
                     4096, 0, 5);
    check_long("session.go in-order seq delivered",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"first", 5, 10004),
               MIERU_SESSION_OK);
    check_long("in-order callback count", log.data_calls, 1);
    check_size("in-order queue count", mieru_session_data_count(&s), 1);
    check_long("in-order nextRecv", s.recv_next_seq, 2);
    check_long("in-order unAckSeq is nextRecv", s.recv_unack, 2);

    memset(&got, 0, sizeof(got));
    check_long("pop in-order data", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_size("in-order data length", got.len, 5);
    check_bytes("in-order data bytes", got.data,
                (const uint8_t *)"first", 5);
    mieru_session_data_release(&got);

    check_long("session.go duplicate delivered seq dropped",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"other", 5, 10005),
               MIERU_SESSION_DROPPED);
    check_long("delivered duplicate has no callback", log.data_calls, 1);

    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 100, 3, 0,
                     4096, 0, 5);
    check_long("session.go seq3 waits for seq2",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"third", 5, 10006),
               MIERU_SESSION_OK);
    check_size("seq3 pending", mieru_session_pending_count(&s), 1);
    check_long("gap produces no callback", log.data_calls, 1);

    check_long("session.go duplicate pending seq keeps first copy",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"evil!", 5, 10007),
               MIERU_SESSION_DROPPED);
    check_size("pending duplicate does not grow queue",
               mieru_session_pending_count(&s), 1);

    meta = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 100, 2, 0,
                     4096, 0, 6);
    check_long("session.go gap closure drains seq2 then seq3",
               mieru_session_handle_data(
                   &s, &meta, (const uint8_t *)"second", 6, 10008),
               MIERU_SESSION_OK);
    check_long("gap closure callback count", log.data_calls, 3);
    check_bytes("gap closure callback byte order", log.data,
                (const uint8_t *)"firstsecondthird", 16);
    check_size("gap closure delivery queue count",
               mieru_session_data_count(&s), 2);
    check_size("gap closure pending empty",
               mieru_session_pending_count(&s), 0);
    check_long("gap closure nextRecv", s.recv_next_seq, 4);
    check_long("gap closure advertised unack", s.recv_unack, 4);

    memset(&got, 0, sizeof(got));
    check_long("pop seq2", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_bytes("seq2 bytes", got.data, (const uint8_t *)"second", 6);
    mieru_session_data_release(&got);
    check_long("pop seq3", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_bytes("seq3 first copy won", got.data,
                (const uint8_t *)"third", 5);
    mieru_session_data_release(&got);
    check_long("pop empty delivery queue",
               mieru_session_pop_data(&s, &got), MIERU_SESSION_AGAIN);
    check_long("reading delivery restores full self window", s.self_window,
               MIERU_SESSION_QUEUE_CAPACITY);
    mieru_session_destroy(&s);
}

static void test_fragment_countdown_reassembly(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t head;
    mieru_data_meta_t tail;
    mieru_session_data_t got;

    check_long("fragment setup", establish_session(&s, &log, 101, 20000),
               MIERU_SESSION_OK);
    /* Go writeChunk assigns seq 1/2 and fragment 1/0.  segment.Less compares
     * seq only; fragment 0 arriving first waits until seq 1 closes the gap. */
    tail = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                     101, 2, 0, 4096, 0, 3);
    head = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                     101, 1, 0, 4096, 1, 3);
    check_long("fragment tail may arrive first",
               mieru_session_handle_data(
                   &s, &tail, (const uint8_t *)"def", 3, 20004),
               MIERU_SESSION_OK);
    check_long("fragment tail alone not delivered", log.data_calls, 0);
    check_long("fragment countdown completes PDU",
               mieru_session_handle_data(
                   &s, &head, (const uint8_t *)"abc", 3, 20005),
               MIERU_SESSION_OK);
    check_long("fragmented PDU delivered once", log.data_calls, 1);
    check_size("fragmented PDU callback length", log.data_len, 6);
    check_bytes("fragmented PDU callback order", log.data,
                (const uint8_t *)"abcdef", 6);
    check_long("both fragment seq values consumed", s.recv_next_seq, 3);
    memset(&got, 0, sizeof(got));
    check_long("pop reassembled PDU", mieru_session_pop_data(&s, &got),
               MIERU_SESSION_OK);
    check_size("reassembled PDU length", got.len, 6);
    check_bytes("reassembled PDU bytes", got.data,
                (const uint8_t *)"abcdef", 6);
    mieru_session_data_release(&got);
    mieru_session_destroy(&s);

    check_long("bad-fragment setup",
               establish_session(&s, &log, 102, 21000), MIERU_SESSION_OK);
    head = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 102, 1, 0,
                     4096, 2, 1);
    tail = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 102, 2, 0,
                     4096, 0, 1);
    check_long("fragment=2 starts incomplete run",
               mieru_session_handle_data(
                   &s, &head, (const uint8_t *)"a", 1, 21004),
               MIERU_SESSION_OK);
    check_long("countdown discontinuity is protocol error",
               mieru_session_handle_data(
                   &s, &tail, (const uint8_t *)"b", 1, 21005),
               MIERU_SESSION_ERR_PROTOCOL);
    check_long("bad fragment enters closing", s.state,
               MIERU_SESSION_CLOSING);
    check_long("bad fragment reports session error", log.error_calls, 1);
    mieru_session_destroy(&s);
}

static void test_send_fragment_window_and_unack(void) {
    static uint8_t payload[MIERU_MAX_PAYLOAD];
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t in;
    mieru_data_meta_t ack;
    mieru_session_data_t delivered;
    mieru_session_output_t out;
    mieru_session_output_t snapshot;
    size_t i;

    for (i = 0; i < ARRAY_LEN(payload); i++) {
        payload[i] = (uint8_t)i;
    }
    check_long("send setup", establish_session(&s, &log, 103, 30000),
               MIERU_SESSION_OK);

    in = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 103, 1, 0,
                   4096, 0, 1);
    check_long("receive seq advances local unack",
               mieru_session_handle_data(
                   &s, &in, (const uint8_t *)"x", 1, 30004),
               MIERU_SESSION_OK);
    memset(&delivered, 0, sizeof(delivered));
    check_long("consume received byte",
               mieru_session_pop_data(&s, &delivered), MIERU_SESSION_OK);
    mieru_session_data_release(&delivered);

    ack = data_meta(MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER, 103, 99, 1,
                    0, 0, 0);
    check_long("ACK accepts zero advertised peer window",
               mieru_session_handle_ack(&s, &ack, 30005),
               MIERU_SESSION_OK);
    check_long("ACK records cumulative peer unack", s.peer_unack, 1);
    check_long("ACK records zero peer window", s.peer_window, 0);

    check_long("queue LE32-boundary plaintext fragments",
               mieru_session_queue_upstream_data(
                   &s, payload, sizeof(payload), MIERU_MAX_PAYLOAD_LE32,
                   30006),
               MIERU_SESSION_OK);
    check_size("32768 at LE32 limit creates two output fragments",
               mieru_session_output_count(&s), 2);
    check_long("two fragments allocate consecutive seq", s.send_next_seq, 3);

    memset(&out, 0xa5, sizeof(out));
    memcpy(&snapshot, &out, sizeof(out));
    check_long("session.go zero peer window pauses s2c dequeue",
               mieru_session_pop_output(&s, &out, 30007),
               MIERU_SESSION_AGAIN);
    check_long("paused dequeue leaves output untouched",
               memcmp(&out, &snapshot, sizeof(out)), 0);
    check_size("paused dequeue keeps queue", mieru_session_output_count(&s),
               2);

    ack.unack_seq = 2; /* all server seq < 2 acknowledged */
    ack.window_size = 2;
    check_long("nonzero window resumes output",
               mieru_session_handle_ack(&s, &ack, 30008),
               MIERU_SESSION_OK);
    check_long("unack_seq acknowledges strictly smaller seq", s.peer_unack,
               2);
    memset(&out, 0, sizeof(out));
    check_long("pop first send fragment",
               mieru_session_pop_output(&s, &out, 30009),
               MIERU_SESSION_OK);
    check_long("first send protocol", out.protocol,
               MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
    check_long("first send seq", out.seq, 1);
    check_long("first send fragment countdown", out.fragment, 1);
    check_size("first send length", out.payload_len,
               MIERU_MAX_PAYLOAD_LE32);
    check_bytes("first send bytes", out.payload, payload,
                MIERU_MAX_PAYLOAD_LE32);
    check_long("runOutput refreshes unAckSeq at dequeue", out.unack_seq, 2);
    check_long("runOutput refreshes receive window", out.window_size,
               MIERU_SESSION_QUEUE_CAPACITY);
    mieru_session_output_release(&out);

    check_long("pop final send fragment",
               mieru_session_pop_output(&s, &out, 30010),
               MIERU_SESSION_OK);
    check_long("final send seq", out.seq, 2);
    check_long("final send fragment is zero", out.fragment, 0);
    check_size("final send length", out.payload_len,
               MIERU_MAX_PAYLOAD - MIERU_MAX_PAYLOAD_LE32);
    check_bytes("final send bytes", out.payload,
                payload + MIERU_MAX_PAYLOAD_LE32,
                MIERU_MAX_PAYLOAD - MIERU_MAX_PAYLOAD_LE32);
    check_long("peer window is an advertised gate, not decremented",
               s.peer_window, 2);
    mieru_session_output_release(&out);
    check_long("empty output returns AGAIN",
               mieru_session_pop_output(&s, &out, 30011),
               MIERU_SESSION_AGAIN);
    check_long("zero-byte upstream write is a no-op",
               mieru_session_queue_upstream_data(&s, NULL, 0, 0, 30012),
               MIERU_SESSION_OK);
    mieru_session_destroy(&s);
}

static void test_close_semantics(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t in;
    mieru_session_meta_t close;
    mieru_session_output_t out;
    mieru_session_data_t data;

    check_long("remote-close setup",
               establish_session(&s, &log, 104, 40000), MIERU_SESSION_OK);
    in = data_meta(MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER, 104, 1, 0,
                   4096, 0, 4);
    check_long("queue readable data before close",
               mieru_session_handle_data(
                   &s, &in, (const uint8_t *)"tail", 4, 40004),
               MIERU_SESSION_OK);
    close = session_meta(MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, 104, 2,
                         MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, 0);
    check_long("remote close request accepted",
               mieru_session_handle_close(&s, &close, 40005),
               MIERU_SESSION_OK);
    check_long("remote close enters closing until response drains", s.state,
               MIERU_SESSION_CLOSING);
    check_long("remote close notifies upstream once", log.close_calls, 1);
    check_long("remote close forwards status", log.close_status,
               MIERU_SESSION_STATUS_QUOTA_EXHAUSTED);
    memset(&out, 0, sizeof(out));
    check_long("remote close queues response",
               mieru_session_pop_output(&s, &out, 40006),
               MIERU_SESSION_OK);
    check_long("remote close response protocol", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE);
    check_long("remote close response status is OK", out.status_code,
               MIERU_SESSION_STATUS_OK);
    check_long("response drain closes session", s.state,
               MIERU_SESSION_CLOSED);
    mieru_session_output_release(&out);
    memset(&data, 0, sizeof(data));
    check_long("Go Read remains possible after close",
               mieru_session_pop_data(&s, &data), MIERU_SESSION_OK);
    check_bytes("post-close readable bytes", data.data,
                (const uint8_t *)"tail", 4);
    mieru_session_data_release(&data);
    mieru_session_destroy(&s);

    check_long("local-close setup",
               establish_session(&s, &log, 105, 41000), MIERU_SESSION_OK);
    check_long("local graceful close",
               mieru_session_close(&s, MIERU_SESSION_STATUS_OK, 41004),
               MIERU_SESSION_OK);
    check_long("local close enters closing", s.state,
               MIERU_SESSION_CLOSING);
    check_long("local close notifies upstream", log.close_calls, 1);
    memset(&out, 0, sizeof(out));
    check_long("local close queues request",
               mieru_session_pop_output(&s, &out, 41005),
               MIERU_SESSION_OK);
    check_long("local close request protocol", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    check_long("local close request seq", out.seq, 1);
    mieru_session_output_release(&out);
    close = session_meta(MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE, 105, 8,
                         MIERU_SESSION_STATUS_OK, 0);
    check_long("remote close response finishes local close",
               mieru_session_handle_close(&s, &close, 41006),
               MIERU_SESSION_OK);
    check_long("close response state", s.state, MIERU_SESSION_CLOSED);
    check_long("close response does not duplicate close callback",
               log.close_calls, 1);
    check_long("duplicate close response dropped",
               mieru_session_handle_close(&s, &close, 41007),
               MIERU_SESSION_DROPPED);
    mieru_session_destroy(&s);
}

static void test_keepalive_and_idle_timeout(void) {
    mieru_session_t s;
    callback_log_t log;
    mieru_data_meta_t ack;
    mieru_session_output_t out;

    check_long("timer setup", establish_session(&s, &log, 106, 50000),
               MIERU_SESSION_OK);
    check_long("heartbeat strict boundary has no output",
               mieru_session_tick(
                   &s, 50003 + MIERU_SESSION_HEARTBEAT_INTERVAL_MS),
               MIERU_SESSION_OK);
    check_size("heartbeat boundary queue empty",
               mieru_session_output_count(&s), 0);
    check_long("heartbeat after boundary queued",
               mieru_session_tick(
                   &s, 50004 + MIERU_SESSION_HEARTBEAT_INTERVAL_MS),
               MIERU_SESSION_OK);
    check_size("one heartbeat queued", mieru_session_output_count(&s), 1);
    check_long("repeated tick does not duplicate queued heartbeat",
               mieru_session_tick(
                   &s, 50005 + MIERU_SESSION_HEARTBEAT_INTERVAL_MS),
               MIERU_SESSION_OK);
    check_size("still one heartbeat queued", mieru_session_output_count(&s),
               1);
    memset(&out, 0, sizeof(out));
    check_long("pop heartbeat",
               mieru_session_pop_output(
                   &s, &out, 50006 + MIERU_SESSION_HEARTBEAT_INTERVAL_MS),
               MIERU_SESSION_OK);
    check_long("server heartbeat is ACK s2c", out.protocol,
               MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT);
    check_long("heartbeat seq is last allocated seq", out.seq, 0);
    check_long("heartbeat carries nextRecv as unack", out.unack_seq, 1);
    check_long("heartbeat advertises receive window", out.window_size,
               MIERU_SESSION_QUEUE_CAPACITY);
    mieru_session_output_release(&out);

    ack = data_meta(MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER, 106, 0, 1,
                    16, 0, 0);
    check_long("inbound heartbeat refreshes idle activity",
               mieru_session_handle_ack(&s, &ack, 60000),
               MIERU_SESSION_OK);
    check_long("last activity tracks inbound only", (long)s.last_active_ms,
               60000);
    check_long("idle strict boundary remains established",
               mieru_session_tick(
                   &s, 60000 + MIERU_SESSION_IDLE_TIMEOUT_MS),
               MIERU_SESSION_OK);
    /* The boundary tick may queue a heartbeat; drain it before testing idle. */
    if (mieru_session_output_count(&s) != 0) {
        check_long("drain boundary heartbeat",
                   mieru_session_pop_output(
                       &s, &out,
                       60000 + MIERU_SESSION_IDLE_TIMEOUT_MS),
                   MIERU_SESSION_OK);
        check_long("boundary output is heartbeat", out.protocol,
                   MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT);
        mieru_session_output_release(&out);
    }
    check_long("idle fires strictly after one minute",
               mieru_session_tick(
                   &s, 60001 + MIERU_SESSION_IDLE_TIMEOUT_MS),
               MIERU_SESSION_IDLE);
    check_long("idle initiates close", s.state, MIERU_SESSION_CLOSING);
    check_long("idle reports error callback", log.error_calls, 1);
    check_long("idle error reason", log.error, MIERU_SESSION_ERR_IDLE);
    check_long("idle closes upstream hook", log.close_calls, 1);
    memset(&out, 0, sizeof(out));
    check_long("idle queues close request",
               mieru_session_pop_output(
                   &s, &out,
                   60002 + MIERU_SESSION_IDLE_TIMEOUT_MS),
               MIERU_SESSION_OK);
    check_long("idle close protocol", out.protocol,
               MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    mieru_session_output_release(&out);
    check_long("clock regression rejected",
               mieru_session_tick(&s, s.last_active_ms - 1),
               MIERU_SESSION_ERR_INVALID);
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

int main(void) {
    test_open_lifecycle_and_connect_only();
    test_sequence_reordering_and_duplicates();
    test_fragment_countdown_reassembly();
    test_send_fragment_window_and_unack();
    test_close_semantics();
    test_keepalive_and_idle_timeout();
    test_invalid_initialization();

    if (failures != 0) {
        printf("%d session test(s) failed\n", failures);
        return 1;
    }
    printf("all session tests passed\n");
    return 0;
}
