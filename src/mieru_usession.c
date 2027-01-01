/* Event translation of mieru v3.36.0 session.go PacketTransport paths.
 * No goroutines, clocks, wire codec, client deferral, quota or metrics here. */
#include "mieru_usession.h"
#include "mieru_rtt.h"
#include "mieru_cubic.h"
#include "mieru_segment.h"
#include "mieru_session.h"
#include <stdlib.h>
#include <string.h>

#define CAPACITY 4096U
#define MAX_BACKOFF_US INT64_C(5000000)
#define CLOSE_REQUEST_TX_LIMIT 3
#define CLOSE_DATA_TX_LIMIT 3
#define CLOSE_DRAIN_STALL_US INT64_C(3000000)
#define REMOTE_CLOSE_GRACE_MIN_US INT64_C(100000)
#define REMOTE_CLOSE_GRACE_DEFAULT_US INT64_C(500000)
#define REMOTE_CLOSE_GRACE_MAX_US INT64_C(1000000)
enum { REMOTE_CLOSE_NONE = 0, REMOTE_CLOSE_PENDING = 1,
       REMOTE_CLOSE_DONE = 2 };
struct mieru_usession {
    mieru_useg_tree_t *send_queue, *send_buf, *recv_buf, *recv_queue;
    mieru_useg_node_t *unread;
    size_t unread_offset;
    mieru_usession_config_t config;
    mieru_rtt_t rtt;
    mieru_cubic_t cubic;
    uint32_t id, next_send, next_recv, last_send, remote_window;
    int state, mtu, ack_on_data, jitter_ms, closing, client_use_low_entropy;
    int64_t last_rx_us, last_tx_us, next_retransmission_us;
    int has_close_req_seq, close_req_sent;
    uint8_t close_status;
    uint32_t close_req_seq;
    int64_t last_close_progress_us;
    int remote_close_state;
    uint8_t remote_close_status;
    uint8_t remote_close_paused;
    uint32_t remote_close_seq;
    int64_t remote_close_deadline_us;
};

/* Saturation only outside Go's ordinary clock domain. No signed overflow
 * even with an arbitrary epoch spanning the full injected int64 range. */
static int64_t add_time(int64_t t, int64_t delta)
{ return t > INT64_MAX - delta ? INT64_MAX : t + delta; }
static int64_t elapsed(int64_t now, int64_t then)
{
    if (now <= then) return 0;
    if (then < 0 && now > INT64_MAX + then) return INT64_MAX;
    return now - then;
}
static int jitter(mieru_usession_t *s)
{
    int n = s->config.jitter_ms ? s->config.jitter_ms(s->config.ctx) : 0;
    return n < -1000 ? -1000 : n > 1000 ? 1000 : n;
}
static int data_ack(uint8_t p) { return p >= 6 && p <= 11; }
static mieru_useg_node_t *copy_node(const mieru_useg_node_t *src)
{
    mieru_useg_node_t *n = malloc(sizeof(*n));
    if (!n) return NULL;
    *n = *src;
    n->block = NULL; /* Never retain packet's borrowed authentication block. */
    n->payload = NULL;
    /* Wire input cannot inject local retransmission bookkeeping. */
    n->tx_count = n->ack_count = 0;
    n->tx_time_us = n->tx_timeout_us = 0;
    if (n->payload_len) {
        n->payload = malloc(n->payload_len);
        if (!n->payload) { free(n); return NULL; }
        memcpy(n->payload, src->payload, n->payload_len);
    }
    return n;
}
static mieru_useg_node_t control(mieru_usession_t *s, uint8_t p)
{
    mieru_useg_node_t n = { .session_id = s->id, .protocol = p,
                            .seq = s->next_send++ };
    return n;
}
static mieru_useg_node_t close_request(mieru_usession_t *s, uint8_t status)
{
    if (!s->has_close_req_seq) {
        s->close_req_seq = s->next_send++;
        s->has_close_req_seq = 1;
    }
    mieru_useg_node_t n = {
        .session_id = s->id,
        .protocol = MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
        .seq = s->close_req_seq,
        .status_code = status
    };
    return n;
}
static int emit(mieru_usession_t *s, const mieru_useg_node_t *n, int64_t now)
{
    if (s->config.output(s->config.ctx, n)) return -1;
    s->last_send = n->seq;
    s->last_tx_us = now;
    return 0;
}
static void finish(mieru_usession_t *s, int reason)
{
    if (s->state == MIERU_USESSION_CLOSED) return;
    mieru_useg_clear(s->send_queue);
    mieru_useg_clear(s->send_buf);
    s->state = MIERU_USESSION_CLOSED;
    s->closing = 1;
    if (s->config.closed) s->config.closed(s->config.ctx, s, reason);
}

mieru_usession_t *mieru_usession_new(uint32_t id, int mtu,
    const mieru_usession_config_t *config, int64_t now_us)
{
    if (!id || !config || !config->output || mtu <= 88 || mtu > 65535)
        return NULL;
    if (config->low_entropy_enabled &&
        (mieru_low_entropy_fragment_size(mtu, config->low_entropy_mode) < 0 ||
         !(config->low_entropy_mask_rotation <= 15 ||
           config->low_entropy_mask_rotation % 16 == 0))) return NULL;
    mieru_usession_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->config = *config;
    s->id = id;
    s->mtu = mtu;
    s->send_queue = mieru_useg_new(CAPACITY);
    s->send_buf = mieru_useg_new(CAPACITY);
    s->recv_buf = mieru_useg_new(CAPACITY);
    s->recv_queue = mieru_useg_new(CAPACITY);
    if (!s->send_queue || !s->send_buf || !s->recv_buf || !s->recv_queue) {
        mieru_usession_free(s);
        return NULL;
    }
    mieru_rtt_init(&s->rtt);
    (void) mieru_cubic_init(&s->cubic, 16, CAPACITY);
    s->remote_window = 16;
    s->last_rx_us = s->last_tx_us = s->next_retransmission_us = now_us;
    s->remote_close_deadline_us = INT64_MAX;
    s->jitter_ms = jitter(s);
    return s;
}
void mieru_usession_free(mieru_usession_t *s)
{
    if (!s) return;
    mieru_useg_free(s->send_queue);
    mieru_useg_free(s->send_buf);
    mieru_useg_free(s->recv_buf);
    mieru_useg_free(s->recv_queue);
    mieru_useg_node_free(s->unread);
    free(s);
}
int mieru_usession_attach(mieru_usession_t *s)
{
    if (!s || s->state != MIERU_USESSION_INIT) return -1;
    s->state = MIERU_USESSION_ATTACHED;
    return 0;
}
int mieru_usession_state(const mieru_usession_t *s)
{ return s ? s->state : MIERU_USESSION_CLOSED; }
uint32_t mieru_usession_next_send(const mieru_usession_t *s)
{ return s ? s->next_send : 0; }
static int unread_payload(mieru_useg_node_t *n, void *ctx)
{
    int *found = ctx;
    if (n->payload_len > 0 ||
        (n->protocol != MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER &&
         n->protocol != MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY)) {
        *found = 1;
        return 0;
    }
    return 1;
}
int mieru_usession_has_unread(const mieru_usession_t *s)
{
    int found = 0;
    if (!s) return 0;
    if (s->unread != NULL && s->unread_offset < s->unread->payload_len) {
        return 1;
    }
    mieru_useg_ascend(s->recv_queue, unread_payload, &found);
    return found;
}
void mieru_usession_discard_unread(mieru_usession_t *s)
{
    if (!s) return;
    mieru_useg_node_free(s->unread);
    s->unread = NULL;
    s->unread_offset = 0;
    mieru_useg_clear(s->recv_queue);
}
uint32_t mieru_usession_send_window(const mieru_usession_t *s)
{
    uint32_t used = mieru_useg_len(s->send_buf);
    uint32_t win = s->cubic.cwnd > used ? s->cubic.cwnd - used : 0;
    return win < s->remote_window ? win : s->remote_window;
}
uint32_t mieru_usession_receive_window(const mieru_usession_t *s)
{
    uint32_t used = mieru_useg_len(s->recv_buf) + mieru_useg_len(s->recv_queue);
    return used < CAPACITY ? CAPACITY - used : 0;
}
static int remote_close_wait_app(const mieru_usession_t *s)
{
    return mieru_usession_receive_window(s) == 0 &&
           mieru_useg_len(s->recv_queue) > 0;
}
int mieru_usession_idle(const mieru_usession_t *s, int64_t now_us)
{ return elapsed(now_us, s->last_rx_us) > INT64_C(60000000); }

void mieru_usession_close(mieru_usession_t *s, int reason, int64_t now_us)
{
    mieru_usession_close_with_status(s, reason, 0, now_us);
}

void mieru_usession_close_with_status(mieru_usession_t *s, int reason,
    uint8_t status, int64_t now_us)
{
    if (!s || s->state == MIERU_USESSION_CLOSED) return;
    if (!reason) {
        if (s->closing) return;
        if (s->state == MIERU_USESSION_INIT) { finish(s, 0); return; }
        s->closing = 1;
        s->close_status = status;
        s->last_close_progress_us = now_us;
        mieru_useg_node_t n = close_request(s, status);
        mieru_useg_node_t *owned = copy_node(&n);
        if (owned && mieru_useg_insert(s->send_queue, owned, NULL)) {
            return;
        }
        mieru_useg_node_free(owned);
        if (!s->close_req_sent) {
            s->close_req_sent = 1;
            (void) emit(s, &n, now_us);
        }
        finish(s, MIERU_USESSION_ERROR);
        return;
    }
    if (s->state == MIERU_USESSION_INIT) { finish(s, reason); return; }
    s->closing = 1;
    s->close_status = status;
    if (!s->close_req_sent) {
        s->close_req_sent = 1;
        mieru_useg_clear(s->send_queue);
        mieru_useg_node_t n = close_request(s, status);
        (void) emit(s, &n, now_us);
    }
    finish(s, reason);
}
static int before(const mieru_useg_node_t *n, void *ctx)
{
    if (n->protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) return 0;
    return n->seq < *(uint32_t *)ctx;
}
static int ready(const mieru_useg_node_t *n, void *ctx)
{ return n->seq <= *(uint32_t *)ctx; }
struct ack_scan { mieru_usession_t *s; uint32_t seq; int early_ready; };
static int count_ack(mieru_useg_node_t *n, void *ctx)
{
    struct ack_scan *a = ctx;
    if (n->seq > a->seq) return 0;
    if (n->seq == a->seq) {
        n->ack_count = (uint8_t)(n->ack_count + 1);
        if (n->ack_count >= 3 && n->tx_count <= 1)
            a->early_ready = 1;
    }
    return 1;
}
static void acknowledge(mieru_usession_t *s, const mieru_useg_node_t *n,
                        int64_t now)
{
    uint32_t seq = n->unack_seq;
    uint32_t old_window = s->remote_window;
    int progressed = 0;
    mieru_useg_node_t *old;
    while ((old = mieru_useg_delete_min_if(s->send_buf, before, &seq))) {
        progressed = 1;
        if (old->tx_count == 1)
            mieru_rtt_update(&s->rtt, elapsed(now, old->tx_time_us));
        (void) mieru_cubic_on_ack(&s->cubic, (double)now / 1000000);
        mieru_useg_node_free(old);
    }
    s->remote_window = n->window_size;
    if (s->closing && (progressed ||
        (old_window == 0 && s->remote_window != 0))) {
        s->last_close_progress_us = now;
    }
}
static void move_received(mieru_usession_t *s)
{
    while (mieru_useg_remaining(s->recv_queue)) {
        mieru_useg_node_t *n = mieru_useg_delete_min_if(s->recv_buf,
                                                      ready, &s->next_recv);
        if (!n) return;
        if (n->seq < s->next_recv) { mieru_useg_node_free(n); continue; }
        /* Capacity and protocol were checked on input; insertion cannot
         * fail in this single-owner loop. Keep ownership safe regardless. */
        if (!mieru_useg_insert(s->recv_queue, n, NULL)) {
            if (!mieru_useg_insert(s->recv_buf, n, NULL)) mieru_useg_node_free(n);
            return;
        }
        s->next_recv++;
        if (data_ack(n->protocol)) s->remote_window = n->window_size;
    }
}
static int64_t remote_close_grace_us(const mieru_usession_t *s)
{
    if (s->rtt.smoothed_rtt_us == 0) return REMOTE_CLOSE_GRACE_DEFAULT_US;
    int64_t rto = mieru_rtt_rto_us(&s->rtt);
    if (rto <= 0) return REMOTE_CLOSE_GRACE_MIN_US;
    if (rto > INT64_MAX / 2) return REMOTE_CLOSE_GRACE_MAX_US;
    int64_t grace = rto * 2;
    if (grace < REMOTE_CLOSE_GRACE_MIN_US) grace = REMOTE_CLOSE_GRACE_MIN_US;
    if (grace > REMOTE_CLOSE_GRACE_MAX_US) grace = REMOTE_CLOSE_GRACE_MAX_US;
    return grace;
}
static uint32_t remote_close_target_seq(const mieru_usession_t *s,
                                        uint32_t candidate)
{
    uint32_t target = candidate;
    uint32_t max_seq;
    if (s->remote_close_state != REMOTE_CLOSE_NONE &&
        s->remote_close_seq > target) {
        target = s->remote_close_seq;
    }
    if (mieru_useg_max_seq(s->recv_buf, &max_seq) == 0 &&
        max_seq < UINT32_MAX && max_seq + 1 > target) {
        target = max_seq + 1;
    }
    return target;
}
static int finish_remote_close(mieru_usession_t *s, int reason, int64_t now_us)
{
    s->remote_close_state = REMOTE_CLOSE_DONE;
    mieru_useg_node_t reply = control(s, MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE);
    if (emit(s, &reply, now_us)) {
        mieru_usession_close(s, MIERU_USESSION_ERROR, now_us);
        return -1;
    }
    finish(s, reason);
    return 0;
}
int mieru_usession_input(mieru_usession_t *s, const mieru_useg_node_t *n,
                         int64_t now_us)
{
    if (!s || !n || n->session_id != s->id ||
        (n->payload_len && !n->payload) || n->payload_len > MIERU_MAX_PAYLOAD)
        return -1;
    uint8_t p = n->protocol;
    if (!(p == 2 || p == 4 || p == 5 || p == 6 || p == 8 || p == 10)) return -1;
    if (p == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST &&
        s->remote_close_state == REMOTE_CLOSE_DONE) return 0;
    if (s->state < MIERU_USESSION_ATTACHED ||
        s->state == MIERU_USESSION_CLOSED) return -1;
    s->last_rx_us = now_us;
    if (p == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY)
        s->client_use_low_entropy = 1;
    if (p == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
        if (s->remote_close_state == REMOTE_CLOSE_DONE) return 0;
        move_received(s);
        uint32_t target = remote_close_target_seq(s, n->seq);
        if (target <= s->next_recv ||
            n->status_code == MIERU_SESSION_STATUS_QUOTA_EXHAUSTED) {
            return finish_remote_close(s, 0, now_us);
        }
        if (s->remote_close_state != REMOTE_CLOSE_PENDING) {
            s->remote_close_state = REMOTE_CLOSE_PENDING;
            s->remote_close_seq = target;
            s->remote_close_status = n->status_code;
            s->remote_close_deadline_us = add_time(now_us,
                                                   remote_close_grace_us(s));
        } else if (target > s->remote_close_seq) {
            s->remote_close_seq = target;
        }
        if (target > s->next_recv) s->ack_on_data = 1;
        return 0;
    }
    if (p == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
        if (s->close_req_sent) finish(s, 0);
        return 0;
    }
    uint32_t prev = s->next_recv;
    if (data_ack(p)) acknowledge(s, n, now_us);
    if (p == MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER) {
        struct ack_scan a = { .s = s, .seq = n->unack_seq, .early_ready = 0 };
        mieru_useg_ascend(s->send_buf, count_ack, &a);
        if (a.early_ready) s->next_retransmission_us = now_us;
        return 0;
    }
    s->ack_on_data = 1;
    if (!mieru_usession_receive_window(s)) return 0;
    mieru_useg_node_t *owned = copy_node(n);
    if (!owned) { mieru_usession_close(s, -1, now_us); return -1; }
    if (!mieru_useg_insert(s->recv_buf, owned, NULL)) {
        mieru_useg_node_free(owned);
        return 0;
    }
    move_received(s);
    if (p == MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
        s->state == MIERU_USESSION_ATTACHED && !s->closing) {
        mieru_useg_node_t response = control(s, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
        owned = copy_node(&response);
        if (!owned || !mieru_useg_insert(s->send_queue, owned, NULL)) {
            mieru_useg_node_free(owned);
            mieru_usession_close(s, -1, now_us);
            return -1;
        }
        s->state = MIERU_USESSION_ESTABLISHED;
    }
    if ((p == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER ||
         p == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY) &&
        s->remote_close_state == REMOTE_CLOSE_PENDING) {
        uint32_t target = remote_close_target_seq(s, s->remote_close_seq);
        uint32_t after = n->seq < UINT32_MAX ? n->seq + 1 : n->seq;
        if (after > target) target = after;
        s->remote_close_seq = target;
        if (s->next_recv >= s->remote_close_seq) {
            return finish_remote_close(s, 0, now_us);
        }
        if (s->next_recv > prev) {
            s->remote_close_deadline_us = add_time(now_us,
                                                   remote_close_grace_us(s));
        }
    }
    return 0;
}

ptrdiff_t mieru_usession_write(mieru_usession_t *s, const uint8_t *data,
                              size_t len, int64_t now_us)
{
    if (!s || (len && !data) || len > PTRDIFF_MAX || s->closing ||
        s->state < MIERU_USESSION_ATTACHED) return -1;
    size_t done = 0;
    int low = s->config.low_entropy_enabled && s->client_use_low_entropy;
    int fragment = low ? mieru_low_entropy_fragment_size(s->mtu,
                                s->config.low_entropy_mode) : s->mtu - 88;
    if (fragment <= 0) return -1;
    /* 单 PDU 最多 256 片：fragment 倒计时 0..255 不截断，且 count <= 256
     * 远小于 4096 队列容量，保证空队列总能容纳至少一个完整 PDU。 */
    size_t max_chunk = (size_t)fragment * 256U;
    if (max_chunk > MIERU_MAX_PAYLOAD) max_chunk = MIERU_MAX_PAYLOAD;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > max_chunk) chunk = max_chunk;
        size_t count = (chunk - 1) / (size_t)fragment + 1;
        if (mieru_useg_remaining(s->send_queue) <= count)
            return done ? (ptrdiff_t)done : MIERU_USESSION_EAGAIN;
        size_t offset = 0;
        for (size_t i = count; i > 0; --i) {
            size_t part = chunk - offset;
            if (part > (size_t)fragment) part = (size_t)fragment;
            size_t wire = part;
            if (low && mieru_low_entropy_encoded_len(part,
                    s->config.low_entropy_mode, &wire)) return -1;
            mieru_useg_node_t n = {
                .protocol = low ? MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY
                                : MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT,
                .seq = s->next_send++, .session_id = s->id,
                .unack_seq = s->next_recv,
                .window_size = (uint16_t)mieru_usession_receive_window(s),
                .fragment = (uint8_t)(i - 1), .payload_len = (uint32_t)part,
                .wire_payload_len = (uint16_t)wire,
                .payload = (uint8_t *)(data + done + offset)
            };
            if (low) {
                n.low_entropy_mode = s->config.low_entropy_mode;
                n.extracted_payload_len = (uint16_t)part;
                n.low_entropy_mask_rotation = s->config.low_entropy_mask_rotation;
            }
            mieru_useg_node_t *owned = copy_node(&n);
            if (!owned || !mieru_useg_insert(s->send_queue, owned, NULL)) {
                mieru_useg_node_free(owned);
                mieru_usession_close(s, -1, now_us);
                return done ? (ptrdiff_t)done : -1;
            }
            offset += part;
        }
        done += chunk;
    }
    return (ptrdiff_t)done;
}
ptrdiff_t mieru_usession_read(mieru_usession_t *s, uint8_t *buf, size_t len)
{
    if (!s || (len && !buf) || len > PTRDIFF_MAX) return -1;
    uint32_t win_before = mieru_usession_receive_window(s);
    size_t done = 0;
    while (done < len) {
        if (!s->unread) {
            s->unread = mieru_useg_delete_min(s->recv_queue);
            s->unread_offset = 0;
            if (!s->unread) break;
        }
        size_t part = s->unread->payload_len - s->unread_offset;
        if (part > len - done) part = len - done;
        if (part) memcpy(buf + done, s->unread->payload + s->unread_offset, part);
        s->unread_offset += part;
        done += part;
        if (s->unread_offset == s->unread->payload_len) {
            mieru_useg_node_free(s->unread);
            s->unread = NULL;
        }
    }
    move_received(s);
    if (s->remote_close_state == REMOTE_CLOSE_PENDING &&
        (win_before == 0 || s->remote_close_paused) &&
        mieru_usession_receive_window(s) > 0) {
        s->ack_on_data = 1;
        s->remote_close_paused = 1;
    }
    if (done || !len || s->state == MIERU_USESSION_CLOSED) return (ptrdiff_t)done;
    return MIERU_USESSION_EAGAIN;
}

static int64_t timeout_us(mieru_usession_t *s, uint32_t count)
{
    uint32_t exponent = count > 0 ? count - 1 : 0;
    double timeout = (double) mieru_rtt_rto_us(&s->rtt);
    if (timeout >= (double) MAX_BACKOFF_US) return MAX_BACKOFF_US;
    for (uint32_t i = 0; i < exponent; ++i) {
        timeout *= 1.5;
        if (timeout >= (double) MAX_BACKOFF_US) return MAX_BACKOFF_US;
    }
    return (int64_t) timeout;
}
static void prepare_tx(mieru_usession_t *s, mieru_useg_node_t *n, int64_t now)
{
    n->tx_count++;
    n->tx_time_us = now;
    n->tx_timeout_us = timeout_us(s, n->tx_count);
    if (data_ack(n->protocol)) n->unack_seq = s->next_recv;
}
struct scan { mieru_usession_t *s; int64_t now, next; int loss, timeout, error;
              int finalize_close_retry, stall_timeout; uint32_t total; };
static int retransmit(mieru_useg_node_t *n, void *ctx)
{
    struct scan *a = ctx;
    int64_t deadline = add_time(n->tx_time_us, n->tx_timeout_us);
    int is_close = n->protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST;
    int early = 0;

    if (is_close) {
        if (elapsed(a->now, n->tx_time_us) <= n->tx_timeout_us) {
            if (deadline < a->next) a->next = deadline;
            return 1;
        }
        if (n->tx_count >= CLOSE_REQUEST_TX_LIMIT) {
            a->finalize_close_retry = 1;
            return 0;
        }
    } else {
        if (n->tx_count >= 20) { a->error = 1; return 0; }
        early = n->ack_count >= 3 && n->tx_count <= 1;
        if (!early && elapsed(a->now, n->tx_time_us) <= n->tx_timeout_us) {
            if (deadline < a->next) a->next = deadline;
            return 1;
        }
        if (n->tx_count >= CLOSE_DATA_TX_LIMIT && a->s->closing &&
            elapsed(a->now, a->s->last_close_progress_us) >=
                CLOSE_DRAIN_STALL_US)
        {
            a->stall_timeout = 1;
            return 0;
        }
        if (early) a->loss = 1; else a->timeout = 1;
    }
    n->ack_count = 0;
    prepare_tx(a->s, n, a->now);
    if (emit(a->s, n, a->now)) { a->error = 1; return 0; }
    a->total++;
    deadline = add_time(n->tx_time_us, n->tx_timeout_us);
    if (deadline < a->next) a->next = deadline;
    return 1;
}
struct send_gate { mieru_usession_t *s; uint32_t total; };
static int can_send_node(const mieru_useg_node_t *n, void *ctx)
{
    struct send_gate *g = ctx;
    if (n->protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
        return mieru_useg_len(g->s->send_buf) == 0;
    }
    return mieru_useg_remaining(g->s->send_buf) > 1 &&
           g->total < mieru_usession_send_window(g->s);
}
static int can_send_next(const mieru_usession_t *s, uint32_t total)
{
    uint32_t min_seq;
    if (!s || mieru_useg_min_seq(s->send_queue, &min_seq) != 0) return 0;
    if (s->has_close_req_seq && !s->close_req_sent &&
        s->close_req_seq == min_seq) {
        return mieru_useg_len(s->send_buf) == 0;
    }
    return mieru_useg_remaining(s->send_buf) > 1 &&
           total < mieru_usession_send_window(s);
}
void mieru_usession_advance(mieru_usession_t *s, int64_t now_us)
{
    if (!s || s->state < MIERU_USESSION_ATTACHED ||
        s->state == MIERU_USESSION_CLOSED) return;
    if (s->remote_close_state == REMOTE_CLOSE_PENDING) {
        move_received(s);
        if (s->remote_close_paused &&
            !remote_close_wait_app(s)) {
            s->remote_close_paused = 0;
            s->remote_close_deadline_us = add_time(now_us,
                                                   remote_close_grace_us(s));
        }
        if (s->next_recv >= remote_close_target_seq(s, s->remote_close_seq)) {
            (void) finish_remote_close(s, 0, now_us);
            return;
        }
        if (remote_close_wait_app(s)) {
            s->remote_close_paused = 1;
        }
        if (!remote_close_wait_app(s) &&
            now_us >= s->remote_close_deadline_us) {
            (void) finish_remote_close(s, MIERU_USESSION_ERROR, now_us);
            return;
        }
    }
    struct scan a = { .s = s, .now = now_us, .next = INT64_MAX };
    if (now_us >= s->next_retransmission_us) {
        mieru_useg_ascend(s->send_buf, retransmit, &a);
        s->next_retransmission_us = a.next == INT64_MAX
                                  ? add_time(now_us, 10000) : a.next;
        /* Never destroy tree nodes from its Ascend callback. */
        if (a.error) { mieru_usession_close(s, -1, now_us); return; }
        if (a.finalize_close_retry) { finish(s, 0); return; }
        if (a.stall_timeout) {
            mieru_usession_close(s, MIERU_USESSION_ERROR, now_us);
            return;
        }
        if (a.timeout) (void)mieru_cubic_on_timeout(&s->cubic);
        else if (a.loss) (void)mieru_cubic_on_loss(&s->cubic, (double)now_us / 1000000);
    }
    /* Client-only shouldDeferNextPacketData is always false on the server. */
    struct send_gate gate = { .s = s, .total = a.total };
    for (;;) {
        mieru_useg_node_t *n = mieru_useg_delete_min_if(s->send_queue,
                                                        can_send_node, &gate);
        if (!n) break;
        int is_close = n->protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST;
        prepare_tx(s, n, now_us);
        int was_empty = mieru_useg_len(s->send_buf) == 0;
        int64_t deadline = add_time(n->tx_time_us, n->tx_timeout_us);
        if (!mieru_useg_insert(s->send_buf, n, NULL)) {
            mieru_useg_node_free(n);
            mieru_usession_close(s, -1, now_us);
            return;
        }
        if (was_empty || s->next_retransmission_us > deadline) {
            s->next_retransmission_us = deadline;
        }
        if (is_close) s->close_req_sent = 1;
        if (emit(s, n, now_us)) { mieru_usession_close(s, -1, now_us); return; }
        a.total++;
        gate.total = a.total;
    }
    if (s->closing && !s->close_req_sent &&
        mieru_useg_len(s->send_buf) == 0 &&
        mieru_useg_len(s->send_queue) > 0 &&
        !can_send_next(s, 0) &&
        elapsed(now_us, s->last_close_progress_us) >= CLOSE_DRAIN_STALL_US)
    {
        mieru_usession_close(s, MIERU_USESSION_ERROR, now_us);
        return;
    }
    int64_t interval = INT64_C(5000000) + (int64_t)s->jitter_ms * 1000;
    if (s->ack_on_data || elapsed(now_us, s->last_tx_us) > interval) {
        mieru_useg_node_t ack = {
            .protocol = MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT, .session_id = s->id,
            .seq = s->next_send ? s->next_send - 1 : 0,
            .unack_seq = s->next_recv,
            .window_size = (uint16_t)mieru_usession_receive_window(s)
        };
        if (emit(s, &ack, now_us)) { mieru_usession_close(s, -1, now_us); return; }
        s->ack_on_data = 0;
        s->jitter_ms = jitter(s);
    }
}
int64_t mieru_usession_next_deadline_us(const mieru_usession_t *s)
{
    if (!s || s->state < MIERU_USESSION_ATTACHED ||
        s->state == MIERU_USESSION_CLOSED) return INT64_MAX;
    int64_t deadline = add_time(s->last_tx_us,
                        INT64_C(5000001) + (int64_t)s->jitter_ms * 1000);
    if ((mieru_useg_len(s->send_buf) ||
        (mieru_useg_len(s->send_queue) && mieru_usession_send_window(s))) &&
        s->next_retransmission_us < deadline) deadline = s->next_retransmission_us;
    if (s->ack_on_data && s->last_rx_us < deadline) deadline = s->last_rx_us;
    if (s->closing && !s->close_req_sent &&
        mieru_useg_len(s->send_buf) == 0 &&
        mieru_useg_len(s->send_queue) > 0 &&
        !can_send_next(s, 0)) {
        int64_t stall = add_time(s->last_close_progress_us,
                                 CLOSE_DRAIN_STALL_US);
        if (stall < deadline) deadline = stall;
    }
    if (s->remote_close_state == REMOTE_CLOSE_PENDING) {
        uint32_t target = remote_close_target_seq(s, s->remote_close_seq);
        if (s->next_recv >= target) {
            if (s->last_rx_us < deadline) deadline = s->last_rx_us;
        } else if (!remote_close_wait_app(s) &&
                   s->remote_close_deadline_us < deadline) {
            deadline = s->remote_close_deadline_us;
        }
    }
    return deadline;
}
