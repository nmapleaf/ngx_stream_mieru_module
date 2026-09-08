/* Event translation of mieru v3.36.0 session.go PacketTransport paths.
 * No goroutines, clocks, wire codec, client deferral, quota or metrics here. */
#include "mieru_usession.h"
#include "mieru_rtt.h"
#include "mieru_cubic.h"
#include "mieru_segment.h"
#include <stdlib.h>
#include <string.h>

#define CAPACITY 4096U
#define MAX_BACKOFF_US INT64_C(10000000)
struct mieru_usession {
    mieru_useg_tree_t *send_queue, *send_buf, *recv_buf, *recv_queue;
    mieru_useg_node_t *unread;
    size_t unread_offset;
    mieru_usession_config_t config;
    mieru_rtt_t rtt;
    mieru_cubic_t cubic;
    uint32_t id, next_send, next_recv, last_send, remote_window;
    int state, mtu, ack_on_data, jitter_ms, closing, client_use_low_entropy;
    int64_t last_rx_us, last_tx_us, next_retransmission_us, close_flush_deadline;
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
    s->close_flush_deadline = INT64_MAX;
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
int mieru_usession_idle(const mieru_usession_t *s, int64_t now_us)
{ return elapsed(now_us, s->last_rx_us) > INT64_C(60000000); }

void mieru_usession_close(mieru_usession_t *s, int reason, int64_t now_us)
{
    mieru_usession_close_with_status(s, reason, 0, now_us);
}

void mieru_usession_close_with_status(mieru_usession_t *s, int reason,
    uint8_t status, int64_t now_us)
{
    if (!s || s->state == MIERU_USESSION_CLOSED || (s->closing && !reason))
        return;
    if (s->state == MIERU_USESSION_INIT) { finish(s, reason); return; }
    if (s->closing) { finish(s, reason); return; }
    s->closing = 1;
    mieru_useg_node_t n = control(s, MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
    n.status_code = status;
    if (!reason) {
        mieru_useg_node_t *owned = copy_node(&n);
        if (owned && mieru_useg_insert(s->send_queue, owned, NULL)) {
            s->close_flush_deadline = add_time(now_us, 1000000);
            return;
        }
        mieru_useg_node_free(owned);
        reason = MIERU_USESSION_ERROR;
    }
    (void) emit(s, &n, now_us); /* error close is direct, never recursive */
    finish(s, reason);
}
static int before(const mieru_useg_node_t *n, void *ctx)
{ return n->seq < *(uint32_t *)ctx; }
static int ready(const mieru_useg_node_t *n, void *ctx)
{ return n->seq <= *(uint32_t *)ctx; }
static int count_ack(mieru_useg_node_t *n, void *ctx)
{
    uint32_t seq = *(uint32_t *)ctx;
    if (n->seq > seq) return 0;
    if (n->seq == seq) n->ack_count = (uint8_t)(n->ack_count + 1);
    return 1;
}
static void acknowledge(mieru_usession_t *s, const mieru_useg_node_t *n,
                        int64_t now)
{
    uint32_t seq = n->unack_seq;
    mieru_useg_node_t *old;
    while ((old = mieru_useg_delete_min_if(s->send_buf, before, &seq))) {
        mieru_rtt_update(&s->rtt, elapsed(now, old->tx_time_us));
        (void) mieru_cubic_on_ack(&s->cubic, (double)now / 1000000);
        mieru_useg_node_free(old);
    }
    s->remote_window = n->window_size;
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
int mieru_usession_input(mieru_usession_t *s, const mieru_useg_node_t *n,
                         int64_t now_us)
{
    if (!s || !n || n->session_id != s->id ||
        s->state < MIERU_USESSION_ATTACHED || s->state == MIERU_USESSION_CLOSED ||
        (n->payload_len && !n->payload) || n->payload_len > MIERU_MAX_PAYLOAD)
        return -1;
    uint8_t p = n->protocol;
    if (!(p == 2 || p == 4 || p == 5 || p == 6 || p == 8 || p == 10)) return -1;
    s->last_rx_us = now_us;
    if (p == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY)
        s->client_use_low_entropy = 1;
    if (p == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST ||
        p == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
        if (p == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
            mieru_useg_node_t reply = control(s, MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE);
            if (emit(s, &reply, now_us)) {
                mieru_usession_close(s, -1, now_us);
                return -1;
            }
        }
        finish(s, 0); /* R6: peer close is immediate, no extra close request. */
        return 0;
    }
    if (data_ack(p)) acknowledge(s, n, now_us);
    if (p == MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER) {
        uint32_t seq = n->unack_seq;
        mieru_useg_ascend(s->send_buf, count_ack, &seq);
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
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > MIERU_MAX_PAYLOAD) chunk = MIERU_MAX_PAYLOAD;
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
    if (done || !len || s->state == MIERU_USESSION_CLOSED) return (ptrdiff_t)done;
    return MIERU_USESSION_EAGAIN;
}

static int64_t timeout_us(mieru_usession_t *s, uint32_t count)
{
    /* Go casts pow(1.5,count) to Duration BEFORE multiplying RTO (ER-2).
     * 3^count/2^count is exact for count<=20; integer division truncates
     * identically, without introducing a libm dependency in this core. */
    uint64_t power = 1;
    for (uint32_t i = 0; i < count; ++i) power *= 3;
    int64_t factor = (int64_t)(power >> count);
    int64_t rto = mieru_rtt_rto_us(&s->rtt);
    if (rto > MAX_BACKOFF_US / factor) return MAX_BACKOFF_US;
    return rto * factor;
}
static void prepare_tx(mieru_usession_t *s, mieru_useg_node_t *n, int64_t now)
{
    n->tx_count++;
    n->tx_time_us = now;
    n->tx_timeout_us = timeout_us(s, n->tx_count);
    if (data_ack(n->protocol)) n->unack_seq = s->next_recv;
}
struct scan { mieru_usession_t *s; int64_t now, next; int loss, timeout, error;
              uint32_t total; };
static int retransmit(mieru_useg_node_t *n, void *ctx)
{
    struct scan *a = ctx;
    int64_t deadline = add_time(n->tx_time_us, n->tx_timeout_us);
    if (deadline < a->next) a->next = deadline;
    if (n->tx_count >= 20) { a->error = 1; return 0; }
    int early = n->ack_count >= 3 && n->tx_count <= 1;
    if (!early && elapsed(a->now, n->tx_time_us) <= n->tx_timeout_us) return 1;
    if (early) a->loss = 1; else a->timeout = 1;
    n->ack_count = 0;
    prepare_tx(a->s, n, a->now);
    if (emit(a->s, n, a->now)) { a->error = 1; return 0; }
    a->total++;
    return 1;
}
void mieru_usession_advance(mieru_usession_t *s, int64_t now_us)
{
    if (!s || s->state < MIERU_USESSION_ATTACHED ||
        s->state == MIERU_USESSION_CLOSED) return;
    if (s->closing && (now_us >= s->close_flush_deadline ||
        (!mieru_useg_len(s->send_queue) && !mieru_useg_len(s->send_buf)))) {
        finish(s, 0);
        return;
    }
    struct scan a = { .s = s, .now = now_us, .next = INT64_MAX };
    if (now_us >= s->next_retransmission_us) {
        mieru_useg_ascend(s->send_buf, retransmit, &a);
        s->next_retransmission_us = a.next == INT64_MAX
                                  ? add_time(now_us, 10000) : a.next;
        /* Never destroy tree nodes from its Ascend callback. */
        if (a.error) { mieru_usession_close(s, -1, now_us); return; }
        if (a.timeout) (void)mieru_cubic_on_timeout(&s->cubic);
        else if (a.loss) (void)mieru_cubic_on_loss(&s->cubic, (double)now_us / 1000000);
    }
    /* Client-only shouldDeferNextPacketData is always false on the server. */
    while (mieru_useg_remaining(s->send_buf) > 1 &&
           a.total < mieru_usession_send_window(s)) {
        mieru_useg_node_t *n = mieru_useg_delete_min(s->send_queue);
        if (!n) break;
        prepare_tx(s, n, now_us);
        if (!mieru_useg_insert(s->send_buf, n, NULL)) {
            mieru_useg_node_free(n);
            mieru_usession_close(s, -1, now_us);
            return;
        }
        if (emit(s, n, now_us)) { mieru_usession_close(s, -1, now_us); return; }
        a.total++;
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
    if (s->closing && s->close_flush_deadline < deadline)
        deadline = s->close_flush_deadline;
    return deadline;
}
