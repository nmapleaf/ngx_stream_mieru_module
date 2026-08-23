/* Event-driven server session state for mieru v3.36. */
#include "mieru_session.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

typedef struct mieru_pending_segment {
    uint32_t seq;
    uint32_t unack_seq;
    uint16_t window_size;
    uint8_t fragment;
    uint8_t *payload;
    size_t payload_len;
    struct mieru_pending_segment *next;
} mieru_pending_segment_t;

struct mieru_segment_queue {
    mieru_pending_segment_t *head;
    size_t count;
};

typedef struct mieru_output_node {
    mieru_session_output_t value;
    struct mieru_output_node *next;
} mieru_output_node_t;

struct mieru_session_output_queue {
    mieru_output_node_t *head;
    mieru_output_node_t *tail;
    size_t count;
};

typedef struct mieru_data_node {
    mieru_session_data_t value;
    size_t segment_count;
    struct mieru_data_node *next;
} mieru_data_node_t;

struct mieru_session_data_queue {
    mieru_data_node_t *head;
    mieru_data_node_t *tail;
    size_t count;
    size_t segment_count;
};

static int is_data_output(uint8_t protocol) {
    return protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT ||
           protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY;
}

static int is_data_ack_output(uint8_t protocol) {
    return is_data_output(protocol) ||
           protocol == MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT;
}

static uint8_t *copy_payload(const uint8_t *payload, size_t payload_len) {
    uint8_t *copy;

    if (payload_len == 0) {
        return NULL;
    }
    if (payload == NULL) {
        return NULL;
    }
    copy = malloc(payload_len);
    if (copy != NULL) {
        memcpy(copy, payload, payload_len);
    }
    return copy;
}

static void pending_clear(mieru_segment_queue_t *queue) {
    mieru_pending_segment_t *node;

    if (queue == NULL) {
        return;
    }
    node = queue->head;
    while (node != NULL) {
        mieru_pending_segment_t *next = node->next;
        free(node->payload);
        free(node);
        node = next;
    }
    queue->head = NULL;
    queue->count = 0;
}

static void output_clear(mieru_session_t *s) {
    mieru_output_node_t *node;

    if (s == NULL || s->outgoing == NULL) {
        return;
    }
    node = s->outgoing->head;
    while (node != NULL) {
        mieru_output_node_t *next = node->next;
        free(node->value.payload);
        free(node);
        node = next;
    }
    s->outgoing->head = NULL;
    s->outgoing->tail = NULL;
    s->outgoing->count = 0;
    s->keepalive_queued = 0;
}

static void delivered_clear(mieru_session_data_queue_t *queue) {
    mieru_data_node_t *node;

    if (queue == NULL) {
        return;
    }
    node = queue->head;
    while (node != NULL) {
        mieru_data_node_t *next = node->next;
        free(node->value.data);
        free(node);
        node = next;
    }
    queue->head = NULL;
    queue->tail = NULL;
    queue->count = 0;
    queue->segment_count = 0;
}

static void update_self_window(mieru_session_t *s) {
    size_t used;
    size_t remaining;

    if (s == NULL || s->pending == NULL || s->delivered == NULL) {
        return;
    }
    if (s->pending->count > SIZE_MAX - s->delivered->segment_count) {
        s->self_window = 0;
        return;
    }
    used = s->pending->count + s->delivered->segment_count;
    if (used >= MIERU_SESSION_QUEUE_CAPACITY) {
        s->self_window = 0;
        return;
    }
    remaining = MIERU_SESSION_QUEUE_CAPACITY - used;
    s->self_window = (uint16_t)remaining;
}

static mieru_output_node_t *output_node_new(
    uint8_t protocol, uint32_t session_id, uint32_t seq,
    uint8_t status_code, uint8_t fragment,
    const uint8_t *payload, size_t payload_len) {
    mieru_output_node_t *node;

    if (payload_len != 0 && payload == NULL) {
        return NULL;
    }
    node = calloc(1, sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    node->value.payload = copy_payload(payload, payload_len);
    if (payload_len != 0 && node->value.payload == NULL) {
        free(node);
        return NULL;
    }
    node->value.protocol = protocol;
    node->value.session_id = session_id;
    node->value.seq = seq;
    node->value.fragment = fragment;
    node->value.status_code = status_code;
    node->value.payload_len = payload_len;
    return node;
}

static void output_chain_free(mieru_output_node_t *head) {
    while (head != NULL) {
        mieru_output_node_t *next = head->next;
        free(head->value.payload);
        free(head);
        head = next;
    }
}

static void output_append_chain(mieru_session_output_queue_t *queue,
                                mieru_output_node_t *head,
                                mieru_output_node_t *tail,
                                size_t count) {
    if (queue->tail != NULL) {
        queue->tail->next = head;
    } else {
        queue->head = head;
    }
    queue->tail = tail;
    queue->count += count;
}

static int queue_control(mieru_session_t *s, uint8_t protocol,
                         uint8_t status_code) {
    mieru_output_node_t *node;

    if (s == NULL || s->outgoing == NULL ||
        s->outgoing->count >= MIERU_SESSION_QUEUE_CAPACITY ||
        s->send_next_seq == UINT32_MAX) {
        return MIERU_SESSION_ERR_LIMIT;
    }
    node = output_node_new(protocol, s->id, s->send_next_seq,
                           status_code, 0, NULL, 0);
    if (node == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    output_append_chain(s->outgoing, node, node, 1);
    s->send_next_seq++;
    return MIERU_SESSION_OK;
}

static int queue_ack(mieru_session_t *s) {
    mieru_output_node_t *node;
    uint32_t seq;

    if (s == NULL || s->outgoing == NULL ||
        s->outgoing->count >= MIERU_SESSION_QUEUE_CAPACITY) {
        return MIERU_SESSION_ERR_LIMIT;
    }
    seq = s->send_next_seq == 0 ? 0 : s->send_next_seq - 1;
    node = output_node_new(MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT, s->id,
                           seq, 0, 0, NULL, 0);
    if (node == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    output_append_chain(s->outgoing, node, node, 1);
    s->keepalive_queued = 1;
    return MIERU_SESSION_OK;
}

static void notify_upstream_close(mieru_session_t *s, uint8_t status_code) {
    if (s->upstream_close_notified) {
        return;
    }
    s->upstream_close_notified = 1;
    if (s->callbacks.on_upstream_close != NULL) {
        s->callbacks.on_upstream_close(s, status_code,
                                       s->callbacks.ctx);
    }
}

static int session_fail(mieru_session_t *s, int error, uint64_t now_ms) {
    if (s == NULL) {
        return error;
    }
    if (now_ms >= s->last_active_ms) {
        s->last_active_ms = now_ms;
    }
    if (s->last_error == 0) {
        s->last_error = error;
        if (s->callbacks.on_session_error != NULL) {
            s->callbacks.on_session_error(s, error, s->callbacks.ctx);
        }
    }
    if (s->state != MIERU_SESSION_CLOSED) {
        pending_clear(s->pending);
        output_clear(s);
        update_self_window(s);
        s->state = MIERU_SESSION_CLOSING;
        s->close_after_flush = 0;
        (void)queue_control(s, MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
                            s->status_code);
        notify_upstream_close(s, s->status_code);
    }
    return error;
}

int mieru_session_init(mieru_session_t *s, uint32_t id,
                       uint64_t initial_now_ms,
                       const mieru_session_callbacks_t *callbacks) {
    mieru_session_t initialized;
    mieru_segment_queue_t *pending;
    mieru_session_output_queue_t *outgoing;
    mieru_session_data_queue_t *delivered;

    if (s == NULL || id == 0) {
        return MIERU_SESSION_ERR_INVALID;
    }
    pending = calloc(1, sizeof(*pending));
    outgoing = calloc(1, sizeof(*outgoing));
    delivered = calloc(1, sizeof(*delivered));
    if (pending == NULL || outgoing == NULL || delivered == NULL) {
        free(pending);
        free(outgoing);
        free(delivered);
        return MIERU_SESSION_ERR_NOMEM;
    }

    memset(&initialized, 0, sizeof(initialized));
    initialized.id = id;
    initialized.state = MIERU_SESSION_OPENING;
    initialized.peer_window = MIERU_SESSION_INITIAL_PEER_WINDOW;
    initialized.self_window = (uint16_t)MIERU_SESSION_QUEUE_CAPACITY;
    initialized.pending = pending;
    initialized.outgoing = outgoing;
    initialized.delivered = delivered;
    initialized.last_active_ms = initial_now_ms;
    initialized.last_tx_ms = initial_now_ms;
    initialized.idle_timeout_ms = MIERU_SESSION_IDLE_TIMEOUT_MS;
    initialized.status_code = MIERU_SESSION_STATUS_OK;
    if (callbacks != NULL) {
        initialized.callbacks = *callbacks;
    }
    *s = initialized;
    return MIERU_SESSION_OK;
}

void mieru_session_destroy(mieru_session_t *s) {
    if (s == NULL) {
        return;
    }
    pending_clear(s->pending);
    output_clear(s);
    delivered_clear(s->delivered);
    free(s->pending);
    free(s->outgoing);
    free(s->delivered);
    memset(s, 0, sizeof(*s));
}

int mieru_session_handle_open(mieru_session_t *s,
                              const mieru_session_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms) {
    mieru_socks_request_t target;
    int consumed;

    if (s == NULL || meta == NULL ||
        (payload_len != 0 && payload == NULL)) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (now_ms < s->last_active_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (meta->protocol != MIERU_PROTOCOL_OPEN_SESSION_REQUEST ||
        meta->session_id != s->id || meta->payload_len != payload_len ||
        meta->seq == UINT32_MAX) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL, now_ms);
    }
    s->last_active_ms = now_ms;
    if (s->open_received) {
        return MIERU_SESSION_DROPPED;
    }
    if (s->state != MIERU_SESSION_OPENING) {
        if (s->state == MIERU_SESSION_CLOSED ||
            s->state == MIERU_SESSION_CLOSING) {
            return MIERU_SESSION_DROPPED;
        }
        return session_fail(s, MIERU_SESSION_ERR_STATE, now_ms);
    }

    consumed = mieru_socks_read_request(payload, payload_len, &target);
    if (consumed < 0 || (size_t)consumed != payload_len ||
        target.cmd != MIERU_SOCKS_CMD_CONNECT) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL, now_ms);
    }

    s->target = target;
    s->has_target = 1;
    s->open_received = 1;
    s->recv_next_seq = meta->seq + 1;
    s->recv_unack = s->recv_next_seq;
    if (s->callbacks.on_upstream_connect != NULL) {
        s->callbacks.on_upstream_connect(s, &s->target,
                                         s->callbacks.ctx);
    }
    return MIERU_SESSION_OK;
}

int mieru_session_upstream_result(mieru_session_t *s, uint8_t status_code,
                                  uint64_t now_ms) {
    int rc;

    if (s == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (now_ms < s->last_active_ms || !s->open_received) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state != MIERU_SESSION_OPENING) {
        return s->state == MIERU_SESSION_CLOSED ||
                       s->state == MIERU_SESSION_CLOSING
                   ? MIERU_SESSION_DROPPED
                   : MIERU_SESSION_ERR_STATE;
    }
    s->status_code = status_code;
    rc = queue_control(s, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE,
                       status_code);
    if (rc != MIERU_SESSION_OK) {
        return session_fail(s, rc, now_ms);
    }
    if (status_code == MIERU_SESSION_STATUS_OK) {
        s->state = MIERU_SESSION_ESTABLISHED;
    } else {
        s->state = MIERU_SESSION_CLOSING;
        s->close_after_flush = 1;
        notify_upstream_close(s, status_code);
    }
    return MIERU_SESSION_OK;
}

static int pending_insert(mieru_session_t *s,
                          const mieru_data_meta_t *meta,
                          const uint8_t *payload, size_t payload_len) {
    mieru_pending_segment_t **link = &s->pending->head;
    mieru_pending_segment_t *node;

    while (*link != NULL && (*link)->seq < meta->seq) {
        link = &(*link)->next;
    }
    if (*link != NULL && (*link)->seq == meta->seq) {
        return MIERU_SESSION_DROPPED;
    }
    node = calloc(1, sizeof(*node));
    if (node == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    node->payload = copy_payload(payload, payload_len);
    if (payload_len != 0 && node->payload == NULL) {
        free(node);
        return MIERU_SESSION_ERR_NOMEM;
    }
    node->seq = meta->seq;
    node->unack_seq = meta->unack_seq;
    node->window_size = meta->window_size;
    node->fragment = meta->fragment;
    node->payload_len = payload_len;
    node->next = *link;
    *link = node;
    s->pending->count++;
    update_self_window(s);
    return MIERU_SESSION_OK;
}

static int append_delivered(mieru_session_t *s,
                            mieru_pending_segment_t *first,
                            size_t segment_count, size_t total_len) {
    mieru_data_node_t *delivered;
    mieru_pending_segment_t *node;
    uint8_t *cursor;
    size_t i;

    delivered = calloc(1, sizeof(*delivered));
    if (delivered == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    delivered->value.data = total_len == 0 ? NULL : malloc(total_len);
    if (total_len != 0 && delivered->value.data == NULL) {
        free(delivered);
        return MIERU_SESSION_ERR_NOMEM;
    }
    delivered->value.len = total_len;
    delivered->segment_count = segment_count;
    cursor = delivered->value.data;
    node = first;
    for (i = 0; i < segment_count; i++) {
        if (node->payload_len != 0) {
            memcpy(cursor, node->payload, node->payload_len);
            cursor += node->payload_len;
        }
        node = node->next;
    }

    if (s->delivered->tail != NULL) {
        s->delivered->tail->next = delivered;
    } else {
        s->delivered->head = delivered;
    }
    s->delivered->tail = delivered;
    s->delivered->count++;
    s->delivered->segment_count += segment_count;
    return MIERU_SESSION_OK;
}

static int drain_pending(mieru_session_t *s) {
    for (;;) {
        mieru_pending_segment_t *first = s->pending->head;
        mieru_pending_segment_t *node;
        uint8_t first_fragment;
        size_t segment_count;
        size_t total_len = 0;
        size_t i;
        int rc;

        if (first == NULL || first->seq > s->recv_next_seq) {
            return MIERU_SESSION_OK;
        }
        if (first->seq < s->recv_next_seq) {
            s->pending->head = first->next;
            s->pending->count--;
            free(first->payload);
            free(first);
            update_self_window(s);
            continue;
        }

        first_fragment = first->fragment;
        segment_count = (size_t)first_fragment + 1;
        if (segment_count - 1 > UINT32_MAX - s->recv_next_seq) {
            return MIERU_SESSION_ERR_PROTOCOL;
        }
        node = first;
        for (i = 0; i < segment_count; i++) {
            uint32_t expected_seq = s->recv_next_seq + (uint32_t)i;
            uint8_t expected_fragment =
                (uint8_t)(first_fragment - (uint8_t)i);

            if (node == NULL || node->seq > expected_seq) {
                return MIERU_SESSION_OK;
            }
            if (node->seq != expected_seq ||
                node->fragment != expected_fragment) {
                return MIERU_SESSION_ERR_PROTOCOL;
            }
            if (node->payload_len > MIERU_MAX_PAYLOAD - total_len) {
                return MIERU_SESSION_ERR_LIMIT;
            }
            total_len += node->payload_len;
            node = node->next;
        }

        rc = append_delivered(s, first, segment_count, total_len);
        if (rc != MIERU_SESSION_OK) {
            return rc;
        }
        for (i = 0; i < segment_count; i++) {
            mieru_pending_segment_t *next = first->next;
            s->peer_unack = first->unack_seq;
            s->peer_window = first->window_size;
            free(first->payload);
            free(first);
            first = next;
            s->pending->count--;
        }
        s->pending->head = first;
        s->recv_next_seq += (uint32_t)segment_count;
        s->recv_unack = s->recv_next_seq;
        update_self_window(s);

        if (s->callbacks.on_upstream_data != NULL) {
            mieru_data_node_t *tail = s->delivered->tail;
            s->callbacks.on_upstream_data(s, tail->value.data,
                                          tail->value.len,
                                          s->callbacks.ctx);
        }
    }
}

int mieru_session_handle_data(mieru_session_t *s,
                              const mieru_data_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms) {
    int low_entropy;
    int rc;

    if (s == NULL || meta == NULL ||
        (payload_len != 0 && payload == NULL)) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (now_ms < s->last_active_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    low_entropy =
        meta->protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY;
    if ((meta->protocol != MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER &&
         !low_entropy) ||
        meta->session_id != s->id || payload_len > MIERU_MAX_PAYLOAD ||
        (!low_entropy && meta->payload_len != payload_len) ||
        (low_entropy && meta->le_extracted_len != payload_len)) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL, now_ms);
    }
    s->last_active_ms = now_ms;
    s->peer_unack = meta->unack_seq;
    s->peer_window = meta->window_size;
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING) {
        return MIERU_SESSION_DROPPED;
    }
    if (s->state != MIERU_SESSION_ESTABLISHED) {
        return session_fail(s, MIERU_SESSION_ERR_STATE, now_ms);
    }
    if (meta->seq < s->recv_next_seq) {
        return MIERU_SESSION_DROPPED;
    }
    if (s->self_window == 0) {
        return MIERU_SESSION_DROPPED;
    }

    rc = pending_insert(s, meta, payload, payload_len);
    if (rc == MIERU_SESSION_DROPPED) {
        return rc;
    }
    if (rc != MIERU_SESSION_OK) {
        return session_fail(s, rc, now_ms);
    }
    rc = drain_pending(s);
    if (rc != MIERU_SESSION_OK) {
        return session_fail(s, rc == MIERU_SESSION_ERR_LIMIT
                                   ? MIERU_SESSION_ERR_PROTOCOL
                                   : rc,
                            now_ms);
    }
    return MIERU_SESSION_OK;
}

int mieru_session_handle_ack(mieru_session_t *s,
                             const mieru_data_meta_t *meta,
                             uint64_t now_ms) {
    if (s == NULL || meta == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (now_ms < s->last_active_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (meta->protocol != MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER ||
        meta->session_id != s->id) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL, now_ms);
    }
    s->last_active_ms = now_ms;
    if (s->state == MIERU_SESSION_CLOSED) {
        return MIERU_SESSION_DROPPED;
    }
    s->peer_unack = meta->unack_seq;
    s->peer_window = meta->window_size;
    return MIERU_SESSION_OK;
}

int mieru_session_handle_close(mieru_session_t *s,
                               const mieru_session_meta_t *meta,
                               uint64_t now_ms) {
    int rc;

    if (s == NULL || meta == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (now_ms < s->last_active_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if ((meta->protocol != MIERU_PROTOCOL_CLOSE_SESSION_REQUEST &&
         meta->protocol != MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) ||
        meta->session_id != s->id) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL, now_ms);
    }
    s->last_active_ms = now_ms;
    if (s->state == MIERU_SESSION_CLOSED) {
        return MIERU_SESSION_DROPPED;
    }

    pending_clear(s->pending);
    update_self_window(s);
    if (meta->protocol == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
        output_clear(s);
        s->state = MIERU_SESSION_CLOSED;
        s->close_after_flush = 0;
        notify_upstream_close(s, meta->status_code);
        return MIERU_SESSION_OK;
    }

    output_clear(s);
    s->state = MIERU_SESSION_CLOSING;
    s->status_code = meta->status_code;
    rc = queue_control(s, MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE,
                       MIERU_SESSION_STATUS_OK);
    if (rc != MIERU_SESSION_OK) {
        s->state = MIERU_SESSION_CLOSED;
        if (s->last_error == 0) {
            s->last_error = rc;
            if (s->callbacks.on_session_error != NULL) {
                s->callbacks.on_session_error(s, rc, s->callbacks.ctx);
            }
        }
        notify_upstream_close(s, meta->status_code);
        return rc;
    }
    s->close_after_flush = 1;
    notify_upstream_close(s, meta->status_code);
    return MIERU_SESSION_OK;
}

int mieru_session_queue_upstream_data(mieru_session_t *s,
                                      const uint8_t *data, size_t len,
                                      size_t max_fragment_payload,
                                      uint64_t now_ms) {
    mieru_output_node_t *head = NULL;
    mieru_output_node_t *tail = NULL;
    size_t needed = 0;
    size_t remaining;
    size_t offset;
    uint32_t seq;

    if (s == NULL || (len != 0 && data == NULL)) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (now_ms < s->last_tx_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (len == 0) {
        return MIERU_SESSION_OK;
    }
    if (s->state != MIERU_SESSION_ESTABLISHED) {
        return s->state == MIERU_SESSION_CLOSED ||
                       s->state == MIERU_SESSION_CLOSING
                   ? MIERU_SESSION_DROPPED
                   : MIERU_SESSION_ERR_STATE;
    }
    if (max_fragment_payload == 0 ||
        max_fragment_payload > MIERU_MAX_PAYLOAD) {
        max_fragment_payload = MIERU_MAX_PAYLOAD;
    }

    remaining = len;
    while (remaining != 0) {
        size_t pdu_len = remaining > MIERU_MAX_PAYLOAD
                             ? MIERU_MAX_PAYLOAD
                             : remaining;
        size_t fragments = (pdu_len - 1) / max_fragment_payload + 1;
        if (fragments > UINT8_MAX + 1U ||
            needed > MIERU_SESSION_QUEUE_CAPACITY - fragments) {
            return MIERU_SESSION_ERR_LIMIT;
        }
        needed += fragments;
        remaining -= pdu_len;
    }
    if (s->outgoing == NULL ||
        needed >= MIERU_SESSION_QUEUE_CAPACITY - s->outgoing->count ||
        needed > UINT32_MAX - s->send_next_seq) {
        return MIERU_SESSION_ERR_LIMIT;
    }

    seq = s->send_next_seq;
    offset = 0;
    while (offset < len) {
        size_t pdu_len = len - offset;
        size_t pdu_offset = 0;
        size_t fragments;
        size_t i;

        if (pdu_len > MIERU_MAX_PAYLOAD) {
            pdu_len = MIERU_MAX_PAYLOAD;
        }
        fragments = (pdu_len - 1) / max_fragment_payload + 1;
        for (i = 0; i < fragments; i++) {
            size_t part_len = pdu_len - pdu_offset;
            uint8_t fragment;
            mieru_output_node_t *node;

            if (part_len > max_fragment_payload) {
                part_len = max_fragment_payload;
            }
            fragment = (uint8_t)(fragments - i - 1);
            node = output_node_new(
                MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT, s->id, seq,
                0, fragment, data + offset + pdu_offset, part_len);
            if (node == NULL) {
                output_chain_free(head);
                return MIERU_SESSION_ERR_NOMEM;
            }
            if (tail != NULL) {
                tail->next = node;
            } else {
                head = node;
            }
            tail = node;
            seq++;
            pdu_offset += part_len;
        }
        offset += pdu_len;
    }

    output_append_chain(s->outgoing, head, tail, needed);
    s->send_next_seq = seq;
    return MIERU_SESSION_OK;
}

int mieru_session_close(mieru_session_t *s, uint8_t status_code,
                        uint64_t now_ms) {
    int rc;

    if (s == NULL || now_ms < s->last_tx_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING) {
        return MIERU_SESSION_DROPPED;
    }
    s->status_code = status_code;
    s->state = MIERU_SESSION_CLOSING;
    rc = queue_control(s, MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
                       status_code);
    if (rc != MIERU_SESSION_OK) {
        s->state = MIERU_SESSION_CLOSED;
        if (s->last_error == 0) {
            s->last_error = rc;
            if (s->callbacks.on_session_error != NULL) {
                s->callbacks.on_session_error(s, rc, s->callbacks.ctx);
            }
        }
        notify_upstream_close(s, status_code);
        return rc;
    }
    notify_upstream_close(s, status_code);
    return MIERU_SESSION_OK;
}

int mieru_session_tick(mieru_session_t *s, uint64_t now_ms) {
    int rc;

    if (s == NULL || now_ms < s->last_active_ms ||
        now_ms < s->last_tx_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING) {
        return MIERU_SESSION_OK;
    }
    if (now_ms - s->last_active_ms > s->idle_timeout_ms) {
        if (s->last_error == 0) {
            s->last_error = MIERU_SESSION_ERR_IDLE;
            if (s->callbacks.on_session_error != NULL) {
                s->callbacks.on_session_error(
                    s, MIERU_SESSION_ERR_IDLE, s->callbacks.ctx);
            }
        }
        pending_clear(s->pending);
        output_clear(s);
        update_self_window(s);
        s->state = MIERU_SESSION_CLOSING;
        rc = queue_control(s, MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
                           s->status_code);
        if (rc != MIERU_SESSION_OK) {
            s->state = MIERU_SESSION_CLOSED;
        }
        notify_upstream_close(s, s->status_code);
        return MIERU_SESSION_IDLE;
    }
    if (s->state == MIERU_SESSION_ESTABLISHED &&
        !s->keepalive_queued &&
        now_ms - s->last_tx_ms > MIERU_SESSION_HEARTBEAT_INTERVAL_MS) {
        rc = queue_ack(s);
        if (rc != MIERU_SESSION_OK && rc != MIERU_SESSION_ERR_LIMIT) {
            return session_fail(s, rc, now_ms);
        }
    }
    return MIERU_SESSION_OK;
}

int mieru_session_pop_output(mieru_session_t *s,
                             mieru_session_output_t *out,
                             uint64_t now_ms) {
    mieru_output_node_t *node;

    if (s == NULL || out == NULL || s->outgoing == NULL ||
        now_ms < s->last_tx_ms) {
        return MIERU_SESSION_ERR_INVALID;
    }
    node = s->outgoing->head;
    if (node == NULL) {
        return MIERU_SESSION_AGAIN;
    }
    if (is_data_output(node->value.protocol) && s->peer_window == 0) {
        return MIERU_SESSION_AGAIN;
    }

    s->outgoing->head = node->next;
    if (s->outgoing->head == NULL) {
        s->outgoing->tail = NULL;
    }
    s->outgoing->count--;
    if (is_data_ack_output(node->value.protocol)) {
        node->value.unack_seq = s->recv_next_seq;
        node->value.window_size = s->self_window;
    }
    *out = node->value;
    node->value.payload = NULL;
    s->last_tx_ms = now_ms;
    if (node->value.protocol == MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT) {
        s->keepalive_queued = 0;
    }
    if (s->close_after_flush &&
        (node->value.protocol == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE ||
         (node->value.protocol == MIERU_PROTOCOL_OPEN_SESSION_RESPONSE &&
          node->value.status_code != MIERU_SESSION_STATUS_OK))) {
        s->close_after_flush = 0;
        s->state = MIERU_SESSION_CLOSED;
    }
    free(node);
    return MIERU_SESSION_OK;
}

void mieru_session_output_release(mieru_session_output_t *out) {
    if (out == NULL) {
        return;
    }
    free(out->payload);
    memset(out, 0, sizeof(*out));
}

int mieru_session_pop_data(mieru_session_t *s, mieru_session_data_t *data) {
    mieru_data_node_t *node;

    if (s == NULL || data == NULL || s->delivered == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    node = s->delivered->head;
    if (node == NULL) {
        return MIERU_SESSION_AGAIN;
    }
    s->delivered->head = node->next;
    if (s->delivered->head == NULL) {
        s->delivered->tail = NULL;
    }
    s->delivered->count--;
    s->delivered->segment_count -= node->segment_count;
    *data = node->value;
    node->value.data = NULL;
    free(node);
    update_self_window(s);
    return MIERU_SESSION_OK;
}

void mieru_session_data_release(mieru_session_data_t *data) {
    if (data == NULL) {
        return;
    }
    free(data->data);
    memset(data, 0, sizeof(*data));
}

size_t mieru_session_pending_count(const mieru_session_t *s) {
    return s != NULL && s->pending != NULL ? s->pending->count : 0;
}

size_t mieru_session_output_count(const mieru_session_t *s) {
    return s != NULL && s->outgoing != NULL ? s->outgoing->count : 0;
}

size_t mieru_session_data_count(const mieru_session_t *s) {
    return s != NULL && s->delivered != NULL ? s->delivered->count : 0;
}
