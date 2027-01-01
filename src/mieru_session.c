/* Event-driven server session state for mieru v3.36 StreamTransport. */
#include "mieru_session.h"
#include "mieru_traffic_pattern.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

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
    struct mieru_data_node *next;
} mieru_data_node_t;

struct mieru_session_data_queue {
    mieru_data_node_t *head;
    mieru_data_node_t *tail;
    size_t count;
};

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

static void output_queue_clear(mieru_session_output_queue_t *queue) {
    mieru_output_node_t *node;

    if (queue == NULL) {
        return;
    }
    node = queue->head;
    while (node != NULL) {
        mieru_output_node_t *next = node->next;
        free(node->value.payload);
        free(node);
        node = next;
    }
    queue->head = NULL;
    queue->tail = NULL;
    queue->count = 0;
}

static void output_clear(mieru_session_t *s) {
    if (s == NULL) {
        return;
    }
    output_queue_clear(s->urgent_outgoing);
    output_queue_clear(s->control_outgoing);
    output_queue_clear(s->outgoing);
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
}

static uint16_t receive_window_size(const mieru_session_t *s) {
    if (s == NULL || s->delivered == NULL ||
        s->delivered->count >= MIERU_SESSION_QUEUE_CAPACITY) {
        return 0;
    }
    return (uint16_t)(MIERU_SESSION_QUEUE_CAPACITY -
                      s->delivered->count);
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

    if (s == NULL || s->control_outgoing == NULL ||
        s->control_outgoing->count >= MIERU_SESSION_QUEUE_CAPACITY ||
        s->send_next_seq == UINT32_MAX) {
        return MIERU_SESSION_ERR_LIMIT;
    }
    node = output_node_new(protocol, s->id, s->send_next_seq,
                           status_code, 0, NULL, 0);
    if (node == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    output_append_chain(s->control_outgoing, node, node, 1);
    s->send_next_seq++;
    return MIERU_SESSION_OK;
}

static int queue_urgent_close_response(mieru_session_t *s) {
    mieru_output_node_t *node;

    if (s == NULL || s->urgent_outgoing == NULL ||
        s->urgent_outgoing->count != 0 ||
        s->send_next_seq == UINT32_MAX) {
        return MIERU_SESSION_ERR_LIMIT;
    }
    node = output_node_new(MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE, s->id,
                           s->send_next_seq, MIERU_SESSION_STATUS_OK,
                           0, NULL, 0);
    if (node == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    output_append_chain(s->urgent_outgoing, node, node, 1);
    s->send_next_seq++;
    return MIERU_SESSION_OK;
}

static mieru_data_node_t *data_node_new(const uint8_t *data, size_t len) {
    mieru_data_node_t *node;

    if (len == 0 || data == NULL) {
        return NULL;
    }
    node = calloc(1, sizeof(*node));
    if (node == NULL) {
        return NULL;
    }
    node->value.data = copy_payload(data, len);
    if (node->value.data == NULL) {
        free(node);
        return NULL;
    }
    node->value.len = len;
    return node;
}

static int append_delivered(mieru_session_t *s, const uint8_t *data,
                            size_t len, int notify) {
    mieru_data_node_t *node;

    if (len == 0) {
        return MIERU_SESSION_OK;
    }
    if (s == NULL || s->delivered == NULL || data == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->delivered->count >= MIERU_SESSION_QUEUE_CAPACITY) {
        return MIERU_SESSION_ERR_LIMIT;
    }
    node = data_node_new(data, len);
    if (node == NULL) {
        return MIERU_SESSION_ERR_NOMEM;
    }
    if (s->delivered->tail != NULL) {
        s->delivered->tail->next = node;
    } else {
        s->delivered->head = node;
    }
    s->delivered->tail = node;
    s->delivered->count++;

    if (notify && s->callbacks.on_upstream_data != NULL) {
        s->callbacks.on_upstream_data(s, node->value.data,
                                      node->value.len,
                                      s->callbacks.ctx);
    }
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

/* Protocol and egress failures match closeWithError(err): no wire output and
 * immediate closure.  Already-delivered receive data is intentionally retained
 * because Go permits Read after close. */
static int session_fail(mieru_session_t *s, int error) {
    int notify_error = 0;

    if (s == NULL) {
        return error;
    }
    output_clear(s);
    s->socks_buffer_len = 0;
    s->upstream_ready = 0;
    s->state = MIERU_SESSION_CLOSED;
    s->close_requested = 1;
    if (s->last_error == 0) {
        s->last_error = error;
        notify_error = 1;
    }

    if (notify_error && s->callbacks.on_session_error != NULL) {
        s->callbacks.on_session_error(s, error, s->callbacks.ctx);
    }
    notify_upstream_close(s, s->status_code);
    return error;
}

static int consume_client_bytes(mieru_session_t *s,
                                const uint8_t *payload,
                                size_t payload_len) {
    uint8_t *combined = NULL;
    const uint8_t *parse_input;
    size_t total_len;
    size_t remaining_len;
    size_t consumed_on_error;
    mieru_socks_request_t target;
    int consumed;
    int rc;

    if (s->has_target) {
        rc = append_delivered(s, payload, payload_len, 1);
        if (rc == MIERU_SESSION_OK) s->upload_consumed += payload_len;
        return rc == MIERU_SESSION_OK ? rc : session_fail(s, rc);
    }
    if (payload_len > SIZE_MAX - s->socks_buffer_len) {
        return session_fail(s, MIERU_SESSION_ERR_LIMIT);
    }
    total_len = s->socks_buffer_len + payload_len;
    if (total_len != 0) {
        combined = malloc(total_len);
        if (combined == NULL) {
            return session_fail(s, MIERU_SESSION_ERR_NOMEM);
        }
        if (s->socks_buffer_len != 0) {
            memcpy(combined, s->socks_buffer, s->socks_buffer_len);
        }
        if (payload_len != 0) {
            memcpy(combined + s->socks_buffer_len, payload, payload_len);
        }
        parse_input = combined;
    } else {
        /* A non-NULL pointer lets the SOCKS parser classify zero bytes as
         * NEED_MORE rather than a bad API call. */
        parse_input = s->socks_buffer;
    }

    consumed = mieru_socks_read_request_ex(parse_input, total_len, &target,
                                           &consumed_on_error);
    if (consumed == MIERU_SOCKS_ERR_NEED_MORE) {
        if (total_len > sizeof(s->socks_buffer)) {
            free(combined);
            return session_fail(s, MIERU_SESSION_ERR_PROTOCOL);
        }
        if (total_len != 0) {
            memcpy(s->socks_buffer, parse_input, total_len);
        }
        s->socks_buffer_len = total_len;
        /* Accepted partial reads count once; replaying this prefix does not. */
        s->upload_consumed += payload_len;
        free(combined);
        return MIERU_SESSION_OK;
    }
    if (consumed == MIERU_SOCKS_ERR_MALFORMED) {
        if (consumed_on_error > s->socks_buffer_len) {
            s->upload_consumed += consumed_on_error - s->socks_buffer_len;
        }
    } else if (consumed >= 0 && (size_t)consumed <= total_len) {
        if ((size_t)consumed > s->socks_buffer_len) {
            s->upload_consumed += (size_t)consumed - s->socks_buffer_len;
        }
    }
    if (consumed < 0 || (size_t)consumed > total_len ||
        target.cmd != MIERU_SOCKS_CMD_CONNECT) {
        free(combined);
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL);
    }

    remaining_len = total_len - (size_t)consumed;
    if (remaining_len != 0) {
        rc = append_delivered(s, parse_input + consumed,
                              remaining_len, 0);
        if (rc != MIERU_SESSION_OK) {
            free(combined);
            return session_fail(s, rc);
        }
        s->upload_consumed += remaining_len;
    }
    s->target = target;
    s->has_target = 1;
    s->connect_notified = 1;
    s->socks_buffer_len = 0;
    free(combined);

    if (s->callbacks.on_upstream_connect != NULL) {
        s->callbacks.on_upstream_connect(s, &s->target,
                                         s->callbacks.ctx);
    }
    if (s->state == MIERU_SESSION_CLOSED && s->last_error != 0) {
        return s->last_error;
    }

    /* The connect hook may consume queued early data or initiate close.  Look
     * up the queue again after it returns instead of retaining a node pointer
     * across the callback. */
    if (remaining_len != 0 && s->state == MIERU_SESSION_ESTABLISHED &&
        s->callbacks.on_upstream_data != NULL &&
        s->delivered->head != NULL) {
        mieru_data_node_t *head = s->delivered->head;
        s->callbacks.on_upstream_data(s, head->value.data,
                                      head->value.len,
                                      s->callbacks.ctx);
    }
    return MIERU_SESSION_OK;
}

static int start_graceful_close(mieru_session_t *s, uint8_t status_code,
                                uint64_t now_ms) {
    int rc;

    if (s->state == MIERU_SESSION_CLOSED || s->close_requested) {
        return MIERU_SESSION_DROPPED;
    }
    s->close_requested = 1;
    s->state = MIERU_SESSION_CLOSING;
    s->status_code = status_code;
    s->close_started_ms = now_ms;
    rc = queue_control(s, MIERU_PROTOCOL_CLOSE_SESSION_REQUEST,
                       status_code);
    if (rc != MIERU_SESSION_OK) {
        return session_fail(s, rc);
    }
    notify_upstream_close(s, status_code);
    return MIERU_SESSION_OK;
}

static void finish_graceful_close_if_flushed(mieru_session_t *s) {
    if (s == NULL || s->state != MIERU_SESSION_CLOSING ||
        !s->close_requested || !s->close_request_sent ||
        s->urgent_outgoing == NULL ||
        s->urgent_outgoing->head != NULL ||
        s->control_outgoing == NULL ||
        s->control_outgoing->head != NULL || s->outgoing == NULL ||
        s->outgoing->head != NULL) {
        return;
    }
    s->socks_buffer_len = 0;
    s->upstream_ready = 0;
    s->state = MIERU_SESSION_CLOSED;
}

int mieru_session_init(mieru_session_t *s, uint32_t id,
                       uint64_t initial_now_ms,
                       const mieru_session_callbacks_t *callbacks) {
    mieru_session_t initialized;
    mieru_session_output_queue_t *urgent_outgoing;
    mieru_session_output_queue_t *control_outgoing;
    mieru_session_output_queue_t *outgoing;
    mieru_session_data_queue_t *delivered;

    (void)initial_now_ms;
    if (s == NULL || id == 0) {
        return MIERU_SESSION_ERR_INVALID;
    }
    urgent_outgoing = calloc(1, sizeof(*urgent_outgoing));
    control_outgoing = calloc(1, sizeof(*control_outgoing));
    outgoing = calloc(1, sizeof(*outgoing));
    delivered = calloc(1, sizeof(*delivered));
    if (urgent_outgoing == NULL || control_outgoing == NULL ||
        outgoing == NULL || delivered == NULL) {
        free(urgent_outgoing);
        free(control_outgoing);
        free(outgoing);
        free(delivered);
        return MIERU_SESSION_ERR_NOMEM;
    }

    memset(&initialized, 0, sizeof(initialized));
    initialized.id = id;
    initialized.state = MIERU_SESSION_OPENING;
    initialized.urgent_outgoing = urgent_outgoing;
    initialized.control_outgoing = control_outgoing;
    initialized.outgoing = outgoing;
    initialized.delivered = delivered;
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
    output_clear(s);
    delivered_clear(s->delivered);
    free(s->urgent_outgoing);
    free(s->control_outgoing);
    free(s->outgoing);
    free(s->delivered);
    memset(s, 0, sizeof(*s));
}

int mieru_session_handle_open(mieru_session_t *s,
                              const mieru_session_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms) {
    int rc;

    if (s == NULL || meta == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    /* The underlay deduplicates by session ID before dispatch.  Mirror that
     * behavior here as well: once the first open is accepted, do not inspect
     * any other field or payload from another request for this session. */
    if (s->open_received &&
        meta->protocol == MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
        meta->session_id == s->id) {
        return MIERU_SESSION_DROPPED;
    }
    if (payload_len != 0 && payload == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (meta->protocol != MIERU_PROTOCOL_OPEN_SESSION_REQUEST ||
        meta->session_id != s->id || meta->payload_len != payload_len ||
        payload_len > MIERU_MAX_SESSION_OPEN_PAYLOAD) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL);
    }
    if (s->state != MIERU_SESSION_OPENING) {
        if (s->state == MIERU_SESSION_CLOSED ||
            s->state == MIERU_SESSION_CLOSING) {
            return MIERU_SESSION_DROPPED;
        }
        return session_fail(s, MIERU_SESSION_ERR_STATE);
    }

    s->open_received = 1;
    s->socks_started_ms = now_ms;
    s->status_code = MIERU_SESSION_STATUS_OK;
    s->state = MIERU_SESSION_ESTABLISHED;
    rc = queue_control(s, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE,
                       MIERU_SESSION_STATUS_OK);
    if (rc != MIERU_SESSION_OK) {
        return session_fail(s, rc);
    }
    return consume_client_bytes(s, payload, payload_len);
}

int mieru_session_upstream_result(mieru_session_t *s, uint8_t status_code,
                                  uint64_t now_ms) {
    (void)now_ms;
    if (s == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING) {
        return MIERU_SESSION_DROPPED;
    }
    if (s->state != MIERU_SESSION_ESTABLISHED || !s->has_target ||
        !s->connect_notified) {
        return MIERU_SESSION_ERR_STATE;
    }
    if (s->upstream_result_received) {
        return MIERU_SESSION_DROPPED;
    }
    s->upstream_result_received = 1;
    if (status_code != MIERU_SESSION_STATUS_OK) {
        return session_fail(s, MIERU_SESSION_ERR_UPSTREAM);
    }
    s->upstream_ready = 1;
    return MIERU_SESSION_OK;
}

int mieru_session_set_low_entropy(mieru_session_t *s, uint8_t enabled,
                                  uint8_t mode, uint8_t mask_rotation) {
    if (s == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (enabled == 0) {
        s->low_entropy_enabled = 0;
        s->low_entropy_mode = 0;
        s->low_entropy_mask_rotation = 0;
        return MIERU_SESSION_OK;
    }
    if (mode == MIERU_LOW_ENTROPY_MODE_56) {
        mode = MIERU_LOW_ENTROPY_MODE_48;
    }
    if (mode < MIERU_LOW_ENTROPY_MODE_32 ||
        mode > MIERU_LOW_ENTROPY_MODE_48) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (!(mask_rotation <= 15 ||
          (mask_rotation <= 240 && mask_rotation % 16 == 0))) {
        return MIERU_SESSION_ERR_INVALID;
    }
    s->low_entropy_enabled = 1;
    s->low_entropy_mode = mode;
    s->low_entropy_mask_rotation = mask_rotation;
    return MIERU_SESSION_OK;
}

int mieru_session_handle_data(mieru_session_t *s,
                              const mieru_data_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms) {
    int low_entropy;

    (void)now_ms;
    if (s == NULL || meta == NULL ||
        (payload_len != 0 && payload == NULL)) {
        return MIERU_SESSION_ERR_INVALID;
    }
    low_entropy =
        meta->protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY;
    if ((meta->protocol != MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER &&
         !low_entropy) ||
        meta->session_id != s->id || payload_len > MIERU_MAX_PAYLOAD ||
        (!low_entropy && meta->payload_len != payload_len) ||
        (low_entropy && meta->le_extracted_len != payload_len)) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL);
    }
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING) {
        return MIERU_SESSION_DROPPED;
    }
    if (s->state != MIERU_SESSION_ESTABLISHED || !s->open_received) {
        return session_fail(s, MIERU_SESSION_ERR_STATE);
    }
    if (low_entropy) {
        s->client_use_low_entropy = 1;
    }
    return consume_client_bytes(s, payload, payload_len);
}

int mieru_session_handle_ack(mieru_session_t *s,
                             const mieru_data_meta_t *meta,
                             uint64_t now_ms) {
    (void)now_ms;
    if (s == NULL || meta == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (meta->protocol != MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER ||
        meta->session_id != s->id) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL);
    }
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING) {
        return MIERU_SESSION_DROPPED;
    }
    if (s->state != MIERU_SESSION_ESTABLISHED || !s->open_received) {
        return session_fail(s, MIERU_SESSION_ERR_STATE);
    }
    return MIERU_SESSION_OK;
}

int mieru_session_handle_close(mieru_session_t *s,
                               const mieru_session_meta_t *meta,
                               uint64_t now_ms) {
    int rc;

    if (s == NULL || meta == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if ((meta->protocol != MIERU_PROTOCOL_CLOSE_SESSION_REQUEST &&
         meta->protocol != MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) ||
        meta->session_id != s->id) {
        return session_fail(s, MIERU_SESSION_ERR_PROTOCOL);
    }
    if (s->state == MIERU_SESSION_CLOSED) {
        return MIERU_SESSION_DROPPED;
    }

    if (meta->protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
        int close_rc = MIERU_SESSION_OK;

        if (s->remote_close_seen) {
            return MIERU_SESSION_DROPPED;
        }
        s->remote_close_seen = 1;
        /* Go writes this response directly before starting local Close().
         * Keep one best-effort emergency output outside both normal queues so
         * it is the only segment allowed to bypass sequence order. */
        rc = queue_urgent_close_response(s);
        if (!s->close_requested) {
            close_rc = start_graceful_close(s, meta->status_code, now_ms);
        }
        if (close_rc != MIERU_SESSION_OK) {
            return close_rc;
        }
        return rc;
    }

    if (!s->close_requested) {
        return start_graceful_close(s, meta->status_code, now_ms);
    }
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
    uint16_t window_size;
    int low_entropy;
    size_t pdu_max;
    size_t fragment_cap;

    (void)now_ms;
    if (s == NULL || (len != 0 && data == NULL)) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state != MIERU_SESSION_ESTABLISHED || !s->upstream_ready) {
        return s->state == MIERU_SESSION_CLOSED ||
                       s->state == MIERU_SESSION_CLOSING
                   ? MIERU_SESSION_DROPPED
                   : MIERU_SESSION_ERR_STATE;
    }
    if (len == 0) {
        return MIERU_SESSION_OK;
    }
    low_entropy = s->low_entropy_enabled && s->client_use_low_entropy;
    fragment_cap = (low_entropy &&
                    s->low_entropy_mode == MIERU_LOW_ENTROPY_MODE_32)
                       ? MIERU_MAX_PAYLOAD_LE32
                       : MIERU_MAX_PAYLOAD;
    pdu_max = fragment_cap;
    if (max_fragment_payload == 0 || max_fragment_payload > fragment_cap) {
        max_fragment_payload = fragment_cap;
    }

    remaining = len;
    while (remaining != 0) {
        size_t pdu_len = remaining > pdu_max
                             ? pdu_max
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
        s->outgoing->count >= MIERU_SESSION_QUEUE_CAPACITY ||
        needed > MIERU_SESSION_QUEUE_CAPACITY - s->outgoing->count ||
        needed > UINT32_MAX - s->send_next_seq) {
        return MIERU_SESSION_ERR_LIMIT;
    }

    window_size = receive_window_size(s);
    seq = s->send_next_seq;
    offset = 0;
    while (offset < len) {
        size_t pdu_len = len - offset;
        size_t pdu_offset = 0;
        size_t fragments;
        size_t i;

        if (pdu_len > pdu_max) {
            pdu_len = pdu_max;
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
                low_entropy
                    ? MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY
                    : MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT,
                s->id, seq, 0, fragment, data + offset + pdu_offset, part_len);
            if (node == NULL) {
                output_chain_free(head);
                return MIERU_SESSION_ERR_NOMEM;
            }
            if (low_entropy) {
                node->value.low_entropy_mode = s->low_entropy_mode;
                node->value.le_extracted_len = (uint16_t)part_len;
                node->value.low_entropy_mask_rotation =
                    s->low_entropy_mask_rotation;
            }
            node->value.unack_seq = 0;
            node->value.window_size = window_size;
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
    if (s == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state == MIERU_SESSION_CLOSED ||
        s->state == MIERU_SESSION_CLOSING || s->close_requested) {
        return MIERU_SESSION_DROPPED;
    }
    return start_graceful_close(s, status_code, now_ms);
}

int mieru_session_tick(mieru_session_t *s, uint64_t now_ms) {
    if (s == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->state == MIERU_SESSION_ESTABLISHED && s->open_received &&
        !s->has_target && now_ms >= s->socks_started_ms &&
        now_ms - s->socks_started_ms >=
            MIERU_SESSION_SOCKS_READ_TIMEOUT_MS) {
        return session_fail(s, MIERU_SESSION_ERR_TIMEOUT);
    }
    if (s->state == MIERU_SESSION_CLOSING && s->close_requested &&
        now_ms >= s->close_started_ms &&
        now_ms - s->close_started_ms >=
            MIERU_SESSION_CLOSE_FLUSH_TIMEOUT_MS) {
        output_clear(s);
        s->socks_buffer_len = 0;
        s->upstream_ready = 0;
        s->state = MIERU_SESSION_CLOSED;
    }
    return MIERU_SESSION_OK;
}

int mieru_session_pop_output(mieru_session_t *s,
                             mieru_session_output_t *out,
                             uint64_t now_ms) {
    mieru_session_output_queue_t *queue;
    mieru_output_node_t *node;

    (void)now_ms;
    if (s == NULL || out == NULL || s->urgent_outgoing == NULL ||
        s->control_outgoing == NULL || s->outgoing == NULL) {
        return MIERU_SESSION_ERR_INVALID;
    }
    if (s->urgent_outgoing->head != NULL) {
        queue = s->urgent_outgoing;
    } else if (s->control_outgoing->head == NULL) {
        queue = s->outgoing;
    } else if (s->outgoing->head == NULL ||
               s->control_outgoing->head->value.seq <
                   s->outgoing->head->value.seq) {
        queue = s->control_outgoing;
    } else {
        queue = s->outgoing;
    }
    node = queue->head;
    if (node == NULL) {
        return MIERU_SESSION_AGAIN;
    }

    queue->head = node->next;
    if (queue->head == NULL) {
        queue->tail = NULL;
    }
    queue->count--;
    *out = node->value;
    node->value.payload = NULL;

    if (out->protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST &&
        s->state == MIERU_SESSION_CLOSING && s->close_requested) {
        s->close_request_sent = 1;
    }
    free(node);
    finish_graceful_close_if_flushed(s);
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
    *data = node->value;
    node->value.data = NULL;
    free(node);
    return MIERU_SESSION_OK;
}

void mieru_session_data_release(mieru_session_data_t *data) {
    if (data == NULL) {
        return;
    }
    free(data->data);
    memset(data, 0, sizeof(*data));
}

size_t mieru_session_output_count(const mieru_session_t *s) {
    size_t count = 0;

    if (s == NULL) {
        return 0;
    }
    if (s->urgent_outgoing != NULL) {
        count += s->urgent_outgoing->count;
    }
    if (s->control_outgoing != NULL) {
        count += s->control_outgoing->count;
    }
    if (s->outgoing != NULL) {
        count += s->outgoing->count;
    }
    return count;
}

size_t mieru_session_data_count(const mieru_session_t *s) {
    return s != NULL && s->delivered != NULL ? s->delivered->count : 0;
}
