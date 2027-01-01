/* One-connection mieru v3.36 StreamUnderlay parser, session table, and sender. */
#define _POSIX_C_SOURCE 199309L

#include "mieru_mux.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Keep load factor <= 1/2 at the 4096-session hard limit. The linked list
 * remains authoritative for accept order; this index serves ID lookups only. */
#define MIERU_MUX_SESSION_INDEX_BUCKETS 8192U
_Static_assert((MIERU_MUX_SESSION_INDEX_BUCKETS &
                (MIERU_MUX_SESSION_INDEX_BUCKETS - 1U)) == 0,
               "session index bucket count must be a power of two");

typedef enum {
    MIERU_MUX_READ_METADATA,
    MIERU_MUX_SKIP_PREFIX,
    MIERU_MUX_READ_PAYLOAD,
    MIERU_MUX_SKIP_SUFFIX
} mieru_mux_read_phase_t;

typedef enum {
    MIERU_MUX_META_NONE,
    MIERU_MUX_META_SESSION,
    MIERU_MUX_META_DATA_ACK
} mieru_mux_meta_kind_t;

typedef struct mieru_mux_session_entry {
    mieru_session_t session;
    int open_notified;
    int close_notified;
    int accept_pending;
    struct mieru_mux_session_entry *next;
    struct mieru_mux_session_entry *hash_next;
} mieru_mux_session_entry_t;

typedef struct mieru_mux_wire_node {
    uint8_t *data;
    size_t len;
    size_t offset;
    uint8_t protocol;
    uint8_t should_fragment;
    struct mieru_mux_wire_node *next;
} mieru_mux_wire_node_t;

struct mieru_mux {
    mieru_user_table_t *users;
    int hint_mandatory;
    uint16_t mtu;
    mieru_mux_handler_t handler;

    mieru_traffic_pattern_t tp;
    mieru_cipher_t recv_cipher;
    mieru_cipher_t send_cipher;
    int recv_ready;
    int send_ready;
    mieru_user_t *authenticated_user;

    mieru_mux_read_phase_t phase;
    uint8_t metadata_wire[MIERU_MUX_FIRST_METADATA_WIRE_LEN];
    size_t metadata_have;
    size_t metadata_need;
    mieru_mux_meta_kind_t meta_kind;
    mieru_session_meta_t session_meta;
    mieru_data_meta_t data_meta;
    size_t prefix_remaining;
    size_t suffix_remaining;
    uint8_t *payload_wire;
    size_t payload_wire_have;
    size_t payload_wire_need;
    uint8_t *payload_plain;
    size_t payload_plain_len;
    int current_segment_is_first;
    size_t segments_received;

    mieru_mux_session_entry_t *sessions_head;
    mieru_mux_session_entry_t *sessions_tail;
    mieru_mux_session_entry_t *session_index[
        MIERU_MUX_SESSION_INDEX_BUCKETS];
    size_t session_count;

    mieru_mux_wire_node_t *wire_head;
    mieru_mux_wire_node_t *wire_tail;
    size_t pending_wire_bytes;
    int first_wire_emitted;

    int fixed_time;
    uint64_t fixed_unix_sec;
    uint64_t fixed_now_ms;
    uint64_t operation_unix_sec;
    uint64_t operation_now_ms;

    unsigned dispatch_depth;
    int failed;
    int protocol_error_notified;
};

static void mux_wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;

    while (len-- != 0) {
        *vp++ = 0;
    }
}

static uint64_t system_unix_sec(void) {
    struct timespec ts;
    time_t now;

    if (timespec_get(&ts, TIME_UTC) == TIME_UTC &&
        ts.tv_sec >= (time_t)0) {
        return (uint64_t)ts.tv_sec;
    }
    now = time(NULL);
    return now < (time_t)0 ? 0 : (uint64_t)now;
}

static int system_monotonic_ms(uint64_t *out) {
    struct timespec ts;
    uint64_t seconds;
    uint64_t milliseconds;

    if (out == NULL || clock_gettime(CLOCK_MONOTONIC, &ts) != 0 ||
        ts.tv_sec < (time_t)0 || ts.tv_nsec < 0) {
        return -1;
    }
    seconds = (uint64_t)ts.tv_sec;
    milliseconds = (uint64_t)(ts.tv_nsec / 1000000L);
    if (seconds > (UINT64_MAX - milliseconds) / UINT64_C(1000)) {
        return -1;
    }
    *out = seconds * UINT64_C(1000) + milliseconds;
    return 0;
}

static void mux_refresh_time(mieru_mux_t *m) {
    if (m->fixed_time) {
        m->operation_unix_sec = m->fixed_unix_sec;
        m->operation_now_ms = m->fixed_now_ms;
    } else {
        uint64_t monotonic_ms;

        m->operation_unix_sec = system_unix_sec();
        if (system_monotonic_ms(&monotonic_ms) == 0 &&
            monotonic_ms >= m->operation_now_ms) {
            m->operation_now_ms = monotonic_ms;
        }
    }
}

static uint32_t mux_now_min(const mieru_mux_t *m) {
    uint64_t minutes = m->operation_unix_sec / UINT64_C(60);

    return minutes > UINT32_MAX ? UINT32_MAX : (uint32_t)minutes;
}

static uint64_t mux_replay_now(const mieru_mux_t *m) {
    return m->operation_now_ms / UINT64_C(1000);
}

static void parser_release_payload(mieru_mux_t *m) {
    if (m->payload_wire != NULL) {
        mux_wipe(m->payload_wire, m->payload_wire_need);
        free(m->payload_wire);
    }
    if (m->payload_plain != NULL) {
        mux_wipe(m->payload_plain, m->payload_plain_len);
        free(m->payload_plain);
    }
    m->payload_wire = NULL;
    m->payload_wire_have = 0;
    m->payload_wire_need = 0;
    m->payload_plain = NULL;
    m->payload_plain_len = 0;
}

static void parser_reset(mieru_mux_t *m) {
    parser_release_payload(m);
    m->phase = MIERU_MUX_READ_METADATA;
    m->metadata_have = 0;
    m->metadata_need = m->recv_ready
                           ? MIERU_MUX_METADATA_WIRE_LEN
                           : MIERU_MUX_FIRST_METADATA_WIRE_LEN;
    m->meta_kind = MIERU_MUX_META_NONE;
    memset(&m->session_meta, 0, sizeof(m->session_meta));
    memset(&m->data_meta, 0, sizeof(m->data_meta));
    m->prefix_remaining = 0;
    m->suffix_remaining = 0;
    m->current_segment_is_first = 0;
    memset(m->metadata_wire, 0, sizeof(m->metadata_wire));
}

static size_t session_index_bucket(uint32_t id) {
    uint32_t mixed = id;

    mixed ^= mixed >> 16;
    mixed *= UINT32_C(0x7feb352d);
    mixed ^= mixed >> 15;
    mixed *= UINT32_C(0x846ca68b);
    mixed ^= mixed >> 16;
    return (size_t)mixed & (MIERU_MUX_SESSION_INDEX_BUCKETS - 1U);
}

static mieru_mux_session_entry_t *find_session_entry(mieru_mux_t *m,
                                                      uint32_t id) {
    mieru_mux_session_entry_t *entry;
    size_t bucket = session_index_bucket(id);

    for (entry = m->session_index[bucket]; entry != NULL;
         entry = entry->hash_next) {
        if (entry->session.id == id) {
            return entry;
        }
    }
    return NULL;
}

static void session_index_insert(mieru_mux_t *m,
                                 mieru_mux_session_entry_t *entry) {
    size_t bucket = session_index_bucket(entry->session.id);

    entry->hash_next = m->session_index[bucket];
    m->session_index[bucket] = entry;
}

static void session_index_remove(mieru_mux_t *m,
                                 mieru_mux_session_entry_t *entry) {
    size_t bucket = session_index_bucket(entry->session.id);
    mieru_mux_session_entry_t **link = &m->session_index[bucket];

    while (*link != NULL) {
        if (*link == entry) {
            *link = entry->hash_next;
            entry->hash_next = NULL;
            return;
        }
        link = &(*link)->hash_next;
    }
}

static void destroy_session_entry(mieru_mux_session_entry_t *entry) {
    if (entry == NULL) {
        return;
    }
    mieru_session_destroy(&entry->session);
    free(entry);
}

static void sweep_closed_sessions(mieru_mux_t *m) {
    mieru_mux_session_entry_t *entry;
    mieru_mux_session_entry_t *previous = NULL;

    if (m == NULL || m->dispatch_depth != 0) {
        return;
    }
    entry = m->sessions_head;
    while (entry != NULL) {
        mieru_mux_session_entry_t *next = entry->next;
        int reap = entry->session.state == MIERU_SESSION_CLOSED &&
                   entry->close_notified &&
                   mieru_session_output_count(&entry->session) == 0 &&
                   mieru_session_data_count(&entry->session) == 0;

        if (!reap) {
            previous = entry;
            entry = next;
            continue;
        }
        if (previous != NULL) {
            previous->next = next;
        } else {
            m->sessions_head = next;
        }
        if (m->sessions_tail == entry) {
            m->sessions_tail = previous;
        }
        session_index_remove(m, entry);
        m->session_count--;
        destroy_session_entry(entry);
        entry = next;
    }
}

static void wire_clear(mieru_mux_t *m);

static void mux_enter(mieru_mux_t *m) {
    m->dispatch_depth++;
}

static void mux_leave(mieru_mux_t *m) {
    if (m->dispatch_depth != 0) {
        m->dispatch_depth--;
    }
    sweep_closed_sessions(m);
}

static int mux_fail(mieru_mux_t *m, int error) {
    if (m == NULL) {
        return error;
    }
    if (!m->failed) {
        m->failed = 1;
        parser_release_payload(m);
        wire_clear(m);
    }
    if (!m->protocol_error_notified) {
        m->protocol_error_notified = 1;
        if (m->handler.on_protocol_error != NULL) {
            m->handler.on_protocol_error(m, m->handler.ctx);
        }
    }
    return error;
}

static int fail_on_output_error(mieru_mux_t *m, int rc) {
    if (rc == MIERU_MUX_ERR_OUTPUT || rc == MIERU_MUX_ERR_NOMEM ||
        rc == MIERU_MUX_ERR_LIMIT) {
        return mux_fail(m, rc);
    }
    return rc;
}

static int wire_append(mieru_mux_t *m, uint8_t *data, size_t len,
                       uint8_t protocol, uint8_t should_fragment) {
    mieru_mux_wire_node_t *node;

    if (len == 0) {
        free(data);
        return MIERU_MUX_OK;
    }
    if (data == NULL || len > SIZE_MAX - m->pending_wire_bytes ||
        m->pending_wire_bytes > MIERU_MUX_MAX_PENDING_OUTPUT_BYTES ||
        len > MIERU_MUX_MAX_PENDING_OUTPUT_BYTES -
                  m->pending_wire_bytes) {
        free(data);
        return MIERU_MUX_ERR_LIMIT;
    }
    node = calloc(1, sizeof(*node));
    if (node == NULL) {
        free(data);
        return MIERU_MUX_ERR_NOMEM;
    }
    node->data = data;
    node->len = len;
    node->protocol = protocol;
    node->should_fragment = should_fragment;
    if (m->wire_tail != NULL) {
        m->wire_tail->next = node;
    } else {
        m->wire_head = node;
    }
    m->wire_tail = node;
    m->pending_wire_bytes += len;
    return MIERU_MUX_OK;
}

static void wire_clear(mieru_mux_t *m) {
    mieru_mux_wire_node_t *node = m->wire_head;

    while (node != NULL) {
        mieru_mux_wire_node_t *next = node->next;
        free(node->data);
        free(node);
        node = next;
    }
    m->wire_head = NULL;
    m->wire_tail = NULL;
    m->pending_wire_bytes = 0;
}

static int init_send_cipher(mieru_mux_t *m) {
    if (m->send_ready) {
        return MIERU_MUX_OK;
    }
    if (!m->recv_ready || m->authenticated_user == NULL ||
        mieru_cipher_init(&m->send_cipher, m->recv_cipher.key,
                          m->authenticated_user->name) != 0) {
        return MIERU_MUX_ERR_OUTPUT;
    }
    mieru_cipher_set_nonce_pattern(&m->send_cipher, &m->tp);
    m->send_ready = 1;
    return MIERU_MUX_OK;
}

static int serialize_output(mieru_mux_t *m,
                            const mieru_session_output_t *output) {
    uint8_t plain_meta[MIERU_METADATA_LEN];
    uint8_t prefix[MIERU_MAX_PADDING_LEN];
    uint8_t suffix[MIERU_MAX_PADDING_LEN];
    uint8_t ct[MIERU_MAX_PAYLOAD + MIERU_TAG_LEN];
    mieru_data_meta_t data_meta;
    uint8_t *wire;
    size_t prefix_len = 0;
    size_t suffix_len = 0;
    size_t max_mid = MIERU_MAX_PADDING_LEN;
    size_t max_end = MIERU_MAX_PADDING_LEN;
    size_t metadata_capacity;
    size_t payload_capacity;
    size_t encoded_body_len = 0;
    size_t capacity;
    size_t metadata_len = 0;
    size_t payload_len = 0;
    size_t offset;
    int is_le_data = 0;
    int is_first_write;
    int should_frag;
    int rc;

    if (output == NULL || output->payload_len > MIERU_MAX_PAYLOAD ||
        (output->payload_len != 0 && output->payload == NULL)) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->tp.enabled) {
        max_mid = m->tp.max_middle_padding_len;
        max_end = m->tp.max_end_padding_len;
    }
    rc = init_send_cipher(m);
    if (rc != MIERU_MUX_OK) {
        return rc;
    }

    memset(&data_meta, 0, sizeof(data_meta));
    if (output->protocol >= MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
        output->protocol <= MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
        mieru_session_meta_t meta;
        int prefer_ascii = mieru_fixed_int_v(
                               2, m->authenticated_user->name) == 0;

        suffix_len = mieru_padding_generate(suffix, max_end, prefer_ascii);
        memset(&meta, 0, sizeof(meta));
        meta.protocol = output->protocol;
        meta.timestamp_min = mux_now_min(m);
        meta.session_id = output->session_id;
        meta.seq = output->seq;
        meta.status_code = output->status_code;
        meta.payload_len = (uint16_t)output->payload_len;
        meta.suffix_len = (uint8_t)suffix_len;
        mieru_session_meta_marshal(&meta, plain_meta);
    } else if (output->protocol >= MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER &&
               output->protocol <=
                   MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY &&
               output->protocol !=
                   MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY) {
        /* Go's stream data path uses asciiPaddingOpts with a zero minimum;
         * that produces uniformly sized random padding without a mandatory
         * printable run, matching the binary strategy here. */
        prefix_len = mieru_padding_generate(prefix, max_mid, 0);
        suffix_len = mieru_padding_generate(suffix, max_end, 0);
        data_meta.protocol = output->protocol;
        data_meta.timestamp_min = mux_now_min(m);
        data_meta.session_id = output->session_id;
        data_meta.seq = output->seq;
        data_meta.unack_seq = output->unack_seq;
        data_meta.window_size = output->window_size;
        data_meta.fragment = output->fragment;
        data_meta.prefix_len = (uint8_t)prefix_len;
        data_meta.suffix_len = (uint8_t)suffix_len;
        if (output->protocol ==
            MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY) {
            if (output->payload_len == 0 ||
                output->le_extracted_len != output->payload_len ||
                !(output->low_entropy_mask_rotation <= 15 ||
                  (output->low_entropy_mask_rotation <= 240 &&
                   output->low_entropy_mask_rotation % 16 == 0)) ||
                mieru_low_entropy_encoded_len(
                    output->payload_len, output->low_entropy_mode,
                    &encoded_body_len) != 0 ||
                encoded_body_len > UINT16_MAX ||
                mieru_low_entropy_new_mask(output->low_entropy_mode,
                                           &data_meta.le_mask) != 0) {
                return MIERU_MUX_ERR_INVALID;
            }
            is_le_data = 1;
            data_meta.low_entropy_mode = output->low_entropy_mode;
            data_meta.le_extracted_len = output->le_extracted_len;
            data_meta.le_mask_rotation = output->low_entropy_mask_rotation;
            data_meta.payload_len = (uint16_t)encoded_body_len;
        } else {
            data_meta.payload_len = (uint16_t)output->payload_len;
        }
        mieru_data_meta_marshal(&data_meta, plain_meta);
    } else {
        return MIERU_MUX_ERR_OUTPUT;
    }

    metadata_capacity = MIERU_MUX_METADATA_WIRE_LEN;
    if (!m->send_cipher.has_implicit_nonce) {
        metadata_capacity += MIERU_NONCE_LEN;
    }
    if (is_le_data) {
        payload_capacity = encoded_body_len + MIERU_TAG_LEN;
    } else {
        payload_capacity = output->payload_len == 0
                               ? 0
                               : output->payload_len + MIERU_TAG_LEN;
    }
    if (metadata_capacity > SIZE_MAX - prefix_len ||
        metadata_capacity + prefix_len > SIZE_MAX - payload_capacity ||
        metadata_capacity + prefix_len + payload_capacity >
            SIZE_MAX - suffix_len) {
        return MIERU_MUX_ERR_LIMIT;
    }
    capacity = metadata_capacity + prefix_len + payload_capacity +
               suffix_len;
    wire = malloc(capacity == 0 ? 1 : capacity);
    if (wire == NULL) {
        return MIERU_MUX_ERR_NOMEM;
    }

    if (mieru_cipher_encrypt(&m->send_cipher, plain_meta,
                             sizeof(plain_meta), wire,
                             &metadata_len) != 0 ||
        metadata_len != metadata_capacity) {
        free(wire);
        return MIERU_MUX_ERR_OUTPUT;
    }
    offset = metadata_len;
    if (prefix_len != 0) {
        memcpy(wire + offset, prefix, prefix_len);
        offset += prefix_len;
    }
    if (is_le_data) {
        size_t ct_len = 0;
        size_t enc_len = 0;
        uint8_t pad_bit = (uint8_t)mieru_fixed_int_vh(2);

        if (mieru_cipher_encrypt(&m->send_cipher, output->payload,
                                 output->payload_len, ct, &ct_len) != 0 ||
            ct_len != output->payload_len + MIERU_TAG_LEN ||
            mieru_low_entropy_encode(data_meta.low_entropy_mode,
                                     data_meta.le_mask,
                                     data_meta.le_mask_rotation,
                                     pad_bit, ct, output->payload_len,
                                     wire + offset, &enc_len) != 0 ||
            enc_len != encoded_body_len) {
            mux_wipe(ct, sizeof(ct));
            free(wire);
            return MIERU_MUX_ERR_OUTPUT;
        }
        memcpy(wire + offset + enc_len, ct + output->payload_len,
               MIERU_TAG_LEN);
        mux_wipe(ct, sizeof(ct));
        offset += enc_len + MIERU_TAG_LEN;
    } else if (output->payload_len != 0) {
        if (mieru_cipher_encrypt(&m->send_cipher, output->payload,
                                 output->payload_len,
                                 wire + offset,
                                 &payload_len) != 0 ||
            payload_len != payload_capacity) {
            free(wire);
            return MIERU_MUX_ERR_OUTPUT;
        }
        offset += payload_len;
    }
    if (suffix_len != 0) {
        memcpy(wire + offset, suffix, suffix_len);
        offset += suffix_len;
    }
    is_first_write = !m->first_wire_emitted;
    should_frag = mieru_tcp_fragment_should_split(&m->tp, output->protocol,
                                                  is_first_write);
    rc = wire_append(m, wire, offset, output->protocol,
                     (uint8_t)(should_frag != 0));
    if (rc != MIERU_MUX_OK) {
        return rc;
    }
    m->first_wire_emitted = 1;
    (void)m->mtu; /* StreamTransport padding is not MTU constrained. */
    return MIERU_MUX_OK;
}

static int serialize_session_outputs(mieru_mux_t *m,
                                     mieru_mux_session_entry_t *entry) {
    for (;;) {
        mieru_session_output_t output;
        int rc;

        memset(&output, 0, sizeof(output));
        rc = mieru_session_pop_output(&entry->session, &output,
                                      m->operation_now_ms);
        if (rc == MIERU_SESSION_AGAIN) {
            return MIERU_MUX_OK;
        }
        if (rc != MIERU_SESSION_OK) {
            return MIERU_MUX_ERR_OUTPUT;
        }
        rc = serialize_output(m, &output);
        mieru_session_output_release(&output);
        if (rc != MIERU_MUX_OK) {
            return rc;
        }
    }
}

static int notify_session(mieru_mux_t *m,
                          mieru_mux_session_entry_t *entry) {
    int rc;

    rc = serialize_session_outputs(m, entry);
    if (rc != MIERU_MUX_OK) {
        return rc;
    }

    if (entry->session.has_target && !entry->open_notified) {
        entry->open_notified = 1;
        entry->accept_pending = 1;
        if (m->handler.on_open_session != NULL) {
            m->handler.on_open_session(m, entry->session.id,
                                       &entry->session.target,
                                       m->handler.ctx);
        }
    }

    for (;;) {
        mieru_session_data_t data;

        memset(&data, 0, sizeof(data));
        rc = mieru_session_pop_data(&entry->session, &data);
        if (rc == MIERU_SESSION_AGAIN) {
            break;
        }
        if (rc != MIERU_SESSION_OK) {
            return MIERU_MUX_ERR_STATE;
        }
        if (m->handler.on_session_data != NULL) {
            m->handler.on_session_data(m, entry->session.id,
                                       data.data, data.len,
                                       m->handler.ctx);
        }
        mieru_session_data_release(&data);
    }

    if ((entry->session.state == MIERU_SESSION_CLOSING ||
         entry->session.state == MIERU_SESSION_CLOSED ||
         entry->session.upstream_close_notified) &&
        !entry->close_notified) {
        entry->close_notified = 1;
        entry->accept_pending = 0;
        if (m->handler.on_close_session != NULL) {
            m->handler.on_close_session(m, entry->session.id,
                                        entry->session.status_code,
                                        m->handler.ctx);
        }
    }
    return MIERU_MUX_OK;
}

static mieru_mux_session_entry_t *new_session_entry(mieru_mux_t *m,
                                                    uint32_t id) {
    mieru_mux_session_entry_t *entry;

    if (id == 0 || m->session_count >= MIERU_MUX_MAX_SESSIONS) {
        return NULL;
    }
    entry = calloc(1, sizeof(*entry));
    if (entry == NULL) {
        return NULL;
    }
    if (mieru_session_init(&entry->session, id, m->operation_now_ms,
                           NULL) != MIERU_SESSION_OK) {
        free(entry);
        return NULL;
    }
    if (m->tp.enabled && m->tp.low_entropy_enabled &&
        mieru_session_set_low_entropy(&entry->session, 1,
                                      m->tp.low_entropy_mode,
                                      m->tp.low_entropy_mask_rotation) !=
            MIERU_SESSION_OK) {
        mieru_session_destroy(&entry->session);
        free(entry);
        return NULL;
    }
    if (m->sessions_tail != NULL) {
        m->sessions_tail->next = entry;
    } else {
        m->sessions_head = entry;
    }
    m->sessions_tail = entry;
    session_index_insert(m, entry);
    m->session_count++;
    return entry;
}

static int serialize_unknown_session_close(mieru_mux_t *m,
                                           const mieru_data_meta_t *meta) {
    mieru_session_output_t output;

    memset(&output, 0, sizeof(output));
    output.protocol = MIERU_PROTOCOL_CLOSE_SESSION_REQUEST;
    output.session_id = meta->session_id;
    output.seq = meta->unack_seq;
    output.status_code = MIERU_SESSION_STATUS_OK;
    return serialize_output(m, &output);
}

static int dispatch_session_segment(mieru_mux_t *m,
                                    const mieru_session_meta_t *meta,
                                    const uint8_t *payload,
                                    size_t payload_len) {
    mieru_mux_session_entry_t *entry;
    uint64_t before, consumed;
    int rc;

    switch (meta->protocol) {
    case MIERU_PROTOCOL_OPEN_SESSION_REQUEST:
        if (meta->session_id == 0) {
            return MIERU_MUX_ERR_PROTOCOL;
        }
        entry = find_session_entry(m, meta->session_id);
        if (entry != NULL) {
            return MIERU_MUX_OK;
        }
        entry = new_session_entry(m, meta->session_id);
        if (entry == NULL) {
            return m->session_count >= MIERU_MUX_MAX_SESSIONS
                       ? MIERU_MUX_ERR_LIMIT
                       : MIERU_MUX_ERR_NOMEM;
        }
        if (m->handler.on_admit_session &&
            m->handler.on_admit_session(m, meta->session_id, m->handler.ctx) == 1) {
            (void)mieru_session_close(&entry->session,
                MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, m->operation_now_ms);
            return notify_session(m, entry);
        }
        before = entry->session.upload_consumed;
        rc = mieru_session_handle_open(&entry->session, meta,
                                       payload, payload_len,
                                       m->operation_now_ms);
        (void)rc;
        consumed = entry->session.upload_consumed - before;
        if (consumed && m->handler.on_account)
            m->handler.on_account(m->handler.ctx, m->authenticated_user->name,
                                   consumed, 0);
        return notify_session(m, entry);

    case MIERU_PROTOCOL_OPEN_SESSION_RESPONSE:
        /* Go StreamUnderlay.onOpenSessionResponse rejects this on a server. */
        return MIERU_MUX_ERR_PROTOCOL;

    case MIERU_PROTOCOL_CLOSE_SESSION_REQUEST:
    case MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE:
        entry = find_session_entry(m, meta->session_id);
        if (entry == NULL) {
            return MIERU_MUX_OK;
        }
        rc = mieru_session_handle_close(&entry->session, meta,
                                        m->operation_now_ms);
        (void)rc;
        return notify_session(m, entry);

    default:
        return MIERU_MUX_ERR_PROTOCOL;
    }
}

static int dispatch_data_segment(mieru_mux_t *m,
                                 const mieru_data_meta_t *meta,
                                 const uint8_t *payload,
                                 size_t payload_len) {
    mieru_mux_session_entry_t *entry =
        find_session_entry(m, meta->session_id);
    uint64_t before, consumed;
    int rc;

    if (entry == NULL) {
        return serialize_unknown_session_close(m, meta);
    }
    switch (meta->protocol) {
    case MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER:
    case MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY:
    case MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT:
    case MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY:
        before = entry->session.upload_consumed;
        rc = mieru_session_handle_data(&entry->session, meta,
                                       payload, payload_len,
                                       m->operation_now_ms);
        consumed = entry->session.upload_consumed - before;
        if (consumed && m->handler.on_account)
            m->handler.on_account(m->handler.ctx, m->authenticated_user->name,
                                   consumed, 0);
        break;
    case MIERU_PROTOCOL_ACK_CLIENT_TO_SERVER:
    case MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT:
        rc = mieru_session_handle_ack(&entry->session, meta,
                                      m->operation_now_ms);
        break;
    default:
        return MIERU_MUX_ERR_PROTOCOL;
    }
    (void)rc;
    return notify_session(m, entry);
}

static int dispatch_current_segment(mieru_mux_t *m) {
    mieru_mux_meta_kind_t kind = m->meta_kind;
    mieru_session_meta_t session_meta = m->session_meta;
    mieru_data_meta_t data_meta = m->data_meta;
    uint8_t *payload = m->payload_plain;
    size_t payload_len = m->payload_plain_len;
    int first = m->current_segment_is_first;
    int rc;

    m->payload_plain = NULL;
    m->payload_plain_len = 0;
    parser_reset(m);

    if (first &&
        (kind != MIERU_MUX_META_SESSION ||
         session_meta.protocol != MIERU_PROTOCOL_OPEN_SESSION_REQUEST ||
         session_meta.session_id == 0)) {
        free(payload);
        return MIERU_MUX_ERR_PROTOCOL;
    }

    if (kind == MIERU_MUX_META_SESSION) {
        rc = dispatch_session_segment(m, &session_meta,
                                      payload, payload_len);
    } else if (kind == MIERU_MUX_META_DATA_ACK) {
        rc = dispatch_data_segment(m, &data_meta,
                                   payload, payload_len);
    } else {
        rc = MIERU_MUX_ERR_PROTOCOL;
    }
    free(payload);
    if (rc == MIERU_MUX_OK) {
        m->segments_received++;
    }
    return rc;
}

static int process_metadata(mieru_mux_t *m) {
    uint8_t plain[MIERU_METADATA_LEN];
    size_t plain_len = 0;
    uint8_t protocol;
    int first = m->segments_received == 0;
    int rc;

    if (m->metadata_have != m->metadata_need) {
        return MIERU_MUX_ERR_STATE;
    }
    if (mieru_replay_shm_is_dup(m->metadata_wire,
                                MIERU_REPLAY_EMPTY_TAG,
                                mux_replay_now(m))) {
        return MIERU_MUX_ERR_PROTOCOL;
    }

    if (first) {
        mieru_cipher_t recv;
        mieru_user_t *user;

        memset(&recv, 0, sizeof(recv));
        user = mieru_user_try_decrypt_meta(
            m->users, m->hint_mandatory, m->operation_unix_sec,
            m->metadata_wire,
            m->metadata_wire + MIERU_NONCE_LEN,
            MIERU_MUX_METADATA_WIRE_LEN,
            plain, &recv);
        if (user == NULL) {
            mieru_cipher_clean(&recv);
            return MIERU_MUX_ERR_PROTOCOL;
        }
        m->recv_cipher = recv;
        m->recv_ready = 1;
        m->authenticated_user = user;
    } else {
        if (!m->recv_ready ||
            mieru_cipher_decrypt(&m->recv_cipher, m->metadata_wire,
                                 m->metadata_need, plain,
                                 &plain_len) != 0 ||
            plain_len != MIERU_METADATA_LEN) {
            return MIERU_MUX_ERR_PROTOCOL;
        }
    }

    protocol = plain[0];
    m->current_segment_is_first = first;
    if (protocol >= MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
        protocol <= MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
        if (mieru_session_meta_unmarshal(plain, mux_now_min(m),
                                         &m->session_meta) != 0) {
            return MIERU_MUX_ERR_PROTOCOL;
        }
        m->meta_kind = MIERU_MUX_META_SESSION;
        m->prefix_remaining = 0;
        m->suffix_remaining = m->session_meta.suffix_len;
        m->payload_plain_len = m->session_meta.payload_len;
        m->payload_wire_need = m->session_meta.payload_len == 0
                                   ? 0
                                   : (size_t)m->session_meta.payload_len +
                                         MIERU_TAG_LEN;
    } else if (protocol >= MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER &&
               protocol <=
                   MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY) {
        int low_entropy;

        if (mieru_data_meta_unmarshal(plain, mux_now_min(m),
                                      &m->data_meta) != 0) {
            return MIERU_MUX_ERR_PROTOCOL;
        }
        low_entropy =
            protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY ||
            protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY;
        if ((!low_entropy &&
             m->data_meta.payload_len > MIERU_MAX_PAYLOAD) ||
            (low_entropy &&
             m->data_meta.le_extracted_len > MIERU_MAX_PAYLOAD)) {
            return MIERU_MUX_ERR_PROTOCOL;
        }
        m->meta_kind = MIERU_MUX_META_DATA_ACK;
        m->prefix_remaining = m->data_meta.prefix_len;
        m->suffix_remaining = m->data_meta.suffix_len;
        m->payload_plain_len = low_entropy
                                   ? m->data_meta.le_extracted_len
                                   : m->data_meta.payload_len;
        m->payload_wire_need = m->data_meta.payload_len == 0
                                   ? 0
                                   : (size_t)m->data_meta.payload_len +
                                         MIERU_TAG_LEN;
    } else {
        return MIERU_MUX_ERR_PROTOCOL;
    }

    if (m->payload_wire_need > MIERU_MUX_MAX_WIRE_PAYLOAD ||
        m->payload_wire_need >
            MIERU_MUX_MAX_BUFFERED_BYTES - m->metadata_need) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    if (m->payload_wire_need != 0) {
        m->payload_wire = malloc(m->payload_wire_need);
        if (m->payload_wire == NULL) {
            return MIERU_MUX_ERR_NOMEM;
        }
    }
    m->phase = MIERU_MUX_SKIP_PREFIX;
    rc = MIERU_MUX_OK;
    return rc;
}

static int process_payload(mieru_mux_t *m) {
    uint8_t *encrypted = m->payload_wire;
    size_t encrypted_len = m->payload_wire_need;
    uint8_t *reconstructed = NULL;
    size_t reconstructed_len = 0;
    size_t plain_len = 0;
    int low_entropy =
        m->meta_kind == MIERU_MUX_META_DATA_ACK &&
        (m->data_meta.protocol ==
             MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY ||
         m->data_meta.protocol ==
             MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY);

    if (m->payload_wire_have != m->payload_wire_need ||
        m->payload_wire_need == 0) {
        return MIERU_MUX_ERR_STATE;
    }
    if (low_entropy) {
        size_t decoded_len = 0;
        size_t encoded_body_len = m->data_meta.payload_len;

        if (m->payload_plain_len > SIZE_MAX - MIERU_TAG_LEN) {
            return MIERU_MUX_ERR_LIMIT;
        }
        reconstructed_len = m->payload_plain_len + MIERU_TAG_LEN;
        reconstructed = malloc(reconstructed_len);
        if (reconstructed == NULL) {
            return MIERU_MUX_ERR_NOMEM;
        }
        if (mieru_low_entropy_decode(
                &m->data_meta, encrypted, encoded_body_len,
                reconstructed, &decoded_len) != 0 ||
            decoded_len != m->payload_plain_len) {
            free(reconstructed);
            return MIERU_MUX_ERR_PROTOCOL;
        }
        memcpy(reconstructed + decoded_len,
               encrypted + encoded_body_len, MIERU_TAG_LEN);
        encrypted = reconstructed;
        encrypted_len = reconstructed_len;
    }

    if (mieru_replay_shm_is_dup(encrypted, MIERU_REPLAY_EMPTY_TAG,
                                mux_replay_now(m))) {
        free(reconstructed);
        return MIERU_MUX_ERR_PROTOCOL;
    }
    m->payload_plain = malloc(m->payload_plain_len == 0
                                  ? 1
                                  : m->payload_plain_len);
    if (m->payload_plain == NULL) {
        free(reconstructed);
        return MIERU_MUX_ERR_NOMEM;
    }
    if (mieru_cipher_decrypt(&m->recv_cipher, encrypted,
                             encrypted_len, m->payload_plain,
                             &plain_len) != 0 ||
        plain_len != m->payload_plain_len) {
        free(reconstructed);
        return MIERU_MUX_ERR_PROTOCOL;
    }
    free(reconstructed);
    m->phase = MIERU_MUX_SKIP_SUFFIX;
    return MIERU_MUX_OK;
}

static int advance_without_input(mieru_mux_t *m) {
    for (;;) {
        int rc;

        switch (m->phase) {
        case MIERU_MUX_SKIP_PREFIX:
            if (m->prefix_remaining != 0) {
                return MIERU_MUX_OK;
            }
            if (m->payload_wire_need != 0) {
                m->phase = MIERU_MUX_READ_PAYLOAD;
                return MIERU_MUX_OK;
            }
            m->phase = MIERU_MUX_SKIP_SUFFIX;
            break;

        case MIERU_MUX_READ_PAYLOAD:
            if (m->payload_wire_have != m->payload_wire_need) {
                return MIERU_MUX_OK;
            }
            rc = process_payload(m);
            if (rc != MIERU_MUX_OK) {
                return rc;
            }
            break;

        case MIERU_MUX_SKIP_SUFFIX:
            if (m->suffix_remaining != 0) {
                return MIERU_MUX_OK;
            }
            return dispatch_current_segment(m);

        case MIERU_MUX_READ_METADATA:
        default:
            return MIERU_MUX_OK;
        }
    }
}

mieru_mux_t *mieru_mux_new(mieru_user_table_t *users,
                           int hint_mandatory, uint16_t mtu) {
    mieru_mux_t *m;

    if (users == NULL || users->n == 0 || users->users == NULL) {
        return NULL;
    }
    m = calloc(1, sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    m->users = users;
    m->hint_mandatory = hint_mandatory != 0;
    m->mtu = mtu;
    mieru_traffic_pattern_init_default(&m->tp);
    parser_reset(m);
    /* Wall time drives protocol timestamps/key windows; replay/session
     * deadlines use an independently sampled CLOCK_MONOTONIC value. */
    mux_refresh_time(m);
    return m;
}

void mieru_mux_free(mieru_mux_t *m) {
    mieru_mux_session_entry_t *entry;

    if (m == NULL) {
        return;
    }
    parser_release_payload(m);
    wire_clear(m);
    entry = m->sessions_head;
    while (entry != NULL) {
        mieru_mux_session_entry_t *next = entry->next;
        destroy_session_entry(entry);
        entry = next;
    }
    mieru_cipher_clean(&m->recv_cipher);
    mieru_cipher_clean(&m->send_cipher);
    mux_wipe(m, sizeof(*m));
    free(m);
}

int mieru_mux_set_handler(mieru_mux_t *m,
                          const mieru_mux_handler_t *handler) {
    if (m == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->dispatch_depth != 0 || m->segments_received != 0) {
        return MIERU_MUX_ERR_STATE;
    }
    if (handler == NULL) {
        memset(&m->handler, 0, sizeof(m->handler));
    } else {
        m->handler = *handler;
    }
    return MIERU_MUX_OK;
}

int mieru_mux_set_traffic_pattern(mieru_mux_t *m,
                                  const mieru_traffic_pattern_t *tp) {
    mieru_traffic_pattern_t next;

    if (m == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->send_ready || m->session_count > 0 || m->dispatch_depth != 0) {
        return MIERU_MUX_ERR_STATE;
    }
    if (tp == NULL) {
        mieru_traffic_pattern_init_default(&next);
    } else {
        if (mieru_traffic_pattern_validate_effective(tp) != 0) {
            return MIERU_MUX_ERR_INVALID;
        }
        next = *tp;
    }
    m->tp = next;
    return MIERU_MUX_OK;
}

int mieru_mux_set_time(mieru_mux_t *m, uint64_t unix_sec,
                       uint64_t now_ms) {
    if (m == NULL || m->dispatch_depth != 0) {
        return MIERU_MUX_ERR_INVALID;
    }
    m->fixed_time = 1;
    m->fixed_unix_sec = unix_sec;
    m->fixed_now_ms = now_ms;
    return MIERU_MUX_OK;
}

int mieru_mux_input(mieru_mux_t *m, const uint8_t *data, size_t len) {
    size_t offset = 0;
    int rc = MIERU_MUX_OK;

    if (m == NULL || (len != 0 && data == NULL)) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->failed) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    if (len == 0) {
        return MIERU_MUX_OK;
    }

    mux_enter(m);
    mux_refresh_time(m);
    while (offset < len && !m->failed) {
        size_t available = len - offset;
        size_t take;

        switch (m->phase) {
        case MIERU_MUX_READ_METADATA:
            take = m->metadata_need - m->metadata_have;
            if (take > available) {
                take = available;
            }
            memcpy(m->metadata_wire + m->metadata_have,
                   data + offset, take);
            m->metadata_have += take;
            offset += take;
            if (m->metadata_have == m->metadata_need) {
                rc = process_metadata(m);
                if (rc == MIERU_MUX_OK) {
                    rc = advance_without_input(m);
                }
            }
            break;

        case MIERU_MUX_SKIP_PREFIX:
            take = m->prefix_remaining;
            if (take > available) {
                take = available;
            }
            m->prefix_remaining -= take;
            offset += take;
            rc = advance_without_input(m);
            break;

        case MIERU_MUX_READ_PAYLOAD:
            take = m->payload_wire_need - m->payload_wire_have;
            if (take > available) {
                take = available;
            }
            memcpy(m->payload_wire + m->payload_wire_have,
                   data + offset, take);
            m->payload_wire_have += take;
            offset += take;
            rc = advance_without_input(m);
            break;

        case MIERU_MUX_SKIP_SUFFIX:
            take = m->suffix_remaining;
            if (take > available) {
                take = available;
            }
            m->suffix_remaining -= take;
            offset += take;
            rc = advance_without_input(m);
            break;

        default:
            rc = MIERU_MUX_ERR_STATE;
            break;
        }
        if (rc != MIERU_MUX_OK) {
            break;
        }
    }
    if (rc != MIERU_MUX_OK) {
        rc = mux_fail(m, rc == MIERU_MUX_ERR_NOMEM ||
                             rc == MIERU_MUX_ERR_LIMIT ||
                             rc == MIERU_MUX_ERR_OUTPUT
                         ? rc
                         : MIERU_MUX_ERR_PROTOCOL);
    }
    mux_leave(m);
    return rc;
}

mieru_session_t *mieru_mux_accept(mieru_mux_t *m) {
    mieru_mux_session_entry_t *entry;
    mieru_session_t *accepted = NULL;

    if (m == NULL || m->failed) {
        return NULL;
    }
    mux_enter(m);
    for (entry = m->sessions_head; entry != NULL; entry = entry->next) {
        if (entry->accept_pending) {
            entry->accept_pending = 0;
            accepted = &entry->session;
            break;
        }
    }
    mux_leave(m);
    return accepted;
}

size_t mieru_mux_pending_output_size(const mieru_mux_t *m) {
    return m == NULL ? 0 : m->pending_wire_bytes;
}

int mieru_mux_drain_output(mieru_mux_t *m, uint8_t *out,
                           size_t *outlen) {
    size_t capacity;
    size_t copied = 0;

    if (m == NULL || outlen == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    capacity = *outlen;
    if (capacity != 0 && out == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    while (copied < capacity && m->wire_head != NULL) {
        mieru_mux_wire_node_t *node = m->wire_head;
        size_t available = node->len - node->offset;
        size_t take = capacity - copied;

        if (take > available) {
            take = available;
        }
        memcpy(out + copied, node->data + node->offset, take);
        node->offset += take;
        copied += take;
        m->pending_wire_bytes -= take;
        if (node->offset == node->len) {
            m->wire_head = node->next;
            if (m->wire_head == NULL) {
                m->wire_tail = NULL;
            }
            free(node->data);
            free(node);
        }
    }
    *outlen = copied;
    return copied == 0 && capacity != 0 ? MIERU_MUX_AGAIN : MIERU_MUX_OK;
}

int mieru_mux_peek_output_segment(const mieru_mux_t *m, size_t *seg_len,
                                  int *should_fragment) {
    if (m == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->wire_head == NULL) {
        return MIERU_MUX_AGAIN;
    }
    if (seg_len != NULL) {
        *seg_len = m->wire_head->len - m->wire_head->offset;
    }
    if (should_fragment != NULL) {
        *should_fragment = m->wire_head->should_fragment != 0 ? 1 : 0;
    }
    return MIERU_MUX_OK;
}

static void wire_pop_node(mieru_mux_t *m, mieru_mux_wire_node_t *node) {
    m->wire_head = node->next;
    if (m->wire_head == NULL) {
        m->wire_tail = NULL;
    }
    free(node->data);
    free(node);
}

int mieru_mux_drain_output_segment(mieru_mux_t *m, uint8_t *out,
                                   size_t *outlen, int *should_fragment,
                                   int *seg_done) {
    size_t capacity;
    size_t copied = 0;

    if (m == NULL || outlen == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    capacity = *outlen;
    if (capacity != 0 && out == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->wire_head == NULL) {
        *outlen = 0;
        if (capacity == 0) {
            if (should_fragment != NULL) {
                *should_fragment = 0;
            }
            if (seg_done != NULL) {
                *seg_done = 0;
            }
            return MIERU_MUX_OK;
        }
        return MIERU_MUX_AGAIN;
    }
    if (capacity == 0) {
        *outlen = 0;
        if (should_fragment != NULL) {
            *should_fragment = m->wire_head->should_fragment != 0 ? 1 : 0;
        }
        if (seg_done != NULL) {
            *seg_done = 0;
        }
        return MIERU_MUX_OK;
    }

    if (m->wire_head->should_fragment != 0) {
        mieru_mux_wire_node_t *node = m->wire_head;
        size_t available = node->len - node->offset;
        size_t take = capacity < available ? capacity : available;
        int done = 0;

        memcpy(out, node->data + node->offset, take);
        node->offset += take;
        m->pending_wire_bytes -= take;
        if (node->offset == node->len) {
            wire_pop_node(m, node);
            done = 1;
        }
        *outlen = take;
        if (should_fragment != NULL) {
            *should_fragment = 1;
        }
        if (seg_done != NULL) {
            *seg_done = done;
        }
        return MIERU_MUX_OK;
    }

    {
        int last_boundary = 1;

        while (copied < capacity && m->wire_head != NULL &&
               m->wire_head->should_fragment == 0) {
            mieru_mux_wire_node_t *node = m->wire_head;
            size_t available = node->len - node->offset;
            size_t take = capacity - copied;

            if (take > available) {
                take = available;
            }
            memcpy(out + copied, node->data + node->offset, take);
            node->offset += take;
            copied += take;
            m->pending_wire_bytes -= take;
            last_boundary = (node->offset == node->len) ? 1 : 0;
            if (node->offset == node->len) {
                wire_pop_node(m, node);
            }
        }
        *outlen = copied;
        if (should_fragment != NULL) {
            *should_fragment = 0;
        }
        if (seg_done != NULL) {
            *seg_done = last_boundary;
        }
    }
    return MIERU_MUX_OK;
}

int mieru_mux_open_session_resp(mieru_mux_t *m, uint32_t session_id,
                                uint8_t status_code,
                                uint8_t *out, size_t *outlen) {
    mieru_mux_session_entry_t *entry;
    int session_rc;
    int rc;

    if (m == NULL || session_id == 0 || outlen == NULL ||
        (*outlen != 0 && out == NULL)) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->failed) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    mux_enter(m);
    mux_refresh_time(m);
    entry = find_session_entry(m, session_id);
    if (entry == NULL) {
        rc = MIERU_MUX_ERR_NOT_FOUND;
    } else if (status_code != MIERU_SESSION_STATUS_OK) {
        session_rc = mieru_session_upstream_result(&entry->session,
                                                   status_code,
                                                   m->operation_now_ms);
        *outlen = 0;
        if (session_rc == MIERU_SESSION_ERR_UPSTREAM) {
            rc = fail_on_output_error(m, notify_session(m, entry));
        } else {
            rc = session_rc;
        }
    } else {
        rc = mieru_mux_drain_output(m, out, outlen);
        if (rc == MIERU_MUX_AGAIN) {
            rc = MIERU_MUX_OK;
        }
    }
    mux_leave(m);
    return rc;
}

int mieru_mux_session_upstream_result(mieru_mux_t *m,
                                      uint32_t session_id,
                                      uint8_t status_code) {
    mieru_mux_session_entry_t *entry;
    int session_rc;
    int rc;

    if (m == NULL || session_id == 0) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->failed) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    mux_enter(m);
    mux_refresh_time(m);
    entry = find_session_entry(m, session_id);
    if (entry == NULL) {
        rc = MIERU_MUX_ERR_NOT_FOUND;
    } else {
        session_rc = mieru_session_upstream_result(
            &entry->session, status_code, m->operation_now_ms);
        rc = fail_on_output_error(m, notify_session(m, entry));
        if (rc == MIERU_MUX_OK) {
            if (status_code != MIERU_SESSION_STATUS_OK &&
                session_rc == MIERU_SESSION_ERR_UPSTREAM) {
                rc = MIERU_MUX_OK;
            } else if (session_rc == MIERU_SESSION_DROPPED) {
                rc = MIERU_MUX_DROPPED;
            } else if (session_rc != MIERU_SESSION_OK) {
                rc = MIERU_MUX_ERR_STATE;
            }
        }
    }
    mux_leave(m);
    return rc;
}

int mieru_mux_session_write(mieru_mux_t *m, uint32_t session_id,
                            const uint8_t *data, size_t len,
                            uint8_t *out, size_t *outlen) {
    mieru_mux_session_entry_t *entry;
    int session_rc = MIERU_SESSION_OK;
    int rc;

    if (m == NULL || session_id == 0 || outlen == NULL ||
        (len != 0 && data == NULL) || (*outlen != 0 && out == NULL)) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->failed) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    mux_enter(m);
    mux_refresh_time(m);
    entry = find_session_entry(m, session_id);
    if (entry == NULL) {
        rc = MIERU_MUX_ERR_NOT_FOUND;
    } else {
        if (len != 0) {
            session_rc = mieru_session_queue_upstream_data(
                &entry->session, data, len, 0,
                m->operation_now_ms);
        }
        if (session_rc == MIERU_SESSION_OK) {
            if (len && m->handler.on_account)
                m->handler.on_account(m->handler.ctx, m->authenticated_user->name,
                                       0, len);
            rc = fail_on_output_error(m, notify_session(m, entry));
            if (rc == MIERU_MUX_OK) {
                rc = mieru_mux_drain_output(m, out, outlen);
                if (rc == MIERU_MUX_AGAIN) {
                    rc = MIERU_MUX_OK;
                }
            } else {
                *outlen = 0;
            }
        } else if (session_rc == MIERU_SESSION_DROPPED) {
            rc = MIERU_MUX_DROPPED;
            *outlen = 0;
        } else if (session_rc == MIERU_SESSION_ERR_NOMEM) {
            rc = MIERU_MUX_ERR_NOMEM;
            *outlen = 0;
        } else if (session_rc == MIERU_SESSION_ERR_LIMIT) {
            rc = MIERU_MUX_ERR_LIMIT;
            *outlen = 0;
        } else {
            rc = MIERU_MUX_ERR_STATE;
            *outlen = 0;
        }
    }
    mux_leave(m);
    return rc;
}

const char *mieru_mux_session_user(mieru_mux_t *m, uint32_t session_id) {
    return m && m->authenticated_user && find_session_entry(m, session_id)
           ? m->authenticated_user->name : NULL;
}

int mieru_mux_close_session(mieru_mux_t *m, uint32_t session_id) {
    return mieru_mux_close_session_with_status(m, session_id,
                                               MIERU_SESSION_STATUS_OK);
}

int mieru_mux_close_session_with_status(mieru_mux_t *m, uint32_t session_id,
                                       uint8_t status) {
    mieru_mux_session_entry_t *entry;
    int session_rc;
    int rc;

    if (m == NULL || session_id == 0) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->failed) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    mux_enter(m);
    mux_refresh_time(m);
    entry = find_session_entry(m, session_id);
    if (entry == NULL) {
        rc = MIERU_MUX_ERR_NOT_FOUND;
    } else {
        session_rc = mieru_session_close(&entry->session,
                                         status,
                                         m->operation_now_ms);
        rc = fail_on_output_error(m, notify_session(m, entry));
        if (rc == MIERU_MUX_OK) {
            if (session_rc == MIERU_SESSION_DROPPED) {
                rc = MIERU_MUX_DROPPED;
            } else if (session_rc != MIERU_SESSION_OK) {
                rc = MIERU_MUX_ERR_STATE;
            }
        }
    }
    mux_leave(m);
    return rc;
}

int mieru_mux_tick(mieru_mux_t *m, uint64_t now_ms) {
    mieru_mux_session_entry_t *entry;
    int rc = MIERU_MUX_OK;

    if (m == NULL) {
        return MIERU_MUX_ERR_INVALID;
    }
    if (m->failed) {
        return MIERU_MUX_ERR_PROTOCOL;
    }
    mux_enter(m);
    mux_refresh_time(m);
    m->operation_now_ms = now_ms;
    for (entry = m->sessions_head; entry != NULL; entry = entry->next) {
        (void)mieru_session_tick(&entry->session, now_ms);
        rc = fail_on_output_error(m, notify_session(m, entry));
        if (rc != MIERU_MUX_OK) {
            break;
        }
    }
    mux_leave(m);
    return rc;
}

size_t mieru_mux_session_count(const mieru_mux_t *m) {
    return m == NULL ? 0 : m->session_count;
}

int mieru_mux_failed(const mieru_mux_t *m) {
    return m != NULL && m->failed;
}
