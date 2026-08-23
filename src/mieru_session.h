/* Server-side mieru v3.36 session state machine.
 *
 * This component is event driven and owns no socket.  A mux feeds decrypted
 * metadata and plaintext payloads into it, consumes plaintext destined for the
 * upstream, and drains plaintext protocol segments destined for the client.
 * It depends only on libc and other mieru core headers; nginx integration is a
 * later layer.
 *
 * Server state transitions (the Go goroutine/channel loops are flattened into
 * explicit calls):
 *
 *   init                         -> OPENING
 *   valid openSessionRequest     -> OPENING (on_upstream_connect notification)
 *   upstream_result(status=0)    -> ESTABLISHED + openSessionResponse
 *   local close / session error  -> CLOSING + closeSessionRequest
 *   remote closeSessionRequest   -> CLOSING + closeSessionResponse
 *   close response received, or
 *   queued close response drained -> CLOSED
 *
 * v1 deliberately has no retransmission/congestion-control send buffer.  The
 * peer window is still carried and a zero window gates new s2c data dequeue;
 * ACK/unack fields retain their cumulative protocol meaning so a later packet
 * transport can add sliding-window machinery without changing this API.
 */
#ifndef MIERU_SESSION_H
#define MIERU_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "mieru_segment.h"
#include "mieru_socks.h"

#define MIERU_SESSION_QUEUE_CAPACITY       4096U
#define MIERU_SESSION_INITIAL_PEER_WINDOW  16U
#define MIERU_SESSION_HEARTBEAT_INTERVAL_MS UINT64_C(5000)
#define MIERU_SESSION_IDLE_TIMEOUT_MS       UINT64_C(60000)

/* Nonnegative results are not fatal to the caller. */
#define MIERU_SESSION_OK             0
#define MIERU_SESSION_DROPPED        1 /* duplicate / already-closed input */
#define MIERU_SESSION_AGAIN          2 /* queue empty or peer window is zero */
#define MIERU_SESSION_IDLE           3 /* tick initiated idle close */

#define MIERU_SESSION_ERR_INVALID   (-1)
#define MIERU_SESSION_ERR_PROTOCOL  (-2)
#define MIERU_SESSION_ERR_STATE     (-3)
#define MIERU_SESSION_ERR_NOMEM     (-4)
#define MIERU_SESSION_ERR_LIMIT     (-5)
#define MIERU_SESSION_ERR_IDLE      (-6)

typedef enum {
    MIERU_SESSION_OPENING,
    MIERU_SESSION_ESTABLISHED,
    MIERU_SESSION_CLOSING,
    MIERU_SESSION_CLOSED
} mieru_session_state_t;

typedef enum {
    MIERU_SESSION_STATUS_OK = 0,
    MIERU_SESSION_STATUS_QUOTA_EXHAUSTED = 1
} mieru_session_status_t;

struct mieru_session;
typedef struct mieru_session mieru_session_t;

/* Hooks are notifications only.  The connect hook starts an asynchronous dial;
 * its completion is reported with mieru_session_upstream_result().  Data is
 * also retained in the delivery queue, so a callback may consume it with
 * mieru_session_pop_data().  Callbacks must not destroy the session. */
typedef struct {
    void (*on_upstream_connect)(mieru_session_t *s,
                                const mieru_socks_request_t *target,
                                void *ctx);
    void (*on_upstream_data)(mieru_session_t *s, const uint8_t *data,
                             size_t len, void *ctx);
    void (*on_upstream_close)(mieru_session_t *s, uint8_t status_code,
                              void *ctx);
    void (*on_session_error)(mieru_session_t *s, int error, void *ctx);
    void *ctx;
} mieru_session_callbacks_t;

/* Opaque queue implementations; pointers are exposed to preserve the task-9
 * session layout while keeping list nodes private to mieru_session.c. */
typedef struct mieru_segment_queue mieru_segment_queue_t;
typedef struct mieru_session_output_queue mieru_session_output_queue_t;
typedef struct mieru_session_data_queue mieru_session_data_queue_t;

/* One plaintext segment for the mux to serialize/encrypt.  protocol selects
 * session metadata (2..5) or data/ACK metadata (7/9).  For data/ACK,
 * unack_seq/window_size are refreshed when the item is popped.  The caller owns
 * payload after a successful pop and releases it with output_release(). */
typedef struct {
    uint8_t protocol;
    uint32_t session_id;
    uint32_t seq;
    uint32_t unack_seq;
    uint16_t window_size;
    uint8_t fragment;
    uint8_t status_code;
    uint8_t *payload;
    size_t payload_len;
} mieru_session_output_t;

/* One reassembled plaintext PDU delivered in sequence order. */
typedef struct {
    uint8_t *data;
    size_t len;
} mieru_session_data_t;

struct mieru_session {
    uint32_t id;
    mieru_session_state_t state;
    uint32_t recv_next_seq; /* next c2s sequence expected */
    uint32_t send_next_seq; /* next s2c sequence allocated */
    uint32_t recv_unack;    /* next c2s seq advertised as unacknowledged */
    uint32_t peer_unack;    /* peer says all s2c seq < this are acknowledged */
    uint16_t peer_window;
    uint16_t self_window;

    mieru_segment_queue_t *pending;
    mieru_session_output_queue_t *outgoing;
    mieru_session_data_queue_t *delivered;

    uint64_t last_active_ms; /* last valid inbound segment, as in Go lastRXTime */
    uint64_t last_tx_ms;
    uint64_t idle_timeout_ms;

    mieru_socks_request_t target;
    int has_target;
    int open_received;
    uint8_t status_code;
    int last_error;

    mieru_session_callbacks_t callbacks;

    /* Internal lifecycle flags; public only because the task requires a
     * concrete session structure.  Callers must not modify them. */
    int keepalive_queued;
    int close_after_flush;
    int upstream_close_notified;
};

/* id 0 is reserved by the protocol.  On success all queues are initialized,
 * peer_window=16, self_window=4096, and both clocks are initial_now_ms. */
int mieru_session_init(mieru_session_t *s, uint32_t id,
                       uint64_t initial_now_ms,
                       const mieru_session_callbacks_t *callbacks);
void mieru_session_destroy(mieru_session_t *s); /* NULL-safe after init */

/* Server open path.  payload must be exactly one complete SOCKS5 request:
 * trailing bytes are rejected because v1 has no early data.  Only CONNECT is
 * accepted here; every other parsed command enters the session-error path.
 * MIERU_SOCKS_ERR_NEED_MORE is fatal here because segment payload is complete. */
int mieru_session_handle_open(mieru_session_t *s,
                              const mieru_session_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms);

/* Complete the asynchronous connect requested by the open callback.  A status
 * 0 response establishes the session; nonzero status queues the response and
 * enters CLOSING. */
int mieru_session_upstream_result(mieru_session_t *s, uint8_t status_code,
                                  uint64_t now_ms);

/* Input plaintext data after metadata/low-entropy decoding.  Go writeChunk
 * gives every fragment its own increasing seq and uses a countdown fragment
 * number (n-1 ... 0); delivery occurs only when the complete contiguous run is
 * available.  Duplicate seq values are dropped without replacing first data. */
int mieru_session_handle_data(mieru_session_t *s,
                              const mieru_data_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms);
int mieru_session_handle_ack(mieru_session_t *s,
                             const mieru_data_meta_t *meta,
                             uint64_t now_ms);
int mieru_session_handle_close(mieru_session_t *s,
                               const mieru_session_meta_t *meta,
                               uint64_t now_ms);

/* Queue plaintext read from the upstream.  Input is split into max-PDU chunks
 * (32768) and then into max_fragment_payload pieces; 0 selects 32768.  Fragment
 * numbers count down to zero exactly like Go writeChunk. */
int mieru_session_queue_upstream_data(mieru_session_t *s,
                                      const uint8_t *data, size_t len,
                                      size_t max_fragment_payload,
                                      uint64_t now_ms);

/* Graceful local close and timer processing.  Heartbeats are ACK s2c segments
 * after >5s without output.  Idle is based only on inbound activity and fires
 * after >idle_timeout_ms (default 60s), matching Go's strict comparisons. */
int mieru_session_close(mieru_session_t *s, uint8_t status_code,
                        uint64_t now_ms);
int mieru_session_tick(mieru_session_t *s, uint64_t now_ms);

/* Queue consumers.  On AGAIN, out/data are unchanged. */
int mieru_session_pop_output(mieru_session_t *s,
                             mieru_session_output_t *out,
                             uint64_t now_ms);
void mieru_session_output_release(mieru_session_output_t *out);
int mieru_session_pop_data(mieru_session_t *s, mieru_session_data_t *data);
void mieru_session_data_release(mieru_session_data_t *data);

size_t mieru_session_pending_count(const mieru_session_t *s);
size_t mieru_session_output_count(const mieru_session_t *s);
size_t mieru_session_data_count(const mieru_session_t *s);

#endif /* MIERU_SESSION_H */
