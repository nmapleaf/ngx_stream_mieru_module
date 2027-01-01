/* Server-side mieru v3.36 stream session state machine.
 *
 * This component is event driven and owns no socket.  A mux feeds decrypted
 * stream segments into it, consumes plaintext destined for the upstream, and
 * drains plaintext protocol segments destined for the client.  It depends only
 * on libc and other mieru core headers; nginx integration is a later layer.
 *
 * The implementation intentionally follows the Go StreamTransport path.  TCP
 * already supplies ordering, so packet-transport receive reordering,
 * cumulative ACK processing, window gating, heartbeat ACKs, and idle session
 * expiry do not belong here.
 */
#ifndef MIERU_SESSION_H
#define MIERU_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "mieru_segment.h"
#include "mieru_socks.h"

#define MIERU_SESSION_QUEUE_CAPACITY          4096U
#define MIERU_SESSION_SOCKS_REQUEST_MAX        262U
#define MIERU_SESSION_SOCKS_READ_TIMEOUT_MS UINT64_C(10000)
#define MIERU_SESSION_CLOSE_FLUSH_TIMEOUT_MS UINT64_C(1000)

/* Nonnegative results are not fatal to the caller. */
#define MIERU_SESSION_OK             0
#define MIERU_SESSION_DROPPED        1 /* duplicate or already-closed input */
#define MIERU_SESSION_AGAIN          2 /* requested queue is empty */

#define MIERU_SESSION_ERR_INVALID   (-1)
#define MIERU_SESSION_ERR_PROTOCOL  (-2)
#define MIERU_SESSION_ERR_STATE     (-3)
#define MIERU_SESSION_ERR_NOMEM     (-4)
#define MIERU_SESSION_ERR_LIMIT     (-5)
#define MIERU_SESSION_ERR_TIMEOUT   (-6)
#define MIERU_SESSION_ERR_UPSTREAM  (-7)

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

/* Hooks are notifications only.  Before invoking a hook, the session commits
 * all state and queue changes for that event.  A hook may therefore call
 * mieru_session_pop_output(), mieru_session_pop_data(), or
 * mieru_session_close() reentrantly.
 *
 * A hook MUST NOT destroy the session.  Destruction is owned by the mux layer,
 * which must defer reclamation until callback dispatch has returned. */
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

typedef struct mieru_session_output_queue mieru_session_output_queue_t;
typedef struct mieru_session_data_queue mieru_session_data_queue_t;

/* One plaintext segment for the mux to serialize and encrypt.  Stream data
 * keeps unack_seq at zero, as Go's nextRecv is not advanced on this path, and
 * snapshots window_size as 4096 minus the occupied receive FIFO slots when the
 * segment is queued.  Control segments leave both fields at zero. */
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
    /* Populated only for MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY. */
    uint8_t low_entropy_mode;
    uint16_t le_extracted_len;
    uint8_t low_entropy_mask_rotation;
} mieru_session_output_t;

/* One FIFO plaintext chunk.  Stream input does not reconstruct PDUs and does
 * not inspect the data metadata fragment field. */
typedef struct {
    uint8_t *data;
    size_t len;
} mieru_session_data_t;

struct mieru_session {
    uint32_t id;
    mieru_session_state_t state;
    uint32_t send_next_seq;

    /* Ordinary control and data outputs have independent FIFO capacities and
     * are merged by seq when drained.  urgent_outgoing holds at most one
     * closeSessionResponse, the only segment allowed to bypass seq order. */
    mieru_session_output_queue_t *urgent_outgoing;
    mieru_session_output_queue_t *control_outgoing;
    mieru_session_output_queue_t *outgoing;
    mieru_session_data_queue_t *delivered;

    uint64_t socks_started_ms;
    uint64_t close_started_ms;
    uint8_t socks_buffer[MIERU_SESSION_SOCKS_REQUEST_MAX];
    size_t socks_buffer_len;
    /* Application bytes consumed, including failed/partial SOCKS requests.
     * Unsigned deltas let the mux account independently of parser results. */
    uint64_t upload_consumed;

    mieru_socks_request_t target;
    int has_target;
    int open_received;
    int connect_notified;
    int upstream_result_received;
    int upstream_ready;
    uint8_t status_code;
    int last_error;

    mieru_session_callbacks_t callbacks;

    /* Internal lifecycle flags; public only because task 9 requires a concrete
     * session structure.  Callers must not modify them. */
    int close_requested;
    int close_request_sent;
    int remote_close_seen;
    int upstream_close_notified;

    uint8_t low_entropy_enabled;
    uint8_t low_entropy_mode;
    uint8_t low_entropy_mask_rotation;
    int client_use_low_entropy;
};

/* Configure outbound low entropy. enabled == 0 disables and clears the send
 * config. enabled != 0 requires mode in {1,2,3} (4 is normalized to 3) and a
 * valid mask_rotation (<=15 or a multiple of 16 up to 240). On failure returns
 * MIERU_SESSION_ERR_INVALID and leaves the session unchanged. */
int mieru_session_set_low_entropy(mieru_session_t *s, uint8_t enabled,
                                  uint8_t mode, uint8_t mask_rotation);

/* id 0 is reserved by the protocol.  On success the state is OPENING and the
 * urgent-output, control-output, data-output, and receive FIFO queues are
 * initialized.  initial_now_ms is accepted for a uniform event API; stream
 * sessions have no creation-time idle deadline. */
int mieru_session_init(mieru_session_t *s, uint32_t id,
                       uint64_t initial_now_ms,
                       const mieru_session_callbacks_t *callbacks);
void mieru_session_destroy(mieru_session_t *s); /* NULL-safe after init */

/* The first legal openSessionRequest is acknowledged immediately with a
 * status-0 openSessionResponse and moves the protocol state to ESTABLISHED.
 * SOCKS bytes may be empty or partial; they are accumulated from the open
 * payload and later data payloads for at most 10 seconds.  A duplicate open is
 * ignored completely and never starts another connect attempt. */
int mieru_session_handle_open(mieru_session_t *s,
                              const mieru_session_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms);

/* Complete the asynchronous dial started by on_upstream_connect.  status 0 is
 * success and emits nothing.  Any nonzero result is an error close: queued
 * output is discarded and no failure/status segment is generated. */
int mieru_session_upstream_result(mieru_session_t *s, uint8_t status_code,
                                  uint64_t now_ms);

/* Input plaintext in TCP arrival order.  seq, unack_seq, window_size, and
 * fragment are packet-path metadata and are ignored here.  Before the SOCKS
 * request completes, bytes extend that request; afterward each payload is
 * appended directly to the readable FIFO. */
int mieru_session_handle_data(mieru_session_t *s,
                              const mieru_data_meta_t *meta,
                              const uint8_t *payload, size_t payload_len,
                              uint64_t now_ms);

/* A valid client-to-server ACK is a no-op on StreamTransport. */
int mieru_session_handle_ack(mieru_session_t *s,
                             const mieru_data_meta_t *meta,
                             uint64_t now_ms);
int mieru_session_handle_close(mieru_session_t *s,
                               const mieru_session_meta_t *meta,
                               uint64_t now_ms);

/* Queue plaintext read from the upstream.  Input is split into max-PDU chunks
 * (32768) and then into max_fragment_payload pieces; 0 selects 32768, or 32764
 * per piece when low-entropy mode 32 is active and peer uses low entropy.  Sending
 * retains Go writeChunk's n-1..0 fragment countdown and snapshots the current
 * receive FIFO capacity into each data segment's window_size. */
int mieru_session_queue_upstream_data(mieru_session_t *s,
                                      const uint8_t *data, size_t len,
                                      size_t max_fragment_payload,
                                      uint64_t now_ms);

/* Graceful close queues closeSessionRequest in global seq order and does not
 * wait for a response.  The session closes after that request and all accepted
 * output have been popped; tick provides a one-second fallback that discards
 * anything still pending.  Tick also enforces the 10-second SOCKS read
 * deadline, but performs no idle or heartbeat processing. */
int mieru_session_close(mieru_session_t *s, uint8_t status_code,
                        uint64_t now_ms);
int mieru_session_tick(mieru_session_t *s, uint64_t now_ms);

/* Queue consumers.  A best-effort closeSessionResponse drains first; all
 * other output is merged globally by seq while retaining each FIFO's capacity.
 * On AGAIN, out/data are unchanged.  Successful pop transfers payload
 * ownership to the caller. */
int mieru_session_pop_output(mieru_session_t *s,
                             mieru_session_output_t *out,
                             uint64_t now_ms);
void mieru_session_output_release(mieru_session_output_t *out);
int mieru_session_pop_data(mieru_session_t *s, mieru_session_data_t *data);
void mieru_session_data_release(mieru_session_data_t *data);

size_t mieru_session_output_count(const mieru_session_t *s);
size_t mieru_session_data_count(const mieru_session_t *s);

#endif /* MIERU_SESSION_H */
