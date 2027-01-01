/* Server-side mieru v3.36 StreamUnderlay multiplexer for one downstream TCP
 * connection. The implementation owns no socket and uses only libc plus other
 * mieru core headers; nginx integration supplies bytes and drains wire output.
 */
#ifndef MIERU_MUX_H
#define MIERU_MUX_H

#include <stddef.h>
#include <stdint.h>

#include "mieru_replay_shm.h"
#include "mieru_session.h"
#include "mieru_traffic_pattern.h"
#include "mieru_user.h"

#define MIERU_MUX_METADATA_WIRE_LEN       48U
#define MIERU_MUX_FIRST_METADATA_WIRE_LEN 72U
#define MIERU_MUX_MAX_PLAINTEXT_PAYLOAD   MIERU_MAX_PAYLOAD
/* Low-entropy mode 32 can expand a 32764-byte ciphertext body to 65528 bytes;
 * the unchanged AEAD tag follows it. */
#define MIERU_MUX_MAX_WIRE_PAYLOAD        (UINT16_MAX + MIERU_TAG_LEN)
#define MIERU_MUX_MAX_BUFFERED_BYTES      \
    (MIERU_MUX_FIRST_METADATA_WIRE_LEN + MIERU_MUX_MAX_WIRE_PAYLOAD)
#define MIERU_MUX_MAX_PENDING_OUTPUT_BYTES (4U * 1024U * 1024U)
#define MIERU_MUX_MAX_SESSIONS             4096U

#define MIERU_MUX_OK               0
#define MIERU_MUX_AGAIN            1
#define MIERU_MUX_DROPPED          2
#define MIERU_MUX_ERR_INVALID     (-1)
#define MIERU_MUX_ERR_PROTOCOL    (-2)
#define MIERU_MUX_ERR_NOMEM       (-3)
#define MIERU_MUX_ERR_LIMIT       (-4)
#define MIERU_MUX_ERR_NOT_FOUND   (-5)
#define MIERU_MUX_ERR_STATE       (-6)
#define MIERU_MUX_ERR_OUTPUT      (-7)

typedef struct mieru_mux mieru_mux_t;

typedef struct {
    /* on_open_session runs only after a complete CONNECT request is parsed.
     * The same borrowed session is then available from mieru_mux_accept(), and
     * its target/has_target fields are already committed. */
    void (*on_open_session)(mieru_mux_t *m, uint32_t session_id,
                            const mieru_socks_request_t *req, void *ctx);
    /* data is valid only until this callback returns. */
    void (*on_session_data)(mieru_mux_t *m, uint32_t session_id,
                            const uint8_t *data, size_t len, void *ctx);
    void (*on_close_session)(mieru_mux_t *m, uint32_t session_id,
                             uint8_t status, void *ctx);
    void (*on_protocol_error)(mieru_mux_t *m, void *ctx);
    void *ctx;
    /* Authenticated open admission, before any open response or SOCKS read.
     * Exactly 1 rejects with quota status; all other results allow (fail-open).
     * Rejection is a normal protocol close, not an input error. */
    int (*on_admit_session)(mieru_mux_t *m, uint32_t session_id, void *ctx);
    /* Accepted plaintext only, including SOCKS, excluding wire framing. */
    void (*on_account)(void *ctx, const char *user, uint64_t up, uint64_t down);
} mieru_mux_handler_t;

/* users is borrowed and must outlive the mux. Replay checks use the worker
 * process default installed through mieru_replay_shm_set_default(); their
 * timestamps remain in CLOCK_MONOTONIC seconds. Protocol timestamps and key
 * derivation independently use the TIME_UTC wall clock. mtu is retained for
 * the nginx-facing connection descriptor; StreamTransport data fragments are
 * bounded by 32768 independently of MTU, matching Go maxFragmentSizeInternal. */
mieru_mux_t *mieru_mux_new(mieru_user_table_t *users,
                           int hint_mandatory, uint16_t mtu);
void mieru_mux_free(mieru_mux_t *m);
int mieru_mux_set_handler(mieru_mux_t *m,
                          const mieru_mux_handler_t *handler);
/* Configure traffic pattern before any output has been serialized (i.e.
 * before the send cipher is initialized). tp == NULL restores legacy default.
 * Returns MIERU_MUX_ERR_STATE once output serialization has started. */
int mieru_mux_set_traffic_pattern(mieru_mux_t *m,
                                  const mieru_traffic_pattern_t *tp);

/* Test/vector two-clock override. unix_sec is TIME_UTC wall time and is used
 * only for protocol timestamps/key windows. now_ms is monotonic time for
 * session deadlines and replay; replay checks receive the derived
 * now_sec = now_ms / 1000 value and both values must be nondecreasing in their
 * respective domains. Never derive now_ms from unix_sec. Production callers
 * normally leave this unset: the mux samples timespec_get(TIME_UTC) and
 * clock_gettime(CLOCK_MONOTONIC) separately. */
int mieru_mux_set_time(mieru_mux_t *m, uint64_t unix_sec,
                       uint64_t now_ms);

/* Callbacks may reenter accept/output/session-control APIs. They MUST NOT
 * reenter mieru_mux_input(), call mieru_mux_free(), or call
 * mieru_session_destroy() on a value returned by accept. Closed sessions are
 * marked during dispatch and reclaimed only after the outermost callback and
 * session operation return. */
int mieru_mux_input(mieru_mux_t *m, const uint8_t *data, size_t len);

/* Return the next newly opened session as a borrowed pointer, or NULL. The
 * target is available as session->target and is bounded by target.host_len.
 * The mux remains the sole owner and may reclaim it after a later close. */
mieru_session_t *mieru_mux_accept(mieru_mux_t *m);

/* Output is connection-global because one implicit nonce sequence is shared by
 * all sessions. pending_output_size reports bytes already serialized but not
 * drained. drain_output copies at most the input value of *outlen, consumes
 * those bytes, and writes the copied count back. A zero capacity is a query and
 * consumes nothing. */
size_t mieru_mux_pending_output_size(const mieru_mux_t *m);
int mieru_mux_drain_output(mieru_mux_t *m, uint8_t *out,
                           size_t *outlen);

/* Inspect or drain serialized wire output with TCP fragment boundaries.
 * peek_output_segment returns MIERU_MUX_AGAIN when the queue is empty and
 * leaves outputs unchanged. drain_output_segment never crosses a fragment
 * node boundary in either direction: a fragment node is drained alone, and a
 * run of non-fragment nodes stops before the next fragment node. A zero
 * capacity is a non-consuming query when the queue is non-empty (or returns
 * MIERU_MUX_OK with *outlen=0 when empty and capacity is 0). */
int mieru_mux_peek_output_segment(const mieru_mux_t *m, size_t *seg_len,
                                  int *should_fragment);
int mieru_mux_drain_output_segment(mieru_mux_t *m, uint8_t *out,
                                   size_t *outlen, int *should_fragment,
                                   int *seg_done);

/* The open response is queued after successful admission, before
 * on_open_session/dial. This compatibility helper drains connection output;
 * status_code != 0 instead performs a silent upstream failure and adds no new
 * wire. Already serialized response bytes remain queued because dropping them
 * would create a gap in the connection-wide implicit nonce sequence. The
 * expected MIERU_SESSION_ERR_UPSTREAM transition is normalized to success;
 * other session-layer results are returned unchanged. status 0 does not mark
 * the dial successful. */
int mieru_mux_open_session_resp(mieru_mux_t *m, uint32_t session_id,
                                uint8_t status_code,
                                uint8_t *out, size_t *outlen);
/* Complete the asynchronous dial. Nonzero status is a silent error close. */
int mieru_mux_session_upstream_result(mieru_mux_t *m,
                                      uint32_t session_id,
                                      uint8_t status_code);

/* Queue upstream plaintext, split into <=32768-byte data segments (<=32764
 * when low-entropy mode 32 is active), serialize
 * all currently eligible output, then drain at most the input *outlen bytes.
 * data==NULL is valid only when len==0 and can be used as a drain operation. */
int mieru_mux_session_write(mieru_mux_t *m, uint32_t session_id,
                            const uint8_t *data, size_t len,
                            uint8_t *out, size_t *outlen);
/* Start graceful close. Wire output is serialized immediately and retrieved
 * with drain_output or a zero-length session_write. */
int mieru_mux_close_session(mieru_mux_t *m, uint32_t session_id);
int mieru_mux_close_session_with_status(mieru_mux_t *m, uint32_t session_id,
                                       uint8_t status);
/* Borrowed authenticated connection owner, NULL for unknown session. */
const char *mieru_mux_session_user(mieru_mux_t *m, uint32_t session_id);

/* Drive the session SOCKS and one-second graceful-close deadlines. now_ms is
 * in the same monotonic millisecond domain described above. */
int mieru_mux_tick(mieru_mux_t *m, uint64_t now_ms);

/* Introspection used by core tests and connection cleanup. */
size_t mieru_mux_session_count(const mieru_mux_t *m);
int mieru_mux_failed(const mieru_mux_t *m);

#endif /* MIERU_MUX_H */
