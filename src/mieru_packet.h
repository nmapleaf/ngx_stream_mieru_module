/* UDP wire codec and server dispatcher. libc only; one event-loop owner. */
#ifndef MIERU_PACKET_H
#define MIERU_PACKET_H
#include <stddef.h>
#include <stdint.h>
#include "mieru_user.h"
#include "mieru_usession.h"
#include "mieru_segment.h"
#include "mieru_traffic_pattern.h"

#define MIERU_PACKET_HEADER_LEN 72
#define MIERU_PACKET_MAX_LEN 66000

typedef struct mieru_packet mieru_packet_t;
/* Glue converts sockaddr to network-order IP bytes and host-order port/zone.
 * family is 4 or 6. IPv4 occupies ip[0:4]; unused bytes are ignored.
 * IPv4-mapped IPv6 normalizes to IPv4. Zone participates in remote equality
 * and replay tagging, but never in the IP-only source cache key. */
typedef struct {
    uint8_t family, ip[16];
    uint16_t port;
    uint32_t zone;
} mieru_packet_addr_t;

typedef struct {
    int mtu;
    int hint_mandatory;
    /* Borrowed immutable-generation table; must outlive packet. Reload must
     * replace the whole packet instance, not mutate the published table. */
    mieru_user_table_t *users;
    /* output is replaced by packet's encoder/send callback; closed and jitter
     * retain this config's original ctx. closed also fires once before local
     * idle/free teardown (the session may still be live then), never after free. */
    mieru_usession_config_t session;
    /* send returns 0 on success, -1 on failure; datagram/address borrowed.
     * ready runs after attach, before open input/response. It may reject via
     * usession_close_with_status; it must not otherwise drive/free the session.
     * No callback may reenter/destroy packet. Session ownership remains with
     * packet until sweep/free. user is borrowed for the callback only. */
    int (*send)(void *ctx, const mieru_packet_addr_t *,
                const uint8_t *, size_t);
    void (*ready)(void *ctx, uint32_t id, mieru_usession_t *, const char *user);
    void *ctx;
    /* Resolved traffic pattern; zero-init leaves enabled == 0 (legacy).
     * Value-copied by mieru_packet_new, so caller storage need not persist. */
    mieru_traffic_pattern_t traffic_pattern;
} mieru_packet_config_t;

mieru_packet_t *mieru_packet_new(const mieru_packet_config_t *cfg);
void mieru_packet_free(mieru_packet_t *pk);
/* Refresh both clocks before application writes/advance/encode. now_us is
 * nonnegative, monotonic, with a fixed epoch (nginx uses absolute
 * CLOCK_MONOTONIC, shared with TCP replay); unix_sec is wall time for
 * key windows/metadata only. Replay and cache use monotonic time exclusively. */
void mieru_packet_set_time(mieru_packet_t *pk, int64_t now_us, uint64_t unix_sec);
/* Return values (not a blanket local-error indicator):
 *  1: delivered to an existing session; sent the unknown-session close
 *     request for data; or sent a close response for an authenticated
 *     close request of a closed or unknown session.
 *  0: silently dropped/ignored (including authentication/parse failures and
 *     scratch/plaintext allocation failures during decoding), or rejected by
 *     an existing session's input. Existing-session internal allocation/output
 *     failures terminate that session via session.closed; they do not return -1.
 * -1: invalid arguments (NULL pk/wire/src, unsupported address family, backward
 *     monotonic time); new-session allocation/creation/attach/initial-input
 *     failure; or close-request/close-response encoding/allocation/send failure.
 * Glue must observe session.closed as well as this return value.
 * Short datagrams bypass replay; every other valid-input datagram records before
 * decrypt. Invalid arguments return before replay. */
int mieru_packet_input(mieru_packet_t *pk, const uint8_t *wire, size_t len,
    const mieru_packet_addr_t *src, int64_t now_us, uint64_t unix_sec);
/* Stateless decode only (no direction check, replay, discovery or dispatch).
 * On success out->payload is allocated, out->block is NULL. Caller frees
 * payload. On failure out is unchanged. Accepts both directions for vectors. */
int mieru_packet_decode_seg(const mieru_cipher_t *block,
    const uint8_t *wire, size_t len, uint32_t now_min, mieru_useg_node_t *out);
/* Fresh metadata nonce each call. seg->block takes precedence over registry.
 * Returns bytes or -1; output is unchanged on failure; segment is unchanged.
 * Stable lengths must agree: plain=payload_len=extracted_payload_len (LE),
 * wire_payload_len=encoded length (LE) or payload_len (ordinary). Fresh LE
 * mask is prepared each send. Empty LE encode rejects; empty LE decode accepts. */
ptrdiff_t mieru_packet_encode_seg(mieru_packet_t *pk,
    const mieru_useg_node_t *seg, uint8_t *out, size_t out_max);
void mieru_packet_sweep(mieru_packet_t *pk, int64_t now_us);
/* Timer driver for reliability; does not sweep or acquire application data. */
void mieru_packet_advance(mieru_packet_t *pk, int64_t now_us, uint64_t unix_sec);
int64_t mieru_packet_next_deadline_us(const mieru_packet_t *pk);
mieru_usession_t *mieru_packet_session(mieru_packet_t *pk, uint32_t id);
size_t mieru_packet_session_count(const mieru_packet_t *pk);
const char *mieru_packet_session_user(const mieru_packet_t *pk, uint32_t id);
#endif
