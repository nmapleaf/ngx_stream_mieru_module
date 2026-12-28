/* Reliable UDP server session; libc only, single event-loop owner. */
#ifndef MIERU_USESSION_H
#define MIERU_USESSION_H
#include <stddef.h>
#include <stdint.h>
#include "mieru_useg.h"

typedef struct mieru_usession mieru_usession_t;
enum { MIERU_USESSION_INIT, MIERU_USESSION_ATTACHED,
       MIERU_USESSION_ESTABLISHED, MIERU_USESSION_CLOSED };
enum { MIERU_USESSION_ERROR = -1, MIERU_USESSION_EAGAIN = -2 };
typedef struct {
    int (*output)(void *ctx, const mieru_useg_node_t *seg);
    void (*closed)(void *ctx, mieru_usession_t *s, int reason);
    int (*jitter_ms)(void *ctx); /* [-1000,1000]; NULL means zero jitter. */
    void *ctx;
    uint8_t low_entropy_enabled, low_entropy_mode, low_entropy_mask_rotation;
} mieru_usession_config_t;
/* Callbacks borrow their arguments only for the call. They must not reenter
 * or destroy the session; closed notification is deferred ownership-wise:
 * the caller may free the session after the driving API returns.
 * All now_us arguments use the same monotonic epoch (no clock syscalls).
 * new starts INIT; attach binds the already-authenticated packet transport.
 */
mieru_usession_t *mieru_usession_new(uint32_t id, int mtu,
    const mieru_usession_config_t *config, int64_t now_us);
void mieru_usession_free(mieru_usession_t *s);
int mieru_usession_attach(mieru_usession_t *s);
int mieru_usession_state(const mieru_usession_t *s);
/* input copies plaintext payload; never takes ownership of seg. Invalid
 * protocol/id/payload returns ERROR without changing the session. */
int mieru_usession_input(mieru_usession_t *s,
    const mieru_useg_node_t *seg, int64_t now_us);
/* Nonblocking: bytes accepted/read, ERROR, or EAGAIN. Write splits into
 * <=32KiB chunks and may return a positive short count; retry the remainder.
 * Read returns zero only for EOF (or len==0); read-after-close is allowed. */
ptrdiff_t mieru_usession_write(mieru_usession_t *s,
    const uint8_t *data, size_t len, int64_t now_us);
ptrdiff_t mieru_usession_read(mieru_usession_t *s, uint8_t *buf, size_t len);
/* Glue calls advance after input, write, and timer expiry. Deadlines may be
 * <=now: Go's scan stores PRE-retransmission deadlines intentionally. Glue
 * must schedule such deadlines asynchronously, never busy-loop inline. */
void mieru_usession_advance(mieru_usession_t *s, int64_t now_us);
int64_t mieru_usession_next_deadline_us(const mieru_usession_t *s);
/* reason==0: graceful close; nonzero: force/error close. */
void mieru_usession_close(mieru_usession_t *s, int reason, int64_t now_us);
/* Same close mechanics with an explicit client-visible session status. */
void mieru_usession_close_with_status(mieru_usession_t *s, int reason,
    uint8_t status, int64_t now_us);
uint32_t mieru_usession_next_send(const mieru_usession_t *s);
int mieru_usession_has_unread(const mieru_usession_t *s);
void mieru_usession_discard_unread(mieru_usession_t *s);
uint32_t mieru_usession_send_window(const mieru_usession_t *s);
uint32_t mieru_usession_receive_window(const mieru_usession_t *s);
int mieru_usession_idle(const mieru_usession_t *s, int64_t now_us);
#endif
