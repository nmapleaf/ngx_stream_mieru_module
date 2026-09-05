#ifndef MIERU_CUBIC_H
#define MIERU_CUBIC_H

#include <stdint.h>

#define MIERU_CUBIC_SLOW_START 0
#define MIERU_CUBIC_NORMAL     1

/* Single event-loop owner. Inject UnixMicro()/1e6-compatible seconds. */
typedef struct {
    uint32_t min_window, max_window;
    int mode;
    uint32_t cwnd, w_max, accumulated_acks;
    double last_reduction_sec;
} mieru_cubic_t;

/* Returns -1 for minw > maxw, leaving the object unchanged. */
int      mieru_cubic_init(mieru_cubic_t *c, uint32_t minw, uint32_t maxw);
uint32_t mieru_cubic_on_ack(mieru_cubic_t *c, double now_sec);
uint32_t mieru_cubic_on_loss(mieru_cubic_t *c, double now_sec);
uint32_t mieru_cubic_on_timeout(mieru_cubic_t *c);

#endif
