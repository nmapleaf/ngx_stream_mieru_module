#ifndef MIERU_RTT_H
#define MIERU_RTT_H

#include <stdint.h>

/* Single event-loop owner; all durations are integer microseconds. */
typedef struct {
    int     has_measurement;
    int64_t min_rtt_us, latest_rtt_us, smoothed_rtt_us, mean_dev_us;
    int64_t max_ack_delay_us; /* Session periodic output interval: 1ms. */
    double  rto_multiplier;
} mieru_rtt_t;

void    mieru_rtt_init(mieru_rtt_t *r);
int64_t mieru_rtt_rto_us(const mieru_rtt_t *r);
/* Nonpositive samples and the INT64_MAX infinity sentinel are ignored. */
void    mieru_rtt_update(mieru_rtt_t *r, int64_t sample_us);

#endif
