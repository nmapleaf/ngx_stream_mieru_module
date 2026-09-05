/*
 * Adapted from mieru/pkg/congestion/rtt.go (MIT License).
 * Copyright (c) 2016 the quic-go authors & Google, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "mieru_rtt.h"

void
mieru_rtt_init(mieru_rtt_t *r)
{
    *r = (mieru_rtt_t) { .rto_multiplier = 1.5,
                         .max_ack_delay_us = 1000 }; /* session.go:182-183 */
}

int64_t
mieru_rtt_rto_us(const mieru_rtt_t *r)
{
    /* congestion/rtt.go:86-99: initial RTT=1s, timer floor=10ms. */
    if (r->smoothed_rtt_us == 0) return 2000000;
    if (r->mean_dev_us > INT64_MAX / 4) return INT64_MAX;
    int64_t dev = 4 * r->mean_dev_us;
    if (dev < 10000) dev = 10000;
    if (r->smoothed_rtt_us > INT64_MAX - dev) return INT64_MAX;
    int64_t base = r->smoothed_rtt_us + dev;
    if (r->max_ack_delay_us > INT64_MAX - base) return INT64_MAX;
    double rto = (double) (base + r->max_ack_delay_us) * r->rto_multiplier;
    /* Saturate unrepresentable durations rather than invoke C cast UB. */
    return rto >= (double) INT64_MAX ? INT64_MAX : (int64_t) rto;
}

void
mieru_rtt_update(mieru_rtt_t *r, int64_t sample_us)
{
    if (sample_us <= 0 || sample_us == INT64_MAX) return;
    if (r->min_rtt_us == 0 || sample_us < r->min_rtt_us)
        r->min_rtt_us = sample_us;
    r->latest_rtt_us = sample_us;
    if (!r->has_measurement) {
        r->has_measurement = 1;
        r->smoothed_rtt_us = sample_us;
        r->mean_dev_us = sample_us / 2;
    } else {
        /* congestion/rtt.go:112-115: beta=1/4, alpha=1/8. Inputs
         * already underwent integer microsecond truncation. Keep float32
         * weighting and truncate only the result; deviation uses OLD RTT. */
        /* Accepted samples and initialized smoothed RTT are positive int64
         * values. Subtract the smaller from the larger: the difference is
         * in [0, INT64_MAX-1], without negation or signed absolute value. */
        int64_t delta = r->smoothed_rtt_us > sample_us
                        ? r->smoothed_rtt_us - sample_us
                        : sample_us - r->smoothed_rtt_us;
        float dev = 0.75f * (float) r->mean_dev_us
                    + 0.25f * (float) delta;
        float smoothed = 0.875f * (float) r->smoothed_rtt_us
                         + 0.125f * (float) sample_us;
        r->mean_dev_us = dev >= (float) INT64_MAX
                         ? INT64_MAX : (int64_t) dev;
        r->smoothed_rtt_us = smoothed >= (float) INT64_MAX
                             ? INT64_MAX : (int64_t) smoothed;
    }
}
