/*
 * Adapted from mieru/pkg/congestion/cubic.go.
 * Copyright (C) 2023 mieru authors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
#include "mieru_cubic.h"

#include <math.h>

/* congestion/cubic.go:32-35. Keep (1-beta)/C unfactored as in Go. */
static const double cubic_beta = 0.7;
static const double cubic_c = 0.4;

static uint32_t
in_range(mieru_cubic_t *c)
{
    if (c->cwnd < c->min_window) c->cwnd = c->min_window;
    else if (c->cwnd > c->max_window) c->cwnd = c->max_window;
    return c->cwnd;
}

int
mieru_cubic_init(mieru_cubic_t *c, uint32_t minw, uint32_t maxw)
{
    if (minw > maxw) return -1;
    *c = (mieru_cubic_t) {
        .min_window = minw, .max_window = maxw,
        .mode = MIERU_CUBIC_SLOW_START, .cwnd = minw
    };
    return 0;
}

uint32_t
mieru_cubic_on_ack(mieru_cubic_t *c, double now_sec)
{
    /* congestion/cubic.go:65-80: cast cubic term BEFORE adding acks/16. */
    if (c->mode == MIERU_CUBIC_SLOW_START) {
        if (c->cwnd < c->max_window) c->cwnd++;
        return in_range(c);
    }
    c->accumulated_acks++;
    double k = cbrt((double) c->w_max * (1 - cubic_beta) / cubic_c);
    double t = now_sec - c->last_reduction_sec;
    double w = cubic_c * (t-k) * (t-k) * (t-k) + (double) c->w_max;
    /* Bound before float-to-uint conversion: long idle times (or a clock
     * regression) must not cause C undefined behavior outside uint32. */
    uint32_t base = !(w > 0) ? 0 : w >= UINT32_MAX ? UINT32_MAX : (uint32_t) w;
    uint64_t window = (uint64_t) base + c->accumulated_acks / 16;
    c->cwnd = window > c->max_window ? c->max_window : (uint32_t) window;
    return in_range(c);
}

uint32_t
mieru_cubic_on_loss(mieru_cubic_t *c, double now_sec)
{
    /* congestion/cubic.go:84-95. */
    c->mode = MIERU_CUBIC_NORMAL;
    c->last_reduction_sec = now_sec;
    c->w_max = c->cwnd;
    c->accumulated_acks = 0;
    c->cwnd = (uint32_t) ((double) c->cwnd * cubic_beta);
    return in_range(c);
}

uint32_t
mieru_cubic_on_timeout(mieru_cubic_t *c)
{
    /* congestion/cubic.go:99-110. */
    c->mode = MIERU_CUBIC_SLOW_START;
    c->cwnd = c->min_window;
    c->w_max = 0;
    c->last_reduction_sec = 0;
    c->accumulated_acks = 0;
    return c->cwnd;
}
