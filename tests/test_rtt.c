#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "../src/mieru_rtt.h"

int main(void)
{
    mieru_rtt_t r;
    mieru_rtt_init(&r);
    assert(!r.has_measurement && r.min_rtt_us == 0);
    assert(r.latest_rtt_us == 0 && r.smoothed_rtt_us == 0 && r.mean_dev_us == 0);
    assert(r.rto_multiplier == 1.5 && r.max_ack_delay_us == 1000);
    assert(mieru_rtt_rto_us(&r) == 2000000);
    mieru_rtt_update(&r, 0);
    mieru_rtt_update(&r, -1);
    mieru_rtt_update(&r, INT64_MAX);
    assert(!r.has_measurement);
    /* Go congestion/rtt_test.go:23-75, with the session multiplier (R3/R4). */
    mieru_rtt_update(&r, 300000);
    assert(r.has_measurement);
    assert(r.min_rtt_us == 300000 && r.latest_rtt_us == 300000);
    assert(r.smoothed_rtt_us == 300000 && r.mean_dev_us == 150000);
    assert(mieru_rtt_rto_us(&r) == 1351500);
    mieru_rtt_update(&r, 200000);
    assert(r.min_rtt_us == 200000 && r.latest_rtt_us == 200000);
    assert(r.smoothed_rtt_us == 287500 && r.mean_dev_us == 137500);
    assert(mieru_rtt_rto_us(&r) == 1257750);
    mieru_rtt_update(&r, 0);
    mieru_rtt_update(&r, -100);
    mieru_rtt_update(&r, INT64_MAX);
    assert(r.min_rtt_us == 200000 && r.latest_rtt_us == 200000);
    assert(r.smoothed_rtt_us == 287500 && r.mean_dev_us == 137500);
    mieru_rtt_update(&r, 400000);
    assert(r.min_rtt_us == 200000 && r.latest_rtt_us == 400000);
    assert(r.smoothed_rtt_us == 301562 && r.mean_dev_us == 131250);

    /* Fractional microseconds truncate after float32 weighting, not before. */
    mieru_rtt_init(&r);
    mieru_rtt_update(&r, 101);
    assert(r.mean_dev_us == 50);
    mieru_rtt_update(&r, 202);
    assert(r.smoothed_rtt_us == 113 && r.mean_dev_us == 62);
    assert(mieru_rtt_rto_us(&r) == 16669);
    /* Above float32's exact integer range: a double EWMA gives 16777217. */
    mieru_rtt_init(&r);
    mieru_rtt_update(&r, 16777217);
    mieru_rtt_update(&r, 16777219);
    assert(r.smoothed_rtt_us == 16777216 && r.mean_dev_us == 6291456);
    /* C safety boundary: float32 rounds near INT64_MAX upward. */
    mieru_rtt_init(&r);
    mieru_rtt_update(&r, INT64_MAX - 1);
    assert(mieru_rtt_rto_us(&r) == INT64_MAX);
    mieru_rtt_update(&r, INT64_MAX - 2);
    assert(r.smoothed_rtt_us == INT64_MAX);
    assert(mieru_rtt_rto_us(&r) == INT64_MAX);
    mieru_rtt_update(&r, 1);
    assert(r.min_rtt_us == 1);
    /* Repeated large/small samples exercise both ordered differences. */
    for (unsigned i = 0; i < 1024; ++i) {
        int64_t sample = i % 2 == 0 ? INT64_MAX - 1 : 1;
        mieru_rtt_update(&r, sample);
        assert(r.min_rtt_us == 1 && r.latest_rtt_us == sample);
        assert(r.smoothed_rtt_us > 0 && r.mean_dev_us > 0);
        assert(mieru_rtt_rto_us(&r) == INT64_MAX);
    }
    /* Seed the public statistics at the conversion boundary independently
     * of sample-history reachability. The update, not the seed, must clamp
     * float32's rounded-up 2^63 result for BOTH metrics. */
    for (unsigned i = 0; i < 2; ++i) {
        mieru_rtt_init(&r);
        r.has_measurement = 1;
        r.smoothed_rtt_us = i == 0 ? INT64_MAX : 1;
        r.mean_dev_us = INT64_MAX;
        mieru_rtt_update(&r, i == 0 ? 1 : INT64_MAX - 1);
        assert(r.mean_dev_us == INT64_MAX);
        assert(r.latest_rtt_us == (i == 0 ? 1 : INT64_MAX - 1));
        assert(r.min_rtt_us == r.latest_rtt_us);
        assert(mieru_rtt_rto_us(&r) == INT64_MAX);
    }
    /* Addition of the session's ACK delay also saturates before scaling. */
    mieru_rtt_init(&r);
    r.smoothed_rtt_us = 1;
    r.max_ack_delay_us = INT64_MAX;
    assert(mieru_rtt_rto_us(&r) == INT64_MAX);
    puts("test_rtt: ok");
    return 0;
}
