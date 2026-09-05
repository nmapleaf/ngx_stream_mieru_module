#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "../src/mieru_cubic.h"

int main(void)
{
    mieru_cubic_t c;
    assert(mieru_cubic_init(&c, 17, 16) == -1);
    assert(mieru_cubic_init(&c, 16, 4096) == 0);
    assert(c.cwnd == 16 && c.mode == MIERU_CUBIC_SLOW_START);
    assert(c.w_max == 0 && c.accumulated_acks == 0 && c.last_reduction_sec == 0);
    assert(mieru_cubic_on_ack(&c, 100.0) == 17);
    assert(mieru_cubic_on_loss(&c, 100.125) == 16);
    assert(c.mode == MIERU_CUBIC_NORMAL && c.w_max == 17);
    assert(c.last_reduction_sec == 100.125 && c.accumulated_acks == 0);
    assert(mieru_cubic_on_timeout(&c) == 16);
    assert(c.mode == MIERU_CUBIC_SLOW_START && c.w_max == 0);
    assert(c.last_reduction_sec == 0 && c.accumulated_acks == 0);
    for (unsigned i = 0; i < 5000; ++i) {
        uint32_t w = mieru_cubic_on_ack(&c, 101.0);
        assert(w >= 16 && w <= 4096);
    }
    assert(c.cwnd == 4096);
    assert(mieru_cubic_on_loss(&c, 200.0) == 2867);

    /* W_max=36 -> k=3 exactly: C(t-3)^3+36, then integer acks/16. */
    assert(mieru_cubic_init(&c, 16, 4096) == 0);
    for (unsigned i = 0; i < 20; ++i) mieru_cubic_on_ack(&c, 100.0);
    assert(mieru_cubic_on_loss(&c, 100.125) == 25);
    assert(c.w_max == 36);
    assert(mieru_cubic_on_ack(&c, 100.125) == 25);
    assert(mieru_cubic_on_ack(&c, 101.125) == 32);
    assert(mieru_cubic_on_ack(&c, 102.125) == 35);
    assert(mieru_cubic_on_ack(&c, 103.125) == 36);
    for (unsigned i = 4; i < 15; ++i)
        assert(mieru_cubic_on_ack(&c, 103.125) == 36);
    assert(mieru_cubic_on_ack(&c, 103.125) == 37);
    assert(mieru_cubic_on_ack(&c, 104.125) == 37);
    assert(mieru_cubic_on_ack(&c, 200.125) == 4096);
    assert(mieru_cubic_on_loss(&c, 201.25) == 2867);
    assert(c.w_max == 4096 && c.accumulated_acks == 0);
    assert(c.last_reduction_sec == 201.25);
    assert(mieru_cubic_on_timeout(&c) == 16);
    assert(mieru_cubic_on_ack(&c, 202.0) == 17);
    assert(mieru_cubic_init(&c, 16, 16) == 0);
    assert(mieru_cubic_on_ack(&c, 1.0) == 16);
    assert(mieru_cubic_on_loss(&c, 1.0) == 16);
    assert(mieru_cubic_init(&c, 16, 4096) == 0);
    mieru_cubic_on_loss(&c, 100.0);
    assert(mieru_cubic_on_ack(&c, 1e100) == 4096);
    assert(mieru_cubic_on_ack(&c, -1e100) == 16);
    assert(mieru_cubic_init(&c, UINT32_MAX, UINT32_MAX) == 0);
    assert(mieru_cubic_on_ack(&c, 0) == UINT32_MAX);
    assert(mieru_cubic_init(&c, 0, 0) == 0);
    assert(mieru_cubic_on_ack(&c, 0) == 0);
    assert(mieru_cubic_on_loss(&c, 0) == 0);
    assert(mieru_cubic_on_ack(&c, 1) == 0);
    puts("test_cubic: ok");
    return 0;
}
