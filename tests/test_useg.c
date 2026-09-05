#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/mieru_useg.h"

static mieru_useg_node_t *node(uint32_t seq, uint8_t protocol)
{
    mieru_useg_node_t *n = calloc(1, sizeof(*n));
    assert(n);
    n->seq = seq;
    n->protocol = protocol;
    n->payload = malloc(1);
    assert(n->payload);
    n->payload[0] = (uint8_t)seq;
    n->payload_len = 1;
    return n;
}

typedef struct { uint32_t prev, count, stop; } walk_t;
static int visit(mieru_useg_node_t *n, void *ctx)
{
    walk_t *w = ctx;
    assert(w->count == 0 || w->prev < n->seq);
    w->prev = n->seq;
    ++w->count;
    ++n->ack_count;
    return w->count < w->stop;
}

typedef struct { uint32_t threshold, calls; } pred_t;
static int below(const mieru_useg_node_t *n, void *ctx)
{
    pred_t *p = ctx;
    ++p->calls;
    return n->seq < p->threshold;
}

static void ordering(void)
{
    const uint32_t seqs[] = {42, UINT32_MAX, 1, 0, 17};
    mieru_useg_tree_t *t = mieru_useg_new(8);
    mieru_useg_node_t *n;
    uint32_t out = 99;
    int replaced = 9;
    walk_t w = {0, 0, UINT32_MAX};
    pred_t p = {0, 0};
    assert(t && mieru_useg_len(t) == 0 && mieru_useg_remaining(t) == 8);
    assert(mieru_useg_min_seq(t, &out) == -1 && out == 99);
    assert(mieru_useg_max_seq(t, &out) == -1 && out == 99);
    assert(!mieru_useg_delete_min(t));
    assert(!mieru_useg_delete_min_if(t, below, &p) && p.calls == 0);
    for (unsigned i = 0; i < 5; ++i) {
        assert(mieru_useg_insert(t, node(seqs[i], 6), &replaced));
        assert(replaced == 0);
    }
    assert(mieru_useg_len(t) == 5 && mieru_useg_remaining(t) == 3);
    assert(mieru_useg_min_seq(t, &out) == 0 && out == 0);
    assert(mieru_useg_max_seq(t, &out) == 0 && out == UINT32_MAX);
    mieru_useg_ascend(t, visit, &w);
    assert(w.count == 5 && w.prev == UINT32_MAX);
    w.count = 0; w.stop = 2;
    mieru_useg_ascend(t, visit, &w);
    assert(w.count == 2 && w.prev == 1);
    assert(!mieru_useg_delete_min_if(t, below, &p));
    assert(p.calls == 1 && mieru_useg_len(t) == 5);
    p.threshold = 42;
    n = mieru_useg_delete_min_if(t, below, &p);
    assert(n && n->seq == 0 && n->ack_count == 2);
    mieru_useg_node_free(n);
    assert(mieru_useg_len(t) == 4 && p.calls == 2);
    while ((n = mieru_useg_delete_min_if(t, below, &p)) != NULL)
        mieru_useg_node_free(n);
    assert(mieru_useg_len(t) == 2 && p.calls == 5);
    n = mieru_useg_delete_min(t);
    assert(n && n->seq == 42);
    mieru_useg_node_free(n);
    mieru_useg_clear(t);
    assert(mieru_useg_len(t) == 0 && mieru_useg_remaining(t) == 8);
    mieru_useg_clear(t);
    assert(mieru_useg_insert(t, node(9, 7), NULL));
    mieru_useg_free(t);
}

static void replacement_capacity(void)
{
    mieru_useg_tree_t *t = mieru_useg_new(4);
    mieru_useg_node_t *n;
    int replaced = 9;
    assert(t);
    assert(mieru_useg_insert(t, node(1, 6), NULL));
    n = node(1, 10);
    n->payload[0] = 123;
    n->session_id = 77;
    assert(mieru_useg_insert(t, n, &replaced) && replaced == 1);
    assert(mieru_useg_len(t) == 1);
    n = mieru_useg_delete_min(t);
    assert(n->protocol == 10 && n->payload[0] == 123 && n->session_id == 77);
    mieru_useg_node_free(n);
    for (uint32_t i = 0; i < 4; ++i)
        assert(mieru_useg_insert(t, node(i, 6), NULL));
    /* Go checks capacity before replacement, even for an existing seq. */
    for (uint32_t i = 3; i < 5; ++i) {
        n = node(i, 7);
        replaced = 9;
        assert(!mieru_useg_insert(t, n, &replaced) && replaced == 0);
        assert(n->payload[0] == i);
        mieru_useg_node_free(n);
    }
    assert(mieru_useg_len(t) == 4 && mieru_useg_remaining(t) == 0);
    mieru_useg_free(t);
    t = mieru_useg_new(0);
    assert(t && mieru_useg_remaining(t) == 0);
    n = node(0, 6);
    assert(!mieru_useg_insert(t, n, NULL));
    mieru_useg_node_free(n);
    mieru_useg_free(t);
}

static void protocols(void)
{
    mieru_useg_tree_t *t = mieru_useg_new(1);
    int replaced = 9;
    assert(t);
    assert(!mieru_useg_insert(t, NULL, &replaced) && replaced == 0);
    for (unsigned p = 0; p <= UINT8_MAX; ++p) {
        int allowed = (p >= 2 && p <= 7) || p == 10 || p == 11;
        mieru_useg_node_t *n = node(0, (uint8_t)p);
        assert(mieru_useg_insert(t, n, NULL) == allowed);
        if (allowed)
            mieru_useg_clear(t);
        else
            mieru_useg_node_free(n);
    }
    mieru_useg_free(t);
    mieru_useg_node_free(NULL);
}

int main(void)
{
    ordering();
    replacement_capacity();
    protocols();
    puts("useg: all tests passed");
    return 0;
}
