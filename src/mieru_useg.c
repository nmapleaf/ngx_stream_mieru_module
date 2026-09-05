#include "mieru_useg.h"
#include "mieru_segment.h"

#include <stdlib.h>
#include <string.h>

/* Session buffers have capacity <=4096: a sorted dynamic array avoids btree
 * machinery while bounded O(n) pointer moves are acceptable. No locks or Go
 * notification channels are needed in the single-threaded event loop.
 */
struct mieru_useg_tree {
    mieru_useg_node_t **nodes;
    uint32_t len;
    uint32_t cap;
};

mieru_useg_tree_t *mieru_useg_new(uint32_t cap)
{
    mieru_useg_tree_t *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    if (cap) {
        t->nodes = calloc(cap, sizeof(*t->nodes));
        if (!t->nodes) {
            free(t);
            return NULL;
        }
    }
    t->cap = cap;
    return t;
}

void mieru_useg_node_free(mieru_useg_node_t *n)
{
    if (n) {
        free(n->payload);
        free(n);
    }
}

void mieru_useg_clear(mieru_useg_tree_t *t)
{
    if (!t)
        return;
    for (uint32_t i = 0; i < t->len; ++i)
        mieru_useg_node_free(t->nodes[i]);
    t->len = 0;
}

void mieru_useg_free(mieru_useg_tree_t *t)
{
    if (!t)
        return;
    mieru_useg_clear(t);
    free(t->nodes);
    free(t);
}

static int valid_protocol(uint8_t protocol)
{
    switch (protocol) {
    case MIERU_PROTOCOL_OPEN_SESSION_REQUEST:
    case MIERU_PROTOCOL_OPEN_SESSION_RESPONSE:
    case MIERU_PROTOCOL_CLOSE_SESSION_REQUEST:
    case MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE:
    case MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER:
    case MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT:
    case MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY:
    case MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY:
        return 1;
    default:
        return 0;
    }
}

int mieru_useg_insert(mieru_useg_tree_t *t, mieru_useg_node_t *n, int *replaced)
{
    uint32_t lo = 0, hi;
    if (replaced)
        *replaced = 0;
    if (!t || !n || !valid_protocol(n->protocol) || t->len >= t->cap)
        return 0;
    hi = t->len;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (t->nodes[mid]->seq < n->seq)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < t->len && t->nodes[lo]->seq == n->seq) {
        mieru_useg_node_free(t->nodes[lo]);
        t->nodes[lo] = n;
        if (replaced)
            *replaced = 1;
        return 1;
    }
    memmove(t->nodes + lo + 1, t->nodes + lo,
            (size_t)(t->len - lo) * sizeof(*t->nodes));
    t->nodes[lo] = n;
    ++t->len;
    return 1;
}

mieru_useg_node_t *mieru_useg_delete_min(mieru_useg_tree_t *t)
{
    mieru_useg_node_t *n;
    if (!t || !t->len)
        return NULL;
    n = t->nodes[0];
    --t->len;
    memmove(t->nodes, t->nodes + 1, (size_t)t->len * sizeof(*t->nodes));
    return n;
}

mieru_useg_node_t *mieru_useg_delete_min_if(mieru_useg_tree_t *t,
    int (*pred)(const mieru_useg_node_t *, void *), void *ctx)
{
    if (!t || !t->len || !pred || !pred(t->nodes[0], ctx))
        return NULL;
    return mieru_useg_delete_min(t);
}

void mieru_useg_ascend(mieru_useg_tree_t *t,
    int (*iter)(mieru_useg_node_t *, void *), void *ctx)
{
    if (!t || !iter)
        return;
    for (uint32_t i = 0; i < t->len; ++i) {
        if (!iter(t->nodes[i], ctx))
            break;
    }
}

int mieru_useg_min_seq(mieru_useg_tree_t *t, uint32_t *out)
{
    if (!t || !t->len || !out)
        return -1;
    *out = t->nodes[0]->seq;
    return 0;
}

int mieru_useg_max_seq(mieru_useg_tree_t *t, uint32_t *out)
{
    if (!t || !t->len || !out)
        return -1;
    *out = t->nodes[t->len - 1]->seq;
    return 0;
}

uint32_t mieru_useg_len(mieru_useg_tree_t *t)
{
    return t ? t->len : 0;
}

uint32_t mieru_useg_remaining(mieru_useg_tree_t *t)
{
    return t ? t->cap - t->len : 0;
}
