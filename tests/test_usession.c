/* Scripted microsecond clock + plaintext output recorder. No socket/sleep.
 * Include the core for tree observability and deterministic allocation faults. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
static int fail_alloc = -1;
static void *test_malloc(size_t n)
{ if (fail_alloc == 0) return NULL; if (fail_alloc > 0) --fail_alloc; return malloc(n); }
static void *test_calloc(size_t n, size_t z)
{ if (fail_alloc == 0) return NULL; if (fail_alloc > 0) --fail_alloc; return calloc(n,z); }
#include "../src/mieru_useg.h"
static int fail_tree = -1;
static mieru_useg_tree_t *fail_insert_tree;
static mieru_useg_tree_t *test_tree_new(uint32_t cap)
{
    if (fail_tree == 0) return NULL;
    if (fail_tree > 0) --fail_tree;
    return mieru_useg_new(cap);
}
static int test_insert(mieru_useg_tree_t *t, mieru_useg_node_t *n, int *replaced)
{
    if (t == fail_insert_tree) return 0;
    return mieru_useg_insert(t,n,replaced);
}
#define malloc test_malloc
#define calloc test_calloc
#define mieru_useg_new test_tree_new
#define mieru_useg_insert test_insert
#include "../src/mieru_usession.c"
#undef malloc
#undef calloc
#undef mieru_useg_new
#undef mieru_useg_insert

typedef struct {
    mieru_useg_node_t n;
    uint8_t bytes[32768];
} record_t;
typedef struct {
    record_t records[128];
    size_t count;
    int fail_output, closes, reason, jitters[8], jitter_calls;
} simulation_t;
static simulation_t sim;
static int output(void *ctx, const mieru_useg_node_t *n)
{
    simulation_t *v = ctx;
    assert(v->count < 128 && n->payload_len <= sizeof(v->records[0].bytes));
    record_t *r = &v->records[v->count++];
    r->n = *n;
    if (n->payload_len) memcpy(r->bytes, n->payload, n->payload_len);
    r->n.payload = r->bytes;
    return v->fail_output;
}
static void closed(void *ctx, mieru_usession_t *s, int reason)
{
    simulation_t *v = ctx;
    assert(mieru_usession_state(s) == MIERU_USESSION_CLOSED);
    assert(!mieru_useg_len(s->send_buf) && !mieru_useg_len(s->send_queue));
    v->closes++; v->reason = reason;
}
static int scripted_jitter(void *ctx)
{
    simulation_t *v = ctx;
    return v->jitters[(v->jitter_calls++) % 8];
}
static mieru_usession_config_t config(void)
{
    mieru_usession_config_t c = { .output = output, .closed = closed,
        .jitter_ms = scripted_jitter, .ctx = &sim };
    return c;
}
static mieru_usession_t *session(int mtu, int64_t now)
{
    memset(&sim, 0, sizeof(sim));
    mieru_usession_config_t c = config();
    mieru_usession_t *s = mieru_usession_new(42, mtu, &c, now);
    assert(s && mieru_usession_state(s) == MIERU_USESSION_INIT);
    assert(mieru_usession_next_deadline_us(s) == INT64_MAX);
    assert(!mieru_usession_attach(s));
    assert(mieru_usession_attach(s) == -1);
    return s;
}
static mieru_useg_node_t incoming(uint8_t p, uint32_t seq, uint32_t ack,
                                 uint16_t win, const char *payload)
{
    mieru_useg_node_t n = { .protocol = p, .seq = seq, .unack_seq = ack,
        .window_size = win, .session_id = 42, .payload = (uint8_t *)payload,
        .payload_len = payload ? (uint32_t)strlen(payload) : 0 };
    return n;
}
static void input(mieru_usession_t *s, mieru_useg_node_t n, int64_t now)
{ assert(!mieru_usession_input(s, &n, now)); }
static void write_bytes(mieru_usession_t *s, size_t len, int64_t now)
{
    uint8_t bytes[32768]; assert(len <= sizeof(bytes));
    for (size_t i = 0; i < len; ++i) bytes[i] = (uint8_t)i;
    assert(mieru_usession_write(s, bytes, len, now) == (ptrdiff_t)len);
}
static int first(mieru_useg_node_t *n, void *ctx)
{ *(mieru_useg_node_t **)ctx = n; return 0; }
static mieru_useg_node_t *peek(mieru_useg_tree_t *t)
{ mieru_useg_node_t *n = NULL; mieru_useg_ascend(t, first, &n); assert(n); return n; }

/* 1: dynamic window shrinks during the same round, not a fixed allowance. */
static void test_send(void)
{
    mieru_usession_t *s = session(216, 0); /* fragment=128 */
    write_bytes(s, 128 * 20, 0);
    assert(mieru_useg_len(s->send_queue) == 20);
    mieru_usession_advance(s, 0);
    assert(sim.count == 8 && mieru_useg_len(s->send_buf) == 8);
    assert(mieru_useg_len(s->send_queue) == 12);
    for (size_t i = 0; i < 8; ++i) {
        record_t *r = &sim.records[i];
        assert(r->n.protocol == 7 && r->n.seq == i && r->n.session_id == 42);
        assert(r->n.tx_count == 1 && r->n.tx_timeout_us == 2000000);
        assert(r->n.fragment == 19-i && r->n.payload_len == 128);
        assert(r->n.wire_payload_len == 128 && r->bytes[1] == (uint8_t)(i*128+1));
    }
    assert(s->last_send == 7 && s->next_send == 20);
    assert(mieru_usession_next_deadline_us(s) == 10000);
    mieru_usession_free(s);
}
/* 2/3/5: strict timeout boundary, integer-cast Go backoff, cap, death at 20. */
static void test_retransmission(void)
{
    mieru_usession_t *s = session(1400, 0);
    write_bytes(s, 4, 0); mieru_usession_advance(s, 0);
    mieru_usession_advance(s, 2000000);
    assert(sim.count == 1); /* strictly greater, not >= */
    int64_t now = 2000001;
    for (unsigned count = 2; count <= 20; ++count) {
        sim.count = 0;
        mieru_usession_advance(s, now);
        assert(sim.count == 1 && sim.records[0].n.protocol == 7);
        mieru_useg_node_t *n = peek(s->send_buf);
        int64_t factor = (int64_t)pow(1.5, (double)count); /* independent Go formula */
        int64_t expect = 2000000 * factor;
        if (expect > 10000000) expect = 10000000;
        assert(n->tx_count == count && n->tx_timeout_us == expect);
        assert(n->tx_time_us == now && n->ack_count == 0);
        assert(s->cubic.cwnd == 16 && s->cubic.mode == MIERU_CUBIC_SLOW_START);
        now += expect + 1;
    }
    sim.count = 0;
    mieru_usession_advance(s, now);
    assert(sim.closes == 1 && sim.reason == -1 && sim.count == 1);
    assert(sim.records[0].n.protocol == 4);
    assert(mieru_usession_next_deadline_us(s) == INT64_MAX);
    mieru_usession_advance(s, now+1); assert(sim.closes == 1);
    mieru_usession_free(s);
}
/* 4: early retransmit still obeys the Go nextRetransmission gate. */
static void test_early(void)
{
    mieru_usession_t *s = session(1400, 0);
    write_bytes(s, 4, 0); mieru_usession_advance(s, 0);
    for (unsigned i = 0; i < 3; ++i) input(s, incoming(8,0,0,0,NULL), 100+i);
    assert(peek(s->send_buf)->ack_count == 3);
    mieru_usession_advance(s, 9999); assert(sim.count == 1);
    mieru_usession_advance(s, 10000);
    assert(sim.count == 2 && peek(s->send_buf)->tx_count == 2);
    assert(s->cubic.mode == MIERU_CUBIC_NORMAL && s->cubic.w_max == 16);
    assert(s->next_retransmission_us == 2000000); /* old deadline */
    for (unsigned i = 0; i < 3; ++i) input(s, incoming(8,0,0,0,NULL), 10001+i);
    mieru_usession_advance(s, 2000000);
    assert(sim.count == 2 && peek(s->send_buf)->ack_count == 3);
    mieru_usession_free(s);
}
/* 6: each deleted segment samples RTT and grows CUBIC; data isn't dup-ACK. */
static void test_ack(void)
{
    mieru_usession_t *s = session(216, 0);
    write_bytes(s, 384, 0); mieru_usession_advance(s, 0);
    assert(mieru_useg_len(s->send_buf) == 3);
    input(s, incoming(6,0,2,17,"hello"), 300000);
    assert(mieru_useg_len(s->send_buf) == 1 && peek(s->send_buf)->seq == 2);
    assert(s->rtt.latest_rtt_us == 300000 && s->rtt.mean_dev_us == 112500);
    assert(s->cubic.cwnd == 18 && s->remote_window == 17);
    assert(peek(s->send_buf)->ack_count == 0);
    input(s, incoming(8,0,2,0,NULL), 300001);
    assert(peek(s->send_buf)->ack_count == 1 && s->remote_window == 0);
    mieru_usession_advance(s, 300001);
    assert(sim.records[sim.count-1].n.protocol == 9);
    assert(sim.records[sim.count-1].n.unack_seq == 1);
    mieru_usession_free(s);
}
/* 7: hold seq2, deliver seq0/1 later; duplicates and half-segment reads. */
static void test_receive(void)
{
    mieru_usession_t *s = session(1400, 0);
    input(s, incoming(6,2,0,22,"EF"), 1);
    input(s, incoming(6,0,0,20,"AB"), 2);
    assert(s->next_recv == 1 && mieru_useg_len(s->recv_buf) == 1);
    input(s, incoming(6,1,0,21,"CD"), 3);
    assert(s->next_recv == 3 && s->remote_window == 22);
    input(s, incoming(6,1,0,23,"wrong"), 4);
    assert(!mieru_useg_len(s->recv_buf) && mieru_useg_len(s->recv_queue) == 3);
    uint8_t out[8] = {0};
    assert(mieru_usession_read(s,out,1) == 1 && out[0] == 'A');
    assert(s->unread && mieru_usession_receive_window(s) == 4094);
    assert(mieru_usession_read(s,out+1,7) == 5);
    assert(!memcmp(out,"ABCDEF",6) && !s->unread);
    assert(mieru_usession_read(s,out,1) == MIERU_USESSION_EAGAIN);
    mieru_usession_free(s);
}
/* 8: full receive window drops data AFTER processing piggyback ACK. */
static void test_full(void)
{
    mieru_usession_t *s = session(1400, 0);
    write_bytes(s,1,0); mieru_usession_advance(s,0);
    for (uint32_t i = 0; i < 4096; ++i) input(s,incoming(6,i,0,16,"x"),1);
    assert(mieru_usession_receive_window(s) == 0 && s->next_recv == 4096);
    input(s,incoming(6,4096,1,0,"lost"),2);
    assert(!mieru_useg_len(s->send_buf) && s->next_recv == 4096 && s->remote_window == 0);
    input(s,incoming(8,0,1,7,NULL),3); assert(s->remote_window == 7);
    mieru_usession_advance(s,3);
    assert(sim.records[sim.count-1].n.protocol == 9);
    assert(sim.records[sim.count-1].n.window_size == 0);
    uint8_t byte; assert(mieru_usession_read(s,&byte,1) == 1);
    input(s,incoming(6,4096,1,7,"y"),4);
    assert(s->next_recv == 4097 && mieru_usession_receive_window(s) == 0);
    mieru_usession_free(s);
}
/* 9: heartbeat strict boundary, jitter reroll ONLY after ACK, no retry cap. */
static void test_heartbeat(void)
{
    mieru_usession_t *s = session(1400, -9000000);
    s->jitter_ms = 1000; sim.jitters[1] = -1000;
    assert(mieru_usession_next_deadline_us(s) == -2999999);
    mieru_usession_advance(s,-3000000); assert(sim.count == 0);
    mieru_usession_advance(s,-2999999);
    assert(sim.count == 1 && sim.jitter_calls == 2);
    assert(sim.records[0].n.protocol == 9 && sim.records[0].n.seq == 0);
    assert(s->jitter_ms == -1000);
    assert(mieru_usession_next_deadline_us(s) == 1000002);
    mieru_usession_advance(s,1000001); assert(sim.count == 1);
    mieru_usession_advance(s,1000002); assert(sim.count == 2);
    mieru_usession_free(s);
}
/* 10: reliable open; direct close response; receive trees survive all closes. */
static void test_lifecycle(void)
{
    mieru_usession_t *s = session(1400,0);
    mieru_cipher_t borrowed = {0};
    mieru_useg_node_t open = incoming(2,0,0,0,"open");
    open.block = &borrowed;
    input(s,open,1);
    mieru_useg_node_t *copied = mieru_useg_delete_min(s->recv_queue);
    assert(copied && copied->block == NULL); /* No borrowed cipher in owned trees. */
    assert(mieru_useg_insert(s->recv_queue,copied,NULL));
    assert(s->state == MIERU_USESSION_ESTABLISHED && s->next_recv == 1);
    assert(mieru_useg_len(s->send_queue) == 1 && sim.count == 0);
    mieru_usession_advance(s,1);
    assert(sim.count == 2 && sim.records[0].n.protocol == 3 && sim.records[1].n.protocol == 9);
    input(s,incoming(2,0,0,0,"open"),2);
    assert(s->next_send == 1); /* duplicate open does not create another reply */
    input(s,incoming(6,2,0,16,"gap"),3);
    uint8_t b[8]; assert(mieru_usession_read(s,b,1) == 1 && b[0] == 'o');
    input(s,incoming(4,0,0,0,NULL),4);
    assert(sim.records[sim.count-1].n.protocol == 5 && sim.closes == 1);
    assert(mieru_useg_len(s->recv_buf) == 1 && s->unread);
    assert(mieru_usession_read(s,b,8) == 3 && !memcmp(b,"pen",3));
    assert(mieru_usession_read(s,b,8) == 0);
    assert(mieru_usession_write(s,b,1,4) == -1);
    mieru_usession_free(s);
    s = session(1400,0); input(s,incoming(5,0,0,0,NULL),1);
    assert(sim.count == 0 && sim.closes == 1); mieru_usession_free(s);
}
/* 11: precomputed Go CUBIC trace (derivation/generator in task report).
 * ACK four in slow start:20; early loss max20 clamps14->16;
 * delayed ACK at t=2 since reduction gives19; timeout resets16; ACK ->17. */
static void test_cubic_trace(void)
{
    static const uint32_t expected[] = {16,20,16,19,16,17};
    uint32_t actual[6];
    mieru_usession_t *s = session(216,0);
    actual[0] = s->cubic.cwnd;
    write_bytes(s,128*6,0); mieru_usession_advance(s,0);
    input(s,incoming(8,0,4,16,NULL),100000);
    actual[1] = s->cubic.cwnd;
    input(s,incoming(8,0,4,16,NULL),100001);
    input(s,incoming(8,0,4,16,NULL),100002);
    mieru_usession_advance(s,100002);
    assert(peek(s->send_buf)->tx_count == 2);
    actual[2] = s->cubic.cwnd;
    input(s,incoming(8,0,5,16,NULL),2100002);
    actual[3] = s->cubic.cwnd;
    mieru_usession_advance(s,2100002);
    actual[4] = s->cubic.cwnd;
    input(s,incoming(8,0,6,16,NULL),2200002);
    actual[5] = s->cubic.cwnd;
    assert(!memcmp(actual,expected,sizeof(expected)));
    mieru_usession_free(s);
}
/* 12: idle is last RX, not TX; strict >60s, valid ACK refreshes it. */
static void test_idle(void)
{
    mieru_usession_t *s = session(1400,10);
    assert(!mieru_usession_idle(s,60000010));
    assert(mieru_usession_idle(s,60000011));
    mieru_usession_advance(s,60000011); assert(mieru_usession_idle(s,60000011));
    input(s,incoming(8,0,0,16,NULL),60000011);
    assert(!mieru_usession_idle(s,60000012));
    mieru_usession_free(s);
}
static void test_close_and_errors(void)
{
    mieru_usession_t *s = session(1400,0);
    s->remote_window = 0;
    mieru_usession_close(s,0,10);
    assert(s->closing && s->state != MIERU_USESSION_CLOSED && !sim.count);
    assert(mieru_usession_next_deadline_us(s) == 1000010);
    mieru_usession_advance(s,1000009); assert(!sim.closes);
    mieru_usession_advance(s,1000010); assert(sim.closes == 1 && !sim.count);
    mieru_usession_free(s);
    s = session(1400,0); mieru_usession_close(s,0,0);
    mieru_usession_advance(s,0);
    assert(sim.count == 1 && sim.records[0].n.protocol == 4 && !sim.closes);
    input(s,incoming(8,0,1,16,NULL),1);
    mieru_usession_advance(s,1); assert(sim.closes == 1);
    mieru_usession_free(s);
    /* Fail ordinary data, ACK, close response, retransmission independently. */
    for (int path = 0; path < 4; ++path) {
        s = session(1400,0);
        if (path == 0 || path == 3) { write_bytes(s,1,0); }
        if (path == 3) mieru_usession_advance(s,0);
        sim.fail_output = 1;
        if (path == 2) {
            mieru_useg_node_t n = incoming(4,0,0,0,NULL);
            assert(mieru_usession_input(s,&n,1) == -1);
        } else mieru_usession_advance(s,path == 0 ? 0 : path == 1 ? 5000001 : 2000001);
        assert(sim.closes == 1 && sim.reason == -1);
        mieru_usession_free(s);
    }
    /* malloc failures: owned node, owned payload, open response. */
    for (int site = 0; site < 3; ++site) {
        s = session(1400,0); fail_alloc = site;
        mieru_useg_node_t n = incoming(2,0,0,0,"x");
        assert(mieru_usession_input(s,&n,1) == -1);
        fail_alloc = -1;
        assert(sim.closes == 1); mieru_usession_free(s);
    }
    s = session(1400,0); fail_alloc = 0;
    assert(mieru_usession_write(s,(const uint8_t *)"x",1,0) == -1);
    fail_alloc = -1; assert(sim.closes == 1); mieru_usession_free(s);
    mieru_usession_config_t c = config(); fail_alloc = 0;
    assert(!mieru_usession_new(42,1400,&c,0)); fail_alloc = -1;
    /* Failure of each of the four constructor tree allocations. */
    for (int i = 0; i < 4; ++i) {
        fail_tree = i;
        assert(!mieru_usession_new(42,1400,&c,0));
        fail_tree = -1;
    }
    s = session(1400,0); write_bytes(s,1,0);
    fail_insert_tree = s->send_buf;
    mieru_usession_advance(s,0);
    fail_insert_tree = NULL;
    assert(sim.closes == 1 && sim.reason == -1); mieru_usession_free(s);
    s = session(1400,0); fail_insert_tree = s->recv_buf;
    input(s,incoming(6,0,0,16,"drop"),1);
    fail_insert_tree = NULL;
    assert(s->next_recv == 0 && !sim.closes && s->ack_on_data);
    mieru_usession_free(s);
}
static void test_low_entropy(void)
{
    for (uint8_t mode = 1; mode <= 4; ++mode) {
        for (int enabled = 0; enabled <= 1; ++enabled) {
            mieru_usession_t *s = session(216,0);
            s->config.low_entropy_enabled = (uint8_t)enabled;
            s->config.low_entropy_mode = mode;
            s->config.low_entropy_mask_rotation = 16;
            write_bytes(s,128,0); mieru_usession_advance(s,0);
            assert(sim.records[0].n.protocol == 7); /* no client opt-in */
            input(s,incoming(10,0,1,16,"x"),1);
            size_t fragment = enabled ? 16U*(mode+3U) : 128U;
            write_bytes(s,fragment+1,1);
            sim.count = 0; mieru_usession_advance(s,1);
            assert(sim.count == 3); /* two fragments + ACK */
            record_t *r = &sim.records[0];
            assert(r->n.payload_len == fragment && r->n.fragment == 1);
            assert(r->n.protocol == (enabled ? 11 : 7));
            assert(r->n.wire_payload_len == 128);
            if (enabled) {
                assert(r->n.extracted_payload_len == fragment);
                assert(r->n.low_entropy_mode == mode && r->n.low_entropy_mask_rotation == 16);
                assert(sim.records[1].n.wire_payload_len == 8);
                assert(sim.records[1].n.extracted_payload_len == 1);
            } else assert(!r->n.low_entropy_mode && !r->n.extracted_payload_len);
            mieru_usession_free(s);
        }
    }
    mieru_usession_config_t c = config();
    c.low_entropy_enabled = 1; c.low_entropy_mode = 1;
    assert(!mieru_usession_new(42,95,&c,0));
    assert(!mieru_usession_new(42,88,&c,0));
    c.low_entropy_mode = 5; assert(!mieru_usession_new(42,1400,&c,0));
    c.low_entropy_mode = 1; c.low_entropy_mask_rotation = 17;
    assert(!mieru_usession_new(42,1400,&c,0));
}
static void test_mixed_loss_and_refresh(void)
{
    mieru_usession_t *s = session(216,0);
    write_bytes(s,256,0); mieru_usession_advance(s,0);
    for (int i=0;i<3;++i) input(s,incoming(8,0,0,0,NULL),1);
    input(s,incoming(6,0,0,0,"fresh"),2);
    sim.count = 0;
    /* First segment qualifies as early loss, second as timeout; timeout wins.
     * Retransmissions and the pending ACK bypass a zero remote window. */
    mieru_usession_advance(s,2000001);
    assert(sim.count == 3 && sim.records[0].n.tx_count == 2);
    assert(sim.records[0].n.unack_seq == 1 && sim.records[1].n.unack_seq == 1);
    assert(sim.records[2].n.protocol == 9 && sim.records[2].n.unack_seq == 1);
    assert(s->cubic.mode == MIERU_CUBIC_SLOW_START && s->cubic.w_max == 0);
    mieru_usession_close(s,-1,2000002);
    uint8_t bytes[8];
    assert(mieru_usession_read(s,bytes,sizeof(bytes)) == 5);
    assert(!memcmp(bytes,"fresh",5));
    mieru_usession_free(s);
}
static void test_boundaries(void)
{
    mieru_usession_t *s = session(216,0);
    for (uint8_t p = 0; p < 16; ++p) {
        if (p==2 || p==4 || p==5 || p==6 || p==8 || p==10) continue;
        mieru_useg_node_t n = incoming(p,0,0,0,NULL);
        assert(mieru_usession_input(s,&n,99) == -1 && s->last_rx_us == 0);
    }
    mieru_useg_node_t bad = incoming(6,0,0,0,NULL); bad.payload_len = 1;
    assert(mieru_usession_input(s,&bad,99) == -1);
    bad.payload_len = 0; bad.session_id = 7;
    assert(mieru_usession_input(s,&bad,99) == -1);
    /* reserve Close slot: all-or-EAGAIN for a single <=32KiB chunk */
    for (unsigned i=0; i<15; ++i) write_bytes(s,32768,0);
    write_bytes(s,128*255,0);
    assert(mieru_useg_len(s->send_queue) == 4095);
    uint8_t b = 0;
    assert(mieru_usession_write(s,&b,1,0) == MIERU_USESSION_EAGAIN);
    mieru_usession_close(s,0,0); assert(mieru_useg_len(s->send_queue) == 4096);
    mieru_usession_free(s);
    s = session(1400,INT64_MIN);
    assert(mieru_usession_idle(s,INT64_MAX));
    mieru_usession_advance(s,INT64_MAX);
    assert(mieru_usession_next_deadline_us(s) == INT64_MAX);
    mieru_usession_free(s);
    s = session(1400,0);
    s->next_send = UINT32_MAX; write_bytes(s,1,0); write_bytes(s,1,0);
    mieru_usession_advance(s,0);
    assert(s->next_send == 1 && sim.records[0].n.seq == 0 && sim.records[1].n.seq == UINT32_MAX);
    s->next_recv = UINT32_MAX;
    input(s,incoming(6,UINT32_MAX,0,16,"x"),1); assert(s->next_recv == 0);
    s->rtt.smoothed_rtt_us = INT64_MAX;
    assert(timeout_us(s,20) == 10000000);
    mieru_usession_free(s);
}
int main(void)
{
    test_send(); test_retransmission(); test_early(); test_ack(); test_receive();
    test_full(); test_heartbeat(); test_lifecycle(); test_cubic_trace(); test_idle();
    test_close_and_errors(); test_low_entropy(); test_mixed_loss_and_refresh();
    test_boundaries();
    puts("test_usession: ok (12 Go behavior cases + faults/low-entropy/boundaries)");
    return 0;
}
