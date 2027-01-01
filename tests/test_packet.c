/* UDP packet codec and dispatch regression tests. Private cache visibility
 * follows test_usession's include-the-core convention. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../src/mieru_packet.h"
#include "../src/mieru_replay_shm.h"
#include "vectors/packet_vectors.c"

static char trials[64][MIERU_MAX_USERNAME_LEN + 1];
static size_t trial_count;
static int observed_try(mieru_user_t *u, uint64_t now, const uint8_t *wire,
    size_t len, uint8_t *plain, mieru_cipher_t *block)
{
    assert(trial_count < 64);
    strcpy(trials[trial_count++], u->name);
    return mieru_user_try_one(u, now, wire, len, plain, block);
}
static int fail_alloc_after = -1;
static int allocation_fails(void)
{
    if (fail_alloc_after < 0) return 0;
    if (fail_alloc_after-- == 0) { fail_alloc_after = -1; return 1; }
    return 0;
}
static void *packet_malloc(size_t len)
{ return allocation_fails() ? NULL : malloc(len); }
static void *packet_calloc(size_t n, size_t len)
{ return allocation_fails() ? NULL : calloc(n, len); }
#define malloc packet_malloc
#define calloc packet_calloc
#define mieru_user_try_one observed_try
#include "../src/mieru_packet.c"
#undef mieru_user_try_one
#undef malloc
#undef calloc

/* Observe all session fields and owned queues without adding production APIs. */
#define jitter usession_jitter
#include "../src/mieru_usession.c"
#undef jitter

#define WALL UINT64_C(1800000000)
#define MINUTE ((uint32_t)(WALL / 60))
#define BUFSIZE 4096

typedef struct {
    size_t sends, ready_count, closed_count;
    int fail_send;
    uint8_t wire[BUFSIZE];
    size_t len;
    mieru_packet_addr_t dest;
    uint32_t ready_id;
    char ready_user[65];
} capture_t;

typedef struct {
    mieru_packet_t *pk;
    mieru_user_table_t *users;
    mieru_cipher_t blocks[6];
    capture_t cap;
} fixture_t;

static int capture_send(void *ctx, const mieru_packet_addr_t *addr,
                        const uint8_t *wire, size_t len)
{
    capture_t *cap = ctx;
    cap->sends++;
    assert(len <= sizeof(cap->wire));
    memcpy(cap->wire, wire, len);
    cap->len = len;
    cap->dest = *addr;
    return cap->fail_send ? -1 : 0;
}

static void capture_ready(void *ctx, uint32_t id, mieru_usession_t *session,
                          const char *user)
{
    capture_t *cap = ctx;
    assert(session && mieru_usession_state(session) == MIERU_USESSION_ATTACHED);
    cap->ready_count++;
    cap->ready_id = id;
    strcpy(cap->ready_user, user);
}

static void capture_closed(void *ctx, mieru_usession_t *session, int reason)
{
    capture_t *cap = ctx;
    (void)reason;
    assert(session); /* Callback completes before the session is freed. */
    cap->closed_count++;
}

static mieru_packet_addr_t address(unsigned last, unsigned port)
{
    mieru_packet_addr_t a = { .family = 4, .ip = {192, 0, 2, 0}, .port = (uint16_t)port };
    a.ip[3] = (uint8_t)last;
    return a;
}

static void fixture_init(fixture_t *f)
{
    memset(f, 0, sizeof(*f));
    f->users = mieru_user_table_new(NULL, 0);
    assert(f->users);
    uint8_t salts[3][32];
    mieru_time_salts(WALL, salts);
    for (unsigned i = 0; i < 6; i++) {
        char name[16];
        uint8_t cred[32], key[32];
        memset(cred, (int)i + 1, sizeof(cred));
        snprintf(name, sizeof(name), "user%u", i);
        assert(!mieru_user_table_add(f->users, name, cred));
        mieru_derive_key(cred, salts[1], key);
        assert(!mieru_cipher_init(&f->blocks[i], key, name));
    }
    mieru_packet_config_t cfg = {
        .mtu = 1500, .users = f->users, .send = capture_send,
        .ready = capture_ready, .ctx = &f->cap,
        .session = { .low_entropy_enabled = 1, .low_entropy_mode = 1,
                     .low_entropy_mask_rotation = 16,
                     .closed = capture_closed, .ctx = &f->cap }
    };
    f->pk = mieru_packet_new(&cfg);
    assert(f->pk);
    mieru_packet_set_time(f->pk, 0, WALL);
    trial_count = 0;
}

static void fixture_free(fixture_t *f)
{
    mieru_packet_free(f->pk);
    mieru_user_table_free(f->users);
    for (size_t i = 0; i < 6; i++) mieru_cipher_clean(&f->blocks[i]);
}

static mieru_useg_node_t node(uint8_t protocol, uint32_t id,
                             const mieru_cipher_t *block)
{
    mieru_useg_node_t n = {0};
    n.protocol = protocol;
    n.session_id = id;
    n.window_size = 42;
    n.block = block;
    return n;
}

static void payload(mieru_useg_node_t *n, uint8_t *bytes, size_t len)
{
    n->payload = bytes;
    n->payload_len = (uint32_t)len;
    n->wire_payload_len = (uint16_t)len;
    if (low_entropy(n->protocol)) {
        size_t wire;
        assert(!mieru_low_entropy_encoded_len(len, n->low_entropy_mode, &wire));
        n->wire_payload_len = (uint16_t)wire;
        n->extracted_payload_len = (uint16_t)len;
    }
}

static size_t encode(fixture_t *f, const mieru_useg_node_t *n, uint8_t *wire)
{
    ptrdiff_t len = mieru_packet_encode_seg(f->pk, n, wire, BUFSIZE);
    assert(len >= 72);
    return (size_t)len;
}

static int inject(fixture_t *f, mieru_useg_node_t *n, mieru_packet_addr_t addr,
                  int64_t now)
{
    uint8_t wire[BUFSIZE];
    size_t len = encode(f, n, wire);
    trial_count = 0;
    return mieru_packet_input(f->pk, wire, len, &addr, now, WALL);
}

static void test_construction(void)
{
    mieru_packet_config_t cfg = {0};
    assert(mieru_packet_new(NULL) == NULL);
    assert(mieru_packet_new(&cfg) == NULL);
    cfg.mtu = 1500;
    mieru_packet_t *pk = mieru_packet_new(&cfg);
    assert(pk != NULL);
    assert(mieru_packet_session_count(pk) == 0);
    assert(mieru_packet_next_deadline_us(pk) == INT64_MAX);
    assert(!mieru_packet_session(pk, 1));
    assert(!mieru_packet_session_user(pk, 1));
    mieru_packet_sweep(pk, 60000001);
    assert(mieru_packet_session_count(pk) == 0);
    mieru_packet_free(pk);
    mieru_packet_free(NULL);
    cfg.mtu = 65536;
    assert(!mieru_packet_new(&cfg));
    cfg.mtu = 1500;
    cfg.session.low_entropy_enabled = 1;
    assert(!mieru_packet_new(&cfg));
}

static void test_roundtrip(void)
{
    fixture_t f;
    fixture_init(&f);
    uint8_t bytes[513], wire[BUFSIZE], second[BUFSIZE], meta[32];
    for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = (uint8_t)(i * 37);
    for (uint8_t p = 2; p <= 11; p++) {
        for (unsigned length_case = 0; length_case < 3; length_case++) {
            if (low_entropy(p) && !length_case) continue;
            mieru_useg_node_t n = node(p, 0x12345678, &f.blocks[0]);
            n.seq = 0x99887766;
            n.unack_seq = 123;
            n.fragment = 7;
            n.status_code = 1;
            n.low_entropy_mode = 1;
            n.low_entropy_mask_rotation = 16;
            payload(&n, bytes, length_case == 0 ? 0 : length_case == 1 ? 1 : sizeof(bytes));
            mieru_useg_node_t before = n, decoded;
            size_t len = encode(&f, &n, wire), mlen;
            assert(!memcmp(&n, &before, sizeof(n)));
            assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &mlen));
            assert(mlen == 32 && meta[0] == p);
            size_t prefix = session_protocol(p) ? 0 : meta[21];
            size_t suffix = session_protocol(p) ? meta[17] : meta[24];
            assert(len == 72 + prefix + (n.payload_len ? n.wire_payload_len + 16u : 0u) + suffix);
            assert(prefix <= 255 && suffix <= 255 && len <= 1500);
            assert(!mieru_packet_decode_seg(&f.blocks[0], wire, len, MINUTE, &decoded));
            assert(decoded.protocol == p && decoded.session_id == n.session_id);
            assert(decoded.seq == n.seq && decoded.payload_len == n.payload_len);
            assert(decoded.wire_payload_len == n.wire_payload_len);
            assert(!decoded.block);
            if (n.payload_len) assert(!memcmp(decoded.payload, bytes, n.payload_len));
            if (data_protocol(p)) {
                assert(decoded.unack_seq == n.unack_seq && decoded.window_size == 42);
                assert(decoded.fragment == 7);
            } else assert(decoded.status_code == 1);
            free(decoded.payload);
            (void)encode(&f, &n, second);
            assert(memcmp(wire, second, 24)); /* Fresh metadata nonce. */
        }
    }
    /* All LE modes and both rotation encodings including a short last chunk. */
    for (uint8_t mode = 1; mode <= 4; mode++) {
        for (unsigned r = 0; r < 3; r++) {
            mieru_useg_node_t n = node(10, 2, &f.blocks[1]), decoded;
            n.low_entropy_mode = mode;
            n.low_entropy_mask_rotation = r == 0 ? 0 : r == 1 ? 15 : 240;
            payload(&n, bytes, 33);
            size_t len = encode(&f, &n, wire);
            assert(!mieru_packet_decode_seg(&f.blocks[1], wire, len, MINUTE, &decoded));
            assert(decoded.payload_len == 33 && !memcmp(decoded.payload, bytes, 33));
            free(decoded.payload);
        }
    }
    fixture_free(&f);
}

/* Build malformed but authentically encrypted metadata, preserving body nonce. */
static void rewrite_meta(const mieru_cipher_t *b, uint8_t *wire, uint8_t meta[32])
{
    size_t n;
    assert(!mieru_cipher_encrypt_with_explicit_nonce(b->key, wire,
            meta, 32, wire + 24, &n));
    assert(n == 48);
}

static void reject_unchanged(const mieru_cipher_t *b, uint8_t *wire, size_t len)
{
    mieru_useg_node_t out, before;
    memset(&out, 0x5a, sizeof(out));
    before = out;
    assert(mieru_packet_decode_seg(b, wire, len, MINUTE, &out) == -1);
    assert(!memcmp(&out, &before, sizeof(out)));
}

static void test_strict_validation(void)
{
    fixture_t f;
    fixture_init(&f);
    uint8_t wire[BUFSIZE], saved[BUFSIZE], meta[32], data[17] = "authenticated";
    for (unsigned pcase = 0; pcase < 3; pcase++) {
        uint8_t p = pcase == 0 ? 2 : pcase == 1 ? 6 : 10;
        mieru_useg_node_t n = node(p, 1, &f.blocks[0]);
        n.low_entropy_mode = 1;
        payload(&n, data, sizeof(data));
        size_t len = encode(&f, &n, wire), got;
        memcpy(saved, wire, len);
        for (size_t i = 0; i < 72; i++) reject_unchanged(&f.blocks[0], wire, i);
        reject_unchanged(&f.blocks[0], wire, len - 1);
        wire[len] = 0;
        reject_unchanged(&f.blocks[0], wire, len + 1);
        assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &got));
        meta[session_protocol(p) ? 17 : 24] ^= 1;
        rewrite_meta(&f.blocks[0], wire, meta);
        reject_unchanged(&f.blocks[0], wire, len);
        memcpy(wire, saved, len);
        assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &got));
        size_t prefix = session_protocol(p) ? 0 : meta[21];
        /* Authenticated metadata, invalid payload tag. */
        wire[72 + prefix + n.wire_payload_len] ^= 1;
        reject_unchanged(&f.blocks[0], wire, len);
        memcpy(wire, saved, len);
        wire[24] ^= 1;
        reject_unchanged(&f.blocks[0], wire, len);
        memcpy(wire, saved, len);
        meta[0] = 255;
        rewrite_meta(&f.blocks[0], wire, meta);
        reject_unchanged(&f.blocks[0], wire, len);
        memcpy(wire, saved, len);
        assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &got));
        memset(meta + 2, 0, 4); /* stale minute */
        rewrite_meta(&f.blocks[0], wire, meta);
        reject_unchanged(&f.blocks[0], wire, len);
    }
    /* Empty payload has no AEAD tag, and still requires exact suffix length. */
    for (uint8_t p = 2; p <= 8; p += 6) {
        mieru_useg_node_t n = node(p, 1, &f.blocks[0]);
        size_t len = encode(&f, &n, wire);
        wire[len] = 0;
        reject_unchanged(&f.blocks[0], wire, len + 1);
        size_t got;
        assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &got));
        if (p == 8) {
            meta[21] = 255;
            rewrite_meta(&f.blocks[0], wire, meta);
            reject_unchanged(&f.blocks[0], wire, 72); /* prefix beyond remaining */
        }
    }
    /* LE metadata errors must reject before attempting body decoding. */
    mieru_useg_node_t n = node(10, 1, &f.blocks[0]);
    n.low_entropy_mode = 1;
    payload(&n, data, sizeof(data));
    size_t len = encode(&f, &n, saved), got;
    const unsigned bad_offsets[] = {1, 22, 23, 25, 29, 30, 31};
    for (size_t i = 0; i < sizeof(bad_offsets)/sizeof(bad_offsets[0]); i++) {
        memcpy(wire, saved, len);
        assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &got));
        meta[bad_offsets[i]] ^= 0x80;
        if (bad_offsets[i] == 31) meta[31] = 17;
        rewrite_meta(&f.blocks[0], wire, meta);
        reject_unchanged(&f.blocks[0], wire, len);
    }
    /* Corrupt one padding bit inside LE ciphertext, leaving AEAD tag intact. */
    memcpy(wire, saved, len);
    assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72, meta, &got));
    mieru_data_meta_t dm;
    assert(!mieru_data_meta_unmarshal(meta, MINUTE, &dm));
    unsigned bit = 0;
    while (dm.le_mask & (UINT32_C(1) << bit)) bit++;
    wire[72 + dm.prefix_len + 7 - bit / 8] ^= (uint8_t)(1u << (bit % 8));
    reject_unchanged(&f.blocks[0], wire, len);
    /* Empty LE is legal on decode, unlike prepare/send's positive-length guard. */
    dm.payload_len = dm.le_extracted_len = 0;
    dm.prefix_len = dm.suffix_len = 0;
    mieru_data_meta_marshal(&dm, meta);
    rewrite_meta(&f.blocks[0], wire, meta);
    mieru_useg_node_t empty;
    assert(!mieru_packet_decode_seg(&f.blocks[0], wire, 72, MINUTE, &empty));
    assert(!empty.payload && !empty.payload_len);
    fixture_free(&f);
}

static void test_encode_limits_and_block_selection(void)
{
    fixture_t f;
    fixture_init(&f);
    uint8_t data[1412] = {1}, wire[BUFSIZE], before[BUFSIZE];
    mieru_useg_node_t n = node(6, 99, &f.blocks[0]);
    payload(&n, data, sizeof(data));
    assert(encode(&f, &n, wire) == 1500); /* maxPadding = 0 at fragment capacity */
    memset(wire, 0xa5, sizeof(wire));
    memcpy(before, wire, sizeof(wire));
    assert(mieru_packet_encode_seg(f.pk, &n, wire, 1499) == -1);
    assert(!memcmp(wire, before, sizeof(wire)));
    n.block = NULL;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    n.block = &f.blocks[0];
    n.protocol = 0;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    n.protocol = 2;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    n.protocol = 10;
    n.low_entropy_mode = 1;
    payload(&n, data, 704);
    size_t boundary_len = encode(&f, &n, wire);
    assert(boundary_len >= 1496 && boundary_len <= 1500); /* <=4 bytes padding */
    payload(&n, data, 708);
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    payload(&n, data, 13);
    n.extracted_payload_len++;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    n.extracted_payload_len--;
    n.wire_payload_len++;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    n.wire_payload_len--;
    n.low_entropy_mask_rotation = 17;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    n = node(10, 1, &f.blocks[0]);
    n.low_entropy_mode = 1;
    assert(mieru_packet_encode_seg(f.pk, &n, wire, sizeof(wire)) == -1);
    /* Registry block fallback and explicit block precedence. */
    mieru_useg_node_t open = node(2, 42, &f.blocks[0]);
    assert(inject(&f, &open, address(1, 1000), 0) == 1);
    n = node(4, 42, NULL);
    size_t len = encode(&f, &n, wire);
    mieru_useg_node_t decoded;
    assert(!mieru_packet_decode_seg(&f.blocks[0], wire, len, MINUTE, &decoded));
    free(decoded.payload);
    n.block = &f.blocks[1];
    len = encode(&f, &n, wire);
    reject_unchanged(&f.blocks[0], wire, len);
    assert(!mieru_packet_decode_seg(&f.blocks[1], wire, len, MINUTE, &decoded));
    free(decoded.payload);
    fixture_free(&f);
}

static void test_dispatch_and_migration(void)
{
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(1, 1234), moved = address(1, 4321);
    uint8_t key[16], buf[32], data[] = "hello", wire[BUFSIZE];
    size_t ids[4];
    source_key(&a, key);
    mieru_useg_node_t n = node(2, 0, &f.blocks[2]);
    assert(inject(&f, &n, a, 0) == 0);
    assert(!cache_lookup(f.pk, key, 0, ids));
    n.session_id = 5;
    payload(&n, data, sizeof(data));
    assert(inject(&f, &n, a, 0) == 1);
    assert(f.cap.ready_count == 1 && f.cap.ready_id == 5);
    assert(!strcmp(f.cap.ready_user, "user2"));
    assert(mieru_packet_session_count(f.pk) == 1);
    assert(!strcmp(mieru_packet_session_user(f.pk, 5), "user2"));
    assert(cache_lookup(f.pk, key, 0, ids) == 1 && ids[0] == 3);
    mieru_usession_t *session = mieru_packet_session(f.pk, 5);
    assert(mieru_usession_read(session, buf, sizeof(buf)) == sizeof(data));
    assert(!memcmp(buf, data, sizeof(data)));
    mieru_packet_advance(f.pk, 0, WALL);
    assert(f.cap.sends >= 1 && same_addr(&f.cap.dest, &a));
    size_t sent = f.cap.sends;
    /* Duplicate ID is ignored and never refreshes cache, even under another user. */
    n.block = &f.blocks[1];
    assert(inject(&f, &n, moved, 1000000) == 0);
    assert(f.cap.ready_count == 1 && f.cap.sends == sent);
    assert(cache_lookup(f.pk, key, 1, ids) == 1 && ids[0] == 3);
    /* Existing-address metadata trials bypass discovery, even hint mandatory. */
    n = node(8, 5, &f.blocks[2]);
    f.pk->cfg.hint_mandatory = 1;
    assert(inject(&f, &n, a, 2000000) == 1 && trial_count == 0);
    f.pk->cfg.hint_mandatory = 0;
    /* Fresh packet after NAT migration: cache decrypts, response stays old addr. */
    n = node(6, 5, &f.blocks[2]);
    n.seq = 1;
    payload(&n, data, sizeof(data));
    assert(inject(&f, &n, moved, 3000000) == 1);
    assert(trial_count == 1 && !strcmp(trials[0], "user2"));
    assert(mieru_usession_read(session, buf, sizeof(buf)) == sizeof(data));
    mieru_packet_advance(f.pk, 3000000, WALL);
    assert(f.cap.sends > sent && same_addr(&f.cap.dest, &a));
    assert(same_addr(&lookup(f.pk, 5)->remote, &a));
    /* Unknown data/ACK -> closeSessionRequest, ID and unAckSeq echoed. */
    n = node(8, 900, &f.blocks[3]);
    n.unack_seq = 77;
    assert(inject(&f, &n, moved, 4000000) == 1);
    mieru_useg_node_t decoded;
    assert(!mieru_packet_decode_seg(&f.blocks[3], f.cap.wire, f.cap.len, MINUTE, &decoded));
    assert(decoded.protocol == 4 && decoded.session_id == 900 && decoded.seq == 77);
    assert(!decoded.status_code && !decoded.payload_len);
    free(decoded.payload);
    assert(same_addr(&f.cap.dest, &moved));
    assert(cache_lookup(f.pk, key, 4, ids) == 1 && ids[0] == 3);
    sent = f.cap.sends;
    n.protocol = 4;
    assert(inject(&f, &n, moved, 5000000) == 1);
    assert(f.cap.sends > sent);
    assert(!mieru_packet_decode_seg(&f.blocks[3], f.cap.wire, f.cap.len,
                                    MINUTE, &decoded));
    assert(decoded.protocol == 5 && decoded.session_id == 900);
    assert(decoded.seq == 0 && !decoded.status_code && !decoded.payload_len);
    free(decoded.payload);
    sent = f.cap.sends;
    /* Wrong direction is rejected for discovery, before new-session cache record. */
    const uint8_t wrong[] = {3, 7, 9, 11};
    for (size_t i = 0; i < sizeof(wrong); i++) {
        n = node(wrong[i], 901, &f.blocks[4]);
        if (low_entropy(n.protocol)) { n.low_entropy_mode = 1; payload(&n, data, sizeof(data)); }
        assert(inject(&f, &n, moved, 5000000) == 0);
    }
    assert(!mieru_packet_session(f.pk, 901));
    assert(cache_lookup(f.pk, key, 5, ids) == 1 && ids[0] == 3);
    /* Unknown protocol authenticated metadata still cannot dispatch. */
    n = node(8, 902, &f.blocks[4]);
    size_t len = encode(&f, &n, wire), got;
    uint8_t meta[32];
    assert(!mieru_cipher_decrypt_with_nonce(f.blocks[4].key, wire, 72, meta, &got));
    meta[0] = 255;
    rewrite_meta(&f.blocks[4], wire, meta);
    assert(!mieru_packet_input(f.pk, wire, len, &moved, 5000000, WALL));
    /* Known close request is delivered and emits response; sweep removes it. */
    n = node(4, 5, &f.blocks[2]);
    assert(inject(&f, &n, moved, 6000000) == 1);
    assert(mieru_usession_state(session) == MIERU_USESSION_CLOSED);
    assert(!mieru_packet_decode_seg(&f.blocks[2], f.cap.wire, f.cap.len, MINUTE, &decoded));
    assert(decoded.protocol == 5);
    free(decoded.payload);
    assert(same_addr(&f.cap.dest, &a));
    mieru_packet_sweep(f.pk, 6000000);
    assert(!mieru_packet_session_count(f.pk));
    fixture_free(&f);
}

/* Byte snapshots include private scalar state, every queued node and payload,
 * unread business data, packet idle timestamp and all observable callbacks. */
typedef struct {
    uint8_t bytes[16384];
    size_t len;
} identity_snapshot_t;

static void snapshot_append(identity_snapshot_t *out, const void *data, size_t len)
{
    assert(len <= sizeof(out->bytes) - out->len);
    if (len) memcpy(out->bytes + out->len, data, len);
    out->len += len;
}

static int snapshot_node(mieru_useg_node_t *n, void *ctx)
{
    identity_snapshot_t *out = ctx;
    snapshot_append(out, n, sizeof(*n));
    snapshot_append(out, n->payload, n->payload_len);
    return 1;
}

static void identity_snapshot(fixture_t *f, packet_session_t *e,
                              identity_snapshot_t *out)
{
    mieru_usession_t *s = e->session;
    mieru_useg_tree_t *trees[] = {s->send_queue, s->send_buf, s->recv_buf, s->recv_queue};
    out->len = 0;
    snapshot_append(out, e, sizeof(*e));
    snapshot_append(out, s, sizeof(*s));
    snapshot_append(out, &f->cap, sizeof(f->cap));
    snapshot_append(out, &f->pk->count, sizeof(f->pk->count));
    for (size_t i = 0; i < sizeof(trees) / sizeof(trees[0]); i++) {
        uint32_t len = mieru_useg_len(trees[i]);
        snapshot_append(out, &len, sizeof(len));
        mieru_useg_ascend(trees[i], snapshot_node, out);
    }
    if (s->unread) snapshot_node(s->unread, out);
}

static void test_identity_case(unsigned route, uint8_t protocol)
{
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(60, 6000), b = address(61, 6001);
    uint8_t saved[] = "victim unread", outgoing[] = "victim outstanding";
    uint8_t attack[] = "attacker payload", legitimate[] = "legitimate payload", buf[64];
    assert(route <= 2);
    assert(protocol == 4 || protocol == 5 || protocol == 6 || protocol == 8 || protocol == 10);
    if (route == 2) b = a;
    /* route 0: discovery at a new address; 1: scan at B's address;
     * route 2: X/Y at the exact same address (key Y, target session X). */
    mieru_useg_node_t n = node(2, 501, &f.blocks[0]);
    payload(&n, saved, sizeof(saved));
    assert(inject(&f, &n, a, 0) == 1);
    packet_session_t *e = lookup(f.pk, 501);
    mieru_usession_t *s = e->session;
    if (route) {
        n = node(2, 502, &f.blocks[1]);
        assert(inject(&f, &n, b, 0) == 1);
    }
    assert(mieru_usession_write(s, outgoing, sizeof(outgoing), 0) == sizeof(outgoing));
    mieru_packet_advance(f.pk, 0, WALL);
    assert(mieru_useg_len(s->send_buf) > 0);
    /* Leave a partially read payload as well as a queued, out-of-order one. */
    assert(mieru_usession_read(s, buf, 1) == 1 && buf[0] == saved[0]);
    n = node(6, 501, &f.blocks[0]);
    n.seq = 3;
    payload(&n, saved, sizeof(saved));
    assert(inject(&f, &n, a, 1) == 1);
    assert(mieru_useg_len(s->recv_buf) == 1);
    identity_snapshot_t before, after;
    identity_snapshot(&f, e, &before);
    n = node(protocol, 501, &f.blocks[1]);
    n.seq = 1;
    n.unack_seq = s->next_send; /* Would delete outstanding sends. */
    n.window_size = 1;         /* Would also alter flow control. */
    if (protocol == 6 || protocol == 10) {
        n.low_entropy_mode = 1;
        payload(&n, attack, sizeof(attack));
    }
    printf("identity route=%u protocol=%u\n", route, protocol);
    fflush(stdout);
    assert(inject(&f, &n, b, 2000000) == 0);
    assert(route ? trial_count == 0 : trial_count > 0);
    identity_snapshot(&f, e, &after);
    assert(before.len == after.len && !memcmp(before.bytes, after.bytes, before.len));
    /* Every rejection is followed by the owner's real encrypted DATA and ACK.
     * The unread bytes survive, no attacker bytes are delivered, ACK removes
     * the still-pending send buffer and restores the peer window normally. */
    n = node(6, 501, &f.blocks[0]);
    n.seq = 1;
    payload(&n, legitimate, sizeof(legitimate));
    assert(inject(&f, &n, a, 2000001) == 1);
    assert(e->last_rx_us == 2000001);
    assert(mieru_usession_read(s, buf, sizeof(saved) - 1) == sizeof(saved) - 1);
    assert(!memcmp(buf, saved + 1, sizeof(saved) - 1));
    assert(mieru_usession_read(s, buf, sizeof(buf)) == sizeof(legitimate));
    assert(!memcmp(buf, legitimate, sizeof(legitimate)));
    assert(mieru_usession_read(s, buf, sizeof(buf)) == MIERU_USESSION_EAGAIN);
    n = node(8, 501, &f.blocks[0]);
    n.unack_seq = s->next_send;
    assert(inject(&f, &n, a, 2000002) == 1);
    assert(!mieru_useg_len(s->send_buf) && s->remote_window == 42);
    assert(mieru_usession_state(s) == MIERU_USESSION_ESTABLISHED);
    assert(!f.cap.closed_count && f.cap.ready_count == (route ? 2u : 1u));
    fixture_free(&f);
}

static void test_identity_binding(void)
{
    const uint8_t protocols[] = {6, 8, 4, 5, 10};
    for (unsigned route = 0; route < 3; route++)
        for (size_t i = 0; i < sizeof(protocols); i++)
            test_identity_case(route, protocols[i]);
}

static void noop_lock(void *ctx) { (void)ctx; }

static void test_replay_matrix(void)
{
    const size_t shm_size = 128 * 1024;
    void *memory = malloc(shm_size);
    assert(memory && !mieru_replay_shm_format(memory, shm_size, 360, 1));
    mieru_replay_lock_t locks[MIERU_REPLAY_SHM_SHARDS];
    for (size_t i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++)
        locks[i] = (mieru_replay_lock_t){NULL, noop_lock, noop_lock};
    mieru_replay_shm_t *table = mieru_replay_shm_open(memory, shm_size, locks);
    assert(table);
    mieru_replay_shm_set_default(table);
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(10, 1000), b = address(10, 1001), c = address(11, 1000);
    uint8_t wire[BUFSIZE], bad[BUFSIZE];
    mieru_useg_node_t n = node(8, 777, &f.blocks[0]);
    size_t len = encode(&f, &n, wire);
    /* short packet does NOT poison replay, even received from another address. */
    assert(!mieru_packet_input(f.pk, wire, 71, &b, 0, WALL));
    assert(mieru_packet_input(f.pk, wire, len, &a, 0, WALL) == 1);
    assert(mieru_packet_input(f.pk, wire, len, &a, 0, WALL) == 1); /* same tag */
    size_t sent = f.cap.sends;
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, wire, len, &b, 0, WALL));
    assert(trial_count == 1); /* dup did not skip metadata authentication */
    assert(f.cap.sends == sent);
    assert(!mieru_packet_input(f.pk, wire, len, &c, 0, WALL));
    memcpy(bad, wire, len);
    bad[30] ^= 1;
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, bad, len, &b, 0, WALL)); /* dup + failure */
    assert(trial_count == 6 && f.cap.sends == sent);
    /* Failed authentication is still recorded before decrypt. Reuse that nonce
     * with its original valid ciphertext from a different address -> dup drop. */
    len = encode(&f, &n, wire);
    memcpy(bad, wire, len); bad[30] ^= 1;
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, bad, len, &a, 0, WALL)); /* !dup + failure */
    assert(trial_count == 6);
    assert(!mieru_packet_input(f.pk, wire, len, &b, 0, WALL));
    assert(mieru_packet_input(f.pk, wire, len, &a, 0, WALL) == 1);
    mieru_replay_shm_set_default(NULL);
    assert(mieru_packet_input(f.pk, wire, len, &b, 0, WALL) == 1);
    fixture_free(&f);
    mieru_replay_shm_close(table);
    free(memory);
}

static void test_cache_mru_ttl_and_order(void)
{
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(22, 1000);
    uint8_t key[16], wire[BUFSIZE];
    size_t ids[4];
    source_key(&a, key);
    /* Genuine successful opens are the sole production recording path. */
    for (unsigned i = 0; i < 5; i++) {
        mieru_useg_node_t n = node(2, i + 1, &f.blocks[i]);
        a.port++;
        assert(inject(&f, &n, a, (int64_t)i * 1000000) == 1);
    }
    assert(cache_lookup(f.pk, key, 4, ids) == 4);
    for (size_t i = 0; i < 4; i++) assert(ids[i] == 5 - i);
    /* Refresh user1 on another source port moves its identity to MRU. */
    mieru_useg_node_t n = node(2, 20, &f.blocks[1]);
    a.port++;
    assert(inject(&f, &n, a, 5000000) == 1);
    assert(cache_lookup(f.pk, key, 5, ids) == 4);
    assert(ids[0] == 2 && ids[1] == 5 && ids[2] == 4 && ids[3] == 3);
    assert(cache_lookup(f.pk, key, 602, ids) == 3); /* user2 tick2 expired exactly */
    assert(cache_lookup(f.pk, key, 604, ids) == 1 && ids[0] == 2);
    assert(!cache_lookup(f.pk, key, 605, ids));
    /* Candidate phase trace with valid hint for uncached user0 but bad key:
     * registry hint(user0), cached nonhint(1,4,3,2), registry nonhint(user5).
     * Distinct keys ensure every asserted trial must actually run. */
    n = node(8, 999, &f.blocks[0]);
    size_t len = encode(&f, &n, wire);
    wire[24] ^= 1;
    a.port++;
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, wire, len, &a, 5000000, WALL));
    const char *expected[] = {"user0", "user1", "user4", "user3", "user2", "user5"};
    assert(trial_count == 6);
    for (size_t i = 0; i < 6; i++) assert(!strcmp(trials[i], expected[i]));
    /* Cached hint is phase1 and is not retried in registry hint/fallback. */
    n.block = &f.blocks[3];
    len = encode(&f, &n, wire); wire[24] ^= 1;
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, wire, len, &a, 5000000, WALL));
    const char *expected2[] = {"user3", "user1", "user4", "user2", "user0", "user5"};
    assert(trial_count == 6);
    for (size_t i = 0; i < 6; i++) assert(!strcmp(trials[i], expected2[i]));
    f.pk->cfg.hint_mandatory = 1;
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, wire, len, &a, 5000000, WALL));
    assert(trial_count == 1 && !strcmp(trials[0], "user3"));
    f.pk->cfg.hint_mandatory = 0;
    /* No-hint ciphertext authenticates from cached fallback in MRU order. */
    mieru_cipher_t nohint = f.blocks[4]; nohint.username[0] = 0;
    n.block = &nohint;
    assert(inject(&f, &n, a, 5000000) == 1);
    assert(trial_count == 2 && !strcmp(trials[0], "user1") && !strcmp(trials[1], "user4"));
    /* Data has not refreshed any TTL, including a successful cached decrypt. */
    assert(!cache_lookup(f.pk, key, 605, ids));
    /* Wraparound-safe TTL and per-user expiry (white-box clock boundary). */
    cache_record(f.pk, key, 6, UINT32_MAX - 10);
    assert(cache_lookup(f.pk, key, 5, ids) == 1 && ids[0] == 6);
    assert(cache_lookup(f.pk, key, 588, ids) == 1);
    assert(!cache_lookup(f.pk, key, 589, ids));
    /* Direct-map collision replaces the whole bucket, not another source user. */
    uint8_t collision[16];
    memcpy(collision, key, 16);
    unsigned candidate;
    for (candidate = 1; candidate < 100000; candidate++) {
        collision[0] = (uint8_t)candidate;
        collision[1] = (uint8_t)(candidate >> 8);
        collision[2] = (uint8_t)(candidate >> 16);
        if (memcmp(collision, key, 16) &&
            (source_hash(collision) & 4095) == (source_hash(key) & 4095)) break;
    }
    assert(candidate < 100000);
    cache_record(f.pk, collision, 2, 10);
    assert(!cache_lookup(f.pk, key, 10, ids));
    assert(cache_lookup(f.pk, collision, 10, ids) == 1 && ids[0] == 2);
    fixture_free(&f);
}

static void test_addresses_and_sweep(void)
{
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(1, 80), mapped = {.family = 6, .port = 80}, canonical;
    mapped.ip[10] = mapped.ip[11] = 255;
    memcpy(mapped.ip + 12, a.ip, 4);
    assert(!canonical_addr(&mapped, &canonical) && same_addr(&a, &canonical));
    assert(address_tag(&a) == address_tag(&canonical));
    uint8_t key[16], other[16];
    source_key(&a, key); source_key(&canonical, other);
    assert(!memcmp(key, other, 16));
    mieru_packet_addr_t ipv6 = {.family = 6, .ip = {0x20,1,0xd,0xb8}, .port = 1, .zone = 2};
    canonical = ipv6; canonical.zone = 3;
    assert(!same_addr(&ipv6, &canonical));
    assert(address_tag(&ipv6) != address_tag(&canonical));
    source_key(&ipv6, key); source_key(&canonical, other);
    assert(!memcmp(key, other, 16));
    for (uint32_t i = 1; i <= 3; i++) {
        mieru_useg_node_t n = node(2, i, &f.blocks[0]);
        a.port++;
        assert(inject(&f, &n, a, 0) == 1);
    }
    mieru_useg_node_t ack = node(8, 3, &f.blocks[0]);
    assert(inject(&f, &ack, a, 30000000) == 1);
    mieru_usession_t *closed_session = mieru_packet_session(f.pk, 1);
    mieru_useg_node_t close = node(4, 1, &f.blocks[0]);
    assert(inject(&f, &close, a, 30000000) == 1);
    assert(mieru_usession_state(closed_session) == MIERU_USESSION_CLOSED);
    assert(f.cap.closed_count == 1);
    assert(mieru_usession_has_unread(closed_session));
    size_t sent = f.cap.sends;
    mieru_packet_sweep(f.pk, 60000000);
    assert(f.cap.closed_count == 1 && f.cap.sends == sent);
    assert(mieru_packet_session(f.pk, 1));
    assert(mieru_packet_session_count(f.pk) == 3);
    uint8_t unread_byte = 0;
    assert(mieru_usession_read(closed_session, &unread_byte, 1) == 0);
    assert(!mieru_usession_has_unread(closed_session));
    mieru_packet_sweep(f.pk, 60000000);
    assert(!mieru_packet_session(f.pk, 1));
    assert(mieru_packet_session_count(f.pk) == 2); /* strict > not >= */
    mieru_packet_sweep(f.pk, 60000001);
    assert(!mieru_packet_session(f.pk, 2));
    assert(mieru_packet_session(f.pk, 3));
    assert(f.cap.closed_count == 2 && f.cap.sends == sent);
    mieru_packet_sweep(f.pk, 90000000);
    assert(mieru_packet_session_count(f.pk) == 1);
    mieru_packet_sweep(f.pk, 90000001);
    assert(!mieru_packet_session_count(f.pk));
    assert(f.cap.closed_count == 3 && f.cap.sends == sent);
    mieru_packet_sweep(f.pk, 100000000);
    assert(f.cap.closed_count == 3);
    fixture_free(&f);
}

static void test_discovery_commit_guards(void)
{
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(99, 5000);
    uint8_t key[16], wire[BUFSIZE], bytes[] = "body";
    size_t ids[4];
    source_key(&a, key);
    mieru_useg_node_t n = node(2, 400, &f.blocks[0]);
    payload(&n, bytes, sizeof(bytes));
    size_t len = encode(&f, &n, wire);
    wire[72 + n.wire_payload_len] ^= 1; /* payload tag, not metadata tag */
    trial_count = 0;
    assert(!mieru_packet_input(f.pk, wire, len, &a, 0, WALL));
    assert(trial_count == 1 && !cache_lookup(f.pk, key, 0, ids));
    assert(!f.cap.ready_count && !mieru_packet_session_count(f.pk));
    len = encode(&f, &n, wire);
    assert(!mieru_packet_input(f.pk, wire, len - 1, &a, 0, WALL));
    assert(!cache_lookup(f.pk, key, 0, ids));
    /* Existing-session decryption has no Authentication to commit: opening a
     * second ID on the same exact address must not refresh the source tick. */
    assert(inject(&f, &n, a, 0) == 1);
    n.session_id++;
    assert(inject(&f, &n, a, 1000000) == 1 && trial_count == 0);
    assert(cache_lookup(f.pk, key, 599, ids) == 1);
    assert(!cache_lookup(f.pk, key, 600, ids));
    /* Expired cache still discovers from the registry, not a hard deny. */
    a.port++;
    n.session_id++;
    assert(inject(&f, &n, a, 600000000) == 1 && trial_count == 1);
    assert(cache_lookup(f.pk, key, 600, ids) == 1);
    /* Cache identity cannot beat a matching hint on shared credentials. */
    mieru_packet_free(f.pk);
    mieru_user_table_t *shared = mieru_user_table_new(NULL, 0);
    assert(shared);
    assert(!mieru_user_table_add(shared, "user0", f.users->users[0].hashed_password));
    assert(!mieru_user_table_add(shared, "alias", f.users->users[0].hashed_password));
    mieru_packet_config_t cfg = {.mtu = 1500, .users = shared};
    f.pk = mieru_packet_new(&cfg);
    assert(f.pk);
    mieru_packet_set_time(f.pk, 0, WALL);
    cache_record(f.pk, key, 2, 0); /* cached nonhint alias shares user0 key */
    n = node(8, 1, &f.blocks[0]);
    len = encode(&f, &n, wire);
    uint8_t plain[32];
    mieru_cipher_t winner;
    trial_count = 0;
    assert(discover(f.pk, key, wire, plain, &winner) == 1);
    assert(trial_count == 1 && !strcmp(winner.username, "user0"));
    mieru_cipher_clean(&winner);
    /* If the hint is alias instead, the cached hint warm path wins. */
    mieru_cipher_t alias = f.blocks[0];
    strcpy(alias.username, "alias"); n.block = &alias;
    len = encode(&f, &n, wire);
    trial_count = 0;
    assert(discover(f.pk, key, wire, plain, &winner) == 2);
    assert(trial_count == 1 && !strcmp(winner.username, "alias"));
    mieru_cipher_clean(&winner);
    fixture_free(&f);
    mieru_user_table_free(shared);
}

static void test_low_entropy_output_and_helpers(void)
{
    fixture_t f;
    fixture_init(&f);
    uint8_t bytes[80], wire[BUFSIZE];
    memset(bytes, 0x73, sizeof(bytes));
    mieru_packet_addr_t a = address(20, 4000);
    mieru_useg_node_t n = node(2, 10, &f.blocks[0]);
    assert(inject(&f, &n, a, 0) == 1);
    mieru_packet_advance(f.pk, 0, WALL);
    n = node(10, 10, &f.blocks[0]);
    n.seq = 1; n.low_entropy_mode = 1;
    payload(&n, bytes, sizeof(bytes));
    assert(inject(&f, &n, a, 1000) == 1);
    mieru_packet_advance(f.pk, 1000, WALL);
    mieru_usession_t *s = mieru_packet_session(f.pk, 10);
    assert(mieru_usession_write(s, bytes, sizeof(bytes), 2000) == sizeof(bytes));
    mieru_packet_advance(f.pk, 2000, WALL);
    mieru_useg_node_t decoded;
    assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len, MINUTE, &decoded));
    assert(decoded.protocol == 11 && decoded.payload_len == sizeof(bytes));
    assert(decoded.low_entropy_mode == 1 && decoded.low_entropy_mask_rotation == 16);
    assert(!memcmp(decoded.payload, bytes, sizeof(bytes)));
    free(decoded.payload);
    /* Unknown normal/LE data retains the R3 close response path. */
    for (uint8_t p = 6; p <= 10; p += 4) {
        n.protocol = p; n.session_id = 99; n.unack_seq = 0x87654321;
        payload(&n, bytes, sizeof(bytes));
        assert(inject(&f, &n, a, 2000) == 1);
        assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len, MINUTE, &decoded));
        assert(decoded.protocol == 4 && decoded.seq == 0x87654321 && decoded.session_id == 99);
        free(decoded.payload);
    }
    /* Helper validation and fresh masks with the exact required popcount. */
    uint32_t mask = 123;
    assert(mieru_low_entropy_new_mask(0, &mask) == -1 && mask == 123);
    assert(mieru_low_entropy_new_mask(5, &mask) == -1 && mask == 123);
    assert(mieru_low_entropy_new_mask(1, NULL) == -1);
    for (uint8_t mode = 1; mode <= 4; mode++) {
        uint32_t first = 0; int varied = 0;
        for (unsigned i = 0; i < 32; i++) {
            assert(!mieru_low_entropy_new_mask(mode, &mask));
            unsigned bits = 0;
            for (unsigned b = 0; b < 32; b++) bits += (mask >> b) & 1;
            assert(bits == 12u + 4u * mode);
            if (!i) first = mask;
            else if (mask != first) varied = 1;
        }
        assert(varied);
    }
    /* Explicit-nonce encrypt is stateless, validates lengths, and preserves
     * outlen on failure. Roundtrip independently concatenates the nonce. */
    uint8_t nonce[24] = {7};
    size_t got = 999;
    assert(mieru_cipher_encrypt_with_explicit_nonce(f.blocks[0].key, nonce,
        bytes, SIZE_MAX, wire, &got) == -1 && got == 999);
    assert(mieru_cipher_encrypt_with_explicit_nonce(f.blocks[0].key, nonce,
        NULL, 1, wire, &got) == -1 && got == 999);
    assert(!mieru_cipher_encrypt_with_explicit_nonce(f.blocks[0].key, nonce,
        bytes, sizeof(bytes), wire + 24, &got));
    assert(got == sizeof(bytes) + 16);
    memcpy(wire, nonce, 24);
    uint8_t plain[80];
    assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 24 + got, plain, &got));
    assert(got == sizeof(bytes) && !memcmp(plain, bytes, sizeof(bytes)));
    fixture_free(&f);
}

static void test_allocation_failures(void)
{
    mieru_packet_config_t cfg = {.mtu = 1500};
    fail_alloc_after = 0;
    assert(!mieru_packet_new(&cfg));
    fixture_t f;
    fixture_init(&f);
    uint8_t wire[BUFSIZE], out[BUFSIZE], before[BUFSIZE], data[] = "allocated";
    mieru_useg_node_t n = node(6, 1, &f.blocks[0]);
    payload(&n, data, sizeof(data));
    memset(out, 0xa5, sizeof(out));
    memcpy(before, out, sizeof(out));
    for (int site = 0; site < 2; site++) {
        fail_alloc_after = site; /* temporary datagram, then payload ciphertext */
        assert(mieru_packet_encode_seg(f.pk, &n, out, sizeof(out)) == -1);
        assert(!memcmp(out, before, sizeof(out)));
    }
    size_t len = encode(&f, &n, wire);
    for (int site = 0; site < 2; site++) {
        fail_alloc_after = site; /* nonce reconstruction, then plaintext payload */
        reject_unchanged(&f.blocks[0], wire, len);
    }
    n = node(2, 1, &f.blocks[0]);
    len = encode(&f, &n, wire);
    mieru_packet_addr_t a = address(1, 1);
    uint8_t key[16]; size_t ids[4];
    source_key(&a, key);
    fail_alloc_after = 0; /* registry entry allocation: no ready/cache commit */
    trial_count = 0;
    assert(mieru_packet_input(f.pk, wire, len, &a, 0, WALL) == -1);
    assert(!mieru_packet_session_count(f.pk) && !f.cap.ready_count);
    assert(!cache_lookup(f.pk, key, 0, ids));
    fixture_free(&f);
}

static void test_output_failure(void)
{
    fixture_t f;
    fixture_init(&f);
    mieru_useg_node_t n = node(8, 100, &f.blocks[0]);
    f.cap.fail_send = 1;
    assert(inject(&f, &n, address(1, 80), 0) == -1);
    n = node(2, 1, &f.blocks[0]);
    assert(inject(&f, &n, address(1, 80), 0) == 1);
    mieru_packet_advance(f.pk, 0, WALL);
    assert(mieru_usession_state(mieru_packet_session(f.pk, 1)) == MIERU_USESSION_CLOSED);
    uint8_t unread = 0;
    assert(mieru_usession_read(mieru_packet_session(f.pk, 1), &unread, 1) == 0);
    assert(!mieru_usession_has_unread(mieru_packet_session(f.pk, 1)));
    mieru_packet_sweep(f.pk, 0);
    assert(!mieru_packet_session_count(f.pk));
    fixture_free(&f);

    /* Known-session input errors are reported through closed, not return -1.
     * A peer close triggers a synchronous response whose send fails here. */
    fixture_init(&f);
    n = node(2, 1, &f.blocks[0]);
    assert(inject(&f, &n, address(1, 80), 0) == 1);
    mieru_packet_advance(f.pk, 0, WALL);
    assert(f.cap.closed_count == 0);
    f.cap.fail_send = 1;
    n.protocol = MIERU_PROTOCOL_CLOSE_SESSION_REQUEST;
    size_t sent = f.cap.sends;
    assert(inject(&f, &n, address(1, 80), 1) == 0);
    assert(f.cap.sends > sent && f.cap.closed_count == 1);
    assert(mieru_usession_state(mieru_packet_session(f.pk, 1)) == MIERU_USESSION_CLOSED);
    assert(mieru_usession_read(mieru_packet_session(f.pk, 1), &unread, 1) == 0);
    assert(!mieru_usession_has_unread(mieru_packet_session(f.pk, 1)));
    mieru_packet_sweep(f.pk, 1);
    assert(!mieru_packet_session_count(f.pk) && f.cap.closed_count == 1);
    fixture_free(&f);
}

/* Packet golden fixtures contain credentials/time, never derived key scalars.
 * Decode's owned malloc payload is protected by ASan redzones; the explicit
 * decrypt/encode calls below additionally have independent trailing canaries. */
static const uint8_t packet_canary[16] = {
    0xc3, 0x71, 0x9a, 0x52, 0x0d, 0x6e, 0xa5, 0xf8,
    0x22, 0x81, 0xb4, 0x49, 0x5f, 0x03, 0xde, 0x67
};

static uint8_t *guarded_buffer(size_t len)
{
    uint8_t *p = malloc(len + sizeof(packet_canary));
    assert(p);
    memset(p, 0xa5, len);
    memcpy(p + len, packet_canary, sizeof(packet_canary));
    return p;
}

static void check_guard(const uint8_t *p, size_t len)
{
    assert(!memcmp(p + len, packet_canary, sizeof(packet_canary)));
}

static void packet_vector_key(const gv_packet_vector_t *v,
                              mieru_cipher_t *block, uint8_t meta[32])
{
    uint8_t hashed[32], salts[3][32], key[32];
    mieru_hash_password(v->username, v->password, hashed);
    mieru_time_salts(v->unix_sec, salts);
    uint8_t *guard = guarded_buffer(32);
    int matched = 0;
    for (size_t i = 0; i < 3; i++) {
        size_t n = 999;
        mieru_derive_key(hashed, salts[i], key);
        if (!mieru_cipher_decrypt_with_nonce(key, v->wire, 72, guard, &n)) {
            assert(n == 32);
            assert(!mieru_cipher_init(block, key, v->username));
            memcpy(meta, guard, 32);
            matched = 1;
            break;
        }
        check_guard(guard, 32);
    }
    check_guard(guard, 32);
    free(guard);
    assert(matched);
}

static void packet_vector_metadata(const gv_packet_vector_t *v,
                                   const uint8_t meta[32], mieru_data_meta_t *dm)
{
    uint32_t now = (uint32_t)(v->unix_sec / 60);
    if (session_protocol(v->protocol)) {
        mieru_session_meta_t sm;
        assert(!mieru_session_meta_unmarshal(meta, now, &sm));
        assert(sm.protocol == v->protocol);
        assert(sm.timestamp_min == v->timestamp_min);
        assert(sm.session_id == v->session_id);
        assert(sm.seq == v->seq);
        assert(sm.status_code == v->status);
        assert(sm.payload_len == v->wire_payload_len);
        assert(sm.suffix_len == v->suffix_len);
        assert(v->prefix_len == 0);
    } else {
        assert(!mieru_data_meta_unmarshal(meta, now, dm));
        assert(dm->protocol == v->protocol);
        assert(dm->timestamp_min == v->timestamp_min);
        assert(dm->session_id == v->session_id);
        assert(dm->seq == v->seq);
        assert(dm->unack_seq == v->unack_seq);
        assert(dm->window_size == v->window_size);
        assert(dm->fragment == v->fragment);
        assert(dm->prefix_len == v->prefix_len);
        assert(dm->payload_len == v->wire_payload_len);
        assert(dm->suffix_len == v->suffix_len);
        assert(dm->low_entropy_mode == v->mode);
        assert(dm->le_mask == v->mask);
        assert(dm->le_extracted_len == v->extracted_len);
        assert(dm->le_mask_rotation == v->rotation);
    }
}

static void packet_vector_explicit(const gv_packet_vector_t *v,
    const mieru_cipher_t *block, const uint8_t meta[32], const mieru_data_meta_t *dm)
{
    size_t n;
    assert(!memcmp(v->wire, v->nonce, 24));
    assert(v->wire_len == 72u + v->prefix_len + v->suffix_len +
        (v->wire_payload_len ? v->wire_payload_len + 16u : 0u));
    if (v->prefix_len) assert(!memcmp(v->wire + 72, v->prefix, v->prefix_len));
    if (v->suffix_len) assert(!memcmp(v->wire + v->wire_len - v->suffix_len, v->suffix, v->suffix_len));
    /* Reconstruct synthetic bytes from recorded nonce/padding, not random
     * encode output. Full random encode interoperability is tested by emit. */
    uint8_t *wire = guarded_buffer(v->wire_len);
    memcpy(wire, v->nonce, 24);
    assert(!mieru_cipher_encrypt_with_explicit_nonce(block->key, v->nonce,
        meta, 32, wire + 24, &n));
    assert(n == 48);
    if (v->prefix_len) memcpy(wire + 72, v->prefix, v->prefix_len);
    if (v->payload_len) {
        uint8_t *ct = guarded_buffer(v->payload_len + 16);
        assert(!mieru_cipher_encrypt_with_explicit_nonce(block->key, v->nonce,
            v->payload, v->payload_len, ct, &n));
        assert(n == v->payload_len + 16);
        check_guard(ct, v->payload_len + 16);
        if (low_entropy(v->protocol)) {
            assert(!v->captured); /* capture currently uses ordinary traffic */
            assert(!mieru_low_entropy_encode(v->mode, v->mask, v->rotation,
                v->padding_bit, ct, v->payload_len, wire + 72 + v->prefix_len, &n));
            assert(n == v->wire_payload_len);
            memcpy(wire + 72 + v->prefix_len + n, ct + v->payload_len, 16);
        } else memcpy(wire + 72 + v->prefix_len, ct, n);
        /* Explicit decryption writes to the real guarded output, no post-hoc
         * copy that would hide an overrun by the function under test. */
        uint8_t *input = guarded_buffer(24 + v->payload_len + 16);
        memcpy(input, v->nonce, 24);
        const uint8_t *body = v->wire + 72 + v->prefix_len;
        if (low_entropy(v->protocol)) {
            assert(!mieru_low_entropy_decode(dm, body, v->wire_payload_len, input + 24, &n));
            assert(n == v->payload_len);
        } else memcpy(input + 24, body, v->payload_len);
        memcpy(input + 24 + v->payload_len, body + v->wire_payload_len, 16);
        uint8_t *plain = guarded_buffer(v->payload_len);
        assert(!mieru_cipher_decrypt_with_nonce(block->key, input,
            24 + v->payload_len + 16, plain, &n));
        assert(n == v->payload_len);
        assert(!memcmp(plain, v->payload, n));
        check_guard(plain, v->payload_len);
        check_guard(input, 24 + v->payload_len + 16);
        free(plain); free(input); free(ct);
    }
    if (v->suffix_len) memcpy(wire + v->wire_len - v->suffix_len, v->suffix, v->suffix_len);
    check_guard(wire, v->wire_len);
    assert(!memcmp(wire, v->wire, v->wire_len));
    free(wire);
}

static void test_packet_vectors(void)
{
    size_t count = sizeof(goldvec_packet_vectors)/sizeof(goldvec_packet_vectors[0]);
    unsigned captures = 0, negatives = 0, boundaries = 0;
    const char *capture_users[] = {"alice", "bob", "miaomiao"};
    unsigned capture_counts[3] = {0}, capture_coverage[3] = {0};
    unsigned sessions[4][2] = {{0}}, padding[4][3] = {{0}};
    unsigned modes[4][5][2] = {{{0}}}, empty_modes[4] = {0};
    const uint8_t rotations[] = {0, 1, 15, 16, 240};
    for (size_t i = 0; i < count; i++) {
        const gv_packet_vector_t *v = &goldvec_packet_vectors[i];
        fprintf(stderr, "packet vector %zu: %s\n", i, v->name);
        /* Classification must agree in both directions, including negatives. */
        assert(v->captured == (strncmp(v->name, "capture-", 8) == 0));
        if (v->captured) {
            size_t user = 0;
            while (user < 3 && strcmp(v->username, capture_users[user])) user++;
            assert(user < 3 && !v->reject);
            char prefix[32];
            snprintf(prefix, sizeof(prefix), "capture-%s-", capture_users[user]);
            assert(!strncmp(v->name, prefix, strlen(prefix)));
            assert(v->session_id == UINT32_C(0x50607080));
            capture_counts[user]++;
            switch (v->protocol) {
            case 2:
                assert(v->seq == 0 && v->status == 0);
                assert(v->payload_len == sizeof("packet open request") - 1);
                assert(!memcmp(v->payload, "packet open request", v->payload_len));
                capture_coverage[user] |= 1;
                break;
            case 6:
                assert(v->seq == 1 || v->seq == 2);
                if (v->seq == 1) {
                    assert(v->payload_len == sizeof("UDP client payload one") - 1);
                    assert(!memcmp(v->payload, "UDP client payload one", v->payload_len));
                    capture_coverage[user] |= 2;
                } else {
                    assert(v->payload_len == 257);
                    for (size_t j = 0; j < v->payload_len; j++)
                        assert(v->payload[j] == (uint8_t)j);
                    capture_coverage[user] |= 4;
                }
                break;
            case 4:
            case 5:
                /* Three application sends, then local Close; inputClose may
                 * allocate the following seq for a competing close response. */
                assert(v->seq == (v->protocol == 4 ? 3u : 4u));
                assert(v->status == 0 && !v->payload_len && !v->wire_payload_len);
                capture_coverage[user] |= 8;
                break;
            case 8: /* ACK does not consume a nextSend value. */
                assert(v->seq <= 4 && !v->payload_len && !v->wire_payload_len);
                break;
            default:
                assert(!"protocol outside known client capture trajectory");
            }
        }
        mieru_cipher_t block;
        uint8_t meta[32];
        packet_vector_key(v, &block, meta);
        mieru_useg_node_t out, before;
        memset(&out, 0x5a, sizeof(out)); before = out;
        int rc = mieru_packet_decode_seg(&block, v->wire, v->wire_len,
            (uint32_t)(v->unix_sec / 60), &out);
        if (v->reject) {
            assert(rc == -1);
            assert(!memcmp(&out, &before, sizeof(out)));
            negatives++;
            mieru_cipher_clean(&block);
            continue;
        }
        assert(rc == 0);
        mieru_data_meta_t dm = {0};
        packet_vector_metadata(v, meta, &dm);
        assert(out.protocol == v->protocol);
        assert(out.session_id == v->session_id);
        assert(out.seq == v->seq);
        assert(out.unack_seq == v->unack_seq);
        assert(out.window_size == v->window_size);
        assert(out.status_code == v->status);
        assert(out.fragment == v->fragment);
        assert(out.low_entropy_mode == v->mode);
        assert(out.extracted_payload_len == v->extracted_len);
        assert(out.low_entropy_mask_rotation == v->rotation);
        assert(out.wire_payload_len == v->wire_payload_len);
        assert(out.payload_len == v->payload_len);
        assert(out.block == NULL);
        if (v->payload_len) assert(out.payload && !memcmp(out.payload, v->payload, v->payload_len));
        else assert(out.payload == NULL);
        packet_vector_explicit(v, &block, meta, &dm);
        if (v->captured) captures++;
        else if (session_protocol(v->protocol))
            sessions[v->protocol - 2][v->payload_len != 0]++;
        else {
            unsigned row = v->protocol == 7 ? 0 : v->protocol == 8 ? 1 :
                v->protocol == 10 ? 2 : 3;
            unsigned col = !v->prefix_len && !v->suffix_len ? 0 :
                v->prefix_len && !v->suffix_len ? 1 : 2;
            padding[row][col]++;
            if (v->protocol == 8) assert(v->payload_len == 0);
            if (low_entropy(v->protocol)) {
                assert(v->mode >= 1 && v->mode <= 4);
                if (!v->payload_len) empty_modes[v->mode - 1]++;
                else for (size_t r = 0; r < sizeof(rotations); r++)
                    if (v->rotation == rotations[r])
                        modes[v->mode - 1][r][v->protocol - 10]++;
            }
        }
        if (!strcmp(v->name, "mtu-1500")) { assert(v->wire_len == v->mtu); boundaries++; }
        if (!strcmp(v->name, "mtu-1499")) { assert(v->wire_len == v->mtu - 1u); boundaries++; }
        free(out.payload);
        mieru_cipher_clean(&block);
    }
    assert(negatives == 3 && boundaries == 2);
    for (size_t i = 0; i < 3; i++) {
        assert(capture_counts[i] >= 4 && capture_coverage[i] == 15);
        printf("packet capture %s: %u records, open/data[1]/data[2]/close covered\n",
            capture_users[i], capture_counts[i]);
    }
    for (size_t i = 0; i < 4; i++) {
        assert(sessions[i][0] && sessions[i][1] && empty_modes[i]);
        for (size_t j = 0; j < 3; j++) assert(padding[i][j]);
        for (size_t j = 0; j < 5; j++) assert(modes[i][j][0] && modes[i][j][1]);
    }
    printf("packet golden: %zu vectors (%u captured, %u negative), 2 exact MTU boundaries\n", count, captures, negatives);
}

static void packet_write_u32(FILE *f, uint32_t n)
{
    uint8_t b[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
    assert(fwrite(b, 1, 4, f) == 4);
}

static int emit_server_packets(const char *path)
{
    uint8_t hashed[32], salts[3][32], key[32];
    time_t now = time(NULL);
    assert(now > 0);
    mieru_hash_password(gv_packet_server_username, gv_packet_server_password, hashed);
    mieru_time_salts((uint64_t)now, salts);
    mieru_derive_key(hashed, salts[1], key);
    mieru_cipher_t block;
    assert(!mieru_cipher_init(&block, key, gv_packet_server_username));
    mieru_packet_config_t cfg = {.mtu = 1500};
    mieru_packet_t *pk = mieru_packet_new(&cfg);
    assert(pk);
    mieru_packet_set_time(pk, 0, (uint64_t)now);
    FILE *f = fopen(path, "wb");
    assert(f);
    assert(fwrite("GVP1", 1, 4, f) == 4);
    size_t count = sizeof(gv_packet_server_segments)/sizeof(gv_packet_server_segments[0]);
    packet_write_u32(f, (uint32_t)count);
    for (size_t i = 0; i < count; i++) {
        mieru_useg_node_t seg = node(gv_packet_server_segments[i].protocol,
            gv_packet_server_session_id, &block);
        seg.seq = (uint32_t)i;
        seg.unack_seq = 17;
        seg.window_size = 4096;
        payload(&seg, (uint8_t *)gv_packet_server_segments[i].payload, gv_packet_server_segments[i].len);
        mieru_useg_node_t before = seg;
        uint8_t *wire = guarded_buffer(1500);
        ptrdiff_t n = mieru_packet_encode_seg(pk, &seg, wire, 1500);
        assert(n >= 72 && n <= 1500);
        check_guard(wire, 1500);
        assert(!memcmp(&seg, &before, sizeof(seg)));
        packet_write_u32(f, (uint32_t)n);
        assert(fwrite(wire, 1, (size_t)n, f) == (size_t)n);
        free(wire);
    }
    assert(!fclose(f));
    mieru_packet_free(pk);
    mieru_cipher_clean(&block);
    printf("packet emit: %zu full-encode server packets\n", count);
    return 0;
}

static void test_close_response_replay(void)
{
    fixture_t f;
    fixture_init(&f);
    mieru_packet_addr_t a = address(1, 4000);
    mieru_useg_node_t open = node(2, 7, &f.blocks[0]);
    assert(inject(&f, &open, a, 0) == 1);
    mieru_usession_t *s = mieru_packet_session(f.pk, 7);
    assert(s != NULL && mieru_usession_state(s) == MIERU_USESSION_ESTABLISHED);
    uint32_t next_before_close = mieru_usession_next_send(s);
    mieru_useg_node_t close = node(4, 7, &f.blocks[0]);
    close.seq = 0;
    assert(inject(&f, &close, a, 1000000) == 1);
    assert(mieru_usession_state(s) == MIERU_USESSION_CLOSED);
    assert(f.cap.closed_count == 1);
    uint32_t closed_next = mieru_usession_next_send(s);
    assert(closed_next == next_before_close + 1);
    assert(f.cap.sends >= 1);
    mieru_useg_node_t decoded;
    assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len,
                                    MINUTE, &decoded));
    assert(decoded.protocol == 5 && decoded.session_id == 7);
    assert(decoded.seq == next_before_close && !decoded.status_code);
    free(decoded.payload);
    size_t sent = f.cap.sends;
    assert(inject(&f, &close, a, 2000000) == 1);
    assert(f.cap.sends == sent + 1 && f.cap.closed_count == 1);
    assert(mieru_usession_next_send(s) == closed_next);
    assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len,
                                    MINUTE, &decoded));
    assert(decoded.protocol == 5 && decoded.session_id == 7);
    assert(decoded.seq == closed_next && !decoded.status_code);
    free(decoded.payload);
    uint8_t salts[3][32], cred[32], alt_key[32];
    mieru_cipher_t alt = {0};
    mieru_time_salts(WALL, salts);
    memset(cred, 1, sizeof(cred));
    mieru_derive_key(cred, salts[0], alt_key);
    assert(!mieru_cipher_init(&alt, alt_key, "user0"));
    mieru_useg_node_t alt_close = node(4, 7, &alt);
    alt_close.seq = 0;
    sent = f.cap.sends;
    assert(inject(&f, &alt_close, a, 2500000) == 1);
    assert(f.cap.sends == sent + 1 && f.cap.closed_count == 1);
    assert(!mieru_packet_decode_seg(&alt, f.cap.wire, f.cap.len,
                                    MINUTE, &decoded));
    assert(decoded.protocol == 5 && decoded.session_id == 7);
    assert(decoded.seq == closed_next && !decoded.status_code);
    free(decoded.payload);
    mieru_cipher_clean(&alt);
    uint8_t unread = 0;
    assert(mieru_usession_read(s, &unread, 1) == 0);
    assert(!mieru_usession_has_unread(s));
    mieru_packet_sweep(f.pk, 3000000);
    assert(mieru_packet_session_count(f.pk) == 0);
    sent = f.cap.sends;
    assert(inject(&f, &close, a, 4000000) == 1);
    assert(f.cap.sends == sent + 1 && f.cap.closed_count == 1);
    assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len,
                                    MINUTE, &decoded));
    assert(decoded.protocol == 5 && decoded.session_id == 7);
    assert(decoded.seq == 0 && !decoded.status_code);
    free(decoded.payload);
    sent = f.cap.sends;
    mieru_useg_node_t resp = node(5, 7, &f.blocks[0]);
    assert(inject(&f, &resp, a, 5000000) == 0);
    assert(f.cap.sends == sent && f.cap.closed_count == 1);
    fixture_free(&f);
}


static void fixture_init_tp_sess(fixture_t *f,
                                 const mieru_traffic_pattern_t *tp,
                                 int s_le_on, int s_le_mode, int s_le_rot);

static void fixture_init_with_tp(fixture_t *f,
                                 const mieru_traffic_pattern_t *tp)
{
    fixture_init_tp_sess(f, tp, 0, 0, 0);
}

static void fixture_init_tp_sess(fixture_t *f,
                                 const mieru_traffic_pattern_t *tp,
                                 int s_le_on, int s_le_mode, int s_le_rot)
{
    memset(f, 0, sizeof(*f));
    f->users = mieru_user_table_new(NULL, 0);
    assert(f->users);
    uint8_t salts[3][32];
    mieru_time_salts(WALL, salts);
    for (unsigned i = 0; i < 6; i++) {
        char name[16];
        uint8_t cred[32], key[32];
        memset(cred, (int)i + 1, sizeof(cred));
        snprintf(name, sizeof(name), "user%u", i);
        assert(!mieru_user_table_add(f->users, name, cred));
        mieru_derive_key(cred, salts[1], key);
        assert(!mieru_cipher_init(&f->blocks[i], key, name));
    }
    mieru_packet_config_t cfg = {
        .mtu = 1500, .users = f->users, .send = capture_send,
        .ready = capture_ready, .ctx = &f->cap,
        .session = { .low_entropy_enabled = s_le_on,
                     .low_entropy_mode = (uint8_t)s_le_mode,
                     .low_entropy_mask_rotation = (uint8_t)s_le_rot,
                     .closed = capture_closed, .ctx = &f->cap },
        .traffic_pattern = *tp
    };
    f->pk = mieru_packet_new(&cfg);
    assert(f->pk != NULL);
    mieru_packet_set_time(f->pk, 0, WALL);
    trial_count = 0;
}

static void test_traffic_pattern_udp(void)
{
    static const uint8_t prefix12[12] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
        0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67
    };
    mieru_traffic_pattern_t tp;

    /* 1. Construction validation & low entropy session sync without mutating
     * caller config. */
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.max_middle_padding_len = 0;
    tp.max_end_padding_len = 0;
    tp.low_entropy_enabled = 1;
    tp.low_entropy_mode = 1;
    tp.low_entropy_mask_rotation = 16;
    {
        mieru_packet_config_t cfg = {0};
        cfg.mtu = 1500;
        cfg.traffic_pattern = tp;
        mieru_packet_t *pk = mieru_packet_new(&cfg);
        assert(pk != NULL);
        assert(pk->tp.enabled == 1);
        assert(pk->cfg.session.low_entropy_enabled == 1);
        assert(pk->cfg.session.low_entropy_mode == 1);
        assert(pk->cfg.session.low_entropy_mask_rotation == 16);
        assert(cfg.session.low_entropy_enabled == 0); /* caller const untouched */
        mieru_packet_free(pk);

        mieru_packet_config_t bad = cfg;
        bad.traffic_pattern.nonce_type = 9;
        assert(mieru_packet_new(&bad) == NULL);
        bad = cfg;
        bad.traffic_pattern.nonce_min_len = 13;
        assert(mieru_packet_new(&bad) == NULL);
        bad = cfg;
        bad.traffic_pattern.low_entropy_mask_rotation = 17;
        assert(mieru_packet_new(&bad) == NULL);
        bad = cfg;
        bad.traffic_pattern.low_entropy_mode = 0; /* enabled with OFF mode */
        assert(mieru_packet_new(&bad) == NULL);
        bad = cfg;
        bad.mtu = 92; /* too small for even one LE32 chunk */
        assert(mieru_packet_new(&bad) == NULL);
    }

    /* 2. Padding caps (0/0 and 5/3) on session control and data segments. */
    for (int variant = 0; variant < 2; variant++) {
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
        tp.nonce_n_fixed = 1;
        tp.nonce_fixed[0].len = 12;
        memcpy(tp.nonce_fixed[0].bytes, prefix12, 12);
        tp.max_middle_padding_len = variant == 0 ? 0 : 5;
        tp.max_end_padding_len = variant == 0 ? 0 : 3;
        fixture_t f;
        fixture_init_with_tp(&f, &tp);

        uint8_t bytes[200], wire[BUFSIZE], meta[32];
        for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = (uint8_t)(i + 3);
        for (int rep = 0; rep < 16; rep++) {
            mieru_useg_node_t n = node(7, 0x4242, &f.blocks[0]);
            payload(&n, bytes, 120);
            size_t len = encode(&f, &n, wire), mlen = 0;
            assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72,
                                                     meta, &mlen) && mlen == 32);
            size_t p = meta[21], s = meta[24];
            assert(p <= tp.max_middle_padding_len && s <= tp.max_end_padding_len);
            assert(len == 72 + p + (120 + 16) + s);
            mieru_useg_node_t decoded;
            assert(!mieru_packet_decode_seg(&f.blocks[0], wire, len, MINUTE, &decoded));
            assert(decoded.payload_len == 120 && !memcmp(decoded.payload, bytes, 120));
            free(decoded.payload);

            mieru_useg_node_t ctrl = node(3, 0x4242, &f.blocks[0]);
            payload(&ctrl, bytes, 4);
            size_t clen = encode(&f, &ctrl, wire);
            assert(!mieru_cipher_decrypt_with_nonce(f.blocks[0].key, wire, 72,
                                                    meta, &mlen) && mlen == 32);
            assert(meta[17] <= tp.max_end_padding_len);
            assert(clen == 72u + 4u + 16u + (size_t)meta[17]);
            /* Session control segments carry no prefix; nonce prefix applies
             * to stateless metadata nonce for non-session-specific blocks. */
        }
        fixture_free(&f);
    }

    /* 3. Session-level nonce_pattern_applied with apply_to_all_udp 0 and 1. */
    for (int apply_all = 0; apply_all < 2; apply_all++) {
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.nonce_type = MIERU_NONCE_TYPE_FIXED;
        tp.nonce_n_fixed = 1;
        tp.nonce_fixed[0].len = 12;
        memcpy(tp.nonce_fixed[0].bytes, prefix12, 12);
        tp.nonce_apply_to_all_udp = apply_all;
        fixture_t f;
        fixture_init_with_tp(&f, &tp);

        mieru_packet_addr_t a = address(77, 5001);
        mieru_useg_node_t open_n = node(2, 11, &f.blocks[0]);
        assert(inject(&f, &open_n, a, 0) == 1);
        packet_session_t *e = lookup(f.pk, 11);
        assert(e != NULL);
        e->nonce_pattern_applied = 0;

        uint8_t msg[50], w1[BUFSIZE], w2[BUFSIZE], before_state;
        for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i ^ 0x5A);
        mieru_useg_node_t seg = node(7, 11, NULL); /* seg.block NULL -> session block */
        payload(&seg, msg, sizeof(msg));

        /* Fault injection: metadata encryption succeeds into wire, then payload
         * ciphertext malloc fails -> session nonce_pattern_applied unchanged. */
        fail_alloc_after = 1;
        before_state = e->nonce_pattern_applied;
        assert(mieru_packet_encode_seg(f.pk, &seg, w1, sizeof(w1)) == -1);
        assert(e->nonce_pattern_applied == before_state);
        fail_alloc_after = 0;
        assert(mieru_packet_encode_seg(f.pk, &seg, w1, sizeof(w1)) == -1);
        assert(e->nonce_pattern_applied == before_state);
        fail_alloc_after = -1;

        ptrdiff_t l1 = mieru_packet_encode_seg(f.pk, &seg, w1, sizeof(w1));
        ptrdiff_t l2 = mieru_packet_encode_seg(f.pk, &seg, w2, sizeof(w2));
        assert(l1 >= 72 && l2 >= 72 && e->nonce_pattern_applied == 1);
        assert(memcmp(w1, prefix12, 12) == 0);
        if (!apply_all) {
            assert(memcmp(w2, prefix12, 12) != 0);
        } else {
            assert(memcmp(w2, prefix12, 12) == 0);
        }
        assert(memcmp(w1, w2, 24) != 0);
        mieru_useg_node_t dec;
        assert(!mieru_packet_decode_seg(&e->block, w1, (size_t)l1, MINUTE, &dec));
        assert(dec.payload_len == sizeof(msg) && !memcmp(dec.payload, msg, sizeof(msg)));
        free(dec.payload);
        assert(!mieru_packet_decode_seg(&e->block, w2, (size_t)l2, MINUTE, &dec));
        assert(dec.payload_len == sizeof(msg) && !memcmp(dec.payload, msg, sizeof(msg)));
        free(dec.payload);
        fixture_free(&f);
    }

    /* 4. Low entropy enabled purely via cfg.traffic_pattern (session LE cfg 0). */
    for (int mcase = 0; mcase < 2; mcase++) {
        uint8_t mode = mcase == 0 ? 1 : 3;
        uint8_t rot = mcase == 0 ? 16 : 32;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.max_middle_padding_len = 0;
        tp.max_end_padding_len = 0;
        tp.low_entropy_enabled = 1;
        tp.low_entropy_mode = mode;
        tp.low_entropy_mask_rotation = rot;
        fixture_t f;
        fixture_init_with_tp(&f, &tp);
        assert(f.pk->cfg.session.low_entropy_enabled == 1);
        assert(f.pk->cfg.session.low_entropy_mode == mode);
        assert(f.pk->cfg.session.low_entropy_mask_rotation == rot);

        uint8_t bytes[80], wire[BUFSIZE];
        memset(bytes, 0x4D, sizeof(bytes));
        mieru_packet_addr_t a = address(41, 4100);
        mieru_useg_node_t n = node(2, 12, &f.blocks[0]);
        assert(inject(&f, &n, a, 0) == 1);
        mieru_packet_advance(f.pk, 0, WALL);
        n = node(10, 12, &f.blocks[0]);
        n.seq = 1; n.low_entropy_mode = 1;
        payload(&n, bytes, sizeof(bytes));
        assert(inject(&f, &n, a, 1000) == 1);
        mieru_packet_advance(f.pk, 1000, WALL);
        mieru_usession_t *s = mieru_packet_session(f.pk, 12);
        assert(mieru_usession_write(s, bytes, sizeof(bytes), 2000) == sizeof(bytes));
        mieru_packet_advance(f.pk, 2000, WALL);
        mieru_useg_node_t decoded;
        assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len, MINUTE, &decoded));
        assert(decoded.protocol == 11 && decoded.payload_len == sizeof(bytes));
        assert(decoded.low_entropy_mode == mode && decoded.low_entropy_mask_rotation == rot);
        assert(!memcmp(decoded.payload, bytes, sizeof(bytes)));
        free(decoded.payload);

        /* Also round-trip an encoded LE segment directly via encode_seg. */
        mieru_useg_node_t direct = node(11, 12, &f.blocks[0]);
        direct.seq = 9;
        direct.low_entropy_mode = mode;
        direct.low_entropy_mask_rotation = rot;
        payload(&direct, bytes, 60);
        size_t dlen = encode(&f, &direct, wire);
        assert(dlen <= 1500); /* fits within MTU cap */
        mieru_useg_node_t ddec;
        assert(!mieru_packet_decode_seg(&f.blocks[0], wire, dlen, MINUTE, &ddec));
        assert(ddec.protocol == 11 && ddec.low_entropy_mode == mode &&
               ddec.low_entropy_mask_rotation == rot &&
               ddec.payload_len == 60 && !memcmp(ddec.payload, bytes, 60));
        free(ddec.payload);
        fixture_free(&f);
    }
}


static void test_packet_tp_le_override_and_validation(void)
{
    /* M2: tp.enabled=1, tp.low_entropy_enabled=0 overrides legacy session LE
     * fields (both valid and invalid legacy values) and never sends proto 11. */
    for (int bad_legacy = 0; bad_legacy < 2; bad_legacy++) {
        mieru_traffic_pattern_t tp;
        mieru_traffic_pattern_init_default(&tp);
        tp.enabled = 1;
        tp.low_entropy_enabled = 0;
        tp.low_entropy_mode = 0;
        tp.low_entropy_mask_rotation = 0;
        fixture_t f;
        fixture_init_tp_sess(&f, &tp, 1, bad_legacy ? 5 : 1, bad_legacy ? 17 : 16);
        assert(f.pk->cfg.session.low_entropy_enabled == 0);
        assert(f.pk->cfg.session.low_entropy_mode == 0);
        assert(f.pk->cfg.session.low_entropy_mask_rotation == 0);

        uint8_t bytes[80] = {0x21, 0x43, 0x65, 0x87};
        mieru_packet_addr_t a = address(33, 3300 + bad_legacy);
        mieru_useg_node_t n = node(2, 21, &f.blocks[0]);
        assert(inject(&f, &n, a, 0) == 1);
        mieru_packet_advance(f.pk, 0, WALL);
        n = node(10, 21, &f.blocks[0]);
        n.seq = 1; n.low_entropy_mode = 1;
        payload(&n, bytes, 64);
        assert(inject(&f, &n, a, 1000) == 1);
        mieru_packet_advance(f.pk, 1000, WALL);
        mieru_usession_t *s = mieru_packet_session(f.pk, 21);
        assert(mieru_usession_write(s, bytes, 64, 2000) == 64);
        mieru_packet_advance(f.pk, 2000, WALL);
        mieru_useg_node_t decoded;
        assert(!mieru_packet_decode_seg(&f.blocks[0], f.cap.wire, f.cap.len, MINUTE, &decoded));
        assert(decoded.protocol == 7); /* NOT protocol 11 */
        free(decoded.payload);
        fixture_free(&f);
    }

    /* Un-normalized effective mode 4 and disabled-with-nonzero mode rejected. */
    mieru_traffic_pattern_t tp;
    mieru_traffic_pattern_init_default(&tp);
    tp.enabled = 1;
    tp.low_entropy_enabled = 1;
    tp.low_entropy_mode = 4;
    mieru_packet_config_t cfg = {.mtu = 1500, .traffic_pattern = tp};
    assert(mieru_packet_new(&cfg) == NULL);
    tp.low_entropy_enabled = 0;
    tp.low_entropy_mode = 1;
    cfg.traffic_pattern = tp;
    assert(mieru_packet_new(&cfg) == NULL);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--identity-case")) {
        test_identity_case((unsigned)strtoul(argv[2], NULL, 10),
                           (uint8_t)strtoul(argv[3], NULL, 10));
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--emit-server-packets"))
        return emit_server_packets(argv[2]);
    if (argc != 1) { fprintf(stderr, "usage: %s [--emit-server-packets file]\n", argv[0]); return 2; }
    test_packet_vectors();
    test_construction();
    test_roundtrip();
    test_strict_validation();
    test_encode_limits_and_block_selection();
    test_dispatch_and_migration();
    test_identity_binding();
    test_replay_matrix();
    test_cache_mru_ttl_and_order();
    test_addresses_and_sweep();
    test_discovery_commit_guards();
    test_low_entropy_output_and_helpers();
    test_allocation_failures();
    test_output_failure();
    test_close_response_replay();
    test_traffic_pattern_udp();
    test_packet_tp_le_override_and_validation();
    puts("packet: 13 suites passed (codec, padding, LE, dispatch, identity, replay, cache, migration, sweep, output)");
    return 0;
}
