/* Go PacketUnderlay: one datagram, one segment. See task-4 R1-R10.
 * No socket or wall-clock syscalls: glue supplies normalized addresses/time. */
#include <stdlib.h>
#include <string.h>
#include "mieru_packet.h"
#include "mieru_replay_shm.h"

#define CACHE_BUCKETS 4096u
#define CACHE_USERS 4u
#define CACHE_TTL 600u
#define ID_BUCKETS 256u

typedef struct {
    uint8_t key[16];
    size_t ids[CACHE_USERS]; /* registry index + 1; zero is empty */
    uint32_t ticks[CACHE_USERS];
} source_bucket_t;

typedef struct packet_session {
    struct packet_session *next;
    mieru_packet_t *owner;
    uint32_t id;
    mieru_usession_t *session;
    mieru_packet_addr_t remote;
    mieru_cipher_t block;
    int64_t last_rx_us;
    uint8_t nonce_pattern_applied;
} packet_session_t;

struct mieru_packet {
    mieru_packet_config_t cfg;
    mieru_traffic_pattern_t tp;
    packet_session_t *sessions[ID_BUCKETS];
    source_bucket_t cache[CACHE_BUCKETS];
    size_t count;
    int64_t now_us;
    uint64_t unix_sec;
};

static int session_protocol(uint8_t p) { return p >= 2 && p <= 5; }
static int data_protocol(uint8_t p) { return p >= 6 && p <= 11; }
static int low_entropy(uint8_t p) { return p == 10 || p == 11; }
static int server_direction(uint8_t p)
{
    return p == 2 || p == 4 || p == 5 || p == 6 || p == 8 || p == 10;
}

static int canonical_addr(const mieru_packet_addr_t *src,
                          mieru_packet_addr_t *dst)
{
    static const uint8_t mapped[12] = {0,0,0,0,0,0,0,0,0,0,255,255};
    if (!src || (src->family != 4 && src->family != 6)) return -1;
    memset(dst, 0, sizeof(*dst));
    dst->port = src->port;
    dst->family = src->family;
    if (src->family == 4) {
        memcpy(dst->ip, src->ip, 4);
    } else if (!memcmp(src->ip, mapped, 12)) {
        dst->family = 4;
        memcpy(dst->ip, src->ip + 12, 4);
    } else {
        memcpy(dst->ip, src->ip, 16);
        dst->zone = src->zone;
    }
    return 0;
}

static void source_key(const mieru_packet_addr_t *addr, uint8_t key[16])
{
    memcpy(key, addr->ip, 16);
    if (addr->family == 4) {
        memset(key, 0, 12);
        key[10] = key[11] = 255;
        memcpy(key + 12, addr->ip, 4);
    }
}

static uint32_t fnv_bytes(uint32_t h, const uint8_t *p, size_t n)
{
    while (n--) h = (h ^ *p++) * UINT32_C(16777619);
    return h;
}

static uint32_t source_hash(const uint8_t key[16])
{
    return fnv_bytes(UINT32_C(2166136261), key, 16);
}

/* Binary, canonical IP+port(+IPv6 scope) representation of addr.String()
 * identity, not a hash of sockaddr padding. Zero is facade's EmptyTag. */
static uint32_t address_tag(const mieru_packet_addr_t *addr)
{
    uint8_t key[16], tail[6];
    source_key(addr, key);
    tail[0] = (uint8_t)(addr->port >> 8);
    tail[1] = (uint8_t)addr->port;
    for (unsigned i = 0; i < 4; i++)
        tail[2+i] = (uint8_t)(addr->zone >> (24 - 8*i));
    uint32_t h = fnv_bytes(source_hash(key), tail, sizeof(tail));
    return h ? h : 1;
}

static int same_addr(const mieru_packet_addr_t *a, const mieru_packet_addr_t *b)
{
    return a->family == b->family && a->port == b->port &&
        a->zone == b->zone && !memcmp(a->ip, b->ip, 16);
}

static size_t cache_lookup(mieru_packet_t *pk, const uint8_t key[16],
                           uint32_t now, size_t ids[CACHE_USERS])
{
    source_bucket_t *b = &pk->cache[source_hash(key) & (CACHE_BUCKETS - 1)];
    size_t n = 0;
    if (memcmp(b->key, key, 16)) return 0;
    for (size_t i = 0; i < CACHE_USERS; i++)
        if (b->ids[i] && (uint32_t)(now - b->ticks[i]) < CACHE_TTL)
            ids[n++] = b->ids[i];
    return n;
}

/* Only input's successful new-open path calls this. Lookups never refresh. */
static void cache_record(mieru_packet_t *pk, const uint8_t key[16],
                          size_t id, uint32_t now)
{
    source_bucket_t *b = &pk->cache[source_hash(key) & (CACHE_BUCKETS - 1)];
    source_bucket_t fresh = {0};
    size_t n = 1;
    memcpy(fresh.key, key, 16);
    fresh.ids[0] = id;
    fresh.ticks[0] = now;
    if (!memcmp(b->key, key, 16)) {
        for (size_t i = 0; i < CACHE_USERS && n < CACHE_USERS; i++) {
            if (!b->ids[i] || b->ids[i] == id ||
                (uint32_t)(now - b->ticks[i]) >= CACHE_TTL) continue;
            fresh.ids[n] = b->ids[i];
            fresh.ticks[n++] = b->ticks[i];
        }
    }
    *b = fresh;
}

static packet_session_t *lookup(const mieru_packet_t *pk, uint32_t id)
{
    if (!pk) return NULL;
    for (packet_session_t *e = pk->sessions[id % ID_BUCKETS]; e; e = e->next)
        if (e->id == id) return e;
    return NULL;
}

/* Four disjoint phases avoid an unbounded per-packet attempted-user bitmap.
 * Cached candidates are skipped in registry phases; hint partitions are
 * mutually exclusive. Each identity is therefore tried at most once. */
static size_t discover(mieru_packet_t *pk, const uint8_t key[16],
    const uint8_t wire[72], uint8_t plain[32], mieru_cipher_t *block)
{
    size_t ids[CACHE_USERS], n;
    mieru_user_table_t *t = pk->cfg.users;
    if (!t) return 0;
    n = cache_lookup(pk, key, (uint32_t)(pk->now_us / 1000000), ids);
    for (unsigned phase = 0; phase < (pk->cfg.hint_mandatory ? 2u : 4u); phase++) {
        int cached = !(phase & 1u), hint = phase < 2;
        size_t count = cached ? n : t->n;
        for (size_t i = 0; i < count; i++) {
            size_t id = cached ? ids[i] : i + 1;
            int skip = 0;
            if (!id || id > t->n) continue;
            if (!cached) {
                for (size_t j = 0; j < n; j++)
                    if (ids[j] == id) skip = 1;
            }
            if (skip || mieru_user_hint_matches(&t->users[id-1], wire) != hint)
                continue;
            if (mieru_user_try_one(&t->users[id-1], pk->unix_sec,
                                   wire, 72, plain, block)) return id;
        }
    }
    return 0;
}

/* Called only after authenticated fixed-size metadata has been obtained. */
static int parse_segment(const mieru_cipher_t *block, const uint8_t meta[32],
    const uint8_t *wire, size_t len, uint32_t now_min, mieru_useg_node_t *out)
{
    mieru_useg_node_t n = {0};
    mieru_data_meta_t dm = {0};
    size_t prefix = 0, suffix, body, extracted;
    n.protocol = meta[0];
    if (session_protocol(n.protocol)) {
        mieru_session_meta_t sm;
        if (mieru_session_meta_unmarshal(meta, now_min, &sm)) return -1;
        n.session_id = sm.session_id;
        n.seq = sm.seq;
        n.status_code = sm.status_code;
        body = extracted = sm.payload_len;
        suffix = sm.suffix_len;
    } else if (data_protocol(n.protocol)) {
        /* Unmarshal validates LE metadata before prefix skip/decode/AEAD. */
        if (mieru_data_meta_unmarshal(meta, now_min, &dm)) return -1;
        n.session_id = dm.session_id;
        n.seq = dm.seq;
        n.unack_seq = dm.unack_seq;
        n.window_size = dm.window_size;
        n.fragment = dm.fragment;
        n.low_entropy_mode = dm.low_entropy_mode;
        n.extracted_payload_len = dm.le_extracted_len;
        n.low_entropy_mask_rotation = dm.le_mask_rotation;
        body = dm.payload_len;
        extracted = low_entropy(n.protocol) ? dm.le_extracted_len : body;
        prefix = dm.prefix_len;
        suffix = dm.suffix_len;
    } else return -1;
    size_t remaining = len - MIERU_PACKET_HEADER_LEN;
    if (prefix > remaining) return -1;
    remaining -= prefix;
    size_t encrypted = body ? body + MIERU_TAG_LEN : 0;
    if (encrypted + suffix != remaining) return -1;
    n.wire_payload_len = (uint16_t)body;
    n.payload_len = (uint32_t)extracted;
    if (body) {
        uint8_t *scratch = malloc(MIERU_NONCE_LEN + extracted + MIERU_TAG_LEN);
        n.payload = malloc(extracted ? extracted : 1);
        if (!scratch || !n.payload) { free(scratch); free(n.payload); return -1; }
        memcpy(scratch, wire, MIERU_NONCE_LEN);
        const uint8_t *ct = wire + MIERU_PACKET_HEADER_LEN + prefix;
        size_t got = 0;
        if (low_entropy(n.protocol)) {
            if (mieru_low_entropy_decode(&dm, ct, body,
                    scratch + MIERU_NONCE_LEN, &got) || got != extracted) {
                free(scratch); free(n.payload); return -1;
            }
        } else memcpy(scratch + MIERU_NONCE_LEN, ct, extracted);
        memcpy(scratch + MIERU_NONCE_LEN + extracted, ct + body, MIERU_TAG_LEN);
        int rc = mieru_cipher_decrypt_with_nonce(block->key, scratch,
            MIERU_NONCE_LEN + extracted + MIERU_TAG_LEN, n.payload, &got);
        free(scratch);
        if (rc || got != extracted) { free(n.payload); return -1; }
    }
    *out = n;
    return 0;
}

int mieru_packet_decode_seg(const mieru_cipher_t *block,
    const uint8_t *wire, size_t len, uint32_t now_min, mieru_useg_node_t *out)
{
    uint8_t plain[32];
    size_t n;
    if (!block || !wire || !out || len < 72 || len > MIERU_PACKET_MAX_LEN)
        return -1;
    if (mieru_cipher_decrypt_with_nonce(block->key, wire, 72, plain, &n) || n != 32)
        return -1;
    return parse_segment(block, plain, wire, len, now_min, out);
}

static size_t max_padding(const mieru_packet_t *pk, size_t body,
                          size_t existing, size_t configured_max)
{
    int64_t available = (int64_t)pk->cfg.mtu - (int64_t)body - 88 - (int64_t)existing;
    size_t lim = available <= 0 ? 0 : available > 255 ? 255 : (size_t)available;
    size_t cap = configured_max > MIERU_MAX_PADDING_LEN
                     ? MIERU_MAX_PADDING_LEN : configured_max;
    return lim < cap ? lim : cap;
}

ptrdiff_t mieru_packet_encode_seg(mieru_packet_t *pk,
    const mieru_useg_node_t *seg, uint8_t *out, size_t out_max)
{
    if (!pk || !seg || !out || (!seg->payload && seg->payload_len) ||
        seg->payload_len > MIERU_MAX_PAYLOAD ||
        (!low_entropy(seg->protocol) && seg->wire_payload_len != seg->payload_len)) return -1;
    packet_session_t *e = lookup(pk, seg->session_id);
    const mieru_cipher_t *block = seg->block ? seg->block :
                                  (e ? &e->block : NULL);
    if (!block) return -1; /* R6: no retry queue; output failure closes session. */
    size_t mid_max = pk->tp.enabled ? pk->tp.max_middle_padding_len :
                                     MIERU_MAX_PADDING_LEN;
    size_t end_max = pk->tp.enabled ? pk->tp.max_end_padding_len :
                                     MIERU_MAX_PADDING_LEN;
    uint8_t meta[32], prefix[255], suffix[255];
    size_t p = 0, s, body = seg->payload_len;
    mieru_data_meta_t dm = {0};
    if (session_protocol(seg->protocol)) {
        if (body > MIERU_MAX_SESSION_OPEN_PAYLOAD) return -1;
        s = mieru_padding_generate(suffix, max_padding(pk, body, 0, end_max),
                                  mieru_fixed_int_v(2, block->username) == 0);
        mieru_session_meta_t sm = {0};
        sm.protocol = seg->protocol;
        sm.timestamp_min = (uint32_t)(pk->unix_sec / 60);
        sm.session_id = seg->session_id;
        sm.seq = seg->seq;
        sm.status_code = seg->status_code;
        sm.payload_len = (uint16_t)body;
        sm.suffix_len = (uint8_t)s;
        mieru_session_meta_marshal(&sm, meta);
    } else if (data_protocol(seg->protocol)) {
        dm.protocol = seg->protocol;
        dm.timestamp_min = (uint32_t)(pk->unix_sec / 60);
        dm.session_id = seg->session_id;
        dm.seq = seg->seq;
        dm.unack_seq = seg->unack_seq;
        dm.window_size = seg->window_size;
        dm.fragment = seg->fragment;
        if (low_entropy(seg->protocol)) {
            if (!body || seg->extracted_payload_len != seg->payload_len ||
                mieru_low_entropy_encoded_len(body, seg->low_entropy_mode, &body) ||
                seg->wire_payload_len != body) return -1;
            dm.low_entropy_mode = seg->low_entropy_mode;
            dm.le_extracted_len = (uint16_t)seg->payload_len;
            dm.le_mask_rotation = seg->low_entropy_mask_rotation;
            if (!(dm.le_mask_rotation <= 15 || dm.le_mask_rotation % 16 == 0))
                return -1;
            if (mieru_low_entropy_new_mask(dm.low_entropy_mode, &dm.le_mask)) return -1;
        }
        /* asciiPaddingOpts{} has no mandatory printable run: same v1 mapping. */
        p = mieru_padding_generate(prefix, max_padding(pk, body, 0, mid_max), 0);
        s = mieru_padding_generate(suffix, max_padding(pk, body, p, end_max), 0);
        dm.prefix_len = (uint8_t)p;
        dm.suffix_len = (uint8_t)s;
        dm.payload_len = (uint16_t)body;
        mieru_data_meta_marshal(&dm, meta);
    } else return -1;
    size_t total = 72 + p + (body ? body + 16 : 0) + s;
    if (total > out_max || total > MIERU_PACKET_MAX_LEN ||
        (low_entropy(seg->protocol) && total > (size_t)pk->cfg.mtu)) return -1;
    uint8_t *wire = malloc(total);
    if (!wire) return -1;
    mieru_cipher_t fresh = *block;
    fresh.has_implicit_nonce = 0; /* Encrypt emits a new random nonce every packet. */
    fresh.stateless_nonce = 1;
    fresh.traffic_pattern = &pk->tp;
    fresh.nonce_pattern_applied = (e != NULL) ? e->nonce_pattern_applied : 0;
    size_t got = 0;
    int rc = mieru_cipher_encrypt(&fresh, meta, sizeof(meta), wire, &got);
    uint8_t next_nonce_applied = fresh.nonce_pattern_applied;
    mieru_cipher_clean(&fresh);
    if (rc || got != 72) { free(wire); return -1; }
    memcpy(wire + 72, prefix, p);
    if (body) {
        uint8_t *ct = malloc(seg->payload_len + 16);
        if (!ct) { free(wire); return -1; }
        rc = mieru_cipher_encrypt_with_explicit_nonce(block->key, wire,
            seg->payload, seg->payload_len, ct, &got);
        if (!rc && low_entropy(seg->protocol)) {
            rc = mieru_low_entropy_encode(dm.low_entropy_mode, dm.le_mask,
                dm.le_mask_rotation, (uint8_t)mieru_fixed_int_vh(2),
                ct, seg->payload_len, wire + 72 + p, &got);
            if (!rc && got != body) rc = -1;
            if (!rc) memcpy(wire + 72 + p + body, ct + seg->payload_len, 16);
        } else if (!rc) memcpy(wire + 72 + p, ct, got);
        free(ct);
        if (rc) { free(wire); return -1; }
    }
    memcpy(wire + total - s, suffix, s);
    memcpy(out, wire, total);
    free(wire);
    /* Commit session nonce-pattern state only after the whole packet succeeded. */
    if (e != NULL) e->nonce_pattern_applied = next_nonce_applied;
    return (ptrdiff_t)total;
}

static int send_node(mieru_packet_t *pk, const mieru_useg_node_t *seg,
                     const mieru_packet_addr_t *addr)
{
    uint8_t *wire = malloc(MIERU_PACKET_MAX_LEN);
    if (!wire) return -1;
    ptrdiff_t len = mieru_packet_encode_seg(pk, seg, wire, MIERU_PACKET_MAX_LEN);
    int rc = len < 0 || !pk->cfg.send ? -1 :
        pk->cfg.send(pk->cfg.ctx, addr, wire, (size_t)len);
    free(wire);
    return rc;
}

static int output(void *ctx, const mieru_useg_node_t *seg)
{
    packet_session_t *e = ctx;
    return send_node(e->owner, seg, &e->remote);
}

static void closed(void *ctx, mieru_usession_t *s, int reason)
{
    packet_session_t *e = ctx;
    mieru_usession_config_t *cfg = &e->owner->cfg.session;
    if (cfg->closed) cfg->closed(cfg->ctx, s, reason);
}

static int jitter(void *ctx)
{
    packet_session_t *e = ctx;
    mieru_usession_config_t *cfg = &e->owner->cfg.session;
    return cfg->jitter_ms ? cfg->jitter_ms(cfg->ctx) : 0;
}

mieru_packet_t *mieru_packet_new(const mieru_packet_config_t *cfg)
{
    if (!cfg || cfg->mtu <= 88 || cfg->mtu > 65535 ||
        (cfg->users && cfg->users->n && !cfg->users->users)) return NULL;
    if (cfg->traffic_pattern.enabled) {
        if (mieru_traffic_pattern_validate_effective(&cfg->traffic_pattern)) return NULL;
        if (cfg->traffic_pattern.low_entropy_enabled &&
            mieru_low_entropy_fragment_size(cfg->mtu, cfg->traffic_pattern.low_entropy_mode) < 0)
            return NULL;
    } else if (cfg->session.low_entropy_enabled &&
        (mieru_low_entropy_fragment_size(cfg->mtu, cfg->session.low_entropy_mode) < 0 ||
         !(cfg->session.low_entropy_mask_rotation <= 15 ||
           cfg->session.low_entropy_mask_rotation % 16 == 0))) return NULL;
    mieru_packet_t *pk = calloc(1, sizeof(*pk));
    if (!pk) return NULL;
    pk->cfg = *cfg;
    if (cfg->traffic_pattern.enabled) {
        pk->tp = cfg->traffic_pattern;
        /* traffic_pattern 是权威配置：无条件覆盖 session.low_entropy_*，
         * 包括显式关闭低熵的分支，彻底屏蔽调用方旧字段残留。 */
        pk->cfg.session.low_entropy_enabled = pk->tp.low_entropy_enabled;
        pk->cfg.session.low_entropy_mode = pk->tp.low_entropy_mode;
        pk->cfg.session.low_entropy_mask_rotation = pk->tp.low_entropy_mask_rotation;
    } else {
        mieru_traffic_pattern_init_default(&pk->tp);
    }
    return pk;
}

static void free_entry(packet_session_t *e)
{
    mieru_usession_free(e->session);
    mieru_cipher_clean(&e->block);
    free(e);
}

/* Go RemoveSession deletes from the registry before Close: queued close
 * output cannot resolve its block, so teardown is local-only. Notify glue
 * synchronously, exactly once, while the borrowed session is still valid. */
static void retire_entry(packet_session_t *e)
{
    mieru_usession_config_t *cfg = &e->owner->cfg.session;
    if (mieru_usession_state(e->session) != MIERU_USESSION_CLOSED && cfg->closed)
        cfg->closed(cfg->ctx, e->session, 0);
    free_entry(e);
}

void mieru_packet_free(mieru_packet_t *pk)
{
    if (!pk) return;
    for (size_t i = 0; i < ID_BUCKETS; i++) {
        packet_session_t *e = pk->sessions[i];
        while (e) {
            packet_session_t *next = e->next;
            retire_entry(e);
            e = next;
        }
    }
    free(pk);
}

void mieru_packet_set_time(mieru_packet_t *pk, int64_t now_us, uint64_t unix_sec)
{
    if (!pk || now_us < pk->now_us) return;
    pk->now_us = now_us;
    pk->unix_sec = unix_sec;
}

int mieru_packet_input(mieru_packet_t *pk, const uint8_t *wire, size_t len,
    const mieru_packet_addr_t *src, int64_t now_us, uint64_t unix_sec)
{
    mieru_packet_addr_t addr;
    if (!pk || !wire || now_us < pk->now_us || canonical_addr(src, &addr)) return -1;
    mieru_packet_set_time(pk, now_us, unix_sec);
    if (len < 72) return 0;
    int dup = mieru_replay_shm_is_dup(wire, address_tag(&addr), (uint64_t)(now_us / 1000000));
    if (len > MIERU_PACKET_MAX_LEN) return 0;
    uint8_t plain[32], key[16];
    mieru_cipher_t block = {0};
    size_t auth_id = 0;
    int decrypted = 0;
    source_key(&addr, key);
    /* Mirror Go's registry scan: only sessions with exact remote address. */
    for (size_t i = 0; i < ID_BUCKETS && !decrypted; i++) {
        for (packet_session_t *e = pk->sessions[i]; e; e = e->next) {
            size_t got;
            if (same_addr(&e->remote, &addr) &&
                !mieru_cipher_decrypt_with_nonce(e->block.key, wire, 72, plain, &got) && got == 32) {
                block = e->block;
                decrypted = 1;
                break;
            }
        }
    }
    if (!decrypted) {
        auth_id = discover(pk, key, wire, plain, &block);
        decrypted = auth_id != 0;
    }
    int result = 0;
    mieru_useg_node_t seg = {0};
    if (!decrypted || dup || parse_segment(&block, plain, wire, len,
            (uint32_t)(unix_sec / 60), &seg)) goto done;
    if (auth_id && !server_direction(seg.protocol)) goto done;
    packet_session_t *e = lookup(pk, seg.session_id);
    if (seg.protocol == MIERU_PROTOCOL_OPEN_SESSION_REQUEST) {
        if (!seg.session_id || e) goto done;
        e = calloc(1, sizeof(*e));
        if (!e) { result = -1; goto done; }
        e->owner = pk;
        e->id = seg.session_id;
        e->remote = addr; /* Lifetime binding; migration does NOT update it. */
        e->block = block;
        e->last_rx_us = now_us;
        mieru_usession_config_t cfg = pk->cfg.session;
        cfg.output = output;
        cfg.closed = closed;
        cfg.jitter_ms = jitter;
        cfg.ctx = e;
        e->session = mieru_usession_new(e->id, pk->cfg.mtu, &cfg, now_us);
        if (!e->session || mieru_usession_attach(e->session)) {
            free_entry(e); result = -1; goto done;
        }
        size_t bucket = e->id % ID_BUCKETS;
        e->next = pk->sessions[bucket];
        pk->sessions[bucket] = e;
        pk->count++;
        /* Admission precedes open response construction. The ready callback
         * may reject by closing this attached session, but never frees it. */
        if (pk->cfg.ready) pk->cfg.ready(pk->cfg.ctx, e->id, e->session, e->block.username);
        if (mieru_usession_state(e->session) == MIERU_USESSION_CLOSED) {
            result = 1;
            goto done;
        }
        if (mieru_usession_input(e->session, &seg, now_us)) {
            pk->sessions[bucket] = e->next;
            pk->count--;
            retire_entry(e); result = -1; goto done;
        }
        if (auth_id) cache_record(pk, key, auth_id, (uint32_t)(now_us / 1000000));
        result = 1;
    } else if (seg.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST ||
               seg.protocol == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE ||
               data_protocol(seg.protocol)) {
        if (e) {
            /* Authentication may use another session's key (even at the same
             * address). Bind delivery to the target's user before any state
             * change; unlike Go's invariant panic, silently reject mismatch. */
            if (strcmp(block.username, e->block.username)) goto done;
            if (seg.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST &&
                mieru_usession_state(e->session) == MIERU_USESSION_CLOSED) {
                mieru_useg_node_t resp = {0};
                resp.protocol = MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE;
                resp.session_id = seg.session_id;
                resp.seq = mieru_usession_next_send(e->session);
                resp.status_code = 0;
                resp.block = &block;
                result = send_node(pk, &resp, &addr) ? -1 : 1;
            } else if (!mieru_usession_input(e->session, &seg, now_us)) {
                e->last_rx_us = now_us;
                result = 1;
            }
        } else if (seg.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
            mieru_useg_node_t resp = {0};
            resp.protocol = MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE;
            resp.session_id = seg.session_id;
            resp.seq = 0;
            resp.status_code = 0;
            resp.block = &block;
            result = send_node(pk, &resp, &addr) ? -1 : 1;
        } else if (data_protocol(seg.protocol)) {
            mieru_useg_node_t close_req = {0};
            close_req.protocol = MIERU_PROTOCOL_CLOSE_SESSION_REQUEST;
            close_req.session_id = seg.session_id;
            close_req.seq = seg.unack_seq;
            close_req.block = &block;
            result = send_node(pk, &close_req, &addr) ? -1 : 1;
        }
    }
done:
    free(seg.payload);
    mieru_cipher_clean(&block);
    return result;
}

void mieru_packet_sweep(mieru_packet_t *pk, int64_t now_us)
{
    if (!pk || now_us < pk->now_us) return;
    pk->now_us = now_us;
    for (size_t i = 0; i < ID_BUCKETS; i++) {
        packet_session_t **link = &pk->sessions[i];
        while (*link) {
            packet_session_t *e = *link;
            int remove;
            if (mieru_usession_state(e->session) == MIERU_USESSION_CLOSED) {
                remove = !mieru_usession_has_unread(e->session) ||
                         now_us - e->last_rx_us > INT64_C(60000000);
            } else {
                remove = now_us - e->last_rx_us > INT64_C(60000000);
            }
            if (remove) {
                *link = e->next;
                pk->count--;
                retire_entry(e);
            } else link = &e->next;
        }
    }
}

void mieru_packet_advance(mieru_packet_t *pk, int64_t now_us, uint64_t unix_sec)
{
    if (!pk || now_us < pk->now_us) return;
    mieru_packet_set_time(pk, now_us, unix_sec);
    for (size_t i = 0; i < ID_BUCKETS; i++)
        for (packet_session_t *e = pk->sessions[i]; e; e = e->next)
            mieru_usession_advance(e->session, now_us);
}

int64_t mieru_packet_next_deadline_us(const mieru_packet_t *pk)
{
    int64_t deadline = INT64_MAX;
    if (!pk) return deadline;
    for (size_t i = 0; i < ID_BUCKETS; i++)
        for (packet_session_t *e = pk->sessions[i]; e; e = e->next) {
            int64_t d = mieru_usession_next_deadline_us(e->session);
            if (d < deadline) deadline = d;
        }
    return deadline;
}

mieru_usession_t *mieru_packet_session(mieru_packet_t *pk, uint32_t id)
{
    packet_session_t *e = lookup(pk, id);
    return e ? e->session : NULL;
}

size_t mieru_packet_session_count(const mieru_packet_t *pk)
{
    return pk ? pk->count : 0;
}

const char *mieru_packet_session_user(const mieru_packet_t *pk, uint32_t id)
{
    packet_session_t *e = lookup(pk, id);
    return e ? e->block.username : NULL;
}
