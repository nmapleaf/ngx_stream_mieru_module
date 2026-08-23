/* mieru 防重放缓存：双 map 轮换 + expireInterval 到期清理。
 * 对齐 mieru v3.36 上游 pkg/replay/replay.go（语义逐条见头文件注释）。
 * 依赖：仅 libc。无锁：单 worker 单线程事件循环。 */
#include <stdlib.h>
#include <string.h>
#include "mieru_replay.h"

#define REPLAY_KEY_LEN 16
#define REPLAY_MIN_SLOTS 64 /* 初始槽数；按需倍增，负载因子 <= 1/2 */

/* 开放寻址哈希表：16B 定长 key，线性探测，无单条删除故无需墓碑。 */
typedef struct {
    size_t   nslots; /* 2 的幂 */
    size_t   count;
    uint8_t *used;   /* nslots 字节：0=空 1=占用 */
    uint8_t *keys;   /* nslots * REPLAY_KEY_LEN */
} replay_map_t;

struct mieru_replay_cache {
    size_t   capacity;
    uint64_t expire_interval; /* 秒 */
    uint64_t expire_time;     /* 秒；下次轮换截止时刻 */
    int      expire_set;      /* 首次 is_dup 后置 1（对齐 NewCache 的 time.Now()） */
    replay_map_t current;
    replay_map_t previous;
};

/* 对齐 Go computeSignature：FNV-1a 64。 */
static uint64_t fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int map_init(replay_map_t *m, size_t nslots) {
    m->nslots = nslots;
    m->count = 0;
    m->used = calloc(nslots, 1);
    m->keys = malloc(nslots * REPLAY_KEY_LEN);
    if (m->used == NULL || m->keys == NULL) {
        free(m->used);
        free(m->keys);
        return -1;
    }
    return 0;
}

static void map_free(replay_map_t *m) {
    free(m->used);
    free(m->keys);
    m->used = NULL;
    m->keys = NULL;
    m->nslots = 0;
    m->count = 0;
}

static void map_clear(replay_map_t *m) {
    if (m->used != NULL) {
        memset(m->used, 0, m->nslots);
    }
    m->count = 0;
}

/* 定位 key 所在槽或首个空槽。调用前保证 count < nslots，探测必终止。 */
static size_t map_probe(const replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN],
                        int *found) {
    size_t idx = (size_t)fnv1a64(key, REPLAY_KEY_LEN) & (m->nslots - 1);
    while (m->used[idx]) {
        if (memcmp(m->keys + idx * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN) == 0) {
            *found = 1;
            return idx;
        }
        idx = (idx + 1) & (m->nslots - 1);
    }
    *found = 0;
    return idx;
}

static int map_contains(const replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN]) {
    int found;
    if (m->nslots == 0) {
        return 0;
    }
    (void)map_probe(m, key, &found);
    return found;
}

/* 倍增并整体重哈希；OOM 时返回 -1，旧表保持可用。 */
static int map_grow(replay_map_t *m) {
    replay_map_t big;
    size_t i;

    if (map_init(&big, m->nslots * 2) != 0) {
        return -1;
    }
    for (i = 0; i < m->nslots; i++) {
        if (m->used[i]) {
            int found;
            size_t slot = map_probe(&big, m->keys + i * REPLAY_KEY_LEN, &found);
            memcpy(big.keys + slot * REPLAY_KEY_LEN,
                   m->keys + i * REPLAY_KEY_LEN, REPLAY_KEY_LEN);
            big.used[slot] = 1;
            big.count++;
        }
    }
    map_free(m);
    *m = big;
    return 0;
}

/* 插入假定不存在的 key。返回 0 ok / -1 OOM。 */
static int map_insert(replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN]) {
    int found;
    size_t slot;

    if ((m->count + 1) * 2 > m->nslots && map_grow(m) != 0) {
        return -1;
    }
    slot = map_probe(m, key, &found);
    if (found) {
        return 0; /* 调用方已保证 absent；防御性兜底 */
    }
    memcpy(m->keys + slot * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN);
    m->used[slot] = 1;
    m->count++;
    return 0;
}

mieru_replay_cache_t *mieru_replay_new(size_t capacity,
                                       uint64_t expire_interval_sec) {
    mieru_replay_cache_t *rc;

    if (expire_interval_sec == 0) {
        return NULL; /* 对齐 Go panic，不静默接受 */
    }
    rc = calloc(1, sizeof(*rc));
    if (rc == NULL) {
        return NULL;
    }
    rc->capacity = capacity;
    rc->expire_interval = expire_interval_sec;
    if (capacity > 0) {
        if (map_init(&rc->current, REPLAY_MIN_SLOTS) != 0 ||
            map_init(&rc->previous, REPLAY_MIN_SLOTS) != 0) {
            mieru_replay_free(rc);
            return NULL;
        }
    }
    return rc;
}

void mieru_replay_free(mieru_replay_cache_t *rc) {
    if (rc == NULL) {
        return;
    }
    map_free(&rc->current);
    map_free(&rc->previous);
    free(rc);
}

int mieru_replay_is_dup(mieru_replay_cache_t *rc, const uint8_t key[16],
                        uint64_t now) {
    replay_map_t tmp;

    if (rc == NULL || rc->capacity == 0) {
        return 0; /* 缓存禁用，对齐 Go */
    }
    if (!rc->expire_set) {
        rc->expire_time = now + rc->expire_interval;
        rc->expire_set = 1;
    }
    /* 双过期：两 map 整体清空（严格 >，对齐 time.Since > expireInterval）。 */
    if (now > rc->expire_time + rc->expire_interval) {
        map_clear(&rc->current);
        map_clear(&rc->previous);
        rc->expire_time = now + rc->expire_interval;
    }
    /* 轮换：容量满或到期（严格 >，对齐 time.Now().After）。
     * 交换结构体复用旧 previous 的槽位，轮换路径无分配。 */
    if (rc->current.count >= rc->capacity || now > rc->expire_time) {
        tmp = rc->previous;
        rc->previous = rc->current;
        rc->current = tmp;
        map_clear(&rc->current);
        rc->expire_time = now + rc->expire_interval;
    }

    /* 命中 current → 重复；否则插入 current 并查 previous，
     * 命中 previous 也算重复（key 随之晋升 current，对齐 Go）。 */
    if (map_contains(&rc->current, key)) {
        return 1;
    }
    if (map_insert(&rc->current, key) != 0) {
        return 1; /* OOM：fail-closed */
    }
    if (map_contains(&rc->previous, key)) {
        return 1;
    }
    return 0;
}
