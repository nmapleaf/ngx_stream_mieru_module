/* mieru 防重放缓存：双 map 轮换 + expireInterval 到期清理。
 * 对齐 mieru v3.36 上游 pkg/replay/replay.go（语义逐条见头文件注释）。
 * 依赖：仅 libc。无锁：单 worker 单线程事件循环。
 *
 * 抗哈希碰撞拒绝服务（16B key 在认证前由远端控制）：
 *   - FNV-1a 混入每缓存随机种子后做 64 位全位 avalanche（splitmix64
 *     finalizer），表索引不再直接暴露 FNV 低位，远端无法廉价定向
 *     构造同 home slot 的 key 集；
 *   - 双重哈希探测（step 由独立的二次哈希导出且恒为奇数，覆盖全表），
 *     同 home 的 key 以不同步长散开，不再聚成单链；
 *   - 每次 map_probe 严格最多 REPLAY_MAX_PROBES 次探测，越限视为
 *     插入失败（fail-closed），探测工作量有硬上限；
 *   - 扩容/重建 OOM 进入粘性降级态，不逐请求重试大额分配；
 *   - 双过期释放峰值内存并重建最小表，未认证流量无法永久钉住内存。
 * 负载因子 ≤ 1/2 且探测有上限，故无渐进式 rehash 需要：
 * 扩容重哈希工作量被容量与探测上限共同界定为 O(capacity)。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "mieru_replay.h"

#define REPLAY_KEY_LEN 16
#define REPLAY_MIN_SLOTS 64 /* 初始/最小槽数；按需倍增，负载因子 <= 1/2 */
#define REPLAY_MAX_PROBES 64 /* 单次查找/插入的最大探测次数（硬上限） */
#define REPLAY_SLOT_INVALID ((size_t)-1)

/* 开放寻址哈希表：16B 定长 key，双重哈希探测，无单条删除故无需墓碑。 */
typedef struct {
    size_t   nslots; /* 2 的幂；0 = 空表（OOM 降级态） */
    size_t   count;
    uint64_t seed;  /* 每缓存随机种子，混入哈希 */
    uint8_t *used;  /* nslots 字节：0=空 1=占用 */
    uint8_t *keys;  /* nslots * REPLAY_KEY_LEN */
} replay_map_t;

struct mieru_replay_cache {
    size_t   capacity;
    uint64_t expire_interval; /* 秒 */
    uint64_t expire_time;     /* 秒；下次轮换截止时刻，构造时即设定 */
    int      degraded;        /* 粘性降级态：OOM/探测越限后置 1，
                                 fail-closed，轮换或双过期时解除 */
    replay_map_t current;
    replay_map_t previous;
};

/* 进程级随机种子：优先 /dev/urandom（Linux/nginx 环境必有）；
 * 失败时退化为时间+地址+计数器混合（弱，但叠加 avalanche 与探测
 * 上限后仍可保证有界性；nginx 接线后可用 ngx_random 替换此处）。 */
static uint64_t replay_make_seed(void) {
    static unsigned int fallback_counter = 0;
    uint64_t seed = 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f != NULL) {
        size_t got = fread(&seed, 1, sizeof(seed), f);
        fclose(f);
        if (got == sizeof(seed) && seed != 0) {
            return seed;
        }
    }
    seed = (uint64_t)time(NULL);
    seed ^= (uint64_t)(size_t)&seed * 0x9e3779b97f4a7c15ULL;
    seed ^= (uint64_t)(++fallback_counter) * 0xbf58476d1ce4e5b9ULL;
    seed ^= seed >> 29;
    seed *= 0xbf58476d1ce4e5b9ULL;
    seed ^= seed >> 32;
    return seed != 0 ? seed : 0x2545f4914f6cdd1dULL;
}

/* 对齐 Go computeSignature：FNV-1a 64（此处先混入种子）。 */
static uint64_t fnv1a64_seeded(uint64_t seed, const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    size_t i;
    for (i = 0; i < 8; i++) { /* 种子字节先行，远端不可预测 */
        h ^= (uint8_t)(seed >> (8 * i));
        h *= 1099511628211ULL;
    }
    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* splitmix64 finalizer：64 位双射全位 avalanche，低位携带全部熵，
 * 消除"掩码直接暴露 FNV 低位"的定向构造面。 */
static uint64_t avalanche64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static uint64_t hash_home(const replay_map_t *m,
                          const uint8_t key[REPLAY_KEY_LEN]) {
    return avalanche64(fnv1a64_seeded(m->seed, key, REPLAY_KEY_LEN));
}

static uint64_t hash_step(const replay_map_t *m,
                          const uint8_t key[REPLAY_KEY_LEN]) {
    return avalanche64(fnv1a64_seeded(m->seed ^ 0x9e3779b97f4a7c15ULL,
                                      key, REPLAY_KEY_LEN));
}

/* 分配不提交：两个分配都成功后才写入 m，任何失败路径都不留下
 * 悬空/半初始化字段（修复 double-free 隐患）。 */
static int map_init(replay_map_t *m, size_t nslots, uint64_t seed) {
    uint8_t *used = calloc(nslots, 1);
    uint8_t *keys = malloc(nslots * REPLAY_KEY_LEN);
    if (used == NULL || keys == NULL) {
        free(used);
        free(keys);
        return -1;
    }
    m->nslots = nslots;
    m->count = 0;
    m->seed = seed;
    m->used = used;
    m->keys = keys;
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

/* 定位 key 所在槽或探测序列上的首个空槽。
 * 严格最多 REPLAY_MAX_PROBES 次探测：越限返回 REPLAY_SLOT_INVALID。
 * *probes 返回实际探测次数（供测试断言有界性）。
 * 不变式：key 若在表中，必在其探测序列首次空槽之前出现
 * （无单条删除，插入路径不再变动），故插入成功后必能按同一上限找回。 */
static size_t map_probe(const replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN],
                        int *found, size_t *probes) {
    size_t mask = m->nslots - 1;
    size_t idx = (size_t)hash_home(m, key) & mask;
    /* step 恒为奇数且 < nslots，与 nslots（2 的幂）互素，
     * 探测序列周期 = nslots，覆盖全表。 */
    size_t step = 1 + 2 * ((size_t)hash_step(m, key) & (m->nslots / 2 - 1));
    size_t n = 1;

    while (m->used[idx]) {
        if (memcmp(m->keys + idx * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN) == 0) {
            *found = 1;
            *probes = n;
            return idx;
        }
        if (n >= REPLAY_MAX_PROBES) {
            *found = 0;
            *probes = n;
            return REPLAY_SLOT_INVALID;
        }
        idx = (idx + step) & mask;
        n++;
    }
    *found = 0;
    *probes = n;
    return idx;
}

static int map_contains(const replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN]) {
    int found;
    size_t probes;
    if (m->nslots == 0) {
        return 0;
    }
    (void)map_probe(m, key, &found, &probes);
    return found;
}

/* 倍增并整体重哈希；OOM 或重哈希探测越限时返回 -1，旧表保持可用。 */
static int map_grow(replay_map_t *m) {
    replay_map_t big;
    size_t want;
    size_t i;

    if (m->nslots > SIZE_MAX / (2 * REPLAY_KEY_LEN)) {
        return -1; /* 防 nslots*2 及 keys 字节数溢出 */
    }
    want = m->nslots != 0 ? m->nslots * 2 : REPLAY_MIN_SLOTS;
    if (map_init(&big, want, m->seed) != 0) {
        return -1;
    }
    for (i = 0; i < m->nslots; i++) {
        if (m->used[i]) {
            int found;
            size_t probes;
            size_t slot = map_probe(&big, m->keys + i * REPLAY_KEY_LEN,
                                    &found, &probes);
            if (found || slot == REPLAY_SLOT_INVALID) {
                map_free(&big); /* 旧表不动，保持可用 */
                return -1;
            }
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

/* 插入假定不存在的 key。返回 0 ok / -1 OOM 或探测越限。 */
static int map_insert(replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN]) {
    int found;
    size_t probes;
    size_t slot;

    if ((m->count + 1) * 2 > m->nslots && map_grow(m) != 0) {
        return -1;
    }
    slot = map_probe(m, key, &found, &probes);
    if (found) {
        return 0; /* 调用方已保证 absent；防御性兜底 */
    }
    if (slot == REPLAY_SLOT_INVALID) {
        return -1;
    }
    memcpy(m->keys + slot * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN);
    m->used[slot] = 1;
    m->count++;
    return 0;
}

mieru_replay_cache_t *mieru_replay_new(size_t capacity,
                                       uint64_t expire_interval_sec,
                                       uint64_t initial_now) {
    mieru_replay_cache_t *rc;
    replay_map_t cur;
    replay_map_t prev;

    if (expire_interval_sec == 0) {
        return NULL; /* 对齐 Go panic，不静默接受 */
    }
    rc = calloc(1, sizeof(*rc));
    if (rc == NULL) {
        return NULL;
    }
    rc->capacity = capacity;
    rc->expire_interval = expire_interval_sec;
    /* 构造时即设定截止时刻（对齐 Go NewCache 的 time.Now().Add）。 */
    rc->expire_time = initial_now + expire_interval_sec;
    if (capacity > 0) {
        /* 两表都成功后才提交进 rc，失败路径无双 free/悬空指针。 */
        uint64_t seed = replay_make_seed();
        if (map_init(&cur, REPLAY_MIN_SLOTS, seed) != 0) {
            free(rc);
            return NULL;
        }
        if (map_init(&prev, REPLAY_MIN_SLOTS, seed) != 0) {
            map_free(&cur);
            free(rc);
            return NULL;
        }
        rc->current = cur;
        rc->previous = prev;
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

/* 双过期：释放两张表（含峰值内存，未认证流量无法钉住），
 * 重建最小表；OOM 则两表清零并进入粘性降级态（fail-closed）。 */
static void cache_drop_maps(mieru_replay_cache_t *rc) {
    replay_map_t cur;
    replay_map_t prev;
    uint64_t seed = rc->current.seed; /* map_free 不清 seed */
    int ok_cur;
    int ok_prev;

    map_free(&rc->current);
    map_free(&rc->previous);
    ok_cur = map_init(&cur, REPLAY_MIN_SLOTS, seed) == 0;
    ok_prev = ok_cur && map_init(&prev, REPLAY_MIN_SLOTS, seed) == 0;
    if (!ok_cur || !ok_prev) {
        if (ok_cur) {
            map_free(&cur);
        }
        /* 两表保持 map_free 后的零态（nslots=0，seed 保留）。 */
        rc->degraded = 1;
        return;
    }
    rc->current = cur;
    rc->previous = prev;
}

int mieru_replay_is_dup(mieru_replay_cache_t *rc, const uint8_t key[16],
                        uint64_t now) {
    replay_map_t tmp;

    if (rc == NULL || rc->capacity == 0) {
        return 0; /* 缓存禁用，对齐 Go */
    }
    /* 双过期：两 map 整体清空并重建最小表
     *（严格 >，对齐 time.Since > expireInterval）。 */
    if (now > rc->expire_time + rc->expire_interval) {
        cache_drop_maps(rc);
        rc->expire_time = now + rc->expire_interval;
        /* 重建成功即解除降级；失败由 cache_drop_maps 置 1。 */
        rc->degraded = rc->current.nslots == 0 ? 1 : 0;
    }
    /* 轮换：容量满或到期（严格 >，对齐 time.Now().After）。
     * 交换结构体复用旧 previous 的槽位，轮换路径无分配。
     * 新窗口解除降级态：新表新机会，但不再逐请求重试大额分配。 */
    if (rc->current.count >= rc->capacity || now > rc->expire_time) {
        replay_map_t rebuilt;
        tmp = rc->previous;
        rc->previous = rc->current;
        rc->current = tmp;
        map_clear(&rc->current);
        rc->expire_time = now + rc->expire_interval;
        /* 新窗口解除降级态（新表新机会）。若表在双过期 OOM 中被清零，
         * 此处尝试一次重建最小表：每窗口一次，而非每请求重试。 */
        if (rc->current.nslots != 0) {
            rc->degraded = 0;
        } else if (map_init(&rebuilt, REPLAY_MIN_SLOTS,
                            rc->previous.seed) == 0) {
            rc->current = rebuilt;
            rc->degraded = 0;
        }
    }

    /* 命中 current → 重复；否则插入 current 并查 previous，
     * 命中 previous 也算重复（key 随之晋升 current，对齐 Go）。 */
    if (map_contains(&rc->current, key)) {
        return 1;
    }
    if (rc->degraded) {
        return 1; /* 粘性降级态：fail-closed，不重试分配 */
    }
    if (map_insert(&rc->current, key) != 0) {
        rc->degraded = 1; /* OOM/探测越限：fail-closed */
        return 1;
    }
    if (map_contains(&rc->previous, key)) {
        return 1;
    }
    return 0;
}
