/* mieru 防重放缓存：双 map 轮换 + expireInterval 到期清理。
 * 对齐 mieru v3.36 上游 pkg/replay/replay.go（语义逐条见头文件注释）。
 * 依赖：仅 libc。无锁：单 worker 单线程事件循环。
 *
 * 抗哈希碰撞拒绝服务（16B key 在认证前由远端控制）：
 *   - FNV-1a 混入每缓存 64 位种子后做 splitmix64 全位 avalanche，
 *     表索引不再直接暴露 FNV 低位，远端无法廉价定向构造同 home
 *     slot 的 key 集；种子由调用方注入或取自 /dev/urandom，
 *     读取失败则构造失败（fail-closed，无弱回退，见头文件）；
 *   - 双重哈希探测（step 由独立的二次哈希导出且恒为奇数，覆盖全表），
 *     同 home 的 key 以不同步长散开，不再聚成单链；
 *   - 每次探测严格最多 REPLAY_MAX_PROBES 次，越限视为插入失败
 *     （fail-closed），探测工作量有硬上限；
 *   - 扩容为渐进式 rehash：map_grow 只分配新表，旧表迁移按
 *     REPLAY_MIGRATE_BATCH 槽/次分摊到后续每次 is_dup 调用，
 *     单次调用工作量有界，事件循环内不再一次性重哈希整表。
 *     迁移期间读路径先查新表后查旧表（不重不漏），插入只进新表；
 *     与双 map 轮换共存：轮换/双过期的整体丢弃直接中止迁移
 *     （内容本就要被丢弃），渐进 rehash 只发生在单表容量增长路径；
 *   - 扩容/重建 OOM 进入粘性降级态，不逐请求重试大额分配；
 *   - 双过期释放峰值内存并重建最小表，未认证流量无法永久钉住内存。
 *
 * 迁移期间新表不会再次扩容的界定：旧表条目数 <= nslots/2，迁移需
 * <= ceil(nslots / REPLAY_MIGRATE_BATCH) 次调用、每次最多插入 1 条，
 * 故新表总条目 < nslots/2 + nslots/256 + 1 <= g_nslots/2。 */
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "mieru_replay.h"

#define REPLAY_KEY_LEN 16
#define REPLAY_MIN_SLOTS 64    /* 初始/最小槽数；按需倍增，负载因子 <= 1/2 */
#define REPLAY_MAX_PROBES 64   /* 单次查找/插入的最大探测次数（硬上限） */
#define REPLAY_MIGRATE_BATCH 256 /* 渐进 rehash：每次 is_dup 迁移的旧槽数 */
#define REPLAY_SLOT_INVALID ((size_t)-1)

/* 开放寻址哈希表：16B 定长 key，双重哈希探测，无单条删除故无需墓碑。
 * rehashing != 0 时处于渐进式 rehash 中途：g_* 为新表，
 * migrate_idx 为旧表下一批待迁移槽位。迁移是“复制不摘除”：
 * 已迁移 key 的物理条目仍留在旧表 used/keys 中（摘除会打断旧表
 * 探测链造成漏查），仅计数从 count 移交 g_count——物理条目可同时
 * 存在于两表，仅计数与逻辑语义保持一次：逻辑条目 = count + g_count。 */
typedef struct {
    size_t   nslots; /* 2 的幂；0 = 空表（OOM 降级态） */
    size_t   count;
    uint64_t seed;  /* 每缓存种子，混入哈希 */
    uint8_t *used;  /* nslots 字节：0=空 1=占用 */
    uint8_t *keys;  /* nslots * REPLAY_KEY_LEN */
    int      rehashing;
    size_t   g_nslots;
    size_t   g_count;
    uint8_t *g_used;
    uint8_t *g_keys;
    size_t   migrate_idx;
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

/* 从 /dev/urandom 读取 64 位种子。任何一步失败（含短读、读到 0）
 * 都返回 -1——fail-closed，不提供时间/地址等可预测回退。 */
static int replay_read_seed(uint64_t *out) {
    uint8_t *p = (uint8_t *)out;
    size_t left = sizeof(*out);
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    while (left > 0) {
        ssize_t n = read(fd, p, left);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        p += (size_t)n;
        left -= (size_t)n;
    }
    close(fd);
    return *out != 0 ? 0 : -1; /* 0 与"未注入种子"不可区分，视为失败 */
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

static uint64_t hash_home(uint64_t seed, const uint8_t key[REPLAY_KEY_LEN]) {
    return avalanche64(fnv1a64_seeded(seed, key, REPLAY_KEY_LEN));
}

static uint64_t hash_step(uint64_t seed, const uint8_t key[REPLAY_KEY_LEN]) {
    return avalanche64(fnv1a64_seeded(seed ^ 0x9e3779b97f4a7c15ULL,
                                      key, REPLAY_KEY_LEN));
}

/* 在给定槽数组上定位 key 所在槽或探测序列上的首个空槽。
 * 严格最多 REPLAY_MAX_PROBES 次探测：越限返回 REPLAY_SLOT_INVALID。
 * *probes 返回实际探测次数（供测试断言有界性）。
 * 不变式：key 若在表中，必在其探测序列首次空槽之前出现
 * （无单条删除，插入路径不再变动），故插入成功后必能按同一上限找回。 */
static size_t probe_table(uint64_t seed, size_t nslots,
                          const uint8_t *used, const uint8_t *keys,
                          const uint8_t key[REPLAY_KEY_LEN],
                          int *found, size_t *probes) {
    size_t mask;
    size_t idx;
    size_t step;
    size_t n = 1;

    if (nslots == 0) {
        *found = 0;
        *probes = 0;
        return REPLAY_SLOT_INVALID;
    }
    mask = nslots - 1;
    idx = (size_t)hash_home(seed, key) & mask;
    /* step 恒为奇数且 < nslots，与 nslots（2 的幂）互素，
     * 探测序列周期 = nslots，覆盖全表。 */
    step = 1 + 2 * ((size_t)hash_step(seed, key) & (nslots / 2 - 1));

    while (used[idx]) {
        if (memcmp(keys + idx * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN) == 0) {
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

static size_t map_probe(const replay_map_t *m,
                        const uint8_t key[REPLAY_KEY_LEN],
                        int *found, size_t *probes) {
    return probe_table(m->seed, m->nslots, m->used, m->keys,
                       key, found, probes);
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
    m->rehashing = 0;
    m->g_nslots = 0;
    m->g_count = 0;
    m->g_used = NULL;
    m->g_keys = NULL;
    m->migrate_idx = 0;
    return 0;
}

static void map_free(replay_map_t *m) {
    free(m->used);
    free(m->keys);
    free(m->g_used);
    free(m->g_keys);
    m->used = NULL;
    m->keys = NULL;
    m->g_used = NULL;
    m->g_keys = NULL;
    m->nslots = 0;
    m->count = 0;
    m->g_nslots = 0;
    m->g_count = 0;
    m->migrate_idx = 0;
    m->rehashing = 0;
}

/* 整体清空（轮换路径）：内容全部丢弃，进行中的渐进 rehash 一并
 * 中止——新表随内容一起释放。 */
static void map_clear(replay_map_t *m) {
    if (m->used != NULL) {
        memset(m->used, 0, m->nslots);
    }
    m->count = 0;
    if (m->rehashing) {
        free(m->g_used);
        free(m->g_keys);
        m->g_used = NULL;
        m->g_keys = NULL;
        m->g_nslots = 0;
        m->g_count = 0;
        m->migrate_idx = 0;
        m->rehashing = 0;
    }
}

/* 逻辑条目总数（迁移中 = 旧表残余 + 新表已迁移/已插入）。 */
static size_t map_total(const replay_map_t *m) {
    return m->count + (m->rehashing ? m->g_count : 0);
}

/* 查找。迁移期间先查新表后查旧表：任一命中即为重复（不重不漏）。
 * 物理上同一 key 可同时存在于两表（复制不摘除，见 map_migrate_step），
 * 故必须双查；“只计一次”指计数与逻辑语义，而非物理存储。 */
static int map_contains(const replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN]) {
    int found;
    size_t probes;
    if (m->rehashing) {
        (void)probe_table(m->seed, m->g_nslots, m->g_used, m->g_keys,
                          key, &found, &probes);
        if (found) {
            return 1;
        }
    }
    (void)map_probe(m, key, &found, &probes);
    return found;
}

/* 渐进式 rehash：每次调用最多迁移 REPLAY_MIGRATE_BATCH 个旧槽进新表，
 * 全部迁完则新表转正、释放旧表。
 * 迁移是“复制不摘除”：旧槽保持占用（开放寻址无墓碑，清空会打断
 * 旧表中其它 key 的探测链造成漏查），只把计数从 count 移到
 * g_count——同一 key 短暂同存两表，读路径先新后旧，语义不重不漏。
 * 游标只在空槽处理完或复制成功后推进：新表探测越限时返回 -1
 * （fail-closed），游标冻结在失败槽、旧槽连同 key 原样保留，
 * 状态完全一致，后续调用原地重试同一槽——绝不跳过未复制条目；
 * 转正另有 count == 0 防御把关，计数未移交完毕绝不释放旧表
 * （遗漏 key 只存在于旧表，此时转正即 fail-open）。
 * 失败由调用方置粘性降级态；轮换/双过期会整体中止迁移。 */
static int map_migrate_step(replay_map_t *m) {
    size_t end;

    if (!m->rehashing) {
        return 0;
    }
    end = m->migrate_idx + REPLAY_MIGRATE_BATCH;
    if (end > m->nslots) {
        end = m->nslots;
    }
    while (m->migrate_idx < end) {
        size_t i = m->migrate_idx;
        if (m->used[i]) {
            int found;
            size_t probes;
            size_t slot = probe_table(m->seed, m->g_nslots,
                                      m->g_used, m->g_keys,
                                      m->keys + i * REPLAY_KEY_LEN,
                                      &found, &probes);
            if (found || slot == REPLAY_SLOT_INVALID) {
                /* 冻结：游标不推进，失败槽下次调用重试。 */
                return -1;
            }
            memcpy(m->g_keys + slot * REPLAY_KEY_LEN,
                   m->keys + i * REPLAY_KEY_LEN, REPLAY_KEY_LEN);
            m->g_used[slot] = 1;
            m->g_count++;
            m->count--; /* 旧槽保持占用，仅计数移交新表 */
        }
        m->migrate_idx++; /* 空槽处理完或复制成功后才推进游标 */
    }
    if (m->migrate_idx >= m->nslots) {
        if (m->count != 0) {
            /* 防御：计数未移交完毕不得转正（遗漏 key 只在旧表，
             * 释放旧表即丢条目）。保持迁移状态与旧表，fail-closed。 */
            return -1;
        }
        /* 迁移完成：新表转正，释放旧表。 */
        free(m->used);
        free(m->keys);
        m->nslots = m->g_nslots;
        m->count = m->g_count;
        m->used = m->g_used;
        m->keys = m->g_keys;
        m->g_nslots = 0;
        m->g_count = 0;
        m->g_used = NULL;
        m->g_keys = NULL;
        m->migrate_idx = 0;
        m->rehashing = 0;
    }
    return 0;
}

/* 启动渐进式 rehash：只分配 2 倍新表并置迁移状态，不做整体重哈希；
 * 迁移分摊到后续每次 is_dup 调用（见 map_migrate_step）。
 * OOM 返回 -1，旧表保持可用、无迁移状态残留。 */
static int map_grow(replay_map_t *m) {
    size_t want;
    uint8_t *g_used;
    uint8_t *g_keys;

    if (m->rehashing) {
        return 0; /* 理论不可达（迁移期间新表不会满，见文件头）；防御 */
    }
    if (m->nslots > SIZE_MAX / (2 * REPLAY_KEY_LEN)) {
        return -1; /* 防 nslots*2 及 keys 字节数溢出 */
    }
    want = m->nslots != 0 ? m->nslots * 2 : REPLAY_MIN_SLOTS;
    g_used = calloc(want, 1);
    g_keys = malloc(want * REPLAY_KEY_LEN);
    if (g_used == NULL || g_keys == NULL) {
        free(g_used);
        free(g_keys);
        return -1;
    }
    m->g_nslots = want;
    m->g_count = 0;
    m->g_used = g_used;
    m->g_keys = g_keys;
    m->migrate_idx = 0;
    m->rehashing = 1;
    return 0;
}

/* 插入假定不存在的 key。迁移期间只进新表（读路径已保证两表均
 * 不存在）。返回 0 ok / -1 OOM 或探测越限。 */
static int map_insert(replay_map_t *m, const uint8_t key[REPLAY_KEY_LEN]) {
    int found;
    size_t probes;
    size_t slot;

    if (!m->rehashing && (m->count + 1) * 2 > m->nslots && map_grow(m) != 0) {
        return -1;
    }
    if (m->rehashing) {
        /* 新表负载有界（文件头注释），此处为防御性兜底。 */
        if ((m->g_count + 1) * 2 > m->g_nslots) {
            return -1;
        }
        slot = probe_table(m->seed, m->g_nslots, m->g_used, m->g_keys,
                           key, &found, &probes);
        if (found) {
            return 0; /* 调用方已保证 absent；防御性兜底 */
        }
        if (slot == REPLAY_SLOT_INVALID) {
            return -1;
        }
        memcpy(m->g_keys + slot * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN);
        m->g_used[slot] = 1;
        m->g_count++;
        return 0;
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
                                       uint64_t initial_now,
                                       uint64_t seed) {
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
        /* seed == 0：读 /dev/urandom，失败即构造失败（fail-closed，
         * 不回退到时间/地址等可预测来源）。 */
        if (seed == 0 && replay_read_seed(&seed) != 0) {
            free(rc);
            return NULL;
        }
        /* 两表都成功后才提交进 rc，失败路径无双 free/悬空指针。 */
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
     * 进行中的渐进 rehash 随结构体一起轮转：旧 current（含迁移
     * 状态）整体成为 previous（只读，两表都查语义不变）；新
     * current 由 map_clear 整体清空并中止其可能残留的迁移状态。
     * 新窗口解除降级态：新表新机会，但不再逐请求重试大额分配。 */
    if (map_total(&rc->current) >= rc->capacity || now > rc->expire_time) {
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

    /* 渐进 rehash：每次 is_dup 调用推进一个固定批量，单次调用
     * 工作量有界（<= REPLAY_MIGRATE_BATCH 槽 x REPLAY_MAX_PROBES
     * 次探测）。迁移失败（新表探测越限）fail-closed。 */
    if (map_migrate_step(&rc->current) != 0) {
        rc->degraded = 1;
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
