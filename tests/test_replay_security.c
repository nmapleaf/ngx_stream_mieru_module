/* Security/regression tests for src/mieru_replay.c（修复轮 1 + 2）。
 * 通过 #include 实现文件获得内部可见性，并用宏替换 malloc/calloc/free
 * 与 open/read 做 fault-injection。main() returns non-zero on failure.
 *
 * 覆盖：
 *   A. new() 分配故障注入：部分失败返回 NULL 且不 double-free/泄漏
 *      （ASAN 验证）；修复点：map_init/new 先局部后提交。
 *   B. 低位碰撞集回归：攻击者已知种子的最坏情形下，同 home 同步长的
 *      key 形成完全相同的探测序列——插入第 65 个 key 时探测达到
 *      REPLAY_MAX_PROBES 硬上限即失败（fail-closed），不再无界扫描。
 *   C. 双重哈希散开：仅同 home（步长自由）的 key 平均探测 ≈ 1，
 *      不再聚成单链（旧线性探测下同 home 集会退化为 O(n) 链）。
 *   D. 扩容 OOM：fail-closed + 粘性降级态（不逐请求重试分配），
 *      窗口轮换后自动恢复。
 *   E. 双过期：释放峰值内存并重建最小表（攻击者无法钉住内存）；
 *      重建 OOM → 粘性降级；下个轮换窗口尝试一次重建并恢复。
 *   F. seed=0 时种子来自 /dev/urandom，两个缓存互不相同。
 *   G. 渐进式 rehash 中途正确性（修复轮 2 Critical 回归）：10 万条
 *      key 触发多次扩容，迁移按 256 槽/次分摊到每次 is_dup；每批
 *      推进后断言全部已插条目可查重（无漏查）、未插入 key 不误报
 *      （不重），且单批迁移槽数有硬上限。
 *   H. 种子 fail-closed（修复轮 2）：seed=0 且 urandom open/read
 *      失败 → new 返回 NULL；显式非 0 种子不触碰 urandom；禁用态
 *      缓存不触碰 urandom。
 *   I. 迁移探测失败冻结（修复轮 3 Critical 回归）：迁移中复制进新表
 *      撞满 64 次探测上限 → 游标冻结在失败槽、旧表保留、不转正；
 *      多次调用仍 fail-closed 且旧 key 可判重；首次窗口轮换后失败
 *      key 经旧表仍判重（buggy 版本跳过该槽并转正释放旧表，轮换后
 *      该 key 会被当作新请求接受——fail-open）。受害 key 集合在
 *      触发迁移前独立保存，断言一律以该副本为准，绝不通过
 *      migrate_idx 反查表内 keys 数组（修复轮 4：buggy 版本失败时
 *      游标已越过失败槽，按游标取 key 构成堆越界读/UB）。
 *   I2. 转正防御：count 未移交完毕（不一致状态）时拒绝释放旧表。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

/* --- 故障注入包装器：先于宏定义，故内部调用的是真实 libc 函数 --- */
static long ft_alloc_seq;     /* 已发生的分配调用序号 */
static long ft_fail_at = -1;  /* 第 N 次（0 起）分配失败；-1 不失败 */
static int  ft_fail_all = 0;  /* 置 1 后一切分配失败 */
static int  ft_open_fail = 0; /* 置 1 后 open 失败 */
static int  ft_read_fail = 0; /* 置 1 后 read 失败 */

static void *ft_malloc(size_t sz) {
    if (ft_fail_all || (ft_fail_at >= 0 && ft_alloc_seq >= ft_fail_at)) {
        ft_alloc_seq++;
        return NULL;
    }
    ft_alloc_seq++;
    return malloc(sz);
}

static void *ft_calloc(size_t n, size_t sz) {
    if (ft_fail_all || (ft_fail_at >= 0 && ft_alloc_seq >= ft_fail_at)) {
        ft_alloc_seq++;
        return NULL;
    }
    ft_alloc_seq++;
    return calloc(n, sz);
}

static void ft_free(void *p) {
    free(p);
}

static int ft_open(const char *path, int flags) {
    if (ft_open_fail) {
        return -1;
    }
    return open(path, flags);
}

static ssize_t ft_read(int fd, void *buf, size_t n) {
    if (ft_read_fail) {
        return -1;
    }
    return read(fd, buf, n);
}

#define malloc(sz)   ft_malloc(sz)
#define calloc(n, s) ft_calloc(n, s)
#define free(p)      ft_free(p)
#define open(p, f)   ft_open(p, f)
#define read(f, b, n) ft_read(f, b, n)

#include "../src/mieru_replay.c"

#undef malloc
#undef calloc
#undef free
#undef open
#undef read

static int failures = 0;

static void check_int(const char *name, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld want %ld\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_true(const char *name, int cond) {
    check_int(name, cond ? 1 : 0, 1);
}

/* 候选 key 生成：前 8 字节为计数器，后 8 字节固定，便于穷举。 */
static void candidate_key(uint64_t i, uint8_t key[REPLAY_KEY_LEN]) {
    memset(key, 0xA5, REPLAY_KEY_LEN);
    memcpy(key, &i, 8);
}

/* 穷举找一个 key，使其 hash_home 低 10 位 == home10；若 need_step，
 * 同时要求 hash_step & 511 == step9（与链中其它 key 完全同一探测序列）。 */
static uint64_t find_colliding_key(const replay_map_t *m, uint64_t home10,
                                   int need_step, uint64_t step9,
                                   uint64_t start_i, uint8_t out[16]) {
    uint64_t i = start_i;
    for (;; i++) {
        uint64_t h;
        candidate_key(i, out);
        h = hash_home(m->seed, out);
        if ((h & 1023) != home10) {
            continue;
        }
        if (need_step && (hash_step(m->seed, out) & 511) != step9) {
            continue;
        }
        return i;
    }
}

/* 穷举找一个 key，使其在 nslots 槽表中落在 home 槽；need_step 时
 * 同时要求探测步长 == step（与链中其它 key 完全同一探测序列）。
 * 与 find_colliding_key 同用途，但槽数/步长参数化（1024 槽以外用）。 */
static uint64_t find_probe_key(uint64_t seed, size_t nslots, size_t home,
                               int need_step, size_t step,
                               uint64_t start_i, uint8_t out[16]) {
    uint64_t i = start_i;
    size_t mask = nslots - 1;
    for (;; i++) {
        candidate_key(i, out);
        if (((size_t)hash_home(seed, out) & mask) != home) {
            continue;
        }
        if (need_step &&
            1 + 2 * ((size_t)hash_step(seed, out) & (nslots / 2 - 1)) != step) {
            continue;
        }
        return i;
    }
}

/* A：new() 部分分配失败注入（修复 Important 1 的回归）。 */
static void test_fault_injection_new(void) {
    mieru_replay_cache_t *rc;
    long n_alloc;
    long k;
    uint8_t key[16];

    /* 先跑一次成功路径，统计分配次数（rc + 两表 used/keys = 5）。 */
    ft_alloc_seq = 0;
    ft_fail_at = -1;
    rc = mieru_replay_new(64, 360, 1000, UINT64_C(0xa110c8eed0000001));
    check_true("A: baseline new succeeds", rc != NULL);
    n_alloc = ft_alloc_seq;
    check_true("A: baseline alloc count sane", n_alloc == 5);

    memset(key, 1, sizeof(key));
    check_int("A: baseline usable", mieru_replay_is_dup(rc, key, 1000), 0);
    mieru_replay_free(rc);

    /* 每一次分配单独失败：必须返回 NULL，且无 double-free/泄漏（ASAN）。 */
    for (k = 0; k < n_alloc; k++) {
        ft_alloc_seq = 0;
        ft_fail_at = k;
        rc = mieru_replay_new(64, 360, 1000, UINT64_C(0xa110c8eed0000001));
        if (rc != NULL) {
            printf("FAIL A: fail_at=%ld expected NULL\n", k);
            failures++;
            mieru_replay_free(rc);
        } else {
            printf("ok   A: fail_at=%ld -> NULL\n", k);
        }
    }
    ft_fail_at = -1;
}

/* B：低位碰撞集 + 同步长 → 探测硬上限 fail-closed（修复 Critical 的回归）。 */
static void test_probe_cap_adversarial(void) {
    replay_map_t m;
    uint8_t key[16];
    uint64_t next = 0;
    uint64_t home10, step9;
    int ok_chain = 1;
    int i;

    check_int("B: map_init 1024", map_init(&m, 1024, 0x1234567890abcdefULL), 0);

    /* 第一个 key 决定链的 home 与 step。 */
    next = find_colliding_key(&m, 7, 0, 0, next, key);
    home10 = hash_home(m.seed, key) & 1023;
    step9 = hash_step(m.seed, key) & 511;
    check_true("B: crafted home matches", (hash_home(m.seed, key) & 1023) == 7);
    (void)home10;

    /* 前 REPLAY_MAX_PROBES 个 key：同一探测序列，第 i 个插入恰好
     * 探测 i 次（旧实现在此之后仍会无界继续，直至撞满全表）。 */
    for (i = 1; i <= REPLAY_MAX_PROBES; i++) {
        int found = -1;
        size_t probes = 0;
        size_t slot;
        next = find_colliding_key(&m, 7, 1, step9, next, key);
        next++;
        slot = map_probe(&m, key, &found, &probes);
        if (found || slot == REPLAY_SLOT_INVALID ||
            probes != (size_t)i) {
            printf("FAIL B: insert #%d probes=%zu found=%d\n",
                   i, probes, found);
            ok_chain = 0;
            break;
        }
        memcpy(m.keys + slot * REPLAY_KEY_LEN, key, REPLAY_KEY_LEN);
        m.used[slot] = 1;
        m.count++;
    }
    check_true("B: chain probes 1..MAX exactly", ok_chain);

    /* 第 65 个：探测达到上限即 REPLAY_SLOT_INVALID——工作有硬上限。 */
    {
        int found = -1;
        size_t probes = 0;
        size_t slot;
        next = find_colliding_key(&m, 7, 1, step9, next, key);
        slot = map_probe(&m, key, &found, &probes);
        check_true("B: probe capped at MAX", probes == REPLAY_MAX_PROBES);
        check_true("B: exhausted -> invalid slot",
                   slot == REPLAY_SLOT_INVALID && !found);
        check_int("B: map_insert fails closed",
                  map_insert(&m, key) == -1, 1);
    }
    map_free(&m);
}

/* C：同 home、步长自由 → 双重哈希散开，平均探测 ≈ 1。 */
static void test_double_hashing_dispersion(void) {
    replay_map_t m;
    uint8_t key[16];
    uint64_t next = 1000000;
    size_t total_probes = 0;
    size_t max_probes = 0;
    int all_inserted = 1;
    int i;

    check_int("C: map_init 1024", map_init(&m, 1024, 0xfedcba0987654321ULL), 0);
    for (i = 0; i < 200; i++) {
        int found = -1;
        size_t probes = 0;
        next = find_colliding_key(&m, 42, 0, 0, next, key);
        next++;
        if (map_insert(&m, key) != 0) {
            all_inserted = 0;
            break;
        }
        (void)map_probe(&m, key, &found, &probes);
        if (!found) {
            all_inserted = 0;
            break;
        }
        total_probes += probes;
        if (probes > max_probes) {
            max_probes = probes;
        }
    }
    check_true("C: 200 same-home keys inserted & found", all_inserted);
    /* 旧线性探测下同 home 链平均探测约 100；双重哈希下应接近 1。 */
    check_true("C: avg probes < 4", total_probes < 200 * 4);
    check_true("C: max probes <= cap", max_probes <= REPLAY_MAX_PROBES);
    printf("     C: avg_probes=%.2f max=%zu\n",
           (double)total_probes / 200.0, max_probes);
    map_free(&m);
}

/* D：扩容 OOM → fail-closed + 粘性降级，轮换后恢复（修复 Important 3）。 */
static void test_grow_oom_sticky(void) {
    mieru_replay_cache_t *rc;
    uint8_t keys[40][16];
    uint64_t i;
    int n;

    ft_fail_all = 0;
    rc = mieru_replay_new(64, 360, 1000, UINT64_C(0xd000000000000001));
    check_true("D: new", rc != NULL);
    for (i = 0; i < 40; i++) {
        candidate_key(5000000 + i, keys[i]);
    }
    /* 64 槽负载 1/2：第 33 个新 key 触发扩容。 */
    for (n = 0; n < 32; n++) {
        if (mieru_replay_is_dup(rc, keys[n], 1000) != 0) {
            check_true("D: first 32 inserts", 0);
            return;
        }
    }
    printf("ok   D: first 32 inserts\n");

    ft_fail_all = 1; /* 扩容必失败 */
    check_int("D: grow OOM -> fail closed",
              mieru_replay_is_dup(rc, keys[32], 1000), 1);
    check_true("D: degraded set", rc->degraded == 1);
    ft_fail_all = 0;

    /* 粘性：分配已恢复，但不再逐请求重试，新 key 仍被拒。 */
    check_int("D: sticky degraded, no retry",
              mieru_replay_is_dup(rc, keys[33], 1000), 1);
    /* 已录入的 key 仍可正常判重。 */
    check_int("D: existing key still detected",
              mieru_replay_is_dup(rc, keys[0], 1000), 1);

    /* 轮换窗口过去后降级解除，恢复正常接受。 */
    check_int("D: after rotation recovers",
              mieru_replay_is_dup(rc, keys[34], 1361), 0);
    check_true("D: degraded cleared", rc->degraded == 0);
    mieru_replay_free(rc);
}

/* E：双过期释放峰值内存；重建 OOM → 降级；下轮窗口重建恢复。 */
static void test_double_expire_release(void) {
    mieru_replay_cache_t *rc;
    uint8_t key[16];
    int i;

    rc = mieru_replay_new(100000, 360, 1000, UINT64_C(0xe000000000000001));
    check_true("E: new", rc != NULL);
    for (i = 0; i < 5000; i++) {
        candidate_key((uint64_t)(9000000 + i), key);
        if (mieru_replay_is_dup(rc, key, 1000) != 0) {
            check_true("E: 5000 inserts", 0);
            return;
        }
    }
    printf("ok   E: 5000 inserts\n");
    check_true("E: grew to 16384 slots", rc->current.nslots == 16384);
    check_true("E: rehash settled", rc->current.rehashing == 0);

    /* 静默超过两个 interval → 双过期：释放峰值内存，重建最小表。 */
    candidate_key(9000000, key);
    check_int("E: double-expire forgets key",
              mieru_replay_is_dup(rc, key, 1721), 0);
    check_true("E: current back to min", rc->current.nslots == REPLAY_MIN_SLOTS);
    check_true("E: previous back to min", rc->previous.nslots == REPLAY_MIN_SLOTS);
    check_true("E: not degraded", rc->degraded == 0);
    mieru_replay_free(rc);

    /* OOM 变体：重建失败 → 双表清零 + 粘性降级；同窗口不重试。 */
    rc = mieru_replay_new(100000, 360, 1000, UINT64_C(0xe000000000000002));
    for (i = 0; i < 100; i++) {
        candidate_key((uint64_t)(9500000 + i), key);
        (void)mieru_replay_is_dup(rc, key, 1000);
    }
    ft_fail_all = 1;
    candidate_key(9500000, key);
    check_int("E: rebuild OOM -> fail closed",
              mieru_replay_is_dup(rc, key, 1721), 1);
    check_true("E: maps zeroed", rc->current.nslots == 0 &&
               rc->previous.nslots == 0);
    check_true("E: degraded after rebuild OOM", rc->degraded == 1);
    ft_fail_all = 0;
    /* 粘性：分配恢复，但本窗口内不重试。 */
    candidate_key(9500099, key);
    check_int("E: sticky within window",
              mieru_replay_is_dup(rc, key, 1800), 1);
    /* 下个轮换窗口：尝试一次重建并恢复。 */
    check_int("E: next window rebuilds",
              mieru_replay_is_dup(rc, key, 2082), 0);
    check_true("E: recovered", rc->degraded == 0 &&
               rc->current.nslots == REPLAY_MIN_SLOTS);
    mieru_replay_free(rc);
}

/* F：seed=0 时种子来自 /dev/urandom，两个缓存互不相同。 */
static void test_seed_randomness(void) {
    mieru_replay_cache_t *a = mieru_replay_new(64, 360, 1000, 0);
    mieru_replay_cache_t *b = mieru_replay_new(64, 360, 1000, 0);
    check_true("F: two caches", a != NULL && b != NULL);
    check_true("F: seeds nonzero",
               a->current.seed != 0 && b->current.seed != 0);
    check_true("F: distinct per-cache seeds",
               a->current.seed != b->current.seed);
    mieru_replay_free(a);
    mieru_replay_free(b);
}

/* G：渐进式 rehash 中途正确性（修复轮 2 Critical 回归）。
 * 100000 条 key 触发 64→…→262144 共 11 次扩容；每次扩容的迁移
 * 按 REPLAY_MIGRATE_BATCH 槽/次分摊到后续 is_dup 调用。
 * 每个迁移批次推进后断言：
 *   1. 全部已插条目可查重（先新后旧，无漏查）；
 *   2. 未插入的 key 不误报（不重）；
 *   3. 单次调用迁移槽数 <= REPLAY_MIGRATE_BATCH（工作量有界）。 */
#define G_N 100000
#define G_KEY_BASE 20000000ULL
static uint8_t g_keys[G_N][REPLAY_KEY_LEN];

static void test_progressive_rehash(void) {
    mieru_replay_cache_t *rc;
    int i, j;
    long batches = 0;
    int ok_scan = 1;
    int ok_bound = 1;
    int ok_fresh = 1;
    int saw_growth = 0;

    rc = mieru_replay_new(G_N * 2, 360, 1000, UINT64_C(0x60cc011dbabe0001));
    check_true("G: new", rc != NULL);
    if (rc == NULL) {
        return;
    }
    for (i = 0; i < G_N; i++) {
        candidate_key(G_KEY_BASE + (uint64_t)i, g_keys[i]);
    }
    for (i = 0; i < G_N; i++) {
        size_t idx_before = rc->current.migrate_idx;
        int was_rehashing = rc->current.rehashing;
        if (mieru_replay_is_dup(rc, g_keys[i], 1000) != 0) {
            printf("FAIL G: insert #%d false positive\n", i);
            ok_scan = 0;
            break;
        }
        if (rc->current.rehashing && !was_rehashing) {
            saw_growth = 1; /* 本次调用触发了扩容（插入路径启动迁移） */
        }
        if (was_rehashing) {
            /* 本次调用推进了一个迁移批次。 */
            uint8_t fresh[REPLAY_KEY_LEN];
            batches++;
            if (rc->current.rehashing &&
                rc->current.migrate_idx >
                    idx_before + REPLAY_MIGRATE_BATCH) {
                printf("FAIL G: batch migrated %zu slots > cap\n",
                       rc->current.migrate_idx - idx_before);
                ok_bound = 0;
                break;
            }
            /* 全部已插条目必须可查重（跨新旧两表，无漏查）。 */
            for (j = 0; j <= i; j++) {
                if (!map_contains(&rc->current, g_keys[j])) {
                    printf("FAIL G: key #%d lost mid-rehash (batch %ld)\n",
                           j, batches);
                    ok_scan = 0;
                    break;
                }
            }
            if (!ok_scan) {
                break;
            }
            /* 未插入的 key 不得误报（不重）。 */
            candidate_key(G_KEY_BASE + G_N + (uint64_t)batches, fresh);
            if (map_contains(&rc->current, fresh)) {
                printf("FAIL G: fresh key false positive (batch %ld)\n",
                       batches);
                ok_fresh = 0;
                break;
            }
        }
    }
    check_true("G: 100k inserts, no false positive", ok_scan);
    check_true("G: growth observed", saw_growth);
    check_true("G: batch size bounded", ok_bound);
    check_true("G: fresh keys not misreported", ok_fresh);
    /* 最大一次扩容（131072 槽） alone 需 512 批，累计应更多。 */
    check_true("G: migration amortized in batches", batches >= 512);
    check_true("G: rehash settled after inserts", rc->current.rehashing == 0);

    /* 迁移全部完成后：100k 条仍全部判重（is_dup 语义）。 */
    if (ok_scan) {
        int ok_final = 1;
        for (i = 0; i < G_N; i++) {
            if (mieru_replay_is_dup(rc, g_keys[i], 1000) != 1) {
                printf("FAIL G: key #%d not dup after rehash\n", i);
                ok_final = 0;
                break;
            }
        }
        check_true("G: all keys still dup after settle", ok_final);
    }
    printf("     G: batches=%ld final_nslots=%zu\n",
           batches, rc->current.nslots);
    mieru_replay_free(rc);
}

/* H：种子 fail-closed（修复轮 2）：seed=0 且 urandom 不可用 → NULL；
 * 显式种子与禁用态缓存不触碰 urandom。 */
static void test_seed_fail_closed(void) {
    mieru_replay_cache_t *rc;

    /* 显式非 0 种子：urandom 失败也不受影响（根本不调用 open）。 */
    ft_open_fail = 1;
    ft_read_fail = 1;
    rc = mieru_replay_new(64, 360, 1000, UINT64_C(0xdeadbeefcafebabe));
    check_true("H: explicit seed bypasses urandom", rc != NULL);
    check_true("H: explicit seed used as-is",
               rc != NULL &&
                   rc->current.seed == UINT64_C(0xdeadbeefcafebabe));
    mieru_replay_free(rc);

    /* seed == 0 且 open 失败 → NULL（fail-closed，无弱回退）。 */
    rc = mieru_replay_new(64, 360, 1000, 0);
    check_true("H: seed=0 + open fail -> NULL", rc == NULL);
    ft_open_fail = 0;

    /* seed == 0 且 read 失败 → NULL。 */
    rc = mieru_replay_new(64, 360, 1000, 0);
    check_true("H: seed=0 + read fail -> NULL", rc == NULL);
    ft_read_fail = 0;

    /* seed == 0 且 urandom 正常 → 成功。 */
    rc = mieru_replay_new(64, 360, 1000, 0);
    check_true("H: seed=0 + urandom ok", rc != NULL);
    mieru_replay_free(rc);

    /* 禁用态缓存（capacity=0）不触碰 urandom。 */
    ft_open_fail = 1;
    ft_read_fail = 1;
    rc = mieru_replay_new(0, 360, 1000, 0);
    check_true("H: disabled cache ignores urandom", rc != NULL);
    mieru_replay_free(rc);
    ft_open_fail = 0;
    ft_read_fail = 0;
}

/* 遍历受害 key 集合逐一调用 is_dup 断言仍判重；有 key 丢失（被当作
 * 新请求接受）时打印其序号并返回 0。断言只使用测试侧独立保存的
 * key 副本，不触碰表内 keys 数组，与 migrate_idx 完全解耦。 */
static int all_victims_dup(mieru_replay_cache_t *rc,
                           const uint8_t victims[][REPLAY_KEY_LEN],
                           int n, uint64_t now, const char *tag) {
    int ok = 1;
    int i;
    for (i = 0; i < n; i++) {
        if (mieru_replay_is_dup(rc, victims[i], now) != 1) {
            printf("FAIL I: %s: victim key #%d accepted as fresh\n",
                   tag, i);
            ok = 0;
        }
    }
    return ok;
}

/* I：迁移探测失败 → 冻结不转正（修复轮 3 Critical 回归）。
 * 构造 65 个在 256 槽下探测序列完全相同（同 home 同步长）的 key
 * （掩码索引决定它们在 64/128 槽下也同序列，故插入路径上每次
 * 迁移都在上限内完成，唯有 128→256 这次迁移会复制满 64 条链）。
 * 时间线（now 恒 1000，expire_time=1360）：
 *   k[0..31]  入 64 槽表（链长 ≤ 32）；
 *   k[32]     触发 64→128 扩容并直接入新表；
 *   k[33]     调用先完成 64→128 迁移（复制 32 条，探测 ≤ 33）并
 *             转正，随后 k[33..63] 依次入 128 槽表（链长 ≤ 63）；
 *   k[64]     触发 128→256 扩容并直接入新表（g_count=1）；
 *   下一调用  迁移把 k[0..63] 按旧槽顺序复制进 256 槽新表：63 条
 *             成功后第 64 条在新表撞满 64 次探测上限，失败。
 * 受害 key 集合 = 全部 65 个 key，触发迁移前已独立保存于 victims；
 * 具体哪一条复制失败由哈希决定，断言不依赖也不反查失败槽。 */
static void test_migrate_probe_failure_freezes(void) {
    mieru_replay_cache_t *rc;
    uint8_t k[65][REPLAY_KEY_LEN];
    uint8_t victims[65][REPLAY_KEY_LEN];
    uint8_t fresh[REPLAY_KEY_LEN];
    uint64_t seed = UINT64_C(0x1ce7ea3b10000001);
    uint64_t next = 70000000ULL;
    size_t home, step;
    size_t frozen_idx;
    int i, j;
    int ok = 1;

    rc = mieru_replay_new(100000, 360, 1000, seed);
    check_true("I: new", rc != NULL);
    if (rc == NULL) {
        return;
    }

    /* 65 个 key：在 256 槽下完全同一探测序列。 */
    next = find_probe_key(seed, 256, 5, 0, 0, next, k[0]);
    home = (size_t)hash_home(seed, k[0]) & 255;
    step = 1 + 2 * ((size_t)hash_step(seed, k[0]) & 127);
    for (i = 1; i <= 64; i++) {
        next = find_probe_key(seed, 256, home, 1, step, next + 1, k[i]);
    }

    /* 预期受害 key 集合：触发任何迁移前独立保存副本，后续判重
     * 断言一律以该副本为准——绝不通过 migrate_idx 反查表内 keys
     * 数组（修复轮 3 前的实现失败时游标已越过失败槽，按游标
     * 取 key 会读到表外，构成堆越界读/UB）。 */
    memcpy(victims, k, sizeof(victims));

    for (i = 0; i < 64; i++) {
        if (mieru_replay_is_dup(rc, k[i], 1000) != 0) {
            printf("FAIL I: insert k[%d] false positive\n", i);
            ok = 0;
            break;
        }
    }
    check_true("I: 64 colliding inserts accepted", ok);
    check_true("I: settled at 128 slots",
               rc->current.nslots == 128 && rc->current.rehashing == 0 &&
               rc->current.count == 64);

    /* k[64] 触发 128→256 扩容并直接进新表。 */
    check_int("I: 65th insert starts rehash",
              mieru_replay_is_dup(rc, k[64], 1000), 0);
    check_true("I: rehashing 128->256",
               rc->current.rehashing == 1 && rc->current.nslots == 128 &&
               rc->current.g_nslots == 256 && rc->current.g_count == 1);

    /* 下一次调用推进迁移：第 64 条复制探测越限 → 冻结。 */
    candidate_key(79000000ULL, fresh);
    check_int("I: migrate probe overflow -> fail closed",
              mieru_replay_is_dup(rc, fresh, 1000), 1);
    check_true("I: degraded set", rc->degraded == 1);
    check_true("I: frozen, no promotion",
               rc->current.rehashing == 1 && rc->current.nslots == 128);
    check_true("I: counts not fully handed over",
               rc->current.count == 1 && rc->current.g_count == 64);
    /* 游标应停在一个占用的旧槽上（失败槽）。只读标量字段与边界
     * 检查后的 used 字节，不做任何基于游标的 key 拷贝。 */
    frozen_idx = rc->current.migrate_idx;
    check_true("I: cursor parked on occupied slot",
               frozen_idx < rc->current.nslots &&
                   rc->current.used[frozen_idx] == 1);

    /* 多次调用：游标保持冻结、旧表保留、不转正；新 key fail-closed。 */
    ok = 1;
    for (j = 0; j < 3; j++) {
        candidate_key(79000001ULL + (uint64_t)j, fresh);
        if (mieru_replay_is_dup(rc, fresh, 1000) != 1 ||
            rc->current.migrate_idx != frozen_idx ||
            rc->current.rehashing != 1 || rc->current.nslots != 128) {
            printf("FAIL I: call %d advanced frozen migration\n", j);
            ok = 0;
            break;
        }
    }
    check_true("I: repeated calls stay frozen", ok);

    /* 受害集合逐一判重：无论条目由新表还是旧表服务（冻结的
     * 失败槽 key 只能经旧表查到），冻结期间一个都不许丢。 */
    check_true("I: all victim keys still dup while frozen",
               all_victims_dup(rc, victims, 65, 1000, "frozen"));

    /* 首次窗口轮换：降级解除，冻结的迁移状态随旧 current 轮转为
     * previous（只读双查）。 */
    candidate_key(79000010ULL, fresh);
    check_int("I: rotation accepts fresh key",
              mieru_replay_is_dup(rc, fresh, 1361), 0);
    check_true("I: degraded cleared on rotation", rc->degraded == 0);
    check_true("I: frozen migration carried to previous",
               rc->previous.rehashing == 1 && rc->previous.nslots == 128);

    /* 轮换后遍历受害集合逐一断言判重：被跳过的旧 key 不得被当作
     * 新请求接受（fail-open 检测点）。buggy 实现跳过失败槽并转正
     * 释放旧表，此处会干净地报出丢失 key 的序号而非依赖 UB。 */
    check_true("I: all victim keys still dup after first rotation",
               all_victims_dup(rc, victims, 65, 1361, "rotated"));
    mieru_replay_free(rc);
}

/* I2：count 未移交完毕时拒绝转正的防御性兜底（直测不一致状态）。 */
static void test_migrate_promote_guard(void) {
    replay_map_t m;

    check_int("I2: map_init", map_init(&m, 64, UINT64_C(0xabcdef0123456789)), 0);
    check_int("I2: grow", map_grow(&m), 0);
    /* 伪造不一致状态：游标扫满但计数未移交（逻辑不可达，防御用）。 */
    m.migrate_idx = m.nslots;
    m.count = 1;
    check_int("I2: promote refused while count != 0",
              map_migrate_step(&m), -1);
    check_true("I2: old table retained",
               m.rehashing == 1 && m.nslots == 64 && m.g_nslots == 128);
    /* 恢复一致性后正常转正。 */
    m.count = 0;
    check_int("I2: promote once counts handed over",
              map_migrate_step(&m), 0);
    check_true("I2: promoted",
               m.rehashing == 0 && m.nslots == 128 && m.count == 0 &&
               m.used != NULL);
    map_free(&m);
}

int main(void) {
    test_fault_injection_new();
    test_probe_cap_adversarial();
    test_double_hashing_dispersion();
    test_grow_oom_sticky();
    test_double_expire_release();
    test_seed_randomness();
    test_progressive_rehash();
    test_seed_fail_closed();
    test_migrate_probe_failure_freezes();
    test_migrate_promote_guard();

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
