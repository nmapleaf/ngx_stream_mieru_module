/* Tests for src/mieru_replay_shm.c：共享内存防重放表核心。
 * 通过 #include 实现文件获得内部可见性（shard 定址、哈希、故障注入），
 * 沿用 test_replay_security.c 的宏替换故障注入约定。
 * main() returns non-zero on failure.
 *
 * 覆盖（简报 10 项 + 平移 + 生命周期）：
 *   M.  API 数学：buckets() 换算与逆运算、最小规模。
 *   L.  format/open 生命周期：urandom fail-closed（open 失败 / read 失败 /
 *       种子为 0）、header 校验矩阵（magic/version/shard_count/bps/
 *       interval/seed）、对齐要求、locks 装配校验、close(NULL)、
 *       open OOM、check(NULL) fail-closed。
 *   1.  新 key → 0；同 key → 1（EmptyTag 路径，TCP 语义）。
 *   2.  tag 真值表四行（replay.go:112-128 逐字：同签名+不同非空 tag 判重、
 *       同 tag 放行——反直觉，勿"修正"）。
 *   3.  查-插顺序：current 命中不重复插入（fill 不变，Sizes 语义）；
 *       previous 命中先插入 current 再返回（晋升，fill 恰 +1，对齐 Go）。
 *   4.  容量轮换：灌满 current 代 → fill 达阈值 → 下一次 check 自动轮换，
 *       旧代仍可查。
 *   5.  到期轮换：假时钟越过 expire_sec[cur] → 触发轮换；持续再现的 key
 *       永远判重（Go 晋升语义）；静默 2 窗口的 key 恰好老化放行。
 *   6.  双过期：now > expire_sec[cur] + interval → gen += 2（fill 清零），
 *       两代全死，刚记录过的 key 再次放行（对齐 v1 头注释的 fail 语义）；
 *       mod-4 回绕（gen 3 → 双过期 → 1 类路径由 7 覆盖，此处覆盖
 *       0 → 2 → 0）。
 *   7.  mod-4 回绕：连续 5 次轮换后 live 判断仍正确；同时固化 mod-4
 *       标签的"复活"语义（4 窗口前静默 key 的标签重回 cur——比 Go 2
 *       窗口更严，偏差方向为拒，见 mieru_replay_shm.h 头注释）。
 *   8.  shard 均匀性：256k 随机 key（简报写 100k，但 100k/64≈1562 时
 *       Poisson σ/μ≈2.5%，max/min<1.2 的断言会以 ~1%/次概率翻车；
 *       256k 把方差压到 σ/μ≈1.6%，失败概率 <1e-6，断言阈值不变），
 *       最大/最小 shard fill 比 < 1.2。
 *   9.  满表路径：shard 两代皆活（64 槽 100% live）→ previous 命中不触发
 *       轮换；两代均未命中 → 强制轮换后插入；极端构造下查插不崩溃、
 *       不死循环（全程有界）。
 *   10. 种子在 header：两个 open 同一 block 的描述符判重结果一致，
 *       且互相可见对方插入。
 *   F.  seed 随机性平移（test_replay_security F）：两次 format 种子
 *       互异且非 0。
 *
 * 平移说明：test_replay.c / test_replay_security.c 的容量轮换、到期轮换、
 * 双过期、种子随机性语义用例已并入 4/5/6/F；其探测上限、渐进 rehash、
 * OOM 降级用例绑定 v1 的进程内双 map 机制（固定块 shm 无运行期分配、
 * 无 rehash、探测以整 shard 一圈为硬上限），由 9 的满表路径承担对应的
 * "工作量有界、fail 方向正确"验证。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

/* --- 故障注入包装器：先于宏定义，故内部调用的是真实 libc 函数 --- */
static long ft_alloc_seq;     /* 已发生的分配调用序号 */
static int  ft_fail_all = 0;  /* 置 1 后一切分配失败 */
static int  ft_open_fail = 0; /* 置 1 后 open 失败 */
static int  ft_read_fail = 0; /* 置 1 后 read 失败 */
static int  ft_read_zero = 0; /* 置 1 后 read 返回全零（种子==0 路径） */

static void *ft_calloc(size_t n, size_t sz) {
    if (ft_fail_all) {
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
    if (ft_read_zero) {
        memset(buf, 0, n);
        return (ssize_t)n;
    }
    return read(fd, buf, n);
}

#define calloc(n, s)  ft_calloc(n, s)
#define free(p)       ft_free(p)
#define open(p, f)    ft_open(p, f)
#define read(f, b, n) ft_read(f, b, n)

#include "../src/mieru_replay_shm.c"

#undef calloc
#undef free
#undef open
#undef read

static int failures = 0;

static void check_int(const char *name, long long got, long long want) {
    if (got != want) {
        printf("FAIL %s: got %lld want %lld\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_u64(const char *name, uint64_t got, uint64_t want) {
    if (got != want) {
        printf("FAIL %s: got %llu want %llu\n", name,
               (unsigned long long)got, (unsigned long long)want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_true(const char *name, int cond) {
    check_int(name, cond ? 1 : 0, 1);
}

/* ---- 测试基建：no-op 锁、malloc 后备块、假时钟 ---- */

#define INTERVAL 10u  /* 测试用小间隔（生产侧任务 3 接 360） */
#define BPS_SMALL 64u /* 轮换/满表用：threshold = 48 */
#define BPS_BIG 8192u /* 均匀性用：threshold = 6144 > 256k/64+3σ */

static void noop_lock(void *ctx) { (void)ctx; }

static mieru_replay_lock_t g_locks[MIERU_REPLAY_SHM_SHARDS];
static mieru_replay_lock_t g_locks2_real[MIERU_REPLAY_SHM_SHARDS];

static size_t block_size_for(uint64_t bps) {
    return (size_t)MIERU_REPLAY_SHM_HEADER_BYTES +
           (size_t)MIERU_REPLAY_SHM_SHARDS *
               ((size_t)MIERU_REPLAY_SHM_SHARD_HEADER_BYTES +
                (size_t)bps * MIERU_REPLAY_ENTRY_SIZE);
}

static void *make_block(uint64_t bps) {
    return malloc(block_size_for(bps));
}

static uint64_t block_seed(const void *block) {
    return ((const struct shm_header *)block)->seed;
}

static struct shm_shard *shard_hdr(const void *block, uint64_t bps,
                                   uint32_t idx) {
    return shard_base(block, bps, idx);
}

/* format + open（简报 make_table 契约；init=0 时先走校验）。 */
static mieru_replay_shm_t *make_table(void *block, size_t sz, int init) {
    if (mieru_replay_shm_format(block, sz, INTERVAL, init) != 0) {
        return NULL;
    }
    return mieru_replay_shm_open(block, sz, g_locks);
}

/* splitmix64 双射造 key（平移 test_replay.c：前 8 字节按 i 唯一）。 */
static uint64_t sm64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void make_key(uint64_t i, uint8_t key[16]) {
    uint64_t a = sm64(i);
    uint64_t b = sm64(i ^ 0xdeadbeefcafebabeULL);
    memcpy(key, &a, 8);
    memcpy(key + 8, &b, 8);
}

static uint64_t home_of(uint64_t seed, const uint8_t key[16], uint64_t bps) {
    return signature_of(seed, key) % bps;
}

/* 收集 n 个落在 want shard 的 key（期望候选量 ≈ 64n）。 */
static uint64_t collect_shard_keys(uint64_t seed, uint32_t want, int n,
                                    uint8_t out[][16], uint64_t start) {
    uint64_t i = start;
    int got = 0;
    while (got < n) {
        make_key(i, out[got]);
        if (shard_of(seed, out[got]) == want) {
            got++;
        }
        i++;
    }
    return i;
}

/* 收集同 shard 且 home 槽互异的 key（test 7 保僵尸不被覆盖用）。 */
static uint64_t collect_shard_keys_distinct_home(uint64_t seed, uint32_t want,
                                                 uint64_t bps, int n,
                                                 uint8_t out[][16],
                                                 uint64_t start) {
    uint64_t i = start;
    int got = 0;
    while (got < n) {
        uint64_t h;
        int dup = 0;
        int j;
        make_key(i, out[got]);
        if (shard_of(seed, out[got]) != want) {
            i++;
            continue;
        }
        h = home_of(seed, out[got], bps);
        for (j = 0; j < got; j++) {
            if (home_of(seed, out[j], bps) == h) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            got++;
        }
        i++;
    }
    return i;
}

/* ---- M：API 数学 ---- */

static void test_api_math(void) {
    const uint64_t min_size =
        SHM_FIXED_BYTES + 1024u * MIERU_REPLAY_SHM_MIN_BUCKETS; /* 69672 */
    uint64_t bps_list[] = {64, 65, 1021, 8192};
    size_t i;

    check_u64("M: buckets(0)", mieru_replay_shm_buckets(0), 0);
    check_u64("M: buckets(100)", mieru_replay_shm_buckets(100), 0);
    check_u64("M: buckets(SHM_FIXED)", mieru_replay_shm_buckets(SHM_FIXED_BYTES), 0);
    check_u64("M: buckets(min-1)", mieru_replay_shm_buckets((size_t)(min_size - 1)), 0);
    check_u64("M: buckets(min)", mieru_replay_shm_buckets((size_t)min_size), 64);
    check_u64("M: buckets(min+1023)",
              mieru_replay_shm_buckets((size_t)(min_size + 1023)), 64);
    check_u64("M: buckets(min+1024)",
              mieru_replay_shm_buckets((size_t)(min_size + 1024)), 65);
    check_u64("M: buckets(1m)", mieru_replay_shm_buckets(1u << 20), 1019);
    for (i = 0; i < sizeof(bps_list) / sizeof(bps_list[0]); i++) {
        uint64_t bps = bps_list[i];
        size_t sz = block_size_for(bps);
        char name[64];
        snprintf(name, sizeof(name), "M: round-trip bps=%llu",
                 (unsigned long long)bps);
        check_u64(name, mieru_replay_shm_buckets(sz), bps);
    }
}

/* ---- L：format/open 生命周期与校验矩阵 ---- */

static void test_format_open_lifecycle(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t;
    struct shm_shard *s0, *s63;
    struct shm_header *h;

    check_true("L: block allocated", block != NULL);

    /* 参数与对齐拒绝。 */
    check_int("L: format NULL block",
              mieru_replay_shm_format(NULL, sz, INTERVAL, 1), -1);
    check_int("L: format size 0",
              mieru_replay_shm_format(block, 0, INTERVAL, 1), -1);
    check_int("L: format interval 0",
              mieru_replay_shm_format(block, sz, 0, 1), -1);
    check_int("L: format misaligned",
              mieru_replay_shm_format((char *)block + 1, sz, INTERVAL, 1), -1);
    check_int("L: format too small",
              mieru_replay_shm_format(block, 100, INTERVAL, 1), -1);

    /* 种子 fail-closed（沿用 v1 H 的三段语义）。 */
    ft_open_fail = 1;
    check_int("L: format urandom open fail",
              mieru_replay_shm_format(block, sz, INTERVAL, 1), -1);
    ft_open_fail = 0;
    ft_read_fail = 1;
    check_int("L: format urandom read fail",
              mieru_replay_shm_format(block, sz, INTERVAL, 1), -1);
    ft_read_fail = 0;
    ft_read_zero = 1;
    check_int("L: format zero seed rejected",
              mieru_replay_shm_format(block, sz, INTERVAL, 1), -1);
    ft_read_zero = 0;

    /* 正常格式化：header 与 shard 初始状态。 */
    check_int("L: format ok",
              mieru_replay_shm_format(block, sz, INTERVAL, 1), 0);
    h = (struct shm_header *)block;
    check_u64("L: magic", h->magic, MIERU_REPLAY_SHM_MAGIC);
    check_u64("L: version", h->layout_version, MIERU_REPLAY_SHM_VERSION);
    check_u64("L: shard_count", h->shard_count, MIERU_REPLAY_SHM_SHARDS);
    check_u64("L: bps", h->buckets_per_shard, BPS_SMALL);
    check_u64("L: interval", h->expire_interval_sec, INTERVAL);
    check_true("L: seed nonzero", h->seed != 0);
    s0 = shard_hdr(block, BPS_SMALL, 0);
    s63 = shard_hdr(block, BPS_SMALL, MIERU_REPLAY_SHM_SHARDS - 1);
    check_u64("L: shard0 gen", s0->gen, 0);
    check_u64("L: shard0 fill", s0->fill, 0);
    check_u64("L: shard63 gen", s63->gen, 0);
    check_true("L: shard0 expire zeroed",
               s0->expire_sec[0] == 0 && s0->expire_sec[1] == 0 &&
               s0->expire_sec[2] == 0 && s0->expire_sec[3] == 0);
    check_true("L: shard63 virgin bucket",
               s63->gen == 0 && ((struct shm_bucket *)((uint8_t *)s63 +
                   MIERU_REPLAY_SHM_SHARD_HEADER_BYTES))->gen == 0xFF);
    check_true("L: shard0 lock slot zeroed",
               s0->lock_shm[0] == 0 && s0->lock_shm[15] == 0);

    /* format(0) 校验矩阵：一致 → 0；逐项破坏 → -1 并复原。 */
    check_int("L: validate ok",
              mieru_replay_shm_format(block, sz, INTERVAL, 0), 0);
    check_int("L: validate wrong interval",
              mieru_replay_shm_format(block, sz, INTERVAL + 1, 0), -1);
    h->magic = 0xdeadbeef;
    check_int("L: validate bad magic",
              mieru_replay_shm_format(block, sz, INTERVAL, 0), -1);
    h->magic = MIERU_REPLAY_SHM_MAGIC;
    h->layout_version = 99;
    check_int("L: validate bad version",
              mieru_replay_shm_format(block, sz, INTERVAL, 0), -1);
    h->layout_version = MIERU_REPLAY_SHM_VERSION;
    h->shard_count = 2;
    check_int("L: validate bad shard_count",
              mieru_replay_shm_format(block, sz, INTERVAL, 0), -1);
    h->shard_count = MIERU_REPLAY_SHM_SHARDS;
    h->buckets_per_shard = BPS_SMALL + 1;
    check_int("L: validate bad bps",
              mieru_replay_shm_format(block, sz, INTERVAL, 0), -1);
    h->buckets_per_shard = BPS_SMALL;
    {
        uint64_t seed_backup = h->seed;
        h->seed = 0;
        check_int("L: validate zero seed",
                  mieru_replay_shm_format(block, sz, INTERVAL, 0), -1);
        h->seed = seed_backup;
    }
    /* size 与块内 bps 不一致。 */
    check_int("L: validate size mismatch",
              mieru_replay_shm_format(block, sz + 4096, INTERVAL, 0), -1);

    /* open 校验。 */
    {
        void *raw = make_block(BPS_SMALL); /* 未格式化 */
        check_true("L: open unformatted -> NULL",
                   mieru_replay_shm_open(raw, block_size_for(BPS_SMALL),
                                         g_locks) == NULL);
        free(raw);
    }
    check_true("L: open NULL locks -> NULL",
               mieru_replay_shm_open(block, sz, NULL) == NULL);
    check_true("L: open misaligned -> NULL",
               mieru_replay_shm_open((char *)block + 1, sz, g_locks) == NULL);
    g_locks2_real[5] = g_locks[5];
    g_locks[5].lock = NULL; /* 装配残缺 */
    check_true("L: open broken lock table -> NULL",
               mieru_replay_shm_open(block, sz, g_locks) == NULL);
    g_locks[5] = g_locks2_real[5];
    ft_fail_all = 1;
    check_true("L: open OOM -> NULL",
               mieru_replay_shm_open(block, sz, g_locks) == NULL);
    ft_fail_all = 0;
    t = mieru_replay_shm_open(block, sz, g_locks);
    check_true("L: open ok", t != NULL);
    /* check(NULL) fail-closed（禁用恒放行的语义归 facade）。 */
    {
        uint8_t key[16];
        memset(key, 1, sizeof(key));
        check_int("L: check NULL table fail-closed",
                  mieru_replay_shm_check(NULL, key, 0, 0), 1);
    }
    mieru_replay_shm_close(t);
    mieru_replay_shm_close(NULL); /* NULL 安全 */
    check_int("L: format re-init ok",
              mieru_replay_shm_format(block, sz, INTERVAL, 1), 0);
    free(block);
}

/* ---- 1：基本判重（EmptyTag / TCP 语义） ---- */

static void test_basic_dup(void) {
    void *block = make_block(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, block_size_for(BPS_SMALL), 1);
    uint8_t k1[16], k2[16];

    check_true("1: table", t != NULL);
    make_key(1001, k1);
    make_key(1002, k2);
    check_int("1: fresh key accepted",
              mieru_replay_shm_check(t, k1, MIERU_REPLAY_EMPTY_TAG, 0), 0);
    check_int("1: same key dup",
              mieru_replay_shm_check(t, k1, MIERU_REPLAY_EMPTY_TAG, 0), 1);
    check_int("1: other key fresh",
              mieru_replay_shm_check(t, k2, MIERU_REPLAY_EMPTY_TAG, 0), 0);
    check_int("1: first key still dup",
              mieru_replay_shm_check(t, k1, MIERU_REPLAY_EMPTY_TAG, 0), 1);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 2：tag 真值表（replay.go:112-128 逐字） ---- */

static void test_truth_table(void) {
    void *block = make_block(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, block_size_for(BPS_SMALL), 1);
    uint8_t ka[16], kb[16], kc[16];

    check_true("2: table", t != NULL);
    make_key(2001, ka);
    make_key(2002, kb);
    make_key(2003, kc);

    /* Ka 首插带非空 tag A=100 → 放行并记录。 */
    check_int("2: A/A row: fresh insert with tag",
              mieru_replay_shm_check(t, ka, 100, 0), 0);
    /* 真值表第 3 行：existing A / new A（相等）→ 放行（同源重传）。 */
    check_int("2: A/A row: same tag allowed",
              mieru_replay_shm_check(t, ka, 100, 0), 0);
    /* 真值表第 4 行：existing A / new B=200 → 判重。 */
    check_int("2: A/B row: different tag dup",
              mieru_replay_shm_check(t, ka, 200, 0), 1);
    /* 第 1/2 行交界：existing 非 A、new 为 EmptyTag → 判重。 */
    check_int("2: A/empty row: new empty tag dup",
              mieru_replay_shm_check(t, ka, MIERU_REPLAY_EMPTY_TAG, 0), 1);
    /* Kb 首插即 EmptyTag → 放行。 */
    check_int("2: empty/empty row: fresh empty",
              mieru_replay_shm_check(t, kb, MIERU_REPLAY_EMPTY_TAG, 0), 0);
    /* existing EmptyTag / new EmptyTag → 判重。 */
    check_int("2: empty/empty row: dup",
              mieru_replay_shm_check(t, kb, MIERU_REPLAY_EMPTY_TAG, 0), 1);
    /* existing EmptyTag / new 非 empty → 判重。 */
    check_int("2: empty/A row: existing empty dup",
              mieru_replay_shm_check(t, kb, 100, 0), 1);
    /* Kc：A/A 幂等放行（current 命中不插入、不改存储 tag）。 */
    check_int("2: Kc fresh with tag 300",
              mieru_replay_shm_check(t, kc, 300, 0), 0);
    check_int("2: Kc same tag allowed again",
              mieru_replay_shm_check(t, kc, 300, 0), 0);
    check_int("2: Kc empty tag dup",
              mieru_replay_shm_check(t, kc, MIERU_REPLAY_EMPTY_TAG, 0), 1);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 3：查-插顺序（Sizes 语义：fill = current 代插入数） ---- */

static void test_lookup_insert_order(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t k1[16], drv[16];
    uint64_t seed = block_seed(block);
    uint32_t sh;
    struct shm_shard *s;

    check_true("3: table", t != NULL);
    make_key(3001, k1);
    sh = shard_of(seed, k1);
    s = shard_hdr(block, BPS_SMALL, sh);
    /* 同 shard 的辅助 key（驱动该 shard 的轮换）。 */
    (void)collect_shard_keys(seed, sh, 1, &drv, 3002);

    check_int("3: insert k1", mieru_replay_shm_check(t, k1, 0, 0), 0);
    check_u64("3: fill after insert", s->fill, 1);
    /* current 命中：直接返回，不重复插入（Go current 命中分支）。 */
    check_int("3: current hit dup", mieru_replay_shm_check(t, k1, 0, 0), 1);
    check_u64("3: fill unchanged on current hit", s->fill, 1);
    check_u64("3: gen still 0", s->gen, 0);

    /* now=1 > expire_sec[0]=0 → 该 check 触发到期轮换（gen 0→1），
     * 随后插入 drv。 */
    check_int("3: driver triggers rotation",
              mieru_replay_shm_check(t, drv, 0, 1), 0);
    check_u64("3: gen rotated", s->gen, 1);
    check_u64("3: fill after rotation+insert", s->fill, 1);
    check_u64("3: expire_sec[1]", s->expire_sec[1], 1 + INTERVAL);

    /* k1 现处 previous：先插入 current（晋升）再查 previous → 判重，
     * fill 恰 +1（对齐 Go：current[k]=tag 先执行，previous 命中后
     * 条目留在 current）。 */
    check_int("3: previous hit dup via promotion",
              mieru_replay_shm_check(t, k1, 0, 1), 1);
    check_u64("3: fill +1 on promotion", s->fill, 2);
    /* 晋升后命中 current：不再插入。 */
    check_int("3: promoted now current hit",
              mieru_replay_shm_check(t, k1, 0, 1), 1);
    check_u64("3: fill stable after current hit", s->fill, 2);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 4：容量轮换 ---- */

static void test_capacity_rotation(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t keys[49][16];
    uint64_t seed = block_seed(block);
    uint32_t sh;
    struct shm_shard *s, *other;
    int i;
    const uint32_t threshold = (uint32_t)(BPS_SMALL * MIERU_REPLAY_MAX_LOAD_PCT / 100u);

    check_true("4: table", t != NULL);
    check_u64("4: threshold math", threshold, 48);
    /* 全部 49 个 key 同 shard，其它 shard 不受干扰。 */
    (void)collect_shard_keys(seed, 7, 49, keys, 4000);
    sh = 7;
    s = shard_hdr(block, BPS_SMALL, sh);
    other = shard_hdr(block, BPS_SMALL, (sh + 1) % MIERU_REPLAY_SHM_SHARDS);

    for (i = 0; i < 48; i++) {
        if (mieru_replay_shm_check(t, keys[i], 0, 0) != 0) {
            printf("FAIL 4: insert #%d false positive\n", i);
            failures++;
            break;
        }
    }
    check_u64("4: fill reaches threshold", s->fill, threshold);
    check_u64("4: gen before rotate", s->gen, 0);

    /* 第 49 个 key：check 顶部发现 fill >= 阈值 → 自动轮换。 */
    check_int("4: 49th key accepted after rotation",
              mieru_replay_shm_check(t, keys[48], 0, 0), 0);
    check_u64("4: gen after rotation", s->gen, 1);
    check_u64("4: fill reset then 1 insert", s->fill, 1);
    check_u64("4: new deadline", s->expire_sec[1], 0 + INTERVAL);

    /* 旧代仍可查（previous 命中，晋升进 current）。 */
    check_int("4: old key still dup", mieru_replay_shm_check(t, keys[0], 0, 0), 1);
    check_u64("4: fill grows by promotion", s->fill, 2);

    /* 其它 shard 完全未动。 */
    check_u64("4: other shard gen", other->gen, 0);
    check_u64("4: other shard fill", other->fill, 0);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 5：到期轮换 ---- */

static void test_time_rotation(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t rec[16], quiet[16]; /* rec：持续再现；quiet：静默 2 窗口 */
    uint8_t pair[2][16];
    uint64_t seed = block_seed(block);
    uint32_t sh;
    struct shm_shard *s;

    check_true("5: table", t != NULL);
    (void)collect_shard_keys(seed, 11, 2, pair, 5000);
    memcpy(rec, pair[0], 16);
    memcpy(quiet, pair[1], 16);
    sh = 11;
    s = shard_hdr(block, BPS_SMALL, sh);

    /* w0（gen 0，expire_sec[0]=0）：rec 与 quiet 都入表。
     * quiet 此后不再复查（任何复查都会晋升它、像 Go 一样永不过期），
     * 以便验证静默 2 窗口后恰好老化。 */
    check_int("5: rec insert", mieru_replay_shm_check(t, rec, 0, 0), 0);
    check_int("5: quiet insert", mieru_replay_shm_check(t, quiet, 0, 0), 0);
    check_u64("5: w0 fill", s->fill, 2);

    /* now=1 > 0 → rec 的 check 触发轮换到 w1（gen 1，deadline 11），
     * 并晋升（先插 current 再查 previous → 判重）。持续再现的 key
     * 永远判重（Go 同义）。 */
    check_int("5: rec dup in w1", mieru_replay_shm_check(t, rec, 0, 1), 1);
    check_u64("5: w1 gen", s->gen, 1);
    check_u64("5: w1 deadline", s->expire_sec[1], 1 + INTERVAL);

    /* now=12 > 11 → w2。rec 再次晋升仍判重；quiet 静默两窗后
     * 标签 0 已死 → 放行（老化，2 窗口寿命对齐 Go）。 */
    check_int("5: rec dup in w2", mieru_replay_shm_check(t, rec, 0, 12), 1);
    check_int("5: quiet aged out in w2", mieru_replay_shm_check(t, quiet, 0, 12), 0);
    check_u64("5: w2 gen", s->gen, 2);
    check_u64("5: w2 deadline", s->expire_sec[2], 12 + INTERVAL);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 6：双过期（gen += 2，两代全死） ---- */

static void test_double_expire(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t k1[16], k2[16];
    uint8_t pair[2][16];
    uint64_t seed = block_seed(block);
    uint32_t sh;
    struct shm_shard *s;

    check_true("6: table", t != NULL);
    (void)collect_shard_keys(seed, 13, 2, pair, 6000);
    memcpy(k1, pair[0], 16);
    memcpy(k2, pair[1], 16);
    sh = 13;
    s = shard_hdr(block, BPS_SMALL, sh);

    check_int("6: k1 insert", mieru_replay_shm_check(t, k1, 0, 0), 0);
    check_int("6: k2 insert", mieru_replay_shm_check(t, k2, 0, 0), 0);
    check_u64("6: fill", s->fill, 2);
    check_u64("6: gen", s->gen, 0);

    /* 静默越过 expire_sec[0]+interval（0+10）：now=11 > 10 → 双过期，
     * gen 0→2，fill 清零；k1 的标签 0 已死 → 重新放行（对齐 v1 头注释
     * 的 fail 语义）。 */
    check_int("6: k1 re-accepted after double expire",
              mieru_replay_shm_check(t, k1, 0, 11), 0);
    check_u64("6: gen += 2", s->gen, 2);
    check_u64("6: fill reset", s->fill, 1);
    check_u64("6: new deadline", s->expire_sec[2], 11 + INTERVAL);
    check_int("6: k1 now dup", mieru_replay_shm_check(t, k1, 0, 11), 1);
    check_int("6: k2 re-accepted", mieru_replay_shm_check(t, k2, 0, 11), 0);
    check_int("6: k2 now dup", mieru_replay_shm_check(t, k2, 0, 11), 1);
    check_u64("6: fill 2 keys", s->fill, 2);

    /* 第二次双过期跨 mod-4 回绕：now=32 > 21+10 → gen 2→0。 */
    check_int("6: second double expire re-accepts k1",
              mieru_replay_shm_check(t, k1, 0, 32), 0);
    check_u64("6: gen wraps to 0", s->gen, 0);
    check_u64("6: wrapped deadline", s->expire_sec[0], 32 + INTERVAL);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 7：mod-4 回绕 + 复活语义固化 ---- */

static void test_mod4_wrap(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    /* 两个“僵尸”探针 + 7 个轮换驱动 + 新鲜 key，全部同 shard 且
     * home 槽互异（保僵尸槽不被任何插入复用覆盖，现象确定可观察）：
     *   z_cur : w0 插入后静默，仅 w4 复查（复活为 current）与 w6 复查
     *           （标签再死 → 老化）——不得在 w5 复查（previous 命中
     *           会晋升，与“持续复查的 key 永不过期”纠缠，见 test 5）；
     *   z_prev: w0 插入后静默，仅 w5 复查（复活为 previous，晋升后
     *           获得标签 1 副本）与 w7 复查（两标签均死 → 老化）。 */
    uint8_t z_cur[16], z_prev[16], d[7][16], n1[16], f1[16];
    uint8_t all[12][16];
    uint64_t seed = block_seed(block);
    uint32_t sh;
    struct shm_shard *s;

    check_true("7: table", t != NULL);
    (void)collect_shard_keys_distinct_home(seed, 17, BPS_SMALL, 12, all,
                                           7000);
    memcpy(z_cur, all[0], 16);
    memcpy(z_prev, all[1], 16);
    {
        int i;
        for (i = 0; i < 7; i++) {
            memcpy(d[i], all[2 + i], 16);
        }
    }
    memcpy(n1, all[9], 16);
    memcpy(f1, all[10], 16);
    sh = 17;
    s = shard_hdr(block, BPS_SMALL, sh);

    /* w0（gen 0）：两个僵尸入表，此后静默。 */
    check_int("7: z_cur insert", mieru_replay_shm_check(t, z_cur, 0, 0), 0);
    check_int("7: z_prev insert", mieru_replay_shm_check(t, z_prev, 0, 0), 0);
    check_u64("7: gen 0", s->gen, 0);
    /* w1..w3：驱动轮换（now 每次越过上代 deadline），僵尸不复查。 */
    check_int("7: d1 rotates to w1", mieru_replay_shm_check(t, d[0], 0, 1), 0);
    check_u64("7: gen 1", s->gen, 1);
    check_int("7: d2 rotates to w2", mieru_replay_shm_check(t, d[1], 0, 12), 0);
    check_u64("7: gen 2", s->gen, 2);
    check_int("7: d3 rotates to w3", mieru_replay_shm_check(t, d[2], 0, 23), 0);
    check_u64("7: gen 3", s->gen, 3);

    /* w4：第 4 次轮换，gen 3→0（mod-4 回绕）。z_cur 的 w0 标签 0
     * 重新等于 cur——“复活”为 current：判重（mod-4 惰性标签的既定
     * 语义，偏差方向为拒，见 mieru_replay_shm.h 头注释与任务报告）。
     * current 命中不插入，僵尸副本不被触碰。 */
    check_int("7: d4 rotates to w4 (wrap)",
              mieru_replay_shm_check(t, d[3], 0, 34), 0);
    check_u64("7: gen wraps to 0", s->gen, 0);
    check_u64("7: w4 deadline", s->expire_sec[0], 34 + INTERVAL);
    check_int("7: z_cur resurrected as current -> dup",
              mieru_replay_shm_check(t, z_cur, 0, 34), 1);
    /* 新鲜 key 在回绕后正常入表/判重——live 判断仍正确。 */
    check_int("7: f1 fresh after wrap", mieru_replay_shm_check(t, f1, 0, 34), 0);
    check_int("7: f1 dup after wrap", mieru_replay_shm_check(t, f1, 0, 34), 1);

    /* w5：第 5 次轮换（gen 1）。z_prev 的标签 0 = previous → 复活为
     * previous → 判重（本次命中晋升，获得标签 1 副本）；d4（标签 0）
     * 同样存活一窗。 */
    check_int("7: d5 rotates to w5", mieru_replay_shm_check(t, d[4], 0, 45), 0);
    check_u64("7: gen 1 again", s->gen, 1);
    check_int("7: z_prev resurrected as previous -> dup",
              mieru_replay_shm_check(t, z_prev, 0, 45), 1);
    check_int("7: d4 survives one window",
              mieru_replay_shm_check(t, d[3], 0, 45), 1);
    check_int("7: n1 fresh in w5", mieru_replay_shm_check(t, n1, 0, 45), 0);
    check_int("7: n1 dup in w5", mieru_replay_shm_check(t, n1, 0, 45), 1);

    /* w6（gen 2）：标签 0 再度死亡，z_cur 老化放行（4 窗口周期闭合）。 */
    check_int("7: d6 rotates to w6", mieru_replay_shm_check(t, d[5], 0, 56), 0);
    check_u64("7: gen 2 again", s->gen, 2);
    check_int("7: z_cur aged out after full cycle",
              mieru_replay_shm_check(t, z_cur, 0, 56), 0);

    /* w7（gen 3）：z_prev 的标签 0 与 w5 晋升出的标签 1 均死（dead={0,1}）
     * → 老化放行。 */
    check_int("7: d7 rotates to w7", mieru_replay_shm_check(t, d[6], 0, 67), 0);
    check_u64("7: gen 3 again", s->gen, 3);
    check_int("7: z_prev aged out after full cycle",
              mieru_replay_shm_check(t, z_prev, 0, 67), 0);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 8：shard 均匀性 ---- */

#define N_UNI (256 * 1024)
static uint8_t g_uni_keys[N_UNI][16];

static void test_shard_uniformity(void) {
    void *block = make_block(BPS_BIG); /* threshold 6144 > 期望最大 fill */
    size_t sz = block_size_for(BPS_BIG);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint64_t min_fill = ~0ull, max_fill = 0, total = 0;
    int i;
    uint32_t sh;

    check_true("8: table", t != NULL);
    for (i = 0; i < N_UNI; i++) {
        make_key((uint64_t)(900000 + i), g_uni_keys[i]);
    }
    for (i = 0; i < N_UNI; i++) {
        if (mieru_replay_shm_check(t, g_uni_keys[i], 0, 0) != 0) {
            printf("FAIL 8: insert #%d false positive\n", i);
            failures++;
            break;
        }
    }
    for (sh = 0; sh < MIERU_REPLAY_SHM_SHARDS; sh++) {
        uint64_t f = shard_hdr(block, BPS_BIG, sh)->fill;
        if (f < min_fill) {
            min_fill = f;
        }
        if (f > max_fill) {
            max_fill = f;
        }
        total += f;
    }
    check_u64("8: total fill", total, N_UNI);
    printf("     8: min=%llu max=%llu\n",
           (unsigned long long)min_fill, (unsigned long long)max_fill);
    check_true("8: max/min fill ratio < 1.2",
               max_fill * 100 < min_fill * 120);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 9：满表路径（两代皆活、previous 优先、强制轮换） ---- */

static void test_full_shard_path(void) {
    void *block = make_block(BPS_SMALL); /* 64 槽、threshold 48 */
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t a[48][16], b[16][16], x[16], w[16];
    uint8_t pair[2][16];
    uint64_t seed = block_seed(block);
    uint32_t sh;
    struct shm_shard *s;
    int i;

    check_true("9: table", t != NULL);
    /* 48 + 16 + 2 = 66 个同 shard key（home 允许任意碰撞——线性探测
     * 处理，满表断言只依赖槽位计账）。 */
    (void)collect_shard_keys(seed, 19, 48, a, 10000);
    (void)collect_shard_keys(seed, 19, 16, b, 20000);
    (void)collect_shard_keys(seed, 19, 2, pair, 30000);
    memcpy(x, pair[0], 16);
    memcpy(w, pair[1], 16);
    sh = 19;
    s = shard_hdr(block, BPS_SMALL, sh);

    /* w0：48 条填满阈值。 */
    for (i = 0; i < 48; i++) {
        if (mieru_replay_shm_check(t, a[i], 0, 0) != 0) {
            printf("FAIL 9: a[%d] false positive\n", i);
            failures++;
            break;
        }
    }
    check_u64("9: w0 fill at threshold", s->fill, 48);

    /* w1：首 check 顶部触发容量轮换（fill 48>=48），随后 16 条插入
     * → 48(prev) + 16(cur) = 64 槽全 live。 */
    for (i = 0; i < 16; i++) {
        if (mieru_replay_shm_check(t, b[i], 0, 1) != 0) {
            printf("FAIL 9: b[%d] false positive\n", i);
            failures++;
            break;
        }
    }
    check_u64("9: w1 gen", s->gen, 1);
    check_u64("9: w1 fill", s->fill, 16);

    /* 满表 + previous 命中：不触发轮换，直接判重（Go 对齐：满表
     * 不得冲掉上一窗口的判重）。 */
    check_int("9: prev hit under full shard",
              mieru_replay_shm_check(t, a[0], 0, 1), 1);
    check_u64("9: no forced rotation on prev hit", s->gen, 1);
    check_u64("9: fill unchanged", s->fill, 16);

    /* 满表 + 两代均未命中：强制轮换一代（旧 previous 作废）后插入。
     * 新 key 放行。 */
    check_int("9: fresh key forces rotation then accepted",
              mieru_replay_shm_check(t, x, 0, 1), 0);
    check_u64("9: forced rotation advanced gen", s->gen, 2);
    check_u64("9: fill after forced rotation", s->fill, 1);

    /* 强制轮换的已文档化代价：旧 previous（w0 的 a[]）窗口局部缩短
     * → a[5] 老化放行；w1 的 b[] 仍在 previous → 判重保持。 */
    check_int("9: aged-out previous key allowed",
              mieru_replay_shm_check(t, a[5], 0, 1), 0);
    check_int("9: w1 key still dup", mieru_replay_shm_check(t, b[3], 0, 1), 1);
    check_u64("9: final fill", s->fill, 3);
    /* 极端构造下不崩溃/不死循环：再灌一轮新 key 触发多次满表路径。 */
    for (i = 0; i < 8; i++) {
        uint8_t extra[16];
        (void)collect_shard_keys(seed, 19, 1, &extra, 40000 + (uint64_t)i);
        (void)mieru_replay_shm_check(t, extra, 0, 1);
    }
    printf("ok   9: repeated full-shard path bounded\n");
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 10：两个 open 同一 block 判重一致 ---- */

static void test_two_open_consistency(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t1, *t2;
    uint8_t keys[20][16];
    int i;

    check_int("10: format", mieru_replay_shm_format(block, sz, INTERVAL, 1), 0);
    t1 = mieru_replay_shm_open(block, sz, g_locks);
    t2 = mieru_replay_shm_open(block, sz, g_locks2_real);
    check_true("10: two opens", t1 != NULL && t2 != NULL);
    for (i = 0; i < 20; i++) {
        make_key((uint64_t)(50000 + i), keys[i]);
    }
    /* t1 插入，t2 视角立即可见且判重一致（种子与状态同源）。 */
    for (i = 0; i < 10; i++) {
        if (mieru_replay_shm_check(t1, keys[i], 0, 0) != 0 ||
            mieru_replay_shm_check(t2, keys[i], 0, 0) != 1) {
            printf("FAIL 10: t1-insert/t2-dup mismatch at %d\n", i);
            failures++;
            break;
        }
    }
    /* 反向：t2 插入，t1 判重。 */
    for (i = 10; i < 20; i++) {
        if (mieru_replay_shm_check(t2, keys[i], 0, 0) != 0 ||
            mieru_replay_shm_check(t1, keys[i], 0, 0) != 1) {
            printf("FAIL 10: t2-insert/t1-dup mismatch at %d\n", i);
            failures++;
            break;
        }
    }
    /* 关闭一个描述符不影响另一个（描述符互相独立，块共享）。 */
    mieru_replay_shm_close(t1);
    check_int("10: t2 unaffected after t1 close",
              mieru_replay_shm_check(t2, keys[0], 0, 0), 1);
    mieru_replay_shm_close(t2);
    free(block);
}

/* ---- F：种子随机性（平移 test_replay_security F） ---- */

static void test_seed_randomness(void) {
    void *b1 = make_block(BPS_SMALL);
    void *b2 = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);

    check_int("F: format 1", mieru_replay_shm_format(b1, sz, INTERVAL, 1), 0);
    check_int("F: format 2", mieru_replay_shm_format(b2, sz, INTERVAL, 1), 0);
    check_true("F: seeds nonzero",
               block_seed(b1) != 0 && block_seed(b2) != 0);
    check_true("F: distinct seeds", block_seed(b1) != block_seed(b2));
    free(b1);
    free(b2);
}

int main(void) {
    uint32_t i;

    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        g_locks[i].ctx = NULL;
        g_locks[i].lock = noop_lock;
        g_locks[i].unlock = noop_lock;
        g_locks2_real[i].ctx = NULL;
        g_locks2_real[i].lock = noop_lock;
        g_locks2_real[i].unlock = noop_lock;
    }

    test_api_math();
    test_format_open_lifecycle();
    test_basic_dup();
    test_truth_table();
    test_lookup_insert_order();
    test_capacity_rotation();
    test_time_rotation();
    test_double_expire();
    test_mod4_wrap();
    test_shard_uniformity();
    test_full_shard_path();
    test_two_open_consistency();
    test_seed_randomness();

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}