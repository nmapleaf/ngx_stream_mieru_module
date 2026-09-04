/* Tests for src/mieru_replay_shm.c：共享内存防重放表核心（方案 A 两半区
 * eager 清除版）。
 * 通过 #include 实现文件获得内部可见性（shard 定址、哈希、故障注入），
 * 沿用 test_replay_security.c 的宏替换故障注入约定。
 * main() returns non-zero on failure.
 *
 * 覆盖（简报 10 项 + 平移 + 生命周期 + 修复轮 1 审查项）：
 *   M.  API 数学：buckets() 换算（含向下取偶）与逆运算、最小规模。
 *   L.  format/open 生命周期：urandom fail-closed（open 失败 / read 失败 /
 *       种子为 0）、header 校验矩阵（magic/version/shard_count/bps/
 *       interval/seed）、对齐要求、locks 装配校验、close(NULL)、
 *       open OOM、check(NULL) fail-closed。
 *   V.  【Important 3】open 显式拒绝 interval==0 的 header；open 后篡改
 *       magic/version/buckets_per_shard/interval/seed 各一次，check()
 *       轻量复核 fail-closed 全返回 1；复原后表功能恢复。
 *   1.  新 key → 0；同 key → 1（EmptyTag 路径，TCP 语义）。
 *   2.  tag 真值表四行（replay.go:112-128 逐字：同签名+不同非空 tag 判重、
 *       同 tag 放行——反直觉，勿"修正"）。
 *   3.  查-插顺序：current 半区命中不重复插入（fill 不变）；previous 半区
 *       命中先插入 current 再返回（晋升，fill 恰 +1，对齐 Go）。
 *   4.  容量轮换：灌满 current 半区 → fill 达阈值 → 下一次 check 自动轮换
 *       （新 current 半区 eager 清除），旧代所在 previous 半区仍可查。
 *   5.  到期轮换：假时钟越过 expire_sec[cur] → 触发轮换；持续再现的 key
 *       永远判重（Go 晋升语义）；静默 2 窗口的 key 恰好老化放行。
 *   6.  双过期：now > expire_sec[cur] + interval → gen += 2（fill 清零，
 *       两半区都 eager 清除），刚记录过的 key 再次放行；mod-4 回绕
 *       （gen 2 → 双过期 → 0）。
 *   7.  mod-4 回绕：连续 6 次轮换后 live 判断仍正确；eager 清除消解旧
 *       惰性标签的"复活"歧义——条目寿命恰 2 窗口，跨回绕无复活。
 *   8.  shard 均匀性：256k 随机 key（简报写 100k，但 100k/64≈1562 时
 *       Poisson σ/μ≈2.5%，max/min<1.2 的断言会以 ~1%/次概率翻车；
 *       256k 把方差压到 σ/μ≈1.6%，失败概率 <1e-6，断言阈值不变），
 *       最大/最小 shard fill 比 < 1.2。
 *   9.  【Minor 1 重写】满半区路径：每轮把 current 半区真实灌到阈值
 *       （重建满表状态），断言返回值/gen/fill/探测数；触发 key 引起
 *       容量轮换；8 轮循环跨两次 mod-4 回绕；跨窗口判重保持、两窗
 *       前条目老化。
 *   10. 种子在 header：两个 open 同一 block 的描述符判重结果一致，
 *       且互相可见对方插入。
 *   11. 【Critical 配套】探测计数：多轮轮换（时间+容量驱动交替）+ 持续
 *       灌新 key 的满表循环下，断言每一次 check 探测数
 *       ≤ MAX_PROBES_PER_CHECK（= 3×半区容量 = 96：current 查找、插入
 *       扫描、previous 查找各至多扫满一个半区）。该断言限定在本测试的
 *       BPS_SMALL bounded-churn 路径；它验证该路径不会退化为旧惰性设计
 *       的全 shard 扫描，不宣称覆盖任意损坏块或任意工作负载。
 *   P1. 【Important 1 回归】previous 命中（晋升）后，后续流量触发轮换，
 *       再次重放仍拒绝——rotate-first 重排后该路径自然消解。
 *   N.  【Important 2】人工构造 current 半区物理占满（无 virgin）且
 *       fill=0、未到期的理论不可达状态：无槽可插 → fail-closed 返回 1。
 *   F.  seed 随机性平移（test_replay_security F）：两次 format 种子
 *       互异且非 0。
 *
 * 平移说明：test_replay.c / test_replay_security.c 的容量轮换、到期轮换、
 * 双过期、种子随机性语义用例已并入 4/5/6/F；其探测上限、渐进 rehash、
 * OOM 降级用例绑定 v1 的进程内双 map 机制（固定块 shm 无运行期分配、
 * 无 rehash），由 9/11 的满表循环与探测有界断言承担对应测试路径的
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

#define INTERVAL 10u   /* 测试用小间隔（生产侧任务 3 接 360） */
#define BPS_SMALL 64u  /* 半区 32，阈值 24：轮换/满表用 */
#define BPS_BIG 16384u /* 半区 8192，阈值 6144 > 256k/64+3σ：均匀性用 */
#define HALF_SMALL (BPS_SMALL / 2u)
/* 单次 check 探测数上界（BPS_SMALL bounded-churn 夹具的断言常数）：
 * current 查找 + current 插入扫描 + previous 查找各至多扫满一个半区。
 * 本常数及相关证据限定于下方实际覆盖的路径。 */
#define MAX_PROBES_PER_CHECK (3u * HALF_SMALL) /* = 96 */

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

/* 探测数有界断言（BPS_SMALL 表专用）。 */
static void check_probes(const char *name, const mieru_replay_shm_t *t) {
    check_true(name, t->last_check_probes <= MAX_PROBES_PER_CHECK);
}

/* ---- D：worker 默认 facade ---- */

static void test_default_facade(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t key[16];

    make_key(0xface, key);
    mieru_replay_shm_set_default(NULL);
    check_int("D: NULL default first call passes",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 0), 0);
    check_int("D: NULL default remains stateless",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 0), 0);

    mieru_replay_shm_set_default(t);
    check_int("D: installed default records fresh key",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 0), 0);
    check_int("D: installed default rejects duplicate",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 0), 1);

    mieru_replay_shm_set_default(NULL);
    check_int("D: detached default passes again",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 0), 0);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- M：API 数学 ---- */

static void test_api_math(void) {
    const uint64_t min_size =
        SHM_FIXED_BYTES + 1024u * MIERU_REPLAY_SHM_MIN_BUCKETS; /* 69672 */
    uint64_t bps_list[] = {64, 66, 1022, 8192}; /* 恒偶数 */
    size_t i;

    check_u64("M: buckets(0)", mieru_replay_shm_buckets(0), 0);
    check_u64("M: buckets(100)", mieru_replay_shm_buckets(100), 0);
    check_u64("M: buckets(SHM_FIXED)", mieru_replay_shm_buckets(SHM_FIXED_BYTES), 0);
    check_u64("M: buckets(min-1)", mieru_replay_shm_buckets((size_t)(min_size - 1)), 0);
    check_u64("M: buckets(min)", mieru_replay_shm_buckets((size_t)min_size), 64);
    /* 奇数推导值向下取偶：min+1023 → 64；min+1024 → 65 → 64。 */
    check_u64("M: buckets(min+1023)",
              mieru_replay_shm_buckets((size_t)(min_size + 1023)), 64);
    check_u64("M: buckets(min+1024) rounds to even",
              mieru_replay_shm_buckets((size_t)(min_size + 1024)), 64);
    check_u64("M: buckets(min+2048)",
              mieru_replay_shm_buckets((size_t)(min_size + 2048)), 66);
    /* (1m - 4136)/1024 = 1019 → 取偶 1018。 */
    check_u64("M: buckets(1m)", mieru_replay_shm_buckets(1u << 20), 1018);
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
    h->buckets_per_shard = BPS_SMALL + 2;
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

/* ---- V：open 拒绝零 interval + open 后篡改复核（Important 3） ---- */

static void test_open_validation_and_tamper(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    struct shm_header *h = (struct shm_header *)block;
    mieru_replay_shm_t *t;
    uint8_t k[6][16];
    uint64_t seed0;
    int i;

    check_int("V: format", mieru_replay_shm_format(block, sz, INTERVAL, 1), 0);
    seed0 = h->seed;

    /* open 显式拒绝 expire_interval_sec==0 的 header（篡改后复原）。 */
    h->expire_interval_sec = 0;
    check_true("V: open zero interval -> NULL",
               mieru_replay_shm_open(block, sz, g_locks) == NULL);
    h->expire_interval_sec = INTERVAL;

    t = mieru_replay_shm_open(block, sz, g_locks);
    check_true("V: open ok", t != NULL);
    for (i = 0; i < 6; i++) {
        make_key((uint64_t)(70000 + i), k[i]);
    }
    check_int("V: baseline fresh", mieru_replay_shm_check(t, k[0], 0, 0), 0);

    /* open 后逐项篡改 header：check() 轻量复核 fail-closed，全返回 1。
     * 篡改期间复核先于锁与写路径 → 未插入任何条目，复原后同 key 仍新。 */
    h->magic = 0xdeadbeef;
    check_int("V: tampered magic -> 1",
              mieru_replay_shm_check(t, k[1], 0, 0), 1);
    h->magic = MIERU_REPLAY_SHM_MAGIC;
    h->layout_version = 1; /* 旧版本号亦不兼容 */
    check_int("V: tampered version -> 1",
              mieru_replay_shm_check(t, k[2], 0, 0), 1);
    h->layout_version = MIERU_REPLAY_SHM_VERSION;
    h->buckets_per_shard = BPS_SMALL + 2;
    check_int("V: tampered bps -> 1",
              mieru_replay_shm_check(t, k[3], 0, 0), 1);
    h->buckets_per_shard = BPS_SMALL;
    h->expire_interval_sec = INTERVAL + 1;
    check_int("V: tampered interval -> 1",
              mieru_replay_shm_check(t, k[4], 0, 0), 1);
    h->expire_interval_sec = INTERVAL;
    h->seed = 0;
    check_int("V: tampered seed -> 1",
              mieru_replay_shm_check(t, k[5], 0, 0), 1);
    h->seed = seed0;

    /* 复原后表功能恢复：篡改期用过的 key 仍是新 key。 */
    check_int("V: restored fresh", mieru_replay_shm_check(t, k[5], 0, 0), 0);
    check_int("V: restored dup", mieru_replay_shm_check(t, k[5], 0, 0), 1);
    mieru_replay_shm_close(t);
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
    /* Kc：A/A 幂等放行（current 半区命中不插入、不改存储 tag）。 */
    check_int("2: Kc fresh with tag 300",
              mieru_replay_shm_check(t, kc, 300, 0), 0);
    check_int("2: Kc same tag allowed again",
              mieru_replay_shm_check(t, kc, 300, 0), 0);
    check_int("2: Kc empty tag dup",
              mieru_replay_shm_check(t, kc, MIERU_REPLAY_EMPTY_TAG, 0), 1);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 3：查-插顺序（fill = current 半区插入数） ---- */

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
    /* current 半区命中：直接返回，不重复插入（Go current 命中分支）。 */
    check_int("3: current hit dup", mieru_replay_shm_check(t, k1, 0, 0), 1);
    check_u64("3: fill unchanged on current hit", s->fill, 1);
    check_u64("3: gen still 0", s->gen, 0);

    /* now=1 > expire_sec[0]=0 → 该 check 触发到期轮换（gen 0→1，
     * 新 current 半区 half[1] eager 清除），随后插入 drv。 */
    check_int("3: driver triggers rotation",
              mieru_replay_shm_check(t, drv, 0, 1), 0);
    check_u64("3: gen rotated", s->gen, 1);
    check_u64("3: fill after rotation+insert", s->fill, 1);
    check_u64("3: expire_sec[1]", s->expire_sec[1], 1 + INTERVAL);

    /* k1 现处 previous 半区：先插入 current（晋升）再查 previous →
     * 判重，fill 恰 +1（对齐 Go：current[k]=tag 先执行，previous 命中
     * 后条目留在 current）。 */
    check_int("3: previous hit dup via promotion",
              mieru_replay_shm_check(t, k1, 0, 1), 1);
    check_u64("3: fill +1 on promotion", s->fill, 2);
    /* 晋升后命中 current 半区：不再插入。 */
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
    uint8_t keys[25][16];
    uint64_t seed = block_seed(block);
    struct shm_shard *s, *other;
    int i;
    const uint32_t threshold =
        (uint32_t)(HALF_SMALL * MIERU_REPLAY_MAX_LOAD_PCT / 100u);

    check_true("4: table", t != NULL);
    check_u64("4: threshold math", threshold, 24);
    /* 全部 25 个 key 同 shard，其它 shard 不受干扰。 */
    (void)collect_shard_keys(seed, 7, 25, keys, 4000);
    s = shard_hdr(block, BPS_SMALL, 7);
    other = shard_hdr(block, BPS_SMALL, 8);

    for (i = 0; i < 24; i++) {
        if (mieru_replay_shm_check(t, keys[i], 0, 0) != 0) {
            printf("FAIL 4: insert #%d false positive\n", i);
            failures++;
            break;
        }
        if (t->last_check_probes > MAX_PROBES_PER_CHECK) {
            printf("FAIL 4: insert #%d probes %llu over bound\n", i,
                   (unsigned long long)t->last_check_probes);
            failures++;
            break;
        }
    }
    check_u64("4: fill reaches threshold", s->fill, threshold);
    check_u64("4: gen before rotate", s->gen, 0);

    /* 第 25 个 key：check 顶部发现 fill >= 阈值 → 自动轮换一代
     *（新 current 半区 half[1] eager 清除）。 */
    check_int("4: 25th key accepted after rotation",
              mieru_replay_shm_check(t, keys[24], 0, 0), 0);
    check_u64("4: gen after rotation", s->gen, 1);
    check_u64("4: fill reset then 1 insert", s->fill, 1);
    check_u64("4: new deadline", s->expire_sec[1], 0 + INTERVAL);

    /* 旧代仍可查（previous 半区命中，晋升进 current）。 */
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
    struct shm_shard *s;

    check_true("5: table", t != NULL);
    (void)collect_shard_keys(seed, 11, 2, pair, 5000);
    memcpy(rec, pair[0], 16);
    memcpy(quiet, pair[1], 16);
    s = shard_hdr(block, BPS_SMALL, 11);

    /* w0（gen 0，expire_sec[0]=0）：rec 与 quiet 都入表。
     * quiet 此后不再复查（任何复查都会晋升它、像 Go 一样永不过期），
     * 以便验证静默 2 窗口后恰好老化。 */
    check_int("5: rec insert", mieru_replay_shm_check(t, rec, 0, 0), 0);
    check_int("5: quiet insert", mieru_replay_shm_check(t, quiet, 0, 0), 0);
    check_u64("5: w0 fill", s->fill, 2);

    /* now=1 > 0 → rec 的 check 触发轮换到 w1（gen 1，deadline 11，
     * half[1] eager 清除），并晋升（先插 current 再查 previous →
     * 判重）。持续再现的 key 永远判重（Go 同义）。 */
    check_int("5: rec dup in w1", mieru_replay_shm_check(t, rec, 0, 1), 1);
    check_u64("5: w1 gen", s->gen, 1);
    check_u64("5: w1 deadline", s->expire_sec[1], 1 + INTERVAL);

    /* now=12 > 11 → w2（half[0] eager 清除：quiet 的 w0 条目物理
     * 销毁）。rec 再次晋升仍判重；quiet 静默两窗 → 放行（老化，
     * 2 窗口寿命对齐 Go）。 */
    check_int("5: rec dup in w2", mieru_replay_shm_check(t, rec, 0, 12), 1);
    check_int("5: quiet aged out in w2", mieru_replay_shm_check(t, quiet, 0, 12), 0);
    check_u64("5: w2 gen", s->gen, 2);
    check_u64("5: w2 deadline", s->expire_sec[2], 12 + INTERVAL);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 6：双过期（gen += 2，两半区都 eager 清除） ---- */

static void test_double_expire(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t k1[16], k2[16];
    uint8_t pair[2][16];
    uint64_t seed = block_seed(block);
    struct shm_shard *s;

    check_true("6: table", t != NULL);
    (void)collect_shard_keys(seed, 13, 2, pair, 6000);
    memcpy(k1, pair[0], 16);
    memcpy(k2, pair[1], 16);
    s = shard_hdr(block, BPS_SMALL, 13);

    check_int("6: k1 insert", mieru_replay_shm_check(t, k1, 0, 0), 0);
    check_int("6: k2 insert", mieru_replay_shm_check(t, k2, 0, 0), 0);
    check_u64("6: fill", s->fill, 2);
    check_u64("6: gen", s->gen, 0);

    /* 静默越过 expire_sec[0]+interval（0+10）：now=11 > 10 → 双过期，
     * gen 0→2，fill 清零，两半区都 eager 清除；k1 重新放行（对齐 v1
     * 头注释的 fail 语义）。 */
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

/* ---- 7：mod-4 回绕 + 复活消解（eager 清除，恰 2 窗口寿命） ---- */

static void test_mod4_wrap(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    /* z_silent：w0 插入后静默至 w2——其 half[0] 槽在轮换到 gen2 时被
     *   物理清除 → w2 起放行（恰 2 窗口，对齐 Go）；w2 的复查把它重新
     *   插入 half[0]（gen2 标签），w4（gen 回绕 0）时 half[0] 再次被
     *   清除 → 跨 mod-4 回绕依旧放行，无复活（旧惰性标签歧义消解）。
     * z_act：w0 插入、w1 复查（previous 命中，晋升 half[1]）后静默；
     *   w3 时 half[1] 被清除 → 放行。
     * d[0..5]：轮换驱动；f1：回绕后新鲜 key 验证 live 判断。 */
    uint8_t z_silent[16], z_act[16], d[6][16], f1[16];
    uint8_t all[9][16];
    uint64_t seed = block_seed(block);
    struct shm_shard *s;

    check_true("7: table", t != NULL);
    (void)collect_shard_keys(seed, 17, 9, all, 7000);
    memcpy(z_silent, all[0], 16);
    memcpy(z_act, all[1], 16);
    {
        int i;
        for (i = 0; i < 6; i++) {
            memcpy(d[i], all[2 + i], 16);
        }
    }
    memcpy(f1, all[8], 16);
    s = shard_hdr(block, BPS_SMALL, 17);

    /* w0（gen 0）：两个探针入表。 */
    check_int("7: z_silent insert", mieru_replay_shm_check(t, z_silent, 0, 0), 0);
    check_int("7: z_act insert", mieru_replay_shm_check(t, z_act, 0, 0), 0);
    check_int("7: z_act dup in w0", mieru_replay_shm_check(t, z_act, 0, 0), 1);
    check_u64("7: gen 0", s->gen, 0);

    /* w1（gen 1）：z_act previous 命中 → 判重（晋升入 half[1]）。 */
    check_int("7: d0 rotates to w1", mieru_replay_shm_check(t, d[0], 0, 1), 0);
    check_u64("7: gen 1", s->gen, 1);
    check_u64("7: w1 deadline", s->expire_sec[1], 1 + INTERVAL);
    check_int("7: z_act dup in w1 (previous hit)",
              mieru_replay_shm_check(t, z_act, 0, 1), 1);

    /* w2（gen 2）：half[0] eager 清除，z_silent 的 w0 条目物理销毁
     * → 静默恰 2 窗口老化放行（对齐 Go；同时被重新插入 half[0]）。 */
    check_int("7: d1 rotates to w2", mieru_replay_shm_check(t, d[1], 0, 12), 0);
    check_u64("7: gen 2", s->gen, 2);
    check_int("7: z_silent aged out in w2",
              mieru_replay_shm_check(t, z_silent, 0, 12), 0);

    /* w3（gen 3）：half[1] eager 清除，z_act 的 w1 晋升副本销毁 →
     * 放行（w1 后静默 2 窗口）。 */
    check_int("7: d2 rotates to w3", mieru_replay_shm_check(t, d[2], 0, 23), 0);
    check_u64("7: gen 3", s->gen, 3);
    check_int("7: z_act aged out in w3",
              mieru_replay_shm_check(t, z_act, 0, 23), 0);

    /* w4（gen 0，mod-4 回绕）：half[0] 再次清除，z_silent 的 w2 副本
     * 销毁 → 跨回绕无复活，仍放行。 */
    check_int("7: d3 rotates to w4 (wrap)",
              mieru_replay_shm_check(t, d[3], 0, 34), 0);
    check_u64("7: gen wraps to 0", s->gen, 0);
    check_u64("7: w4 deadline", s->expire_sec[0], 34 + INTERVAL);
    check_int("7: z_silent no resurrection across wrap",
              mieru_replay_shm_check(t, z_silent, 0, 34), 0);
    /* 新鲜 key 在回绕后正常入表/判重——live 判断仍正确。 */
    check_int("7: f1 fresh after wrap", mieru_replay_shm_check(t, f1, 0, 34), 0);
    check_int("7: f1 dup after wrap", mieru_replay_shm_check(t, f1, 0, 34), 1);

    /* w5/w6（gen 1/2）：连续 6 次轮换后 live 判断正确；f1（w4 入
     * half[0]）在 w6 时 half[0] 被清除 → 老化放行。 */
    check_int("7: d4 rotates to w5", mieru_replay_shm_check(t, d[4], 0, 45), 0);
    check_u64("7: gen 1 again", s->gen, 1);
    check_int("7: d5 rotates to w6", mieru_replay_shm_check(t, d[5], 0, 56), 0);
    check_u64("7: gen 2 again", s->gen, 2);
    check_int("7: f1 aged out in w6", mieru_replay_shm_check(t, f1, 0, 56), 0);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- 8：shard 均匀性 ---- */

#define N_UNI (256 * 1024)
static uint8_t g_uni_keys[N_UNI][16];

static void test_shard_uniformity(void) {
    void *block = make_block(BPS_BIG); /* 半区阈值 6144 > 期望最大 fill */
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

/* ---- 9：满半区路径（每轮重建真实满表 + 探测有界，Minor 1 重写） ---- */

static void test_full_shard_path(void) {
    /* BPS_SMALL：半区 32、阈值 24。轮 0 从空表灌 24 条到阈值；轮换后
     * fill=1，后续每轮只能灌 23 条到阈值 + 1 条触发。8 轮循环跨两次
     * mod-4 回绕，每轮断言返回值/gen/fill/探测数。 */
    enum { ROUNDS = 8, TOTAL_KEYS = 25 + 7 * 24 };
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t keys[TOTAL_KEYS][16];
    uint64_t seed = block_seed(block);
    struct shm_shard *s;
    uint32_t base = 0;
    int r, i;

    check_true("9: table", t != NULL);
    (void)collect_shard_keys(seed, 19, TOTAL_KEYS, keys, 10000);
    s = shard_hdr(block, BPS_SMALL, 19);
    check_u64("9: threshold math",
              (uint64_t)(HALF_SMALL * MIERU_REPLAY_MAX_LOAD_PCT / 100u), 24);

    for (r = 0; r < ROUNDS; r++) {
        int nfill = (r == 0) ? 24 : 23;
        char name[80];

        for (i = 0; i < nfill; i++) {
            if (mieru_replay_shm_check(t, keys[base + i], 0, 0) != 0) {
                printf("FAIL 9: round %d filler #%d false positive\n", r, i);
                failures++;
                break;
            }
            if (t->last_check_probes > MAX_PROBES_PER_CHECK) {
                printf("FAIL 9: round %d filler #%d probes %llu over bound\n",
                       r, i, (unsigned long long)t->last_check_probes);
                failures++;
                break;
            }
        }
        snprintf(name, sizeof(name), "9: round %d fill at threshold", r);
        check_u64(name, s->fill, 24);
        snprintf(name, sizeof(name), "9: round %d gen stable", r);
        check_u64(name, s->gen, (uint64_t)(r % 4));

        /* 触发 key：check 入口 fill>=阈值 → 容量轮换一代（eager 清除）。 */
        snprintf(name, sizeof(name), "9: round %d trigger accepted", r);
        check_int(name,
                  mieru_replay_shm_check(t, keys[base + nfill], 0, 0), 0);
        snprintf(name, sizeof(name), "9: round %d trigger probes bounded", r);
        check_probes(name, t);
        snprintf(name, sizeof(name), "9: round %d gen rotated", r);
        check_u64(name, s->gen, (uint64_t)((r + 1) % 4));
        snprintf(name, sizeof(name), "9: round %d fill reset", r);
        check_u64(name, s->fill, 1);
        base += (uint32_t)(nfill + 1);
    }
    check_u64("9: gen wrapped twice", s->gen, 0);

    /* 跨窗口判重：最后一轮（r=7）的 filler 在 previous 半区 → 判重；
     * r=6 的条目所在半区已在 r=7 触发时被 eager 清除 → 老化放行。 */
    check_int("9: last-round key still dup",
              mieru_replay_shm_check(t, keys[base - 24], 0, 0), 1);
    check_probes("9: dup probes bounded", t);
    check_int("9: two-windows-ago key aged out",
              mieru_replay_shm_check(t, keys[base - 48], 0, 0), 0);
    check_probes("9: aged probes bounded", t);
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

/* ---- 11：BPS_SMALL bounded-churn 路径的探测计数断言（Critical 配套） ---- */

static void test_probe_bound(void) {
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t k[16], last[16];
    uint64_t maxp = 0;
    uint64_t now = 0;
    int i;

    check_true("11: table", t != NULL);
    /* 4000 次新 key 灌入 64 shard（每 shard ≈62 条 > 阈值 24 两次），
     * now 每 40 次推进 1s（interval 10 → 时间轮换频繁）：容量轮换与
     * 时间轮换 + 双过期交替触发，多轮满表循环。这里的全程有界断言只覆盖
     * 这个 BPS_SMALL bounded-churn fixture，不外推到任意输入或损坏状态。 */
    for (i = 0; i < 4000; i++) {
        now = (uint64_t)(i / 40);
        make_key((uint64_t)(60000 + i), k);
        (void)mieru_replay_shm_check(t, k, 0, now);
        if (t->last_check_probes > maxp) {
            maxp = t->last_check_probes;
        }
    }
    memcpy(last, k, 16);
    printf("     11: max probes=%llu bound=%u\n",
           (unsigned long long)maxp, (unsigned)MAX_PROBES_PER_CHECK);
    check_true("11: probes bounded under churn",
               maxp <= MAX_PROBES_PER_CHECK);
    /* 确认轮换确实发生（非空转）：任一 shard 的当前代截止已被写入
     *（初值恒 0，轮换写入 now+interval >= 10）。 */
    {
        uint32_t sh2;
        int rotated = 0;
        for (sh2 = 0; sh2 < MIERU_REPLAY_SHM_SHARDS; sh2++) {
            struct shm_shard *sx = shard_hdr(block, BPS_SMALL, sh2);
            if (sx->expire_sec[sx->gen] != 0) {
                rotated = 1;
            }
        }
        check_true("11: rotations occurred", rotated);
    }
    /* 末窗口内的 key 重放仍判重，且探测有界。 */
    check_int("11: recent key dup", mieru_replay_shm_check(t, last, 0, now), 1);
    check_probes("11: dup probes bounded", t);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- P1：previous 命中后轮换，重放仍拒绝（Important 1 回归） ---- */

static void test_prev_hit_survives_rotation(void) {
    /* rotate-first 重排后"满表命中 previous 不晋升"路径自然消解
     *（新 current 半区必为空）。回归链：k 在 w0 入表 → w1 previous
     * 命中（晋升）→ 后续流量连续触发轮换 → 每次重放 k 仍拒绝。 */
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t k[16], d[3][16], all[4][16];
    uint64_t seed = block_seed(block);
    struct shm_shard *s;

    check_true("P1: table", t != NULL);
    (void)collect_shard_keys(seed, 23, 4, all, 20000);
    memcpy(k, all[0], 16);
    memcpy(d[0], all[1], 16);
    memcpy(d[1], all[2], 16);
    memcpy(d[2], all[3], 16);
    s = shard_hdr(block, BPS_SMALL, 23);

    check_int("P1: insert k in w0", mieru_replay_shm_check(t, k, 0, 0), 0);
    check_int("P1: k dup in w0", mieru_replay_shm_check(t, k, 0, 0), 1);

    /* w1：k 在 previous 半区命中（晋升入 half[1]）。 */
    check_int("P1: d0 rotates to w1", mieru_replay_shm_check(t, d[0], 0, 1), 0);
    check_u64("P1: gen 1", s->gen, 1);
    check_int("P1: k dup via previous hit",
              mieru_replay_shm_check(t, k, 0, 1), 1);
    check_u64("P1: fill after promotion", s->fill, 2);

    /* w2：half[0] eager 清除（k 原始副本销毁），w1 晋升副本转为
     * previous → 重放仍拒绝。 */
    check_int("P1: d1 rotates to w2", mieru_replay_shm_check(t, d[1], 0, 12), 0);
    check_u64("P1: gen 2", s->gen, 2);
    check_int("P1: k still rejected after rotation",
              mieru_replay_shm_check(t, k, 0, 12), 1);
    check_probes("P1: w2 probes bounded", t);

    /* w3：同理，重放仍拒绝。 */
    check_int("P1: d2 rotates to w3", mieru_replay_shm_check(t, d[2], 0, 23), 0);
    check_u64("P1: gen 3", s->gen, 3);
    check_int("P1: k rejected after 2nd rotation",
              mieru_replay_shm_check(t, k, 0, 23), 1);
    mieru_replay_shm_close(t);
    free(block);
}

/* ---- N：无槽可插防御分支 fail-closed（Important 2） ---- */

static void test_no_virgin_failclosed(void) {
    /* 人工构造理论不可达状态：current 半区物理占满（无 virgin）且
     * fill=0、未到期（不触发轮换）→ fresh key 无槽可插，防御分支
     * fail-closed 返回 1（原实现此处 fail-open 返回 0，审查修订）。 */
    void *block = make_block(BPS_SMALL);
    size_t sz = block_size_for(BPS_SMALL);
    mieru_replay_shm_t *t = make_table(block, sz, 1);
    uint8_t keys[HALF_SMALL + 1][16];
    uint8_t *victim;
    uint64_t seed;
    uint64_t vsig;
    struct shm_shard *s;
    struct shm_bucket *half0;
    int i, clash = 0;

    check_true("N: table", t != NULL);
    seed = block_seed(block);
    (void)collect_shard_keys(seed, 29, (int)(HALF_SMALL + 1), keys, 30000);
    victim = keys[HALF_SMALL];
    vsig = signature_of(seed, victim);
    s = shard_hdr(block, BPS_SMALL, 29);
    half0 = shard_buckets(s); /* half[0]：gen 0 的 current 半区 */

    /* 物理占满 current 半区（绕过 check 的 fill 计账直接写槽）。 */
    for (i = 0; i < (int)HALF_SMALL; i++) {
        uint64_t fsig = signature_of(seed, keys[i]);
        if (fsig == vsig) {
            clash = 1;
        }
        half0[i].signature = fsig;
        half0[i].tag_hash = MIERU_REPLAY_EMPTY_TAG;
        half0[i].pad[0] = half0[i].pad[1] = half0[i].pad[2] = 0;
        half0[i].gen = 0; /* 与 s->gen=0 同代 → 合法 current 条目 */
    }
    check_true("N: victim sig distinct", !clash);
    s->fill = 0;            /* 不触发容量轮换 */
    s->expire_sec[0] = 100; /* 不触发到期轮换 */

    check_int("N: no-slot insert fail-closed",
              mieru_replay_shm_check(t, victim, MIERU_REPLAY_EMPTY_TAG, 1), 1);
    check_u64("N: gen untouched", s->gen, 0);
    check_u64("N: fill untouched", s->fill, 0);
    /* 确定性路径：current 查找扫满半区（32）+ 插入扫描扫满半区（32）。 */
    check_u64("N: probes = 2 full half scans", t->last_check_probes,
              2u * HALF_SMALL);
    mieru_replay_shm_close(t);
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

    test_default_facade();
    test_api_math();
    test_format_open_lifecycle();
    test_open_validation_and_tamper();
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
    test_probe_bound();
    test_prev_hit_survives_rotation();
    test_no_virgin_failclosed();
    test_seed_randomness();

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
