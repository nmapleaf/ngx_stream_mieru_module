/* TSAN 并发正确性测试：src/mieru_replay_shm.c（V2a 任务 2，修复轮 2）。
 * 构建：tests/Makefile `tsan` target 专属（-fsanitize=thread -pthread，
 * 与 ASan 套件互斥，不进默认 make test）。同一源码可用
 * `make bin/test_replay_shm_concurrent_noop` 以 no-op 锁构建（红绿
 * 有效性验证：无锁重跑必须 FAIL，见任务 2 报告）。
 *
 * 8 线程共享同一 malloc 后备 block；锁注入 = pthread_mutex_t[64]
 * （每 shard 一把，放测试进程内存——shard 头里的 16B 保留槽是生产侧
 * ngx_shmtx_sh_t 的）。每线程独立 open 同一 block（头文件描述符线程
 * 归属契约），共享假时钟由共享原子秒表推进。main() returns non-zero
 * on failure。
 *
 * 测试分三个相位（修复轮 1 重构）：
 *
 *   相位 A（无轮换严格相位，假时钟锁死 now=0）：
 *     断言 1a：每个唯一 key 连续两次 check——第一次必 0（新）、第二次
 *              必 1（同签名空标签判重）。key 两两唯一（lo=tid 命名空间
 *              + sm64 双射 hi），判定基准是协议契约的常量 0/1，不是
 *              首刀返回值的动态 oracle。
 *     断言 2：join 后各 shard fill 之和 == 全局唯一 key 数（不重不漏；
 *              now=0 且 `0 > 0` 为假不放行到期轮换，半区阈值 ≫ 每 shard
 *              期望 fill 不放行容量轮换），且全部 shard gen==0。
 *
 *   相位 B（并发轮换相位，修复轮 2 受控生命周期握手）：
 *     新一代 worker（新 key 命名空间）持续跑同样的"首 0 次 1"严格
 *     断言，直到 rotation_done 置位才退出（而非固定迭代数跑完就退）；
 *     worker 只在 rotation_active 置位后递增专用计数器
 *     progress_during_rotation。主线程时序：置 rotation_active →
 *     barrier 放行 → 逐 worker 自旋确认 progress_during_rotation>0
 *     （每 worker 至少一次 active 窗口内 check，确认前不推进时钟）
 *     → 推进假时钟到 now=INTERVAL_SEC 并驱动全部 64 shard 轮换 →
 *     断言 driven==64 → 断言每个 worker 计数器 >0 且较驱动前快照
 *     严格增长（证明其 check 与 eager clear/gen/fill/expire 写入窗口
 *     真实重叠）→ 置 rotation_done → join。
 *     由此堵死双向竞态：worker 在 rotation_done 前不得退出，主线
 *     程在确认全 worker active 前不开始轮换——没有任何合法调度能让
 *     "worker 全退后主线程独自轮换"假绿通过（修复轮 2 Major）。
 *     时钟只推进到单轮换窗口（expire_sec[1]=10，now=5 不越界），
 *     worker 的"首 0 次 1"严格断言在并发下保持成立。
 *     断言 3c：driven==64——逐 shard 驱动后持锁读取 gen==1（无锁读
 *              会构成 TSAN 数据竞争，故代际观测走注入锁）；逐 worker
 *              active 计数器确认与驱动窗口严格增长；join 后全部
 *              worker 至少跑满各自 nkeys 下限、全部 shard gen==1。
 *
 *   串行协议方向场景（reformat 到全新表后精确核验，worker 已全部
 *   join，无并发）：
 *     断言 3a/4a 场景 A 单轮换：now=INTERVAL_SEC 落在
 *              (expire[0], expire[0]+interval] = (0,5]，gen 0→1，新
 *              current 半区 eager 清除、旧 current 转 previous 保留；
 *              旧 probe key 复查必 1（previous 窗口判重）。
 *     断言 3b/4b 场景 B 双过期：expire_sec[1]=10，now=16 > 15 →
 *              gen 1→3，两半区全清；旧 probe key 复查必 0（fail-open
 *              方向，对齐 Go 双 map 清空）。
 *
 * 60s wall 看门狗：任何相位卡死/死锁即 _exit(2) 判 FAIL。 */
#define _POSIX_C_SOURCE 200809L /* pthread_barrier_*（-std=c11 严格模式隐藏） */
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* MIERU_REPLAY_CONC_NOOP_LOCKS=1：锁退化为 no-op（红绿有效性验证用）。 */
#ifdef MIERU_REPLAY_CONC_NOOP_LOCKS
#define LOCK_KIND "noop"
#else
#define LOCK_KIND "pthread_mutex"
#endif

#include "../src/mieru_replay_shm.c" /* 内部可见性：shard 定址 / shard_of */

/* splitmix64 双射造 key（沿用 test_replay_shm.c 的约定）。 */
static uint64_t sm64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

#define N_THREADS 8
/* 每线程每相位 25k 唯一 key × 2 次 check = 简报底线的 50k 次 check。 */
#define PHASE_A_KEYS 25000u
#define PHASE_B_KEYS 25000u
#define BPS 32768u /* 半区阈值 12288 ≫ 每 shard 期望 fill（相位 A+B 合计
                    * 约 6250）：不放行容量轮换，相位内代际变化只剩
                    * 假时钟一条路径，断言可精确到 gen 值 */
#define INTERVAL_SEC 5u
#define WATCHDOG_SEC 60u

/* 并发相位失败计数会被多线程同时累加，必须原子（绿跑不触发，noop
 * 红跑时避免在失败路径上再叠一个数据竞争）。 */
static atomic_int failures = 0;

static void record_fail(void) {
    atomic_fetch_add_explicit(&failures, 1, memory_order_relaxed);
}

static void check_int(const char *name, long long got, long long want) {
    if (got != want) {
        printf("FAIL %s: got %lld want %lld\n", name, got, want);
        record_fail();
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_true(const char *name, int cond) {
    check_int(name, cond ? 1 : 0, 1);
}

/* ---- 锁注入：pthread_mutex（每 shard 一把）/ no-op 切换 ---- */

static pthread_mutex_t g_mutexes[MIERU_REPLAY_SHM_SHARDS];
static mieru_replay_lock_t g_locks[MIERU_REPLAY_SHM_SHARDS];

static void mutex_lock_cb(void *ctx) {
#ifdef MIERU_REPLAY_CONC_NOOP_LOCKS
    (void)ctx;
#else
    pthread_mutex_lock((pthread_mutex_t *)ctx);
#endif
}

static void mutex_unlock_cb(void *ctx) {
#ifdef MIERU_REPLAY_CONC_NOOP_LOCKS
    (void)ctx;
#else
    pthread_mutex_unlock((pthread_mutex_t *)ctx);
#endif
}

/* ---- 共享假时钟：原子秒表，相位 A 锁死 now=0，相位 B 由主线程推进 ---- */

static atomic_ulong g_now_sec = 0;

/* 修复轮 2 受控生命周期握手（并发轮换假绿 Major 定向修复）：
 * rotation_active 置位后 worker 才递增 progress_during_rotation；
 * rotation_done 置位前 worker 不得退出负载循环。主线程在确认全部
 * worker 进入 active 窗口前不开始轮换、在驱动完 64 shard 轮换并核验
 * 逐 worker 计数器严格增长后才置 rotation_done。两个方向的竞态都被
 * 堵死：不存在"worker 全退后主线程独自轮换"仍能通过断言的调度。 */
static atomic_int g_rotation_active = 0;
static atomic_int g_rotation_done = 0;

/* ---- worker ---- */

typedef struct {
    void *block;
    size_t shm_size;
    uint32_t tid;
    uint64_t lo_base;      /* key 命名空间：lo = lo_base + tid */
    uint64_t hi_seed_base; /* sm64 输入偏移：hi = sm64(base + tid*nkeys + i) */
    uint64_t nkeys;
    pthread_barrier_t *bar; /* 非 NULL：open 后先过屏障再放行负载 */
    int handshake;          /* 相位 B：受控生命周期握手（退出看
                             * rotation_done，计数看 rotation_active） */
    atomic_ulong progress;  /* 已完成的 key 数（主线程进度观测用） */
    atomic_ulong progress_during_rotation; /* 只在 rotation_active 置位后
                             * 递增：证明本 worker 的 check 落在轮换窗口内 */
    int ok;                 /* 本 worker 严格断言全过 = 1 */
} worker_arg_t;

/* 断言 1 载体：每个唯一 key 连续两次 check，第一次必 0（新）、第二次
 * 必 1（判重）。两次之间允许并发单轮换介入——旧 key 转 previous 半区
 * 仍判重，不影响第二次的 1（本测试相位 B 只推进到单轮换窗口；双过期
 * 会合法破坏第二次断言，故只在串行场景 B 精确核验）。 */
static void *worker(void *p) {
    worker_arg_t *a = (worker_arg_t *)p;
    mieru_replay_shm_t *t;
    uint8_t key[16];
    uint64_t i;

    /* 每线程独立 open 同一 block（描述符线程归属契约）。 */
    t = mieru_replay_shm_open(a->block, a->shm_size, g_locks);
    if (t == NULL) {
        printf("FAIL worker %u: open returned NULL\n", a->tid);
        record_fail();
        a->ok = 0;
        return NULL;
    }
    if (a->bar != NULL) {
        pthread_barrier_wait(a->bar);
    }
    for (i = 0; ; i++) {
        uint64_t lo = a->lo_base + (uint64_t)a->tid;
        uint64_t hi;
        uint64_t now;
        int active = 0;
        int r1;
        int r2;

        /* 退出条件：相位 A 固定迭代数；相位 B（握手）至少跑满 nkeys
         * 且 rotation_done 置位后才退出——rotation_done 在全部 64 shard
         * 轮换驱动完成并核验 worker 重叠后才置位，故本 worker 的 check()
         * 必然贯穿整个轮换写入窗口。 */
        if (!a->handshake) {
            if (i >= a->nkeys) {
                break;
            }
        } else if (i >= a->nkeys &&
                   atomic_load_explicit(&g_rotation_done,
                                        memory_order_acquire)) {
            break;
        }

        /* sm64 双射 + i*N_THREADS+tid 跨步播种：任意迭代次数下各 worker
         * key 两两唯一（相位 B 是变长循环，tid*nkeys+i 区间会重叠）。 */
        hi = sm64(a->hi_seed_base + i * (uint64_t)N_THREADS +
                  (uint64_t)a->tid);
        memcpy(key, &lo, 8);
        memcpy(key + 8, &hi, 8);
        if (a->handshake) {
            /* 先采样 active 再 check：计数器递增代表本对 check 是在
             * rotation_active 置位之后执行的。 */
            active = atomic_load_explicit(&g_rotation_active,
                                          memory_order_acquire);
        }
        now = atomic_load_explicit(&g_now_sec, memory_order_relaxed);
        r1 = mieru_replay_shm_check(t, key, MIERU_REPLAY_EMPTY_TAG, now);
        if (r1 != 0) {
            printf("FAIL worker %u: key #%llu first check %d, want 0\n",
                   a->tid, (unsigned long long)i, r1);
            record_fail();
            a->ok = 0;
            break; /* fail fast：noop 红跑时不刷屏 */
        }
        now = atomic_load_explicit(&g_now_sec, memory_order_relaxed);
        r2 = mieru_replay_shm_check(t, key, MIERU_REPLAY_EMPTY_TAG, now);
        if (r2 != 1) {
            printf("FAIL worker %u: key #%llu second check %d, want 1\n",
                   a->tid, (unsigned long long)i, r2);
            record_fail();
            a->ok = 0;
            break;
        }
        if (active) {
            atomic_fetch_add_explicit(&a->progress_during_rotation, 1,
                                      memory_order_release);
        }
        atomic_store_explicit(&a->progress, (unsigned long)(i + 1),
                              memory_order_release);
    }
    mieru_replay_shm_close(t);
    return NULL;
}

/* ---- 60s wall 看门狗：超时即 FAIL（卡死/死锁捕获） ---- */

static void *watchdog(void *p) {
    (void)p;
    sleep(WATCHDOG_SEC);
    fprintf(stderr, "FAIL watchdog: %us wall timeout (deadlock?)\n",
            (unsigned)WATCHDOG_SEC);
    fflush(stderr);
    _exit(2);
}

/* 造一个定向到给定 shard 的全新驱动 key（sm64 双射 + shard_of 筛选，
 * 期望 ~64 次尝试命中），并对该 shard 发起一次 check。用于强制每个
 * shard 独立触发其轮换语义（check 入口最先判轮换，逐 shard 互不影响）。
 * 驱动后持注入锁读取 gen 核验期望代——并发相位下 worker 可能正在写
 * 该 shard，无锁读会构成数据竞争；持锁读既是 TSAN 干净点，也是
 * "轮换确实发生"的真实观测。驱动 key 必须全新（lo=0xffff0000+i 命名
 * 空间与 worker/probe/负载 key 均不重叠），否则会先被判重而拿不到
 * 插入位（空标签同签名恒拒）。
 * 返回满足 {driver check==0 且 gen==want_gen} 的 shard 数（恒真断言
 * 修复：调用方以此真实计数断言，仅全数达标才打印 ok）。 */
static uint32_t drive_rotation(mieru_replay_shm_t *tm, void *block,
                               uint64_t bps, uint64_t seed, uint64_t now,
                               uint8_t want_gen, const char *phase,
                               uint64_t *ck) {
    uint32_t i;
    uint32_t ok_cnt = 0;
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        uint8_t dk[16];
        uint64_t dlo = 0xffff0000u + i;
        uint64_t dhi = 0;
        struct shm_shard *s = shard_base(block, bps, i);
        int found = 0;
        int shard_ok = 1;
        int r;
        uint8_t g;
        while (!found) {
            dhi = sm64(++(*ck) ^ (0x5eed000000000000ULL | i));
            memcpy(dk, &dlo, 8);
            memcpy(dk + 8, &dhi, 8);
            if (shard_of(seed, dk) == i) {
                found = 1;
            }
        }
        r = mieru_replay_shm_check(tm, dk, MIERU_REPLAY_EMPTY_TAG, now);
        if (r != 0) {
            printf("FAIL A3:%s rotation driver shard %u got %d\n", phase, i,
                   r);
            record_fail();
            shard_ok = 0;
        }
        g_locks[i].lock(g_locks[i].ctx);
        g = s->gen;
        g_locks[i].unlock(g_locks[i].ctx);
        if (g != want_gen) {
            printf("FAIL A3:%s shard %u gen %u, want %u\n", phase, i,
                   (unsigned)g, (unsigned)want_gen);
            record_fail();
            shard_ok = 0;
        }
        if (shard_ok) {
            ok_cnt++;
        }
        sched_yield(); /* 让出时间片，放大与并发 worker 的交错窗口 */
    }
    return ok_cnt;
}

/* 轮换后继续灌 n 个新 key（now 不动：无时间轮换），验证负载下的活性
 * 与判重稳定：每次插入必 0、立即复查必 1（current 命中）。
 * 返回 1 = 全数一致，0 = 出现矛盾（恒真断言修复：ok 打印由此真实
 * 返回值门控）。 */
static int post_rotation_load(mieru_replay_shm_t *tm, uint64_t now,
                              uint64_t n) {
    uint64_t c;
    for (c = 0; c < n; c++) {
        uint8_t k2[16];
        uint64_t x = 0xaa000000ULL + c;
        uint64_t y = sm64(0xcc000000ULL + c);
        int r2;
        memcpy(k2, &x, 8);
        memcpy(k2 + 8, &y, 8);
        r2 = mieru_replay_shm_check(tm, k2, MIERU_REPLAY_EMPTY_TAG, now);
        if (r2 != 0) {
            printf("FAIL A3a: post-rotation insert #%llu rejected\n",
                   (unsigned long long)c);
            record_fail();
            return 0;
        }
        r2 = mieru_replay_shm_check(tm, k2, MIERU_REPLAY_EMPTY_TAG, now);
        if (r2 != 1) {
            printf("FAIL A3a: post-rotation key #%llu not dup\n",
                   (unsigned long long)c);
            record_fail();
            return 0;
        }
    }
    return 1;
}

static unsigned long total_progress(const worker_arg_t *args, uint32_t n) {
    unsigned long p = 0;
    uint32_t i;
    for (i = 0; i < n; i++) {
        p += atomic_load_explicit(&args[i].progress, memory_order_acquire);
    }
    return p;
}

/* ---- main ---- */

int main(void) {
    size_t shm_size;
    void *block;
    struct shm_header *h;
    uint64_t seed;
    pthread_t wd;
    pthread_t th[N_THREADS];
    worker_arg_t args[N_THREADS];
    pthread_barrier_t bar;
    mieru_replay_shm_t *tm;
    uint32_t i;
    uint64_t c;

    printf("lock kind: %s (%d threads x %u+%u keys, 2 checks each)\n",
           LOCK_KIND, N_THREADS, PHASE_A_KEYS, PHASE_B_KEYS);

    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
#ifndef MIERU_REPLAY_CONC_NOOP_LOCKS
        pthread_mutex_init(&g_mutexes[i], NULL);
#endif
        g_locks[i].ctx = &g_mutexes[i];
        g_locks[i].lock = mutex_lock_cb;
        g_locks[i].unlock = mutex_unlock_cb;
    }

    shm_size = (size_t)MIERU_REPLAY_SHM_HEADER_BYTES +
               (size_t)MIERU_REPLAY_SHM_SHARDS *
                   ((size_t)MIERU_REPLAY_SHM_SHARD_HEADER_BYTES +
                    (size_t)BPS * MIERU_REPLAY_ENTRY_SIZE);
    block = malloc(shm_size);
    check_true("setup: block allocated", block != NULL);
    if (mieru_replay_shm_format(block, shm_size, INTERVAL_SEC, 1) != 0) {
        printf("FAIL setup: format failed\n");
        return 1;
    }
    h = (struct shm_header *)block;
    seed = h->seed;

    /* 主线程自己的独立描述符（轮换驱动/串行场景用；描述符线程归属
     * 契约对主线程同样适用）。 */
    tm = mieru_replay_shm_open(block, shm_size, g_locks);
    check_true("setup: main descriptor open", tm != NULL);

    /* 看门狗先于 worker 启动。 */
    if (pthread_create(&wd, NULL, watchdog, NULL) != 0 ||
        pthread_detach(wd) != 0) {
        printf("FAIL setup: watchdog spawn\n");
        return 1;
    }

    /* ================= 相位 A：无轮换严格相位 =================
     * 假时钟锁死 now=0（expire_sec[0]=0，`0 > 0` 为假不放行到期轮换；
     * 半区阈值 ≫ 每 shard 期望 fill 不放行容量轮换）。 */
    for (i = 0; i < N_THREADS; i++) {
        args[i].block = block;
        args[i].shm_size = shm_size;
        args[i].tid = i;
        args[i].lo_base = 0;
        args[i].hi_seed_base = 0;
        args[i].nkeys = PHASE_A_KEYS;
        args[i].bar = NULL;
        args[i].handshake = 0;
        atomic_store_explicit(&args[i].progress, 0, memory_order_relaxed);
        atomic_store_explicit(&args[i].progress_during_rotation, 0,
                              memory_order_relaxed);
        args[i].ok = 1;
        if (pthread_create(&th[i], NULL, worker, &args[i]) != 0) {
            printf("FAIL setup: pthread_create %u\n", i);
            return 1;
        }
    }
    for (i = 0; i < N_THREADS; i++) {
        pthread_join(th[i], NULL);
    }

    /* 断言 1a：worker 内联严格判定（首 0 次 1）的汇总。 */
    {
        int all_ok = 1;
        for (i = 0; i < N_THREADS; i++) {
            if (!args[i].ok) {
                all_ok = 0;
            }
        }
        check_true("A1a: per-key first-fresh/second-dup (no-rotation phase)",
                   all_ok);
    }

    /* 断言 2：fill 之和 == 唯一 key 数；无轮换发生（gen 全 0）。 */
    {
        uint64_t total = 0;
        uint32_t gen0 = 0;
        for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
            struct shm_shard *s = shard_base(block, BPS, i);
            total += s->fill;
            if (s->gen == 0) {
                gen0++;
            }
        }
        check_int("A2: total entries == distinct keys", (long long)total,
                  (long long)N_THREADS * PHASE_A_KEYS);
        check_int("A2: no rotation during phase A (all shards gen 0)",
                  (long long)gen0, MIERU_REPLAY_SHM_SHARDS);
    }

    /* ================= 相位 B：并发轮换相位 =================
     * 新 key 命名空间的 worker 持续跑负载直到 rotation_done 置位；主线
     * 程按受控生命周期握手推进：置 rotation_active → barrier 放行 → 逐
     * worker 确认 active 窗口内 check → 推进假时钟并驱动 64 shard 轮换
     * → 核验逐 worker 计数器严格增长 → 置 rotation_done → join。 */
    if (pthread_barrier_init(&bar, NULL, N_THREADS + 1) != 0) {
        printf("FAIL setup: barrier init\n");
        return 1;
    }
    atomic_store_explicit(&g_rotation_active, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rotation_done, 0, memory_order_relaxed);
    for (i = 0; i < N_THREADS; i++) {
        args[i].block = block;
        args[i].shm_size = shm_size;
        args[i].tid = i;
        args[i].lo_base = 0x100u;
        args[i].hi_seed_base = 0x40000000ULL;
        args[i].nkeys = PHASE_B_KEYS;
        args[i].bar = &bar;
        args[i].handshake = 1;
        atomic_store_explicit(&args[i].progress, 0, memory_order_relaxed);
        atomic_store_explicit(&args[i].progress_during_rotation, 0,
                              memory_order_relaxed);
        args[i].ok = 1;
        if (pthread_create(&th[i], NULL, worker, &args[i]) != 0) {
            printf("FAIL setup: pthread_create %u\n", i);
            return 1;
        }
    }
    /* barrier 前置位 rotation_active：全部 worker 从首轮迭代起即在
     * active 窗口内跑 check。barrier 放行后逐 worker 自旋确认
     * progress_during_rotation>0（每 worker 至少一次 active 内 check）——
     * 确认前主线程不推进时钟、不开始轮换；看门狗兜底任何卡死。 */
    atomic_store_explicit(&g_rotation_active, 1, memory_order_release);
    pthread_barrier_wait(&bar);
    for (i = 0; i < N_THREADS; i++) {
        while (atomic_load_explicit(&args[i].progress_during_rotation,
                                    memory_order_acquire) == 0) {
            sched_yield();
        }
    }
    {
        unsigned long v0[N_THREADS];
        uint32_t driven;
        int all_active = 1;
        int overlap_ok = 1;

        for (i = 0; i < N_THREADS; i++) {
            v0[i] = atomic_load_explicit(&args[i].progress_during_rotation,
                                         memory_order_acquire);
            if (v0[i] == 0) {
                all_active = 0;
            }
        }
        check_true("A3c: every worker checked inside rotation-active window",
                   all_active);
        /* 推进假时钟（只进单轮换窗口：expire_sec[1]=10，now=5 不越界）
         * 并逐 shard 驱动轮换——eager memset 与 gen/fill/expire 写入与 8
         * 线程并发 check() 正面竞争（每 shard 驱动后 sched_yield 放大
         * 交错窗口）。 */
        atomic_store_explicit(&g_now_sec, INTERVAL_SEC,
                              memory_order_relaxed);
        c = 0;
        driven = drive_rotation(tm, block, BPS, seed, INTERVAL_SEC, 1, "c",
                                &c);
        check_int("A3c: shards observed rotated to gen 1 mid-phase",
                  (long long)driven, MIERU_REPLAY_SHM_SHARDS);
        /* 逐 worker 计数器较驱动前快照严格增长：证明每个 worker 的
         * check() 贯穿 64 shard 轮换写入窗口（非一致快照假绿已堵死——
         * worker 此刻全部被握手禁止退出，且计数器只增不减）。 */
        for (i = 0; i < N_THREADS; i++) {
            unsigned long v1 = atomic_load_explicit(
                &args[i].progress_during_rotation, memory_order_acquire);
            if (v1 <= v0[i]) {
                printf("FAIL A3c: worker %u no progress across rotation "
                       "drive (%lu -> %lu)\n", i, v0[i], v1);
                record_fail();
                overlap_ok = 0;
            }
        }
        check_true("A3c: every worker kept checking while rotations were "
                   "driven", overlap_ok);
        atomic_store_explicit(&g_rotation_done, 1, memory_order_release);
    }
    for (i = 0; i < N_THREADS; i++) {
        pthread_join(th[i], NULL);
    }
    pthread_barrier_destroy(&bar);

    /* 断言 1b / 3c 收尾：严格判定在并发轮换相位同样全过；全部 worker
     * 至少跑满各自 nkeys 下限（握手循环退出条件保证）；全部 shard 停在
     * gen==1（单轮换恰好一次）。 */
    {
        int all_ok = 1;
        uint32_t gen1 = 0;
        for (i = 0; i < N_THREADS; i++) {
            if (!args[i].ok) {
                all_ok = 0;
            }
        }
        check_true("A1b: per-key first-fresh/second-dup "
                   "(concurrent rotation phase)", all_ok);
        check_true("A3c: all workers completed their ops (>= per-worker "
                   "floor)",
                   total_progress(args, N_THREADS) >=
                       (unsigned long)N_THREADS * PHASE_B_KEYS);
        for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
            if (shard_base(block, BPS, i)->gen == 1) {
                gen1++;
            }
        }
        check_int("A3c: all shards at gen 1 after concurrent phase",
                  (long long)gen1, MIERU_REPLAY_SHM_SHARDS);
    }

    /* ============ 串行协议方向场景（reformat 全新表） ============
     * worker 已全部 join，无并发；reformat 重取种子并清零代际，精确
     * 核验单轮换/双过期两个方向（descriptor 缓存旧 seed，必须先 close
     * 再重新 open，否则 header 复核 fail-closed）。
     *
     *   A 单轮换：now 落在 (expire[0], expire[0]+interval] = (0, 5]，
     *   取 now=INTERVAL_SEC=5。`5 > 0+5` 为假、`5 > 0` 为真 → 单轮换
     *   分支，gen 0→1，新 current 半区 half[1] eager 清除，half[0]
     *   转 previous 保留、不被动。断言 4a：旧 probe key 在 previous
     *   半区仍判重（同签名空标签 → 1）。
     *
     *   B 双过期：场景 A 后 expire_sec[1] = now_a + interval = 10；
     *   双过期需 now > expire[1] + interval = 15，取
     *   now=3*interval+1=16。`16 > 15` 为真 → 双过期分支，gen 1→3，
     *   两半区都 eager 清除、fill=0。断言 4b：旧 key 已被清走，
     *   check 返回 0（新放行，fail-open 方向，对齐 Go 双 map 清空）。 */
    mieru_replay_shm_close(tm);
    if (mieru_replay_shm_format(block, shm_size, INTERVAL_SEC, 1) != 0) {
        printf("FAIL setup: re-format failed\n");
        return 1;
    }
    seed = h->seed; /* reformat 重取种子 */
    tm = mieru_replay_shm_open(block, shm_size, g_locks);
    check_true("setup: main descriptor re-open", tm != NULL);
    {
        uint8_t probe_key[16];
        uint64_t lo = 0xdeadbeefULL; /* 与全部 worker/driver/负载命名空间不重叠 */
        uint64_t hi = sm64(0xdead0001ULL);
        uint32_t probe_shard;
        struct shm_shard *probe_s;
        struct shm_bucket *probe_h0, *probe_h1;
        uint64_t hb;
        uint64_t probe_sig;
        int probe_found;
        uint32_t driven;
        int load_ok;
        int r;

        memcpy(probe_key, &lo, 8);
        memcpy(probe_key + 8, &hi, 8);
        probe_shard = shard_of(seed, probe_key);
        probe_s = shard_base(block, BPS, probe_shard);
        hb = BPS / 2u;
        probe_h0 = half_base(probe_s, hb, 0);
        probe_h1 = half_base(probe_s, hb, 1);
        probe_sig = signature_of(seed, probe_key);

        /* 全新表首代（gen 0，now=0 不触发轮换）插入 probe。 */
        r = mieru_replay_shm_check(tm, probe_key, MIERU_REPLAY_EMPTY_TAG, 0);
        check_int("setup: probe key inserted fresh", r, 0);

        /* ---- 场景 A：单轮换（gen 0->1，previous 窗口保留） ---- */
        c = 0;
        driven = drive_rotation(tm, block, BPS, seed, INTERVAL_SEC, 1, "a",
                                &c);
        check_int("A3a: single rotation (gen 0->1) all shards, no deadlock",
                  (long long)driven, MIERU_REPLAY_SHM_SHARDS);

        /* 断言 4a：轮换后 previous 半区保留的旧 key 仍判重。probe 复查
         * （同签名空标签）必返回 1，previous 命中的 tag 真值表与 Go
         * 一致。再直接扫描两半区验证物理存在（已 join 且无并发写者，
         * 无锁扫描安全；probe 复查时已晋升入 current，existence 以
         * check 返回 1 为主断言，扫描为辅）。 */
        r = mieru_replay_shm_check(tm, probe_key, MIERU_REPLAY_EMPTY_TAG,
                                   INTERVAL_SEC);
        check_int("A4a: old key still dup after single rotation "
                  "(previous window retained)", r, 1);

        probe_found = 0;
        for (c = 0; c < hb; c++) {
            if ((probe_h0[c].gen != SHM_BUCKET_VIRGIN &&
                 probe_h0[c].signature == probe_sig) ||
                (probe_h1[c].gen != SHM_BUCKET_VIRGIN &&
                 probe_h1[c].signature == probe_sig)) {
                probe_found = 1;
                break;
            }
        }
        check_true("A4a: old key physically present after single rotation",
                   probe_found);

        /* 单轮换后继续灌 20k 新 key（now 不动：无时间轮换），验证负载
         * 下的活性与判重稳定。 */
        load_ok = post_rotation_load(tm, INTERVAL_SEC, 20000);
        check_true("A3a: post-rotation load (20k keys) consistent", load_ok);

        /* ---- 场景 B：双过期（gen 1->3，两半区全清，旧 key 放行） ---- */
        c = 0;
        driven = drive_rotation(tm, block, BPS, seed, 3 * INTERVAL_SEC + 1,
                                3, "b", &c);
        check_int("A3b: double expiration (gen 1->3) all shards, "
                  "no deadlock", (long long)driven,
                  MIERU_REPLAY_SHM_SHARDS);

        /* 断言 4b：旧 probe key 已被双过期清走，check 返回 0
         * （fail-open，对齐 Go 双 map 清空）。 */
        r = mieru_replay_shm_check(tm, probe_key, MIERU_REPLAY_EMPTY_TAG,
                                   3 * INTERVAL_SEC + 1);
        check_int("A4b: old key cleared after double expiration "
                  "(fresh pass)", r, 0);
        mieru_replay_shm_close(tm);
    }

    if (atomic_load_explicit(&failures, memory_order_relaxed)) {
        printf("%d test(s) FAILED\n",
               atomic_load_explicit(&failures, memory_order_relaxed));
        return 1;
    }
    printf("all tests passed (lock=%s)\n", LOCK_KIND);
    return 0;
}
