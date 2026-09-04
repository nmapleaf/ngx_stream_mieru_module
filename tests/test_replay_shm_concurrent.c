/* TSAN 并发正确性测试：src/mieru_replay_shm.c（V2a 任务 2，修复轮 5）。
 * 构建：tests/Makefile `tsan` target 专属（-fsanitize=thread -pthread，
 * 与 ASan 套件互斥，不进默认 make test）。同一源码可用
 * `make bin/test_replay_shm_concurrent_noop` 以 no-op 锁构建（红绿
 * 有效性验证：无锁重跑必须 FAIL，见任务 2 报告）。
 *
 * 8 线程共享同一 malloc 后备 block；锁注入 = pthread_mutex_t[64]
 * （每 shard 一把，放测试进程内存——shard 头里的 16B 保留槽由生产侧
 * 自定义 `ngx_atomic_t` cmpxchg 自旋锁使用）。每线程独立 open 同一 block
 * （头文件描述符线程归属契约），共享假时钟由共享原子秒表推进。main()
 * returns non-zero on failure。
 *
 * 测试分三个相位：
 *
 *   相位 A（无轮换严格相位，假时钟锁死 now=0）：
 *     断言 1a：每个唯一 key 连续两次 check——第一次必 0（新）、第二次
 *              必 1（同签名空标签判重）。key 两两唯一（lo=tid 命名空间
 *              + sm64 双射 hi），判定基准是协议契约的常量 0/1，不是
 *              首刀返回值的动态 oracle。
 *     断言 2：join 后各 shard fill 之和 == 全局唯一 key 数（不重不漏；
 *              now=0 且 `0 > 0` 为假不放行到期轮换；半区阈值远高于每 shard
 *              的统计期望 fill。运行时的 gen/fill 断言才是该相位没有容量
 *              轮换的直接证据，不能只由期望值推出。
 *
 *   相位 B（并发轮换相位，修复轮 5：有界 fresh + heartbeat +
 *     同 shard EBUSY 证据握手；drive epoch 仅保留作进度编排）：
 *     worker（每线程）两阶段：
 *       1. 有界 fresh 阶段：固定 PHASE_B_KEYS 个唯一 key（沿用
 *          sm64(base + i*N_THREADS + tid) 跨步播种），每个严格
 *          "首查 0、次查 1"。容量余量按 BPS 宏中的统计估计说明；运行时
 *          gen_before 与后续 generation 断言负责发现实际发生的容量轮换，
 *          不把统计余量写成构造上的确定性排除。
 *       2. heartbeat 阶段：复用自己的 0 号 fresh key，循环至
 *          rotation_done；同签名空标签在轮换前 current 命中、轮换
 *          后 previous 命中并晋升，故每次 check 恒必 1。worker 0 的
 *          heartbeat key 映射到指定竞争 shard S；它的锁回调带线程
 *          局部角色标记，专门参与下面的握手。
 *     主线程时序（严格按序）：
 *       1. 过 barrier 后逐 worker 等 progress==PHASE_B_KEYS，确保全部
 *          离开 fresh 阶段、进入 heartbeat；持各 shard 锁记录
 *          gen_before[64] 并断言全 0。
 *       2. 主线程用独立描述符对 S 做正常 check。S 的 driver lock 回
 *          调先 pthread_mutex_lock；成功后发布 now=5，release 写
 *          driver_in_cs=1，并在仍持 S 锁时自旋等 worker_waiting=1。
 *       3. worker 0 的 S lock 回调 acquire 看到 driver_in_cs==1 后，
 *          先 pthread_mutex_trylock；只有 rc==EBUSY 才锁存硬证据，
 *          再 release 写 worker_waiting=1 → pthread_mutex_lock。看到 1
 *          前仍用 trylock+yield 重试，避免无标记阻塞。
 *       4. driver 观测到这个在 EBUSY 尝试之后发布的 waiting 标志，才
 *          返回 check 临界区执行 gen 0→1 轮换；worker 的后续获锁被
 *          mutex 顺序化在 driver 释放之后。纯 pthreads 无法证明阻塞
 *          调用字面睡眠过：store(waiting)→lock 间的抢占窗口不可消
 *          除，但任意调度下的 mutex 顺序化边成立，且 EBUSY 已证明尝
 *          试落在 driver 临界区内——这是复审处方认可的收敛点。
 *       5. worker 获锁后清 waiting，完成经 EBUSY/互斥边绑定的
 *          heartbeat check；其返回值单独锁存并硬断言为 1（旧 key 在
 *          previous 窗口保留），从而把竞争与协议结果绑定到同一次
 *          check。
 *       6. 开启 drive_epoch 并确认每个 worker 又完成一次 heartbeat，
 *          再驱动 S 之外的 63 shard；最终 driven==64、全 shard gen==1
 *          与 fill 构造界仍保留。epoch 不再被当作临界区重叠证据。
 *     防死锁：worker 0 完成 fresh 后，在 rotation_done 前必不断用同
 *              一 heartbeat key 重试 S；driver 持 S 等它，60s wall
 *              watchdog 兜底异常退出。worker 只等 driver 最终会释放
 *              的这一把 mutex，双方不存在第二把锁或反向依赖。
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
#include <errno.h>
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
#define BPS 32768u /* 半区阈值 = (BPS/2)×75% = 16384×0.75 = 12288；每
                    * shard 的统计期望 fill 为 6250。相位 A+B fresh 合计
                    * 8×25000×2 = 400000 个唯一 key，若 hash 均匀则每 shard
                    * 近似 Binomial(400000, 1/64)，均值 6250、σ≈79，阈值
                    * 约在 76σ 之外。这只是均匀哈希假设下的统计容量余量，
                    * 不是确定性证明；heartbeat 晋升 ≤8 次、驱动探测 64 个
                    * 相对阈值可忽略。实际 no-rotation 证据由运行时 gen_before
                    * 和后续 generation 断言提供。 */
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

/* ---- 共享假时钟 + 锁注入握手 ---- */

/* 相位 A 锁死 now=0；相位 B 的指定 shard 驱动者在已经持有该 shard
 * mutex 后才发布 now=5，保证它自己执行受控单轮换。 */
static atomic_ulong g_now_sec = 0;

static pthread_mutex_t g_mutexes[MIERU_REPLAY_SHM_SHARDS];
static mieru_replay_lock_t g_locks[MIERU_REPLAY_SHM_SHARDS];

/* 修复轮 5 的 EBUSY 证据握手。g_contention_shard 是 worker 0 的
 * heartbeat key 所在 shard S，在相位 B 创建线程前一次性写入。driver
 * 的 S-lock 回调先取得 mutex，再发布 now=5 / driver_in_cs=1，并持锁
 * 等 worker_waiting。worker 0 acquire 读到 in_cs==1 后，先 trylock S；
 * 只有 EBUSY 才锁存 g_worker_saw_ebusy，再发布 waiting 并普通 lock。
 * driver 观测的是这个 EBUSY 尝试之后的 waiting 标志，不声称直接观测
 * 到 pthread_mutex_lock 已经字面阻塞。
 *
 * 证明链：握手前主线程已确认全部 worker 的有界 fresh 阶段完成
 * （progress==PHASE_B_KEYS）；driver 从发布 in_cs 之前到观测 waiting
 * 之后持续持有 S。互斥性保证 in_cs==1 期间 S 的唯一持有者是 driver
 * （其它 heartbeat 即使也定址到 S，也只能在同一 mutex 后等待）。故
 * EBUSY 证明 worker 的尝试时刻确实落在 driver 的轮换临界区内。
 *
 * 不可约残余：纯 pthreads 无法消除 store(waiting)→mutex_lock 之间的
 * 抢占窗口，因此不能证明阻塞调用字面睡眠过；但任意调度下 worker 的
 * 本次 check 都被同一 mutex 顺序化在 driver 释放 S 之后。该顺序化边
 * 加 EBUSY 时刻证据就是复审处方认可的收敛点。双方没有第二把锁或反向
 * 依赖，60s wall watchdog 仍兜底异常路径。 */
static uint32_t g_contention_shard = MIERU_REPLAY_SHM_SHARDS;
static atomic_int g_driver_in_cs = 0;
static atomic_int g_worker_waiting = 0;
static atomic_int g_worker_saw_ebusy = 0;
static atomic_int g_handshake_observed = 0;
static atomic_int g_worker_contended_dup = 0;

/* 同一锁表由所有独立描述符引用；调用方角色是线程局部的，避免把测试
 * 观测字段塞进生产布局或改变 src/mieru_replay_shm.c/.h。 */
static _Thread_local int t_driver_handshake_lock = 0;
static _Thread_local int t_worker0_heartbeat_lock = 0;
static _Thread_local int t_worker_waited_for_driver = 0;

static void mutex_lock_cb(void *ctx) {
#ifdef MIERU_REPLAY_CONC_NOOP_LOCKS
    (void)ctx;
#else
    pthread_mutex_t *m = (pthread_mutex_t *)ctx;
    uint32_t shard = (uint32_t)(m - g_mutexes);

    if (t_worker0_heartbeat_lock && shard == g_contention_shard) {
        /* trylock 循环先堵住窄死锁反例：worker 初读 in_cs==0，driver
         * 随即抢到 mutex 并置 1，而 worker 已在普通 lock 内睡眠、来不
         * 及发布 waiting。acquire 一旦读到 1，则必须先取得 EBUSY 硬
         * 证据，再按 waiting→lock 顺序接受 mutex 顺序化。 */
        for (;;) {
            if (atomic_load_explicit(&g_driver_in_cs,
                                     memory_order_acquire) == 1) {
                int rc = pthread_mutex_trylock(m);

                if (rc == EBUSY) {
                    atomic_store_explicit(&g_worker_saw_ebusy, 1,
                                          memory_order_release);
                    t_worker_waited_for_driver = 1;
                    atomic_store_explicit(&g_worker_waiting, 1,
                                          memory_order_release);
                    pthread_mutex_lock(m);
                    atomic_store_explicit(&g_worker_waiting, 0,
                                          memory_order_release);
                    return;
                }

                printf("FAIL worker 0: contention shard trylock rc=%d, "
                       "want EBUSY\n", rc);
                record_fail();
                if (rc == 0) {
                    /* trylock 已持锁；保留 lock 回调的所有权契约。 */
                    return;
                }

                /* 异常 errno：不锁存 EBUSY 证据，但发布 waiting 让 driver
                 * 能收口；全局 failures 与 A3c 硬断言会保持本次运行为
                 * 红，普通 lock 只用于维持回调的锁所有权契约。 */
                atomic_store_explicit(&g_worker_waiting, 1,
                                      memory_order_release);
                pthread_mutex_lock(m);
                atomic_store_explicit(&g_worker_waiting, 0,
                                      memory_order_release);
                return;
            }
            if (pthread_mutex_trylock(m) == 0) {
                return;
            }
            sched_yield();
        }
    }

    pthread_mutex_lock(m);
    if (t_driver_handshake_lock && shard == g_contention_shard) {
        /* mutex 已在本线程手中；发布 in_cs 后 worker 的 trylock 必须
         * 返回 EBUSY，且唯一持有者就是本 driver。 */
        atomic_store_explicit(&g_now_sec, INTERVAL_SEC,
                              memory_order_release);
        atomic_store_explicit(&g_driver_in_cs, 1, memory_order_release);
        while (atomic_load_explicit(&g_worker_waiting,
                                    memory_order_acquire) == 0) {
            sched_yield(); /* 60s wall watchdog 兜底 worker 异常退出 */
        }
        atomic_store_explicit(&g_handshake_observed, 1,
                              memory_order_release);
    }
#endif
}

static void mutex_unlock_cb(void *ctx) {
#ifdef MIERU_REPLAY_CONC_NOOP_LOCKS
    (void)ctx;
#else
    pthread_mutex_t *m = (pthread_mutex_t *)ctx;
    uint32_t shard = (uint32_t)(m - g_mutexes);

    if (t_driver_handshake_lock && shard == g_contention_shard) {
        /* 逐字契约：离开临界区前先撤销 in_cs，再释放真实 mutex。 */
        atomic_store_explicit(&g_driver_in_cs, 0, memory_order_release);
    }
    pthread_mutex_unlock(m);
#endif
}

/* 驱动 epoch/受控生命周期保留作相位进度编排；跨线程同-shard 覆盖
 * 证据由上面的 EBUSY 尝试与同一 mutex 顺序化边共同提供。 */
static atomic_int g_drive_epoch = 0;
static atomic_int g_rotation_done = 0;

/* ---- worker ---- */

typedef struct {
    void *block;
    size_t shm_size;
    uint32_t tid;
    uint64_t lo_base;      /* key 命名空间：lo = lo_base + tid */
    uint64_t hi_seed_base; /* sm64 输入偏移：hi = sm64(base + i*N_THREADS + tid) */
    uint64_t nkeys;
    pthread_barrier_t *bar; /* 非 NULL：open 后先过屏障再放行负载 */
    int heartbeat;          /* 相位 B：有界 fresh 阶段后进入 heartbeat
                             * 循环（退出看 rotation_done，epoch 内完
                             * 整 check 计 epoch_checks） */
    atomic_ulong progress;  /* fresh 阶段已完成的 key 数（主线程进度
                             * 观测用） */
    atomic_ulong epoch_checks; /* 完整落在 drive_epoch 内的 heartbeat
                             * check 数（overlap 证据，修复轮 3 Major 1） */
    int ok;                 /* 本 worker 严格断言全过 = 1 */
} worker_arg_t;

/* 断言 1 载体。fresh 阶段：每个唯一 key 连续两次 check，第一次必 0
 * （新）、第二次必 1（判重）。两次之间允许并发单轮换介入——旧 key
 * 转 previous 半区仍判重（且晋升后入新 current），不影响第二次的 1
 * （本测试相位 B 只推进到单轮换窗口；双过期会合法破坏第二次断言，
 * 故只在串行场景 B 精确核验）。
 * heartbeat 阶段（相位 B 专属）：复用 0 号 fresh key 循环 check 至
 * rotation_done，恒必 1（同签名空标签判重在轮换前后都成立）；不再
 * 插入任何新 key——其 shard 轮换时最多晋升一次（fill 成本 ≤1）。容量
 * 轮换在本夹具的统计余量下应极少发生；是否发生由 generation 快照和
 * 断言决定，而不是由注释作确定性保证。 */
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

    /* 有界 fresh 阶段：固定 nkeys 个唯一 key，每个严格"首查 0、次查
     * 1"。sm64 双射 + i*N_THREADS+tid 跨步播种：任意迭代次数下各
     * worker key 两两唯一。 */
    for (i = 0; i < a->nkeys; i++) {
        uint64_t lo = a->lo_base + (uint64_t)a->tid;
        uint64_t hi = sm64(a->hi_seed_base + i * (uint64_t)N_THREADS +
                           (uint64_t)a->tid);
        uint64_t now;
        int r1;
        int r2;

        memcpy(key, &lo, 8);
        memcpy(key + 8, &hi, 8);
        now = atomic_load_explicit(&g_now_sec, memory_order_relaxed);
        r1 = mieru_replay_shm_check(t, key, MIERU_REPLAY_EMPTY_TAG, now);
        if (r1 != 0) {
            printf("FAIL worker %u: key #%llu first check %d, want 0\n",
                   a->tid, (unsigned long long)i, r1);
            record_fail();
            a->ok = 0;
            mieru_replay_shm_close(t);
            return NULL; /* fail fast：记 failures 后退出，不假绿 */
        }
        now = atomic_load_explicit(&g_now_sec, memory_order_relaxed);
        r2 = mieru_replay_shm_check(t, key, MIERU_REPLAY_EMPTY_TAG, now);
        if (r2 != 1) {
            printf("FAIL worker %u: key #%llu second check %d, want 1\n",
                   a->tid, (unsigned long long)i, r2);
            record_fail();
            a->ok = 0;
            mieru_replay_shm_close(t);
            return NULL;
        }
        atomic_store_explicit(&a->progress, (unsigned long)(i + 1),
                              memory_order_release);
    }

    /* heartbeat 阶段：专用 heartbeat key = 自己的 0 号 fresh key。每
     * 次迭代先读 epoch（acquire）再 check 再复读 epoch：e0==e1==1 代
     * 表这次完整 check 落在 drive_epoch 内（进度编排证据）。worker 0
     * 额外用线程局部角色标记本次 S-lock 调用；若锁回调取得 driver
     * 临界区内的 EBUSY 证据，则本次 check 的返回值单独锁存为硬断言。 */
    if (a->heartbeat) {
        uint64_t lo = a->lo_base + (uint64_t)a->tid;
        uint64_t hi = sm64(a->hi_seed_base + (uint64_t)a->tid); /* i=0 */

        memcpy(key, &lo, 8);
        memcpy(key + 8, &hi, 8);
        for (;;) {
            uint64_t e0;
            uint64_t e1;
            uint64_t now;
            int r;

            if (atomic_load_explicit(&g_rotation_done,
                                     memory_order_acquire)) {
                break;
            }
            e0 = atomic_load_explicit(&g_drive_epoch,
                                      memory_order_acquire);
            now = atomic_load_explicit(&g_now_sec, memory_order_acquire);
            t_worker_waited_for_driver = 0;
            t_worker0_heartbeat_lock = (a->tid == 0);
            r = mieru_replay_shm_check(t, key, MIERU_REPLAY_EMPTY_TAG,
                                       now);
            t_worker0_heartbeat_lock = 0;
            if (t_worker_waited_for_driver && r == 1) {
                atomic_store_explicit(&g_worker_contended_dup, 1,
                                      memory_order_release);
            }
            t_worker_waited_for_driver = 0;
            if (r != 1) {
                printf("FAIL worker %u: heartbeat key check %d, want 1\n",
                       a->tid, r);
                record_fail();
                a->ok = 0;
                mieru_replay_shm_close(t);
                return NULL; /* 断言失败：记 failures 后退出，不假绿 */
            }
            e1 = atomic_load_explicit(&g_drive_epoch,
                                      memory_order_acquire);
            if (e0 == 1 && e1 == 1) {
                atomic_fetch_add_explicit(&a->epoch_checks, 1,
                                          memory_order_relaxed);
            }
        }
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

/* 对单个 shard 发起一次定向驱动 check（sm64 双射 + shard_of 筛选造
 * 定向 key，期望 ~64 次尝试命中），随后持注入锁读 gen 核验期望代—
 * —并发相位下 worker 可能正在写该 shard，无锁读会构成数据竞争；持
 * 锁读既是 TSAN 干净点，也是"轮换确实发生"的真实观测。驱动 key 必
 * 须全新（lo=0xffff0000+i 命名空间与 worker/probe/负载 key 均不重
 * 叠），否则会先被判重而拿不到插入位（空标签同签名恒拒）。
 * handshake 非 0 时，仅这一次 check 把当前线程标记为 S 的握手 driver；
 * lock/unlock 回调据此把观测严格绑定到 check 自身的临界区。返回 1 =
 * {driver check==0 且 gen==want_gen}，0 = 不符（调用方以真实计数断言，
 * 仅全数达标才打印 ok）。 */
static int drive_one_shard(mieru_replay_shm_t *tm, void *block,
                           uint64_t bps, uint64_t seed, uint32_t idx,
                           uint64_t now, uint8_t want_gen,
                           const char *phase, int handshake, uint64_t *ck) {
    uint8_t dk[16];
    uint64_t dlo = 0xffff0000u + idx;
    uint64_t dhi = 0;
    struct shm_shard *s = shard_base(block, bps, idx);
    int found = 0;
    int shard_ok = 1;
    int r;
    uint8_t g;

    while (!found) {
        dhi = sm64(++(*ck) ^ (0x5eed000000000000ULL | idx));
        memcpy(dk, &dlo, 8);
        memcpy(dk + 8, &dhi, 8);
        if (shard_of(seed, dk) == idx) {
            found = 1;
        }
    }
    t_driver_handshake_lock = handshake;
    r = mieru_replay_shm_check(tm, dk, MIERU_REPLAY_EMPTY_TAG, now);
    t_driver_handshake_lock = 0;
    if (r != 0) {
        printf("FAIL A3:%s rotation driver shard %u got %d\n", phase, idx,
               r);
        record_fail();
        shard_ok = 0;
    }
    g_locks[idx].lock(g_locks[idx].ctx);
    g = s->gen;
    g_locks[idx].unlock(g_locks[idx].ctx);
    if (g != want_gen) {
        printf("FAIL A3:%s shard %u gen %u, want %u\n", phase, idx,
               (unsigned)g, (unsigned)want_gen);
        record_fail();
        shard_ok = 0;
    }
    sched_yield(); /* 让出时间片，放大与并发 worker 的交错窗口 */
    return shard_ok;
}

/* 驱动全部 64 shard 各自独立触发其轮换语义（check 入口最先判轮换，
 * 逐 shard 互不影响）。返回达标 shard 数。串行场景用。 */
static uint32_t drive_rotation(mieru_replay_shm_t *tm, void *block,
                               uint64_t bps, uint64_t seed, uint64_t now,
                               uint8_t want_gen, const char *phase,
                               uint64_t *ck) {
    uint32_t i;
    uint32_t ok_cnt = 0;
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        ok_cnt += (uint32_t)drive_one_shard(tm, block, bps, seed, i, now,
                                            want_gen, phase, 0, ck);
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

    printf("lock kind: %s (%d threads x %u+%u fresh keys, 2 checks each; "
           "phase-B bounded fresh + heartbeat)\n", LOCK_KIND, N_THREADS,
           PHASE_A_KEYS, PHASE_B_KEYS);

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
     * 假时钟锁死 now=0（expire_sec[0]=0，`0 > 0` 为假，不发生到期轮换；
     * 容量轮换是否发生不能仅由统计期望排除，下面的 gen/fill 快照提供
     * 运行时证据）。 */
    for (i = 0; i < N_THREADS; i++) {
        args[i].block = block;
        args[i].shm_size = shm_size;
        args[i].tid = i;
        args[i].lo_base = 0;
        args[i].hi_seed_base = 0;
        args[i].nkeys = PHASE_A_KEYS;
        args[i].bar = NULL;
        args[i].heartbeat = 0;
        atomic_store_explicit(&args[i].progress, 0, memory_order_relaxed);
        atomic_store_explicit(&args[i].epoch_checks, 0,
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
     * 修复轮 5 在有界 fresh + heartbeat + epoch 编排上新增 EBUSY 硬
     * 证据。主线程严格按序：barrier → 等全部 worker 完成 fresh 进入
     * heartbeat → 持锁记录 gen_before[64]（全 0）→ 对 worker 0 的
     * heartbeat shard S 执行带观测 driver check（worker 在同一 S mutex
     * 上取得 EBUSY，再发布 waiting）→ 硬断言证据与 worker 返回 1 →
     * 开启 epoch 并确认全 worker 继续推进 → 驱动其余 shard →
     * rotation_done → join。 */
    if (pthread_barrier_init(&bar, NULL, N_THREADS + 1) != 0) {
        printf("FAIL setup: barrier init\n");
        return 1;
    }
    atomic_store_explicit(&g_now_sec, 0, memory_order_relaxed);
    atomic_store_explicit(&g_drive_epoch, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rotation_done, 0, memory_order_relaxed);
    atomic_store_explicit(&g_driver_in_cs, 0, memory_order_relaxed);
    atomic_store_explicit(&g_worker_waiting, 0, memory_order_relaxed);
    atomic_store_explicit(&g_worker_saw_ebusy, 0, memory_order_relaxed);
    atomic_store_explicit(&g_handshake_observed, 0, memory_order_relaxed);
    atomic_store_explicit(&g_worker_contended_dup, 0,
                          memory_order_relaxed);
    {
        uint8_t heartbeat_key[16];
        uint64_t lo = 0x100u; /* worker 0: lo_base + tid */
        uint64_t hi = sm64(0x40000000ULL); /* worker 0: i=0, tid=0 */

        memcpy(heartbeat_key, &lo, 8);
        memcpy(heartbeat_key + 8, &hi, 8);
        g_contention_shard = shard_of(seed, heartbeat_key);
        printf("controlled contention shard: %u (worker 0 heartbeat)\n",
               g_contention_shard);
    }
    for (i = 0; i < N_THREADS; i++) {
        args[i].block = block;
        args[i].shm_size = shm_size;
        args[i].tid = i;
        args[i].lo_base = 0x100u;
        args[i].hi_seed_base = 0x40000000ULL;
        args[i].nkeys = PHASE_B_KEYS;
        args[i].bar = &bar;
        args[i].heartbeat = 1;
        atomic_store_explicit(&args[i].progress, 0, memory_order_relaxed);
        atomic_store_explicit(&args[i].epoch_checks, 0,
                              memory_order_relaxed);
        args[i].ok = 1;
        if (pthread_create(&th[i], NULL, worker, &args[i]) != 0) {
            printf("FAIL setup: pthread_create %u\n", i);
            return 1;
        }
    }
    /* 1. barrier 确认全部 worker 已启动；逐 worker 等完整有界 fresh
     *    阶段结束。这样 driver 持有 S 后，worker 0 不会因 fresh key
     *    先阻塞而无法发布 waiting；它只会在 heartbeat 循环重复 S。 */
    pthread_barrier_wait(&bar);
    for (i = 0; i < N_THREADS; i++) {
        while (atomic_load_explicit(&args[i].progress,
                                    memory_order_acquire) < PHASE_B_KEYS) {
            sched_yield();
        }
    }
    {
        uint8_t gen_before[MIERU_REPLAY_SHM_SHARDS];
        uint32_t driven = 0;
        int all_zero = 1;
        int handshake_seen;

        /* 2. gen_before：持各 shard 锁读，期望全 0——受控窗口开启前
         *    无任何轮换的直接运行时证据。均匀 hash 下的容量余量见 BPS
         *    宏注释，但它是统计估计；假时钟仍为 0 只排除到期轮换。 */
        for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
            struct shm_shard *s = shard_base(block, BPS, i);
            g_locks[i].lock(g_locks[i].ctx);
            gen_before[i] = s->gen;
            g_locks[i].unlock(g_locks[i].ctx);
            if (gen_before[i] != 0) {
                all_zero = 0;
            }
        }
        check_true("A3c: no shard rotated before controlled window "
                   "(gen_before all 0)", all_zero);

        /* 3. 先驱动指定 S。driver 的 lock 回调取得 S mutex 后才发布
         *    now=5 / driver_in_cs，并持锁等 worker 0 先在同一 mutex 上
         *    取得 EBUSY 证据、再发布 worker_waiting。回调返回后，这个
         *    正常 check 在仍持锁时执行 gen 0→1 轮换；unlock 前先清
         *    driver_in_cs。 */
        c = 0;
        driven += (uint32_t)drive_one_shard(
            tm, block, BPS, seed, g_contention_shard, INTERVAL_SEC, 1,
            "cS", 1, &c);
        check_int("A3c: contention shard gen 0->1 under driver lock",
                  (long long)driven, 1);

        /* g_worker_saw_ebusy 是尝试时刻落在 driver 临界区的硬证据；
         * worker_waiting 是随后发布的瞬时状态，driver 只把对此标志的
         * 实际观测锁存到 handshake_observed，不声称直接观测到 blocked。
         * 真实握手后再等 worker 返回，单独断言该次 heartbeat check==1
         * （单轮换保留 previous 窗口）。no-op 红跑没有握手，直接以三
         * 个断言 FAIL，不在这里无界等待。 */
        handshake_seen = atomic_load_explicit(&g_handshake_observed,
                                              memory_order_acquire);
        check_true("A3c: worker 0 found contention shard busy under driver "
                   "lock (EBUSY evidence)", atomic_load_explicit(
                       &g_worker_saw_ebusy, memory_order_acquire) == 1);
        check_true("A3c: driver observed worker 0 waiting on same shard lock "
                   "after EBUSY attempt", handshake_seen);
        if (handshake_seen) {
            while (atomic_load_explicit(&g_worker_contended_dup,
                                        memory_order_acquire) == 0 &&
                   atomic_load_explicit(&failures,
                                        memory_order_relaxed) == 0) {
                sched_yield(); /* 60s wall watchdog 兜底 */
            }
        }
        check_true("A3c: contended worker heartbeat remained duplicate "
                   "after rotation", atomic_load_explicit(
                       &g_worker_contended_dup, memory_order_acquire));
        check_int("A3c: driver left contention critical section",
                  atomic_load_explicit(&g_driver_in_cs,
                                       memory_order_acquire), 0);

        /* no-op 变体不会在 lock 回调发布时钟；在握手断言已经失败后补发
         * 仅用于让原红绿竞态继续完整运行。正常 mutex 路径这里是幂等。 */
        atomic_store_explicit(&g_now_sec, INTERVAL_SEC,
                              memory_order_release);

        /* 4. epoch 只作其余 worker 的进度编排：它不再承担临界区重叠
         *    证明。每个 worker 都在 rotation_done 前继续 heartbeat。 */
        atomic_store_explicit(&g_drive_epoch, 1, memory_order_release);
        for (i = 0; i < N_THREADS; i++) {
            while (atomic_load_explicit(&args[i].epoch_checks,
                                        memory_order_acquire) == 0) {
                sched_yield();
            }
        }
        {
            int all_epoch = 1;
            for (i = 0; i < N_THREADS; i++) {
                if (atomic_load_explicit(&args[i].epoch_checks,
                                         memory_order_acquire) == 0) {
                    all_epoch = 0;
                }
            }
            check_true("A3c: every worker completed a full heartbeat "
                       "check inside drive epoch", all_epoch);
        }

        /* 5. 驱动 S 以外的 63 个 shard。gen_before 全 0、时钟仅推进到
         *    单轮换窗口；最终每 shard 必停在 gen 1。指定 S 的 eager
         *    clear/gen/fill/expire 写路径已由上面的同锁握手证明与
         *    worker check 发生真实竞争，其余 shard 代码路径同构。 */
        for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
            if (i == g_contention_shard) {
                continue;
            }
            driven += (uint32_t)drive_one_shard(
                tm, block, BPS, seed, i, INTERVAL_SEC, 1, "c", 0, &c);
        }
        check_int("A3c: shards observed rotated to gen 1 in controlled "
                  "drive", (long long)driven, MIERU_REPLAY_SHM_SHARDS);

        /* 6. 放行 worker 退出。 */
        atomic_store_explicit(&g_rotation_done, 1, memory_order_release);
    }
    for (i = 0; i < N_THREADS; i++) {
        pthread_join(th[i], NULL);
    }
    pthread_barrier_destroy(&bar);

    /* 收尾断言：严格判定（fresh 首 0 次 1 + heartbeat 恒 1）在并发
     * 轮换相位同样全过；全部 worker 恰好跑满有界 fresh 下限；全部
     * shard 停在 gen==1（单轮换恰好一次）；条目数落在构造上下界内。 */
    {
        int all_ok = 1;
        uint32_t gen1 = 0;
        uint64_t total_fill = 0;
        for (i = 0; i < N_THREADS; i++) {
            if (!args[i].ok) {
                all_ok = 0;
            }
        }
        check_true("A1b: per-key first-fresh/second-dup + heartbeat key "
                   "stayed dup (concurrent rotation phase)", all_ok);
        check_int("A3c: all workers completed bounded fresh phase",
                  (long long)total_progress(args, N_THREADS),
                  (long long)N_THREADS * PHASE_B_KEYS);
        for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
            struct shm_shard *s = shard_base(block, BPS, i);
            if (s->gen == 1) {
                gen1++;
            }
            total_fill += s->fill;
        }
        check_int("A3c: all shards at gen 1 after concurrent phase",
                  (long long)gen1, MIERU_REPLAY_SHM_SHARDS);
        /* 条目数上下界（fill 只计 current 半区插入数且轮换时清零，
         * 相位 A 的 200k 条目全部留在 previous 半区不计入）：
         *   下界 64——每个驱动探测 key 恰在其 shard 轮换后插入 gen-1
         *          current 一次；
         *   上界 8×PHASE_B_KEYS+64——每个相位 B fresh key 在 gen-1
         *          current 中至多占 1 槽（轮换后首查插入，或轮换跨
         *          其两次检查时的 ≤1 次晋升插入；同代二次查 current
         *          命中不再插入——heartbeat key 的 ≤1 次晋升已含于此
         *          界），外加 64 个驱动探测 key。 */
        check_true("A3c: entry count within constructed bounds",
                   total_fill >= MIERU_REPLAY_SHM_SHARDS &&
                       total_fill <= (uint64_t)N_THREADS * PHASE_B_KEYS +
                                         MIERU_REPLAY_SHM_SHARDS);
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
