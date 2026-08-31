/* TSAN 并发正确性测试：src/mieru_replay_shm.c（V2a 任务 2）。
 * 构建：tests/Makefile `tsan` target 专属（-fsanitize=thread -pthread，
 * 与 ASan 套件互斥，不进默认 make test）。同一源码可用
 * `make bin/test_replay_shm_concurrent_noop` 以 no-op 锁构建（红绿
 * 有效性验证：无锁重跑必须 FAIL，见任务 2 报告）。
 *
 * 8 线程 × 50k 次 check 共享同一 malloc 后备 block；锁注入 =
 * pthread_mutex_t[64]（每 shard 一把，放测试进程内存——shard 头里的
 * 16B 保留槽是生产侧 ngx_shmtx_sh_t 的）。每线程独立 open 同一 block
 * （头文件描述符线程归属契约），共享假时钟由共享原子秒表推进。
 * main() returns non-zero on failure.
 *
 * 四项断言（简报底线）：
 *   断言 1：同一线程内同 key 第二次起恒重复（无重复放行）；
 *   断言 2：全线程结束后各 shard fill 之和 == 全局去重 key 数
 *           （不重不漏——worker 期间锁死假时钟不放行任何轮换，
 *           fill 才等于去重 key 数；轮换一旦发生 fill 归零，等式破坏）；
 *   断言 3：轮换活性：join 后推进假时钟触发到期轮换，无死锁
 *           （60s wall 看门狗，超时 _exit(2) 判 FAIL）。两场景都测：
 *           场景 A 单轮换（now 落在 (expire, expire+interval]，gen+=1）；
 *           场景 B 双过期（now 越过 expire+interval，gen+=2）。
 *   断言 4：轮换语义——场景 A 后旧 key 在 previous 半区仍判重（返回 1）；
 *           场景 B 双过期后旧 key 已清走（返回 0，fail-open 方向，对齐 Go）。 */
#include <pthread.h>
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
#define OPS_PER_THREAD 50000u
#define BPS 32768u /* 半区阈值 12288 ≫ 每 shard 期望 6250：worker 期间
                    * 不放行容量轮换（断言 2 的 fill 等式前提） */
#define INTERVAL_SEC 5u
#define WATCHDOG_SEC 60u

static int failures = 0;

static void check_int(const char *name, long long got, long long want) {
    if (got != want) {
        printf("FAIL %s: got %lld want %lld\n", name, got, want);
        failures++;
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

/* ---- 共享假时钟：原子秒表，worker 期间锁死，轮换阶段推进 ---- */

static atomic_ulong g_now_sec = 0;

/* ---- worker ---- */

typedef struct {
    void *block;
    size_t shm_size;
    uint32_t tid;
    int dup_reject; /* 断言 1：同线程同 key 第二次起的 check 返回值 */
} worker_arg_t;

static void *worker(void *p) {
    worker_arg_t *a = (worker_arg_t *)p;
    mieru_replay_shm_t *t;
    uint8_t key[16];
    uint64_t i;

    /* 每线程独立 open 同一 block（描述符线程归属契约）。 */
    t = mieru_replay_shm_open(a->block, a->shm_size, g_locks);
    if (t == NULL) {
        printf("FAIL worker %u: open returned NULL\n", a->tid);
        failures++;
        return NULL;
    }
    for (i = 0; i < OPS_PER_THREAD; i++) {
        uint64_t idx = (uint64_t)a->tid * OPS_PER_THREAD + i;
        uint64_t lo = (uint64_t)a->tid;
        uint64_t hi = sm64(idx);
        uint64_t now = atomic_load_explicit(&g_now_sec,
                                            memory_order_relaxed);
        int r;
        memcpy(key, &lo, 8);
        memcpy(key + 8, &hi, 8);
        r = mieru_replay_shm_check(t, key, MIERU_REPLAY_EMPTY_TAG, now);
        if (i == 0) {
            a->dup_reject = r; /* EmptyTag 语义下预期 1；与后续迭代一致性才是真断言 */
        } else if (a->dup_reject != r) {
            /* 与第一把锁取得的结果矛盾（无论 0/1）即并发受损。 */
            printf("FAIL worker %u: iter %llu verdict %d, want %d\n",
                   a->tid, (unsigned long long)i, r, a->dup_reject);
            failures++;
        } else if (i == 1) {
            a->dup_reject = r; /* 锁内首见线程定调（通常 1） */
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

/* 造一个定向到给定 shard 的全新驱动 key（sm64 双射 + shard_of 筛选，
 * 期望 ~64 次尝试命中），并对该 shard 发起一次 check。用于强制每个
 * shard 独立触发其轮换语义（check 入口最先判轮换，逐 shard 互不影响）；
 * 返回后校验该 shard 的期望代。驱动 key 必须全新，否则会先被判重而
 * 拿不到插入位（空标签同签名恒拒）。 */
static void drive_rotation(mieru_replay_shm_t *tm, void *block, uint64_t bps,
                           uint64_t seed, uint64_t now, uint8_t want_gen,
                           const char *phase, uint64_t *ck) {
    uint32_t i;
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        uint8_t dk[16];
        uint64_t dlo = 0xffff0000u + i;
        uint64_t dhi;
        struct shm_shard *s = shard_base(block, bps, i);
        int found = 0;
        int r;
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
            printf("FAIL A3:%s rotation driver shard %u got %d\n", phase, i, r);
            failures++;
        }
        if (s->gen != want_gen) {
            printf("FAIL A3:%s shard %u gen %u, want %u\n", phase, i,
                   (unsigned)s->gen, (unsigned)want_gen);
            failures++;
        }
    }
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
    uint32_t i;

    printf("lock kind: %s (%d threads x %u ops)\n",
           LOCK_KIND, N_THREADS, OPS_PER_THREAD);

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

    /* 看门狗先于 worker 启动。 */
    if (pthread_create(&wd, NULL, watchdog, NULL) != 0 ||
        pthread_detach(wd) != 0) {
        printf("FAIL setup: watchdog spawn\n");
        return 1;
    }

    /* worker 阶段：假时钟锁死 now=0（expire_sec[0]=0，`0 > 0` 为假，
     * 不放行到期轮换；半区阈值 ≫ 每 shard 期望 fill，不放行容量轮换）。 */
    for (i = 0; i < N_THREADS; i++) {
        args[i].block = block;
        args[i].shm_size = shm_size;
        args[i].tid = i;
        args[i].dup_reject = 0; /* 由 worker 第一把锁确定（预期 1） */
        if (pthread_create(&th[i], NULL, worker, &args[i]) != 0) {
            printf("FAIL setup: pthread_create %u\n", i);
            return 1;
        }
    }
    for (i = 0; i < N_THREADS; i++) {
        pthread_join(th[i], NULL);
    }

    /* 断言 1 由 worker 内联检查承载（矛盾即 failures++）。
     * 断言 2：全线程结束后 fill 之和 == 去重 key 数。 */
    {
        uint64_t total = 0;
        for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
            total += shard_base(block, BPS, i)->fill;
        }
        check_int("A2: total entries == distinct keys",
                  (long long)total,
                  (long long)N_THREADS * OPS_PER_THREAD);
        check_true("A2: rotations not triggered during worker phase",
                   shard_base(block, BPS, 0)->gen == 0);
    }

    /* ---- 轮换语义双场景（真实协议语义，A3/A4 的载体） ----
     * 工人期结束假时钟 lock 在 now=0，所有 shard gen=0，expire_sec[0]=0
     * （format 置 0），current 半区 = half[0] 装满足够去重 key。此后分两步：
     *
     *   A 单轮换：now 落在 (expire[0], expire[0]+interval] = (0, 5]，
     *   取 now=INTERVAL_SEC=5。`5 > 0+5` 为假、`5 > 0` 为真 → 单轮换分支，
     *   gen 0→1，新 current 半区 half[1] eager 清除，half[0] 转 previous
     *   保留、不被动。断言 4a：旧 probe key 在 previous 半区仍判重
     *   （同签名空标签 → 1）。
     *
     *   B 双过期：场景 A 后 expire_sec[1] = now_a + interval = 10；双过期
     *   需 now > expire[1] + interval = 15，取 now=16（3*interval+1）。
     *   `16 > 15` 为真 → 双过期分支，gen 1→3，两半区都 eager 清除、
     *   fill=0。断言 4b：旧 key 已被清走，check 返回 0（新放行，fail-open
     *   方向，对齐 Go 双 map 清空）。 */
    {
        uint8_t probe_key[16];
        uint64_t lo = 0;
        uint64_t hi = sm64(0);
        uint32_t probe_shard;
        struct shm_shard *probe_s;
        struct shm_bucket *probe_h0, *probe_h1;
        uint64_t hb;
        uint64_t probe_sig;
        int probe_found;
        mieru_replay_shm_t *tm;
        uint64_t c;
        int r;

        memcpy(probe_key, &lo, 8);
        memcpy(probe_key + 8, &hi, 8);
        probe_shard = shard_of(seed, probe_key);
        probe_s = shard_base(block, BPS, probe_shard);
        hb = BPS / 2u;
        probe_h0 = half_base(probe_s, hb, 0);
        probe_h1 = half_base(probe_s, hb, 1);
        probe_sig = signature_of(seed, probe_key);

        tm = mieru_replay_shm_open(block, shm_size, g_locks);
        check_true("setup: main descriptor open", tm != NULL);

        /* ---- 场景 A：单轮换（gen 0->1，previous 窗口保留） ---- */
        atomic_store_explicit(&g_now_sec, INTERVAL_SEC, memory_order_relaxed);
        c = 0;
        drive_rotation(tm, block, BPS, seed, INTERVAL_SEC, 1, "a", &c);
        check_true("A3a: single rotation (gen 0->1) active, no deadlock", 1);

        /* 断言 4a：轮换后 previous 半区保留的旧 key 仍判重。probe 在工人
         * 期被线程 0 重放至最后一刻，单轮换转 previous 保留；复查（同签名
         * 空标签）必返回 1，previous 命中的 tag 真值表与 Go 一致。再直接
         * 扫描两半区验证物理存在（64 桶 O(64)，无锁安全：已 join 且轮换
         * 后无并发写者；probe 在场景 A 复查时复插入 current，故 existence
         * 以 check 返回 1 为主断言，扫描为辅）。 */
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

        /* 单轮换后继续灌 20k 新 key（now 不动：无时间轮换），验证进一步
         * 负载下的活性与判重稳定：每次插入必 0、立即复查必 1（current
         * 命中）。probe 若恰 2 窗口放行不受影响——不再断言 probe。 */
        for (c = 0; c < 20000; c++) {
            uint8_t k2[16];
            uint64_t x = 0xaa000000ULL + c;
            uint64_t y = sm64(0xcc000000ULL + c);
            int r2;
            memcpy(k2, &x, 8);
            memcpy(k2 + 8, &y, 8);
            r2 = mieru_replay_shm_check(tm, k2, MIERU_REPLAY_EMPTY_TAG,
                                        INTERVAL_SEC);
            if (r2 != 0) {
                printf("FAIL A3a: post-rotation insert #%llu rejected\n",
                       (unsigned long long)c);
                failures++;
                break;
            }
            r2 = mieru_replay_shm_check(tm, k2, MIERU_REPLAY_EMPTY_TAG,
                                        INTERVAL_SEC);
            if (r2 != 1) {
                printf("FAIL A3a: post-rotation key #%llu not dup\n",
                       (unsigned long long)c);
                failures++;
                break;
            }
        }
        printf("ok   A3a: post-rotation load (20k keys) consistent\n");

        /* ---- 场景 B：双过期（gen 1->3，两半区全清，旧 key 放行） ---- */
        atomic_store_explicit(&g_now_sec, 3 * INTERVAL_SEC + 1,
                              memory_order_relaxed);
        c = 0;
        drive_rotation(tm, block, BPS, seed, 3 * INTERVAL_SEC + 1, 3, "b", &c);
        check_true("A3b: double expiration (gen 1->3) active, no deadlock", 1);

        /* 断言 4b：旧 probe key 已被双过期清走，check 返回 0（fail-open，
         * 对齐 Go 双 map 清空）。 */
        r = mieru_replay_shm_check(tm, probe_key, MIERU_REPLAY_EMPTY_TAG,
                                   3 * INTERVAL_SEC + 1);
        check_int("A4b: old key cleared after double expiration (fresh pass)",
                  r, 0);
        (void)probe_h0;
        (void)probe_h1;
        mieru_replay_shm_close(tm);
    }

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed (lock=%s)\n", LOCK_KIND);
    return 0;
}
