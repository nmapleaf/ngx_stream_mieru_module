/* mieru 共享内存防重放表核心（V2a，方案 A 两半区 eager 清除版）。
 * 语义与布局契约见 mieru_replay_shm.h。
 * 仅依赖 libc：无 nginx 头、无 libsodium、无 malloc 于 check 热路径
 * （唯一的运行期分配是 open() 的描述符）。
 *
 * 数据结构：64 shard 各自持有 bps（恒偶数）个 16B 桶，均分两个半区
 * （各 bps/2）：half[cur&1] 承载 current 代，half[(cur+1)&1] 承载
 * previous 代——Go 双 map 的空间物化。半区内部线性探测、同代同质、
 * 无墓碑；轮换时对新 current 半区 eager memset 0xFF（双过期则两半区
 * 都清），virgin 常存，lookup 遇 virgin 即停：单次 check 探测数
 * 恒 ≤ 3×(bps/2)，不存在全 shard 扫描的退化路径。
 *
 * check() 临界区内流程（对齐 Go IsDuplicate 的锁内顺序，轮换最先判）：
 *   1. now > expire_sec[cur] + interval → 双过期：gen += 2，两半区
 *      eager 清除，fill=0，expire_sec[新cur] = now + interval；
 *      否则 fill >= 半区阈值 || now > expire_sec[cur] → 轮换一代：
 *      gen += 1，新 current 半区 eager 清除，fill=0，写新截止。
 *   2. 查 current 半区：命中 → 按 tag 真值表返回（不插入）。
 *   3. 未命中：插入 current 半区首个 virgin 槽（signature/tag 先写，
 *      gen 最后发布），fill++；半区无 virgin 属理论不可达的防御分支
 *      （rotate-first 后新半区已清空 + 75% 阈值上界）→ fail-closed
 *      返回 1（对齐 v1 内部异常语义；审查修订：原 fail-open 改为拒）。
 *   4. 查 previous 半区：命中按真值表返回（条目已同时入 current，
 *      与 Go 的晋升语义一致），未命中返回 0。 */
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "mieru_replay_shm.h"

_Static_assert(MIERU_REPLAY_SHM_SHARDS == 64u, "shard selection assumes 64");
_Static_assert((MIERU_REPLAY_SHM_SHARDS & (MIERU_REPLAY_SHM_SHARDS - 1u)) == 0,
               "shard count must be a power of two for bitmask shard_of");

/* ---- 跨进程布局（改动即破坏 reload 继承与并发 worker 互认） ---- */

struct shm_header {
    uint32_t magic;
    uint32_t layout_version;
    uint32_t shard_count;
    uint32_t pad0; /* 对齐 u64 字段；恒 0 */
    uint64_t buckets_per_shard; /* 恒为偶数（两半区均分） */
    uint64_t expire_interval_sec;
    uint64_t seed;
};
_Static_assert(sizeof(struct shm_header) == MIERU_REPLAY_SHM_HEADER_BYTES,
               "header layout");

struct shm_shard {
    uint8_t lock_shm[MIERU_REPLAY_LOCK_SHM_BYTES]; /* 跨进程原子锁保留槽 */
    uint8_t gen;                                    /* 当前代 0..3 */
    uint8_t pad0[7];
    uint64_t expire_sec[4]; /* 按代标签索引的截止时刻 */
    uint32_t fill;          /* 当前代（current 半区）插入计数 */
    uint32_t pad1;           /* 恒 0 */
    /* buckets_per_shard 个 shm_bucket 紧随其后（不入结构体，手动定址），
     * 前 bps/2 为 half[0]，后 bps/2 为 half[1]。 */
};
_Static_assert(sizeof(struct shm_shard) == MIERU_REPLAY_SHM_SHARD_HEADER_BYTES,
               "shard header layout");

struct shm_bucket {
    uint64_t signature;
    uint32_t tag_hash;
    uint8_t gen; /* 0..3 = 代标签（防御性校验用）；0xFF = virgin */
    uint8_t pad[3];
};
_Static_assert(sizeof(struct shm_bucket) == MIERU_REPLAY_ENTRY_SIZE,
               "bucket layout");

#define SHM_BUCKET_VIRGIN 0xFFu
#define SHM_ALIGN 8u /* header/shard 含 u64 字段；块必须按此对齐 */
#define SHM_FIXED_BYTES \
    (MIERU_REPLAY_SHM_HEADER_BYTES + \
     MIERU_REPLAY_SHM_SHARDS * MIERU_REPLAY_SHM_SHARD_HEADER_BYTES) /* 4136 */

struct mieru_replay_shm {
    struct shm_header *hdr;      /* = block */
    size_t shm_size;
    uint64_t buckets_per_shard;  /* 与 header 一致（打开时缓存），恒偶数 */
    uint64_t expire_interval_sec;
    uint64_t seed;               /* 与 header 一致 */
    size_t threshold;            /* fill 轮换阈值 = (bps/2)*75/100 向下取整 */
    size_t shard_stride;         /* shard 头 + bps*16B */
    mieru_replay_lock_t *locks;  /* 调用方拥有 */
    uint64_t last_check_probes;  /* 诊断：最近一次 check 的桶探测数
                                  * （进程内描述符字段，不入共享布局） */
};

/* 每 worker 进程独立；共享的是 hdr 指向的 shm block，而非描述符。 */
static mieru_replay_shm_t *mieru_replay_shm_default;

/* ---- 哈希（复制自 v1 mieru_replay.c，种子来自 shm header） ---- */

/* 对齐 Go computeSignature：FNV-1a 64（种子字节先行混入）。 */
static uint64_t fnv1a64_seeded(uint64_t seed, const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    size_t i;
    for (i = 0; i < 8; i++) {
        h ^= (uint8_t)(seed >> (8 * i));
        h *= 1099511628211ULL;
    }
    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* splitmix64 finalizer：64 位双射全位 avalanche。 */
static uint64_t avalanche64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static uint64_t signature_of(uint64_t seed, const uint8_t key[16]) {
    return avalanche64(fnv1a64_seeded(seed, key, 16));
}

/* shard 取 signature 高 6 位（bps 为 2 的幂时与半区内 home 的低位取余
 * 天然不重叠；bps 非幂时低位取余混入高位，统计上仍均匀）。 */
static uint32_t shard_of(uint64_t seed, const uint8_t key[16]) {
    return (uint32_t)((signature_of(seed, key) >> 58) &
                      (MIERU_REPLAY_SHM_SHARDS - 1u));
}

/* ---- 块内定址 ---- */

static struct shm_shard *shard_base(const void *block, uint64_t bps,
                                    uint32_t idx) {
    const uint8_t *p = (const uint8_t *)block;
    return (struct shm_shard *)(p + MIERU_REPLAY_SHM_HEADER_BYTES +
                                (size_t)idx *
                                    (MIERU_REPLAY_SHM_SHARD_HEADER_BYTES +
                                     (size_t)bps * MIERU_REPLAY_ENTRY_SIZE));
}

static struct shm_bucket *shard_buckets(const struct shm_shard *s) {
    return (struct shm_bucket *)((const uint8_t *)s +
                                 MIERU_REPLAY_SHM_SHARD_HEADER_BYTES);
}

/* 半区定址：idx 0|1，半区容量 hb = bps/2。 */
static struct shm_bucket *half_base(const struct shm_shard *s, uint64_t hb,
                                    uint32_t idx) {
    return shard_buckets(s) + (size_t)idx * hb;
}

/* ---- 基本参数 ---- */

uint64_t mieru_replay_shm_buckets(size_t shm_size) {
    uint64_t avail;

    if (shm_size < SHM_FIXED_BYTES) {
        return 0;
    }
    avail = (uint64_t)(shm_size - SHM_FIXED_BYTES) /
            (MIERU_REPLAY_SHM_SHARDS * MIERU_REPLAY_ENTRY_SIZE);
    if (avail < MIERU_REPLAY_SHM_MIN_BUCKETS) {
        return 0;
    }
    return avail & ~1ull; /* 恒偶数：两半区均分 */
}

/* 从 /dev/urandom 读 8 字节种子。短读、读到 0 均返回 -1
 * ——fail-closed，不提供时间/地址等可预测回退（沿用 v1）。 */
static int shm_read_seed(uint64_t *out) {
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
    return *out != 0 ? 0 : -1;
}

/* 块基本合法性（两种 format 模式与 open 共用）。 */
static int shm_block_ok(const void *block, size_t shm_size, uint64_t *bps_out) {
    uint64_t bps;

    if (block == NULL || (((uintptr_t)block & (SHM_ALIGN - 1u)) != 0)) {
        return -1; /* 必须 8 字节对齐（header/shard 内有 u64 字段） */
    }
    bps = mieru_replay_shm_buckets(shm_size);
    if (bps == 0) {
        return -1;
    }
    if (bps_out != NULL) {
        *bps_out = bps;
    }
    return 0;
}

/* header 一致性校验（不改动块内容）。bps 由 size 推导后与块内比对。 */
static int shm_validate(const void *block, size_t shm_size,
                        uint64_t expire_interval_sec,
                        uint64_t *bps_out, uint64_t *interval_out,
                        uint64_t *seed_out) {
    const struct shm_header *h = (const struct shm_header *)block;
    uint64_t bps;

    if (shm_block_ok(block, shm_size, &bps) != 0) {
        return -1;
    }
    if (h->magic != MIERU_REPLAY_SHM_MAGIC ||
        h->layout_version != MIERU_REPLAY_SHM_VERSION ||
        h->shard_count != MIERU_REPLAY_SHM_SHARDS ||
        h->buckets_per_shard != bps ||
        h->expire_interval_sec != expire_interval_sec ||
        h->seed == 0) {
        return -1;
    }
    if (bps_out != NULL) {
        *bps_out = bps;
    }
    if (interval_out != NULL) {
        *interval_out = h->expire_interval_sec;
    }
    if (seed_out != NULL) {
        *seed_out = h->seed;
    }
    return 0;
}

int mieru_replay_shm_format(void *block, size_t shm_size,
                            uint64_t expire_interval_sec, int initialize) {
    struct shm_header *h;
    uint64_t bps;
    uint64_t seed;
    uint32_t i;

    if (expire_interval_sec == 0) {
        return -1; /* 对齐 Go panic，不静默接受非法参数 */
    }
    if (shm_block_ok(block, shm_size, &bps) != 0) {
        return -1;
    }
    if (!initialize) {
        return shm_validate(block, shm_size, expire_interval_sec,
                            NULL, NULL, NULL);
    }

    if (shm_read_seed(&seed) != 0) {
        return -1; /* fail-closed，无弱回退 */
    }

    h = (struct shm_header *)block;
    h->magic = MIERU_REPLAY_SHM_MAGIC;
    h->layout_version = MIERU_REPLAY_SHM_VERSION;
    h->shard_count = MIERU_REPLAY_SHM_SHARDS;
    h->pad0 = 0;
    h->buckets_per_shard = bps;
    h->expire_interval_sec = expire_interval_sec;
    h->seed = seed;
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        struct shm_shard *s = shard_base(block, bps, i);
        struct shm_bucket *b = shard_buckets(s);
        memset(s->lock_shm, 0, sizeof(s->lock_shm)); /* 锁槽归装配方 */
        s->gen = 0;
        memset(s->pad0, 0, sizeof(s->pad0));
        memset(s->expire_sec, 0, sizeof(s->expire_sec));
        s->fill = 0;
        s->pad1 = 0;
        memset(b, 0xFF, (size_t)bps * sizeof(struct shm_bucket)); /* virgin */
    }
    return 0;
}

mieru_replay_shm_t *mieru_replay_shm_open(void *block, size_t shm_size,
                                          mieru_replay_lock_t *locks) {
    mieru_replay_shm_t *t;
    struct shm_header *h;
    uint64_t bps;
    uint64_t interval;
    uint32_t i;

    if (locks == NULL) {
        return NULL; /* 锁表必填：多 worker 数据竞争静默化不可接受 */
    }
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        if (locks[i].lock == NULL || locks[i].unlock == NULL) {
            return NULL; /* 装配残缺 fail-fast，不悄悄退化为无锁 */
        }
    }
    /* open 不带 interval 参数：校验块内自洽（interval 非 0、与 size
     * 推导的 bps 与 header 一致）；"interval 是否符合调用方预期"由
     * format(initialize=0) 在装配链上把关。 */
    if (shm_block_ok(block, shm_size, &bps) != 0) {
        return NULL;
    }
    h = (struct shm_header *)block;
    if (h->magic != MIERU_REPLAY_SHM_MAGIC ||
        h->layout_version != MIERU_REPLAY_SHM_VERSION ||
        h->shard_count != MIERU_REPLAY_SHM_SHARDS ||
        h->buckets_per_shard != bps || h->seed == 0 ||
        h->expire_interval_sec == 0) {
        return NULL; /* interval==0 非法（对齐 format 拒绝，审查修订） */
    }
    interval = h->expire_interval_sec;

    t = calloc(1, sizeof(*t));
    if (t == NULL) {
        return NULL;
    }
    t->hdr = h;
    t->shm_size = shm_size;
    t->buckets_per_shard = bps;
    t->expire_interval_sec = interval;
    t->seed = h->seed;
    t->threshold = (size_t)((bps / 2u) * MIERU_REPLAY_MAX_LOAD_PCT / 100u);
    t->shard_stride = MIERU_REPLAY_SHM_SHARD_HEADER_BYTES +
                      (size_t)bps * MIERU_REPLAY_ENTRY_SIZE;
    t->locks = locks;
    t->last_check_probes = 0;
    return t;
}

void mieru_replay_shm_close(mieru_replay_shm_t *t) {
    free(t); /* 只释放描述符；块与 locks 归调用方 */
}

void mieru_replay_shm_set_default(mieru_replay_shm_t *t) {
    mieru_replay_shm_default = t;
}

int mieru_replay_shm_is_dup(const uint8_t key[16], uint32_t tag_hash,
                            uint64_t now_sec) {
    if (mieru_replay_shm_default == NULL) {
        return 0;
    }
    return mieru_replay_shm_check(mieru_replay_shm_default, key, tag_hash,
                                  now_sec);
}

/* ---- check ---- */

/* tag 真值表（replay.go:112-128 逐字对齐，勿"修正"）：
 * 任一侧为 EmptyTag → 重复；非空相等 → 放行；非空不等 → 重复。 */
static int tag_verdict(uint32_t existing_tag, uint32_t tag) {
    if (existing_tag == MIERU_REPLAY_EMPTY_TAG ||
        tag == MIERU_REPLAY_EMPTY_TAG) {
        return 1;
    }
    return existing_tag != tag;
}

/* 在半区内找 signature 的活动条目：线性探测，virgin 即停（半区同代
 * 同质、eager 清除保证 virgin 常存），整半区为硬上限。gen 字节作
 * 防御性校验：标签与半区代不符的同签名条目视为损坏跳过。 */
static struct shm_bucket *half_lookup(const struct shm_bucket *half,
                                      uint64_t hb, uint64_t sig,
                                      uint8_t gen_label, int *found,
                                      uint64_t *probes) {
    uint64_t home = sig % hb; /* 按裁定取余，不要求 2 的幂 */
    uint64_t i;

    for (i = 0; i < hb; i++) {
        const struct shm_bucket *e = &half[(home + i) % hb];
        (*probes)++;
        if (e->gen == SHM_BUCKET_VIRGIN) {
            break;
        }
        if (e->signature == sig && e->gen == gen_label) {
            *found = 1;
            return (struct shm_bucket *)e;
        }
    }
    *found = 0;
    return NULL;
}

/* 找插入槽：半区内首个 virgin（同代同质无墓碑，非 virgin 即本代活动
 * 条目，不可覆盖）。整半区无 virgin → NULL（理论不可达防御分支：
 * rotate-first 后新半区已清空 + 75% 阈值上界）。 */
static struct shm_bucket *half_find_virgin(struct shm_bucket *half,
                                           uint64_t hb, uint64_t sig,
                                           uint64_t *probes) {
    uint64_t home = sig % hb;
    uint64_t i;

    for (i = 0; i < hb; i++) {
        struct shm_bucket *e = &half[(home + i) % hb];
        (*probes)++;
        if (e->gen == SHM_BUCKET_VIRGIN) {
            return e;
        }
    }
    return NULL;
}

/* 写入条目：signature/tag 先写，gen 最后发布（锁的 release 语义使
 * 其它 worker 取锁后可见全字段，见头文件并发模型注释）。 */
static void bucket_write(struct shm_bucket *e, uint64_t sig, uint32_t tag,
                         uint8_t gen) {
    e->signature = sig;
    e->tag_hash = tag;
    e->pad[0] = 0;
    e->pad[1] = 0;
    e->pad[2] = 0;
    e->gen = gen;
}

int mieru_replay_shm_check(mieru_replay_shm_t *t, const uint8_t key[16],
                           uint32_t tag_hash, uint64_t now_sec) {
    const struct shm_header *h;
    struct shm_shard *s;
    struct shm_bucket *cur_half;
    struct shm_bucket *prev_half;
    struct shm_bucket *e;
    struct shm_bucket *slot;
    uint64_t sig;
    uint64_t hb;
    uint64_t probes = 0;
    uint32_t sh;
    uint8_t cur;
    int found;
    int ret;

    if (t == NULL) {
        return 1; /* fail-closed；"禁用恒放行"由 facade 负责 */
    }
    /* 轻量复核：块若被换/重格式化/破坏，立即 fail-closed。 */
    h = t->hdr;
    if (h->magic != MIERU_REPLAY_SHM_MAGIC ||
        h->layout_version != MIERU_REPLAY_SHM_VERSION ||
        h->shard_count != MIERU_REPLAY_SHM_SHARDS ||
        h->buckets_per_shard != t->buckets_per_shard ||
        h->expire_interval_sec != t->expire_interval_sec ||
        h->seed != t->seed) {
        return 1;
    }

    sig = signature_of(t->seed, key);
    sh = shard_of(t->seed, key);
    hb = t->buckets_per_shard / 2u;
    s = shard_base(t->hdr, t->buckets_per_shard, sh);

    t->locks[sh].lock(t->locks[sh].ctx);
    cur = s->gen;

    /* 双过期 / 单轮换（严格 >，对齐 replay.go:97-110；eager 清除）。 */
    if (now_sec > s->expire_sec[cur] + t->expire_interval_sec) {
        /* 双过期：gen += 2（新 current 半区奇偶与原 current 相同），
         * 两半区都 eager 清除。 */
        cur = (uint8_t)((cur + 2u) % 4u);
        s->gen = cur;
        memset(shard_buckets(s), 0xFF,
               (size_t)t->buckets_per_shard * MIERU_REPLAY_ENTRY_SIZE);
        s->fill = 0;
        s->expire_sec[cur] = now_sec + t->expire_interval_sec;
    } else if (s->fill >= t->threshold || now_sec > s->expire_sec[cur]) {
        /* 单轮换：gen += 1，新 current 半区（= 原 previous 半区）eager
         * 清除，原 current 半区转为 previous 保留。 */
        cur = (uint8_t)((cur + 1u) % 4u);
        s->gen = cur;
        memset(half_base(s, hb, (uint32_t)(cur & 1u)), 0xFF,
               (size_t)hb * MIERU_REPLAY_ENTRY_SIZE);
        s->fill = 0;
        s->expire_sec[cur] = now_sec + t->expire_interval_sec;
    }

    cur_half = half_base(s, hb, (uint32_t)(cur & 1u));
    prev_half = half_base(s, hb, (uint32_t)((cur + 1u) & 1u)); /* =(cur-1)&1 */

    /* 查 current 半区：命中按真值表返回，不重复插入。 */
    e = half_lookup(cur_half, hb, sig, cur, &found, &probes);
    if (found) {
        ret = tag_verdict(e->tag_hash, tag_hash);
        goto out;
    }

    /* 插入 current 半区首个 virgin。 */
    slot = half_find_virgin(cur_half, hb, sig, &probes);
    if (slot == NULL) {
        /* 无槽可插：理论不可达防御分支，fail-closed 返回 1
         *（对齐 v1 内部异常语义；审查修订，原 fail-open 0 改为拒）。 */
        ret = 1;
        goto out;
    }
    bucket_write(slot, sig, tag_hash, cur);
    s->fill++;

    /* 查 previous 半区：条目已同时入 current（晋升，对齐 Go）。 */
    e = half_lookup(prev_half, hb, sig, (uint8_t)((cur + 3u) % 4u), &found,
                    &probes);
    ret = found ? tag_verdict(e->tag_hash, tag_hash) : 0;

out:
    t->locks[sh].unlock(t->locks[sh].ctx);
    t->last_check_probes = probes;
    return ret;
}
