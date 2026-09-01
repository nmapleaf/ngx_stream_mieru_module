/* mieru 共享内存防重放表核心（V2a 多 worker）：64-shard × 两半区开放寻址
 * + mod-4 代际轮换（两半区 eager 清除——方案 A，规格 §5/§11 修订版）。
 *
 * 目标：把 v1 进程内防重放缓存（src/mieru_replay.c，单 worker 限定）迁到
 * 共享内存块，多 worker 共享判重状态。判重语义对齐 Go mita 单进程全局缓存
 * pkg/replay/replay.go IsDuplicate（v3.36，已逐行核实）：
 *   - 查-插顺序：先查 current 半区——命中按 tag 真值表直接返回（不重复
 *     插入）；未命中→插入 current 半区→再查 previous 半区，命中按真值表
 *     返回（条目同时已入 current，与 Go 的晋升语义一致）。
 *   - tag 真值表（replay.go:112-128，与直觉相反，勿"修正"）：
 *       existing==EmptyTag 或 新 tag==EmptyTag → 重复（拒）；
 *       非空 existing != 非空新 tag             → 重复（拒）；
 *       非空 existing == 非空新 tag             → 放行（同源重传）。
 *     TCP 调用方恒传 MIERU_REPLAY_EMPTY_TAG，同签名即拒。
 *   - 轮换（replay.go:97-110，check 入口最先判断，只在持 shard 锁的
 *     check 内触发，无后台扫描）：
 *       now > 当前代截止 + interval → 双过期：gen += 2，两半区都 eager
 *         memset 0xFF，fill=0，写入新当前代截止；
 *       否则 current 半区满（fill ≥ 半区容量×0.75）|| now > 当前代截止
 *         → 轮换一代：gen += 1，新 current 半区（= 原 previous 半区）
 *         eager memset 0xFF，fill=0，原 current 半区转为 previous 保留。
 *
 * 本核心 nginx-free：显式注入锁操作表（mieru_replay_lock_t[64]）、显式
 * 传入 now_sec，不 include nginx 头——单测以 malloc 后备 + no-op 锁 +
 * 假时钟获得完整可测性（shm 本体是 mmap，ASan 管不到，malloc 后备路径
 * 保持全 sanitizer 覆盖）。nginx shm zone 的装配（共享锁槽上的跨进程
 * 自旋锁适配、zone 注册/继承）是任务 3 的胶水层职责；acquire/release
 * 语义由 ngx_atomic_cmp_set/ngx_memory_barrier 提供。
 *
 * 布局（跨进程契约，改动即破坏 reload 继承与并发 worker 互认）：
 *
 *   header (40B):
 *     magic u32=0x4D525931 | layout_version u32=2 | shard_count u32=64
 *     | pad u32 | buckets_per_shard u64（恒为偶数，见 buckets()）
 *     | expire_interval_sec u64 | seed u64
 *   shard (64B 头 + bps*16B 桶):
 *     lock_shm[16B 保留槽] | gen u8 | pad u8[7] | expire_sec[4] u64
 *     | fill u32 | pad u32
 *     | half[0]: bucket[bps/2]   ← cur 为偶数代时是 current 半区
 *     | half[1]: bucket[bps/2]   ← cur 为奇数代时是 current 半区
 *   bucket (16B):
 *     signature u64 | tag_hash u32 | gen u8 | pad u8[3]
 *     gen==0xFF → virgin 空槽（format 与轮换时 memset 0xFF）
 *
 *   总大小 = MIERU_REPLAY_SHM_HEADER_BYTES
 *          + MIERU_REPLAY_SHM_SHARDS * (MIERU_REPLAY_SHM_SHARD_HEADER_BYTES
 *                                       + buckets_per_shard * MIERU_REPLAY_ENTRY_SIZE)
 *          = 4136 + 1024 * buckets_per_shard 字节。
 *
 * 两半区代际（方案 A）：shard->gen 为当前代 cur（0..3）；current 半区 =
 * half[cur&1]，previous 半区 = half[(cur+1)&1]（与 (cur-1)&1 等价）——
 * Go 双 map 的空间物化。半区内部同代同质、无墓碑：轮换的 eager memset
 * 保证 virgin 常存，lookup 遇 virgin（gen 字节==0xFF）即停。单次 check
 * 探测数恒 ≤ 3×(bps/2)：current 查找、current 插入扫描、previous 查找
 * 各至多扫满一个半区——旧"惰性轮换 + 死代槽复用"设计在 virgin 耗尽后
 * 每次 check 退化为全 shard 扫描的 DoS 面随之消除（规格 §11 修订缘起）。
 * entry 的 gen 字节只作防御性校验（标签与半区代不符视为损坏跳过），
 * 不承担惰性回收。条目寿命恰好 2 窗口，与 Go 一致（旧惰性 mod-4 标签的
 * 4 窗口"复活"歧义一并消解）。fill 只统计 current 半区插入数。
 * 双过期 gen += 2：新 current 半区奇偶与原 current 相同，两半区都清。
 *
 * expire_sec[4] 按代标签索引存储该代截止时刻；轮换/双过期写入新当前代
 * 的截止 = now + interval。读取只用 expire_sec[cur]（对齐 Go 每次轮换
 * 重置 expireTime）。format 将 4 项全部置 0：首代截止为 0，第一次
 * now_sec > 0 的 check 即建立真实截止（表为空，轮换无副作用；时钟域
 * 起点任意大小亦自愈：首 check 走双过期路径重置）。
 *
 * 并发模型：所有 shard 状态（gen/fill/expire_sec/buckets）只在持对应
 * shard 锁的临界区内读写（含轮换的 eager memset）；任务 3 在 shm 锁槽
 * 首个 ngx_atomic_t 上用 ngx_atomic_cmp_set 获取跨进程自旋锁，并在释放前
 * 调 ngx_memory_barrier，构成 acquire/release 屏障。临界区内普通
 * store 的发布顺序（signature、tag_hash 先写，gen 标签最后写）在其它
 * worker 拿到锁后必然可见。header 在 format（master，单写者）后只读，
 * check 每次轻量复核 magic/version/参数，不一致即 fail-closed 返回 1
 * （对齐 v1：宁可误拒）。
 *
 * 时钟契约：now_sec 必须单调非递减、且与写入侧同域（生产侧由
 * mux_replay_now 传入 CLOCK_MONOTONIC 秒域）。注入墙钟（NTP 前跳）会使
 * 双过期提前触发、清空两代——调用方必须避免（v1 头注释同款约束）。
 *
 * seed：format(initialize=1) 从 /dev/urandom 读 8 字节存入 header
 * （所有 worker 必须共用同一种子，否则跨 worker 判重失效）；读取失败
 * 或读到 0 → format 返回 -1（fail-closed，无时间/地址等可预测回退，
 * 沿用 v1 约定）。抗碰撞：signature = FNV-1a(种子先混入) + splitmix64
 * 全位 avalanche（复制自 v1 mieru_replay.c），远端无法廉价定向构造
 * 同 home 槽 key 集；shard 取 signature 高 6 位，半区内 home 取
 * signature % (buckets_per_shard/2)（bps 恒偶数但无需 2 的幂——按裁定
 * 用取余即可，2 的幂时与 shard 位天然不重叠）。
 */
#ifndef MIERU_REPLAY_SHM_H
#define MIERU_REPLAY_SHM_H

#include <stddef.h>
#include <stdint.h>

#define MIERU_REPLAY_SHM_MAGIC      0x4D525931u /* "MRY1" */
#define MIERU_REPLAY_SHM_VERSION    2u /* 方案 A 两半区 eager 清除布局 */
#define MIERU_REPLAY_SHM_SHARDS     64u
#define MIERU_REPLAY_ENTRY_SIZE     16u
#define MIERU_REPLAY_MAX_LOAD_PCT   75u
#define MIERU_REPLAY_EMPTY_TAG      0u /* 真实 tag 哈希的 0 由调用方重映射为 1 */
#define MIERU_REPLAY_LOCK_SHM_BYTES 16u /* 首个 ngx_atomic_t 用作自旋锁 */
#define MIERU_REPLAY_SHM_EXPIRE_SEC 360u

/* 布局常量（跨进程契约的组成部分，勿改）。 */
#define MIERU_REPLAY_SHM_HEADER_BYTES       40u
#define MIERU_REPLAY_SHM_SHARD_HEADER_BYTES 64u
#define MIERU_REPLAY_SHM_MIN_BUCKETS        64u /* 每 shard 最小桶数（偶数） */

/* 注入的锁操作表：caller 装配 64 项（任务 3：ctx=shard 锁槽首个
 * ngx_atomic_t，lock/unlock 转调跨进程自旋锁；线程测试：进程内
 * pthread mutex；单测与红绿变体：no-op）。 */
typedef struct mieru_replay_lock {
    void *ctx;
    void (*lock)(void *ctx);
    void (*unlock)(void *ctx);
} mieru_replay_lock_t;

typedef struct mieru_replay_shm mieru_replay_shm_t;

/* size → buckets_per_shard 换算：bps = (size - 4136) / 1024 向下取整，
 * 再向下取整到偶数（两半区均分）；不足最小规模
 * （bps < MIERU_REPLAY_SHM_MIN_BUCKETS）返回 0。
 * 生成的块不必精确等于换算值，多余尾部字节不用。 */
uint64_t mieru_replay_shm_buckets(size_t shm_size);

/* initialize != 0：全量格式化（header + 全 shard 头 + 桶 memset 0xFF，
 * seed 取自 /dev/urandom，失败或为 0 返回 -1；expire_interval_sec == 0
 * 拒绝——对齐 Go NewCache 的 panic，不静默接受非法参数）。
 * initialize == 0：只校验——magic / layout_version / shard_count /
 * 由 size 推导的 buckets_per_shard / expire_interval_sec 与块内一致，
 * seed 非 0，不一致返回 -1（不改动块内容）。
 * 两种模式都要求 block 8 字节对齐且 size 达到最小规模。 */
int mieru_replay_shm_format(void *block, size_t shm_size,
                            uint64_t expire_interval_sec, int initialize);

/* 打开已格式化的块，返回进程内描述符。locks 指向调用方拥有的
 * mieru_replay_lock_t[MIERU_REPLAY_SHM_SHARDS] 数组（64 项均须
 * 非空函数指针，寿命须覆盖描述符寿命）。块未格式化/校验失败
 * （含 header 中 expire_interval_sec == 0）/参数非法/OOM 返回 NULL。
 *
 * 描述符线程归属契约：描述符不跨线程/进程共享——并发或跨 worker
 * 场景每线程/每进程对同一内存 block 各 open 一个独立描述符；共享
 * 的只是 block 与调用方注入的锁实现（锁实现自身必须可并发：
 * 线程测试使用进程内 pthread mutex；跨 worker 使用 shm 槽上的
 * ngx_atomic_t 自旋锁）。描述符内含
 * 每次 check 读写的诊断字段（last_check_probes），跨线程共享同一
 * 描述符构成数据竞争。
 * 跨进程共享 block 时锁的 ctx 不得依赖另一个进程地址空间中的指针；
 * 任务 3 按 shard 索引定址 shm 内保留槽，ctx 直接指向该共享槽。 */
mieru_replay_shm_t *mieru_replay_shm_open(void *block, size_t shm_size,
                                          mieru_replay_lock_t *locks);

/* 只释放描述符，不触碰共享块与 locks（它们归调用方）。NULL 安全。 */
void mieru_replay_shm_close(mieru_replay_shm_t *t);

/* 判重并记录。key = 定长 16 字节密文前缀（调用方两个判重点的既有取法）；
 * tag_hash = MIERU_REPLAY_EMPTY_TAG 表示空 tag（TCP 语义），真实 tag
 * 哈希值 0 必须由调用方重映射为 1 后再传入；now_sec 单调非递减。
 * 返回 1 = 重复（拒），0 = 新（已记录）。
 * 内部异常（t == NULL、header 复核失败、半区无 virgin 槽的理论不可达
 * 防御分支等）返回 1，fail-closed 对齐 v1——"表被禁用/缺失恒放行 0"
 * 的语义由任务 3 的模块静态 facade 负责，本核心不做该豁免。 */
int mieru_replay_shm_check(mieru_replay_shm_t *t, const uint8_t key[16],
                           uint32_t tag_hash, uint64_t now_sec);

/* worker 进程内 facade：nginx init_process 装配默认共享表，mux 不持有
 * 描述符。默认表为 NULL 时恒返回 0（测试/未启用 mieru 的放行语义）。 */
void mieru_replay_shm_set_default(mieru_replay_shm_t *t);
int mieru_replay_shm_is_dup(const uint8_t key[16], uint32_t tag_hash,
                            uint64_t now_sec);

#endif /* MIERU_REPLAY_SHM_H */
