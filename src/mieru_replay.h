/* mieru 防重放缓存：双 map 轮换 + expireInterval 到期清理。
 * 对齐 mieru v3.36 上游 pkg/replay/replay.go（空 tag 简化版）；
 * 服务端实例参数固定 capacity=4*1024*1024、expireInterval=360s
 * （pkg/protocol/underlay_stream.go：NewCache(4*1024*1024,
 * cipher.KeyRefreshInterval*3)，KeyRefreshInterval=2min）。
 * 仅依赖 libc；不 include nginx 头，不链接 libsodium。
 * 单 worker 单线程事件循环使用，无锁（对应 Go 的 sync.Mutex 可省）。
 *
 * Go IsDuplicate 语义（本实现逐条对齐）：
 *   0. capacity == 0 → 缓存禁用，永不判重；
 *   1. now > expire_time + expire_interval（严格大于）
 *      → current/previous 整体清空（释放回最小表，见下），
 *        expire_time = now + expire_interval；
 *   2. current 条目数 >= capacity 或 now > expire_time（严格大于）
 *      → 轮换：previous = current，current 清空，
 *        expire_time = now + expire_interval；
 *   3. key 命中 current → 重复；否则插入 current，再查 previous，
 *      命中也算重复（key 同时被"提升"进 current，与 Go 一致）。
 * 清理是访问时惰性触发（对齐 Go：无后台定时器）。
 *
 * 时钟约定：expire_time 在构造时用 initial_now 设定
 * （对齐 Go NewCache 内的 time.Now().Add(expireInterval)）。
 * 传给 is_dup 的 now 必须与 initial_now 来自同一单调时钟域，
 * 且单调非递减（nginx 接线用 ngx_current_msec，天然满足）；
 * 注入墙钟（受 NTP 前跳影响）会使双过期提前触发、清空两张表，
 * 刚刚记录过的 key 会被再次接受——调用方必须避免。 */
#ifndef MIERU_REPLAY_H
#define MIERU_REPLAY_H

#include <stddef.h>
#include <stdint.h>

/* 服务端固定参数（underlay_stream.go:44）。 */
#define MIERU_REPLAY_SERVER_CAPACITY (4 * 1024 * 1024)
#define MIERU_REPLAY_SERVER_EXPIRE_SEC 360

typedef struct mieru_replay_cache mieru_replay_cache_t; /* 不透明 */

/* 创建缓存。capacity = 单 map 最大条目数（达到即轮换）；
 * expire_interval_sec = 轮换/清理周期秒数；
 * initial_now = 构造时刻（秒），expire_time = initial_now +
 * expire_interval_sec（对齐 Go NewCache）。
 * seed = 哈希种子（抗远端定向构造碰撞）：非 0 时直接使用（测试
 * 可传固定值保证确定性）；为 0 时从 /dev/urandom 读取，读取失败
 * 则构造失败返回 NULL——fail-closed，无时间/地址等可预测回退。
 * 返回 NULL：OOM、expire_interval_sec == 0（对齐 Go 的 panic，
 * 不静默接受非法参数），或 seed == 0 且 urandom 不可用。
 * capacity == 0 合法，返回禁用态缓存（不触碰 urandom）。 */
mieru_replay_cache_t *mieru_replay_new(size_t capacity,
                                       uint64_t expire_interval_sec,
                                       uint64_t initial_now,
                                       uint64_t seed);
void mieru_replay_free(mieru_replay_cache_t *rc); /* NULL 安全 */

/* 判重并记录。key = encryptedMeta 前 16 字节（不透明定长串）。
 * now 必须来自与 initial_now 相同的单调时钟域且非递减（见文件头）。
 * 返回 1 = 重复（拒绝）；0 = 新条目（已记录进 current）。
 * 以下内部失败一律返回 1（fail-closed：防重放宁可误拒不可放行）：
 *   - 扩容 OOM 或探测次数越限：进入粘性降级态，本轮换窗口内
 *     不再逐请求重试大额分配，新 key 全部按重复拒绝；
 *     窗口轮换/双过期后降级态解除（新表新机会）。
 *   - 双过期重建最小表 OOM：同样进入粘性降级态。
 * 扩容采用渐进式 rehash：每次 is_dup 调用最多迁移 256 个旧槽，
 * 单次调用工作量有界（256 x 64 次探测封顶），不会在事件循环内
 * 一次性重哈希整表；迁移期间读路径先查新表后查旧表，插入只进
 * 新表，语义不重不漏。轮换/双过期的整体丢弃不受渐进 rehash
 * 影响（直接中止迁移）。
 * rc == NULL 或 capacity == 0（禁用）时恒返回 0，对齐 Go。 */
int mieru_replay_is_dup(mieru_replay_cache_t *rc, const uint8_t key[16],
                        uint64_t now);

#endif /* MIERU_REPLAY_H */
