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
 *      → current/previous 整体清空，expire_time = now + expire_interval；
 *   2. current 条目数 >= capacity 或 now > expire_time（严格大于）
 *      → 轮换：previous = current，current 清空，
 *        expire_time = now + expire_interval；
 *   3. key 命中 current → 重复；否则插入 current，再查 previous，
 *      命中也算重复（key 同时被"提升"进 current，与 Go 一致）。
 * 清理是访问时惰性触发（对齐 Go：无后台定时器）。
 *
 * 时间由调用方以 now（unix 秒）注入，便于测试；首次 is_dup 的 now
 * 用于初始化 expire_time（对齐 Go NewCache 内的 time.Now()）。 */
#ifndef MIERU_REPLAY_H
#define MIERU_REPLAY_H

#include <stddef.h>
#include <stdint.h>

/* 服务端固定参数（underlay_stream.go:44）。 */
#define MIERU_REPLAY_SERVER_CAPACITY (4 * 1024 * 1024)
#define MIERU_REPLAY_SERVER_EXPIRE_SEC 360

typedef struct mieru_replay_cache mieru_replay_cache_t; /* 不透明 */

/* 创建缓存。capacity = 单 map 最大条目数（达到即轮换）；
 * expire_interval_sec = 轮换/清理周期秒数。
 * 返回 NULL：OOM，或 expire_interval_sec == 0（对齐 Go 的 panic，
 * 不静默接受非法参数）。capacity == 0 合法，返回禁用态缓存。 */
mieru_replay_cache_t *mieru_replay_new(size_t capacity,
                                       uint64_t expire_interval_sec);
void mieru_replay_free(mieru_replay_cache_t *rc); /* NULL 安全 */

/* 判重并记录。key = encryptedMeta 前 16 字节（不透明定长串）。
 * 返回 1 = 重复（拒绝）；0 = 新条目（已记录进 current）。
 * 内部扩容 OOM 时返回 1（fail-closed：防重放功能宁可误拒不可放行）。
 * rc == NULL 或 capacity == 0（禁用）时恒返回 0，对齐 Go。 */
int mieru_replay_is_dup(mieru_replay_cache_t *rc, const uint8_t key[16],
                        uint64_t now);

#endif /* MIERU_REPLAY_H */
