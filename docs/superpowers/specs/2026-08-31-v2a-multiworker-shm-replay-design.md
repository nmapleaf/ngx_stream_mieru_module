# V2a 设计规格：多 worker TCP + 共享内存防重放

日期：2026-08-31
状态：已批准骨架，待实现计划
上游基线：mieru v3.36.0（/tmp/mieru，只读参考）
依赖论证：docs/superpowers/specs/2026-08-31-v2-feasibility.md
本仓库基线：main @ ad96157

---

## 1. 背景与目标

v1 强制 `worker_processes=1`（init_process 校验，否则 emerg），根因是防重放缓存为进程内状态。论证（见依赖文档 §2/§3.1）确认：TCP 多 worker 的唯一跨 worker 状态就是防重放缓存（TCP accept 天然连接钉扎，mux/会话表全部连接局部）；nginx shm zone 机制对 stream 模块可用（官方先例 `ngx_stream_limit_conn_module`），且 reload 时 name+tag+size 匹配即继承。

**目标**：

1. 解除单 worker 限制：TCP-only 配置允许任意 `worker_processes`；
2. 防重放语义与 Go mita 单进程全局缓存对齐：重放段无论落到哪个 worker 都被拒绝；
3. reload 时缓存默认存活（同 size），size 变更时重建（等价 mita 重启）。

**非目标**：UDP underlay（V2b）、quota 计数（V2c）、多 worker UDP 亲和（V2b.2）、stale-lock 恢复（见 §3 决策 4）。

## 2. 已批准决策

| # | 决策 | 结论 |
|---|------|------|
| 1 | 缓存架构 | **统一 shm**：单 worker 也走 shm，单一代码路径；进程内缓存实现从模块构建中退役 |
| 2 | 容量指令 | **`mieru_replay_shm_size`**（stream 主配置级，nginx 惯例），容量由 size 推导 |
| 3 | UDP 预留 | entry 现在即含 **tag_hash 字段**（V2a 恒为 EmptyTag），V2b.2 复用同一 zone 无需改布局 |
| 4 | 锁恢复 | **不做 stale-lock 恢复**：每个 shard 的自定义跨进程自旋锁位于 replay block 内；worker 崩溃持锁后，同 size reload 会继承锁字并继续卡住。必须变更 size 重建 fresh zone（同时清空历史），或完整 stop/start，文档化 |

## 3. Go 语义对齐清单（C 实现必须 1:1 复现）

以 `pkg/replay/replay.go` 为准：

1. **键**：密文的 64-bit 签名（不存原始密文）；
2. **双判重**（TCP 调用方行为，约束 #251）：metadata 单元一次、payload 密文一次（`src/mieru_mux.c:754/893` 两个调用点保留）；
3. **双代际**：current / previous 两代，查找检查两代；
4. **轮换触发**：current 代容量满 **或** 到期（6min = `cipher.KeyRefreshInterval*3`）→ 轮转；**两代均到期 → 双清**；
5. **查-插顺序**：先查 current——命中则按 tag 规则直接返回判定（不重复插入）；未命中则**插入 current**，再查 previous 返回其判定（`replay.go:112-128`）；
6. **tag 规则**（`replay.go` 命中分支，逐字语义）：
   - `existingTag == EmptyTag || tag == EmptyTag` → **重复**（拒绝）；
   - 否则 `existingTag != tag` → **重复**（拒绝）；`existingTag == tag` → 放行。
   - 含义：同密文从**不同来源地址**再现 = 第三方重放攻击（拒）；同密文从**同地址**再现 = 发送方自行重传（放行）。TCP 恒用 EmptyTag → 同签名即拒。**注意：这与直觉相反，实现与测试都必须以上述真值表为准。**
7. **容量/过期参数**：Go 的 capacity=4M 是单一 current generation 的约束，expire=6min；shm 版以 size 推导每半区容量。两半区均保留窗口，但容量对照只计 current generation（见 §4）。

**容量口径（文档化）**：Go 为全局单表、单一 current generation 的 4M 插入容量；shm 版为 64 个 shard 各自持有两半区并独立轮换。以每半区 75% 装载率估算，current-generation 插入预算约为 `size × 0.375 / 16B`（扣除固定头部和 slab 前缀后略低）。因此 `64m` 约 1.57M 条，约为 Go 4M 的 39%；约 `192m` 才是保守接近 Go 单代 4M 的部署档位。64-bit 均匀哈希下 shard 分布的等价性是统计性质，热点偏斜时单个 shard 可能提前轮换，不能把两代总桶数直接与 Go 单代容量比较。

## 4. 指令规格

```nginx
stream {
    mieru_replay_shm_size 64m;   # 主配置级；默认 64m；最小 1m
}
```

- zone 名固定 `mieru_replay`；仅当存在启用 `mieru on` 的 server 时才在 postconfiguration 注册；
- entry 16B：`signature u64 | tag_hash u32 | gen u8 | pad[3]`；固定 header/shard 头部共 4136B，桶数按 `floor((size - 4136) / 1024)` 推导为每 shard 的偶数 `buckets_per_shard`；每半区负载阈值为 75%；
- 只有 current generation 的插入预算用于和 Go 单代容量比较：约为 `((size - 4136) × 0.375) / 16B`，且受 slab 前缀和向下取整影响。默认 `64m` 约 1.57M 条，约为 Go 4M 的 39%；保守接近 Go 单代 4M 使用约 `192m`（名义约 4.72M 条）；
- `tag_hash` 在布局中是 `uint32_t`。调用方传入 32-bit tag hash，并把真实 hash 的 0 重映射为 1；V2a TCP 始终传 `MIERU_REPLAY_EMPTY_TAG=0`。32-bit→64-bit 的扩大仍属于 V2b.2 评估项。

## 5. shm zone 布局与代际机制（方案 A 修订版）

```text
[header 40B] magic u32 | layout_version u32 | shard_count u32 | pad0 u32
              | buckets_per_shard u64 | expire_interval_sec u64 | seed u64
[shard i 64B] lock_shm[16B] | gen u8 | pad0[7]
              | expire_sec[4] u64 | fill u32 | pad1 u32
              | buckets[buckets_per_shard] (前半为 half[0]，后半为 half[1])
[bucket 16B]  signature u64 | tag_hash u32 | gen u8 | pad[3]
```

- **分 shard**：64 shard；每 shard 的 `lock_shm[16B]` 首个 machine-word 是自定义跨进程原子自旋锁槽，不是 `ngx_shmtx_t`；获取使用 `ngx_atomic_cmp_set`，竞争时 `ngx_cpu_pause` 并周期性 `ngx_sched_yield`，释放前执行 `ngx_memory_barrier` 再清零；
- **两半区结构**（方案 A）：shard 内桶数组均分两个半区，half[cur&1] 承载 current 代，half[(cur+1)&1] 承载 previous 代——Go 双 map 的空间物化。半区内部同代同质（无墓碑），lookup 遇 virgin（bucket 的 `gen==0xFF`）即停；
- **代际**：shard header 的 `gen` 取值 mod 4；current=gen，previous=gen-1。mod-4 设计使“双清”（双过期）可表示为 gen += 2（同半区奇偶，两半区均需清除），current/previous 始终可区分；bucket 的 `gen` 字节只作防御性校验，不承担惰性回收；
- **轮换 = eager 清除**：check 入口按 Go 顺序先判轮换——`now_sec > expire_sec[cur] + interval` → gen+=2 且两半区 memset 0xFF；否则 `fill ≥ 半区容量×0.75 || now_sec > expire_sec[cur]` → gen+=1 且新 current 半区 memset 0xFF（持本 shard 锁）。**不存在惰性标签复用**；
- **查-插顺序（与 Go IsDuplicate 逐字对齐）**：轮换判断 → 查 current 半区（命中→真值表返回，不插入）→ 插入 current 半区（首个 virgin，fill++；无 virgin 属不可达防御分支，fail-closed 返回 1）→ 查 previous 半区（命中→真值表返回，晋升已由插入完成）；每次查找/插入都有半区大小的硬扫描上限；`test_probe_bound` 只在 BPS_SMALL bounded-churn 路径上验证 `3 × (bps/2)` 的探测计数，不把该测试证据宣称为任意输入的复杂度证明；
- **轮换竞态**：多 worker 先后持锁触发轮换 → 序列化执行；持过期视图者多翻一代 → 窗口局部缩短几分钟，安全无害（接受，不设计全局协调）；
- **过期戳**：`expire_sec[g]` = 该代截止时间（秒域），由 mux 的 `CLOCK_MONOTONIC` 秒值 `now_ms / 1000` 喂入，轮换时写入。不得使用 `ngx_current_msec` 或墙钟值。

## 6. 生命周期

1. **配置解析**：`mieru_replay_shm_size` 存入 main_conf；
2. **postconfiguration**：存在 mieru server → `ngx_shared_memory_add(cf, "mieru_replay", size, &ngx_stream_mieru_module)`，挂 init 回调；
3. **zone init（master）**：magic/layout 匹配 → 继承（log notice，reload 场景）；否则初始化 header、锁槽、计数和过期戳，并把所有 bucket 置为 virgin `0xFF`（含初次启动与 size 变更重建）；
4. **worker attach（init_process）**：按名查 zone，校验 magic/layout，存入模块静态指针；缺失或不匹配 → emerg（配置与模块版本不一致，fail fast）；
5. **reload**：同 size 继承（缓存存活，语义优于 mita——mita 无 reload）；size 变更 → 新 zone 清空重建（log notice，等价 mita 重启）；旧 worker 排干期间新旧 zone 并存（瞬态双窗口，文档化）。若 worker 在自定义 shard 锁持有期间崩溃，同 size reload 仍继承该锁字，不能恢复；需 size-changing reload 或完整 stop/start；
6. **校验变更**：**删除** init_process 的 `worker_processes==1` emerg。UDP listen 仍由 content_handler 对 SOCK_DGRAM DECLINED（V2b 前不变），无需新校验。

## 7. 重构与解耦

- **新文件** `src/mieru_replay_shm.h/.c`：表核心函数作用于“内存块 + 锁操作注入”，显式接收 `now_sec`（单调 `CLOCK_MONOTONIC` 秒，不读全局时钟、不直接包含 nginx 头）——单测以 malloc 后备 + stub 锁 + 假时钟获得完整可测性与 ASan 覆盖（shm 本体是 mmap，ASan 管不到）；nginx 适配层把 replay block 内的 `lock_shm[16B]` 接成 `ngx_atomic_cmp_set` 自旋锁，并把 mux 的 `now_ms / 1000` 传入；
- **mux 调用点**：worker attach 成功后调用 `mieru_replay_shm_set_default()`；两个既有判重点调用 `mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, now_sec)`，其中 `now_sec = mux_replay_now(m) = operation_now_ms / 1000`。低层生命周期 API 为 `mieru_replay_shm_format()`、`mieru_replay_shm_open()`、`mieru_replay_shm_check()` 和 `mieru_replay_shm_close()`；不再使用已退役的 `mieru_replay_is_dup` / `mieru_replay_check` 名称或在核心内部读取 `ngx_current_msec`；
- **退役** `src/mieru_replay.c/.h`：移出模块构建；其语义测试用例**平移**到 shm 实现的 malloc 后备 harness（stub 锁）继续执行，保证语义回归不断档；
- `config` 文件 srcs 同步更新。

## 8. 错误语义

| 场景 | 行为 |
|------|------|
| zone 注册/初始化失败 | emerg，拒绝启动（fail fast） |
| worker attach 校验失败 | emerg，拒绝启动 |
| current 半区插入时无 virgin 槽（理论不可达：rotate-first 后新半区已清空 + 75% 上界；防御分支） | fail-closed 返回 1（判重拒绝）+ error 日志（对齐 v1 内部异常语义；审查修订） |
| worker 崩溃持锁 | 自定义锁位于 replay block 内；对应 shard 会保持锁定。same-size reload 继承锁字，不能恢复；需 size-changing reload 重建 fresh zone，或完整 stop/start；这不同于 nginx master 可 force-unlock 的 slab mutex |
| `mieru_replay_shm_check()` 运行时内部异常（含 `t == NULL`、header 复核失败、半区无 virgin 槽等） | **fail-closed 返回 1（判重拒绝）**，mux 将其作为协议失败并向客户端静默黑洞；只有明确表示“防重放未启用”的 facade `mieru_replay_shm_is_dup()` 在默认表为 NULL 时返回 0 |

## 9. 测试策略

1. **单元（malloc 后备 + stub 锁）**：现有 replay 语义用例整体平移；新增——tag 规则全真值表（§3.6）、双代际查找、容量触发轮换、到期触发轮换、双过期双清、mod-4 代际回绕、shard 分布均匀性（卡方/最大偏移）、满表路径；
2. **并发（pthread + 真锁，TSAN）**：多线程并发查插/轮换，断言无重复放行、无死锁、代际单调；
3. **e2e 多 worker 判重（核心验收）**：`worker_processes 2`；goldvec 录制真实首段；30 条全新 TCP 连接（各异源端口）重放同一段，**断言全部黑洞**。用 stream access log `$pid $remote_port` 将 relay 录制端口和每个 probe 绑定到实际 worker，并硬断言每个 live worker 至少命中一次、至少 5 次落在 recording worker 之外、30 个源端口全唯一且无 probe 错误；这是直接观测的分布证据，不使用概率性 `<1e-9` 声明；
4. **e2e reload 语义对**：同 size reload → 重放仍被拒（继承）；改 size reload → 重放可拨号成功（重建，等价 mita 重启）；
5. **回归**：v1 全套单测 + 默认 `WORKERS=1` e2e 54 项全绿；`make module` 静态/动态双构建。

## 10. 风险

| 风险 | 缓解 |
|------|------|
| 代际轮换并发正确性 | 锁内 eager 清除 + mod-4 编码；并发测试 + TSAN |
| tag 规则反直觉（§3.6）导致实现错误 | 真值表写入规格 + 全分支单测 + 对照 Go 源码注释 |
| reload 继承行为依赖 nginx 内部实现细节 | e2e 语义对实测（§9.4）；继承失败则行为退化为"清空"，安全方向正确 |
| shm 内存无法被 ASan 插桩 | 核心逻辑 malloc 后备路径保持全 sanitizer 覆盖 |
| 默认 64m 对小 VPS 偏重 | 指令可调（min 1m；按单 current generation 公式名义约 2.4 万条目），文档给容量换算 |
| 64 shard 独立轮换造成容量/分布误读 | 文档按单 generation 口径；分布等价仅是均匀哈希下的统计性质，运行时测试保留 generation 快照断言 |

## 11. 设计修订记录

- **2026-08-31（任务 1 审查驱动，用户批准方案 A）**：原"惰性轮换 + 死代槽复用"设计存在 virgin 耗尽后永久全 shard 扫描的 DoS 面（死代槽在链条中段产生，lookup 不敢以死代终止）。修订为两半区 + 轮换 eager 清除（§5）；顺带消解 mod-4 惰性标签的"复活"歧义与满表晋升窗口；插入无槽分支由 fail-open 修为 fail-closed。

## 12. 工作量

约 1-1.5k 行 C（表核心 ~400 + 锁注入/生命周期 ~300 + 指令 ~100 + 测试 ~500）+ e2e 扩展。估 2-3 周（子代理驱动 + 逐任务审查，沿用 v1 执行方式）。
