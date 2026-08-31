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
| 4 | 锁恢复 | 与 nginx 官方 shm 模块一致：**不做 stale-lock 恢复**，worker 崩溃持锁 → zone 死锁直至 reload，文档化 |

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
7. **容量/过期参数**：capacity=4M、expire=6min（约束 #252）——shm 版以 size 推导容量，默认对齐到同量级（见 §4）。

**刻意偏差（文档化）**：Go 为全局单表 4M 容量；shm 版为 64 shard 各自持有 1/64 容量、独立轮换。64-bit 均匀哈希下负载统计均匀，语义在统计意义等价；极端偏斜时单个热 shard 可能提前轮换（窗口局部缩短，安全无害）。

## 4. 指令规格

```nginx
stream {
    mieru_replay_shm_size 64m;   # 主配置级；默认 64m；最小 1m
}
```

- zone 名固定 `mieru_replay`；仅当存在启用 `mieru on` 的 server 时才在 postconfiguration 注册；
- entry 16B（u64 signature + u32 tag_hash + u8 generation + 7B pad）；桶数 = size/16，负载阈值 0.75；
- 默认 64m → 桶 4.19M → 可用条目 ≈ **3.1M**（Go 4M 的 78%）。要求 ≥4M 严格对齐的部署设 `96m`（≈4.7M 条目）。文档给出换算公式；
- tag_hash = tag 字符串的 32-bit 哈希（V2a TCP 恒 EmptyTag=0；32-bit 碰撞仅在"同密文+不同来源地址"的 UDP 场景才有误判面，V2b.2 落地时再评估升级 64-bit）。

## 5. shm zone 布局与代际机制

```
[header]                magic u32 | layout_version u32 | shard_count u32 | bucket_count_per_shard u64
[shard 0]               ngx_shmtx_t lock | gen u8 | expire[4] ngx_msec_t | pad | buckets[]
[shard 1] ...
...
```

- **分 shard**：64 shard，每 shard 一把 `ngx_shmtx`（无竞争时单次 cmpxchg，开销可忽略）；
- **代际**：gen 取值 mod 4；current=gen，previous=gen-1，gen-2/gen-3 为死代（槽位可复用）。mod-4 设计使"双清"（双过期）可表示为 gen += 2，current/previous 始终可区分；
- **惰性轮换**：不整块清表。lookup 时 entry.gen ∉ {current, previous} 视为空槽；insert 覆盖死代/空槽；轮换 = shard 头内 gen 字节 + expire 戳更新，在 shard 锁内完成——无跨 worker 惊群；
- **轮换竞态**：多 worker 先后持锁触发轮换 → 序列化执行；持过期视图者多翻一代 → 窗口局部缩短几分钟，安全无害（接受，不设计全局协调）；
- **过期戳**：expire[g] = 该代截止时间（ngx_current_msec），轮换时写入。

## 6. 生命周期

1. **配置解析**：`mieru_replay_shm_size` 存入 main_conf；
2. **postconfiguration**：存在 mieru server → `ngx_shared_memory_add(cf, "mieru_replay", size, &ngx_stream_mieru_module)`，挂 init 回调；
3. **zone init（master）**：magic/layout 匹配 → 继承（log notice，reload 场景）；否则初始化 header + 全零化（含初次启动与 size 变更重建）；
4. **worker attach（init_process）**：按名查 zone，校验 magic/layout，存入模块静态指针；缺失或不匹配 → emerg（配置与模块版本不一致，fail fast）；
5. **reload**：同 size 继承（缓存存活，语义优于 mita——mita 无 reload）；size 变更 → 新 zone 清空重建（log notice，等价 mita 重启）；旧 worker 排干期间新旧 zone 并存（瞬态双窗口，文档化）；
6. **校验变更**：**删除** init_process 的 `worker_processes==1` emerg。UDP listen 仍由 content_handler 对 SOCK_DGRAM DECLINED（V2b 前不变），无需新校验。

## 7. 重构与解耦

- **新文件** `src/mieru_replay_shm.h/.c`：表核心函数作用于"内存块 + 锁操作注入"，显式接收 `now_ms` 参数（不读全局时钟、不直接包含 nginx 头）——单测以 malloc 后备 + stub 锁 + 假时钟获得完整可测性与 ASan 覆盖（shm 本体是 mmap，ASan 管不到）；锁适配层（ngx_shmtx ↔ 注入接口）与 `ngx_current_msec` 喂入是薄胶水；
- **mux 调用点**：`mieru_replay_is_dup(cache, data, now)` → `mieru_replay_check(data, len, tag_hash)`（时间戳由实现内部取 `ngx_current_msec`；handle 改为 worker 静态，不再由调用方传递——mux 现存签名简化）；
- **退役** `src/mieru_replay.c/.h`：移出模块构建；其语义测试用例**平移**到 shm 实现的 malloc 后备 harness（stub 锁）继续执行，保证语义回归不断档；
- `config` 文件 srcs 同步更新。

## 8. 错误语义

| 场景 | 行为 |
|------|------|
| zone 注册/初始化失败 | emerg，拒绝启动（fail fast） |
| worker attach 校验失败 | emerg，拒绝启动 |
| shard 满且两代均活（无法插入） | 触发轮换；轮换后仍满（理论极端）→ 按"非重复"放行 + error 日志（可用性优先，与 Go 缓存满即轮换的宽松语义一致） |
| worker 崩溃持锁 | zone 对应 shard 死锁直至 reload；文档化，与官方模块一致 |
| 运行时任何内部异常 | 维持 v1 静默黑洞原则：判定失败宁可放行记日志，不向客户端发任何字节（抗探测要求不变） |

## 9. 测试策略

1. **单元（malloc 后备 + stub 锁）**：现有 replay 语义用例整体平移；新增——tag 规则全真值表（§3.6）、双代际查找、容量触发轮换、到期触发轮换、双过期双清、mod-4 代际回绕、shard 分布均匀性（卡方/最大偏移）、满表路径；
2. **并发（pthread + 真锁，TSAN）**：多线程并发查插/轮换，断言无重复放行、无死锁、代际单调；
3. **e2e 多 worker 判重（核心验收）**：`worker_processes 2`；goldvec 录制真实首段；30 条全新 TCP 连接（各异源端口 → 散布两 worker）重放同一段，**断言全部黑洞**。破碎假设（per-worker 缓存）下约半数穿透，30/30 全拒的置信度 p < 10⁻⁹；
4. **e2e reload 语义对**：同 size reload → 重放仍被拒（继承）；改 size reload → 重放可拨号成功（重建，等价 mita 重启）；
5. **回归**：v1 全套单测 + e2e 53 项全绿；`make module` 静态/动态双构建。

## 10. 风险

| 风险 | 缓解 |
|------|------|
| 代际轮换并发正确性 | 锁内原子翻转 + mod-4 编码；并发测试 + TSAN |
| tag 规则反直觉（§3.6）导致实现错误 | 真值表写入规格 + 全分支单测 + 对照 Go 源码注释 |
| reload 继承行为依赖 nginx 内部实现细节 | e2e 语义对实测（§9.4）；继承失败则行为退化为"清空"，安全方向正确 |
| shm 内存无法被 ASan 插桩 | 核心逻辑 malloc 后备路径保持全 sanitizer 覆盖 |
| 默认 64m 对小 VPS 偏重 | 指令可调（min 1m ≈ 4.9 万条目），文档给容量换算 |

## 11. 工作量

约 1-1.5k 行 C（表核心 ~400 + 锁注入/生命周期 ~300 + 指令 ~100 + 测试 ~500）+ e2e 扩展。估 2-3 周（子代理驱动 + 逐任务审查，沿用 v1 执行方式）。
