# V2 可行性论证：多 worker 与 UDP underlay

日期：2026-08-31
状态：论证（未开工）
上游基线：mieru v3.36.0（/tmp/mieru，只读参考）
本仓库基线：main @ badb35d（v1 已交付：TCP、单 worker 强制、防重放进程内缓存）

本文所有结论均已对照 Go 源码与 nginx 1.28.0 源码逐条核实，引用到文件:行号。

---

## 1. V2 候选范围

v1 规格（2026-08-23 设计文档 §110）明确推迟到 v2 的事项：

| # | 候选 | v1 状态 | 来源 |
|---|------|--------|------|
| A | 多 worker TCP + 共享内存防重放 | 强制 `worker_processes=1`（init_process 校验，否则 emerg） | 规格 §54 |
| B | UDP underlay | content_handler 对 SOCK_DGRAM 直接 DECLINED | 规格 §18 |
| C | per-user quotas（流量配额） | 未实现 | Go `pkg/protocol/serveruser/registry.go:52,354`（Policy.quotas） |
| D | 私网/环回 egress 预检 | 推迟（与 per-user 配置绑定） | v1 技术债务 |

C、D 与 A、B 正交且体量小，可搭车；本文重点论证 A 与 B。

---

## 2. 事实基线

### 2.1 Go 侧：跨进程状态盘点（多 worker 的真正障碍）

对 mita（单进程）全部可变运行时状态逐项排查：

| 状态 | 位置 | 跨 worker 迁移难度 |
|------|------|-------------------|
| 防重放缓存（TCP+UDP 各一份全局实例） | `pkg/protocol/underlay_stream.go` / `underlay_packet.go:43` | **必须共享**（安全语义，见 §3.1） |
| TCP 会话/mux 表 | 每条 TCP 连接一个 StreamUnderlay，状态随连接 | 不需要（连接钉扎，见 §2.3） |
| UDP sessionMap（按 sessionID 索引） | `underlay_packet.go:234` | **无法共享**（含重传缓冲/RTT 状态/定时器，见 §3.2） |
| 用户表 / egress 规则 / DNS hosts | 配置加载后只读 | 不需要（fork 后各 worker 自有副本） |
| 配额计数 | `serveruser` Policy | 多 worker 下需共享（候选 C 的前置约束） |

防重放缓存的 Go 语义（`pkg/replay/replay.go:87-112`，v1 已 1:1 移植为 `src/mieru_replay.c`）：

- 键 = 密文的 **64-bit 签名**（`computeSignature` 返回 Sum64），不存原始密文；
- 双 map 轮换：current 满 capacity（4M）或过期（6min = `cipher.KeyRefreshInterval*3`，`keygen.go:38` 确认 KeyRefreshInterval=2min）则轮转为 previous，双过期全清；
- TCP 侧对 metadata 单元和 payload 密文**各判重一次**（双判重，约束 #251）；
- UDP 侧对每报文判重，键附带来源地址 tag（`underlay_packet.go:391`：`IsDuplicate(encryptedMeta[:DefaultOverhead], addr.String())`）。

**关键推论**：64-bit 签名使共享化成本很低——4M 条目仅需 8B/entry 裸数据，开地址哈希表（负载因子 0.7）约 48MB shm，远比"共享会话表"可行。

### 2.2 Go 侧：UDP underlay 的协议增量（相对 TCP）

`PacketUnderlay`（`underlay_packet.go`，840 行）与 TCP 的本质差异：

1. **一报文一段**：定长头部 `packetNonHeaderPosition = nonce(24) + metadata(32) + tag(16) = 72B`（`underlay_packet.go:38` + `cipher/api.go:31`），无 TCP 的长度驱动流式重组；每段携带完整 nonce（cipher 必须 stateless，`underlay_packet.go:87`）。
2. **解密路径**：先按 `sessionMap` 遍历、以 `session.RemoteAddr() == addr` 过滤后用会话密钥试解（`tryDecryptExistingSession`，801-819 行）；失败再走新会话的用户密钥迭代解密（含 `SourceFromAddr` 按源 IP 的用户候选策略）。
3. **可靠性层（TCP 路径完全没有的部分）**：UDP 会话自带 mini-QUIC——
   - `sendBuf` 有序缓冲，逐段 txTime/txTimeout/txCount（`session.go:135`）；
   - RTO 重传 + 指数退避（`txTimeoutBackOff`），`txCountLimit` 超限判会话死亡（`session.go:793-840`）；
   - early retransmission（ackCount 阈值触发，不等 RTO）；
   - RTT 估计器 `pkg/congestion/rtt.go`（169 行）+ CUBIC 拥塞控制 `pkg/congestion/cubic.go`（126 行，slow-start/normal 双模态，β=0.7 C=0.4）；
   - dataAck 段携带 unAckSeq 捎带确认（`session.go:642,829`）。
4. **客户端源端口迁移容忍**：sessionMap 按 sessionID 全局索引（不按地址），响应发向收包地址——客户端 NAT 重绑定后数据段仍能命中会话（代价是走一次昂贵的用户密钥迭代解密）。
5. 会话清理：5s 周期 ticker（`underlay_base.go:39`）。

体量估算（Go 行数）：UDP 专属增量 = underlay_packet.go(840) + session.go 中重传/ACK/拥塞分支（约 600-800 行，v1 的 `src/mieru_session.c` 已覆盖其余）+ congestion(295) ≈ **1700-1900 行 Go → C 约 2.5-3.5k 行**。

### 2.3 nginx 侧：能力盘点（1.28.0 源码核实）

**TCP**：listen socket 的 accept 分发保证**一条连接只属于一个 worker**（accept_mutex / EPOLLEXCLUSIVE / reuseport 任一机制均成立）。连接内全部状态（mux、会话表、重组缓冲）天然进程局部——**TCP 多 worker 的唯一共享需求就是防重放缓存**。

**UDP**（`src/event/ngx_event_udp.c`）：

1. nginx 为每个 UDP listen socket 维护一棵**按客户端 sockaddr 索引的 rbtree**（`ngx_lookup_udp_connection`，通配监听时联合本地地址）：首报文建伪连接（`c->type=SOCK_DGRAM`，fd 共享监听 socket），同客户端地址的后续报文派发到**同一 stream session**，逐报文触发 read handler（`c->udp->buffer` 指向 64KB 静态缓冲）。—— mieru 需要的"按客户端地址汇聚报文"由 nginx 内核层直接提供。
2. **但这棵 rbtree 是 per-worker 的**（listen 结构 fork 后各 worker 一份）。无 `reuseport` 时，同一客户端的连续报文可能被不同 worker 的 epoll 抢收 → 各建各的会话 → mieru 会话状态（密钥、重组、重传缓冲）被撕裂，**协议必坏**。
3. `listen ... udp reuseport;` 在 stream 中受支持（`ngx_stream_core_module.c:1091`）：SO_REUSEPORT 按 4-tuple 哈希分发 → 客户端源端口稳定时获得 worker 亲和。但客户端源端口一旦变化（NAT 重绑定），报文落去别的 worker → 该 worker 无此 sessionID → 按 Go 语义回 closeSessionRequest → **会话死亡**（Go 单进程能容忍迁移，见 §2.2.4；这是多 worker UDP 的固有偏差，只能文档化）。
4. **共享内存**：`ngx_shared_memory_add` 对 stream 模块可用（postconfiguration 阶段注册）；**reload 时同名同 size 的 zone 被继承**——缓存跨 reload 存活，与 mita 单进程语义一致；全重启则清空，亦与 mita 重启一致。

---

## 3. 方案论证

### 3.1 V2a：多 worker TCP + 共享内存防重放 —— 可行性高

**为什么防重放必须共享（而不是每 worker 各存一份）**：mita 的防重放是安全语义——攻击者重放录制的 openSessionRequest 可在密钥时间窗内白嫖一次代理拨号。per-worker 缓存时，攻击者开 N+1 条新连接即可让重放段落到未见过它的 worker，防护窗口 ×N 弱化。这是真安全回退，不能以文档化了之。

**方案**：

1. postconfiguration 注册 shm zone（如 `mieru_replay_shm`，size 由指令 `mieru_replay_shm_size` 控制，默认按 4M 条目核算 ≈ 48-64MB）；
2. 在 zone 内实现**分 shard 的开地址哈希表**（如 64 shard × 各自 `ngx_shmtx`）：存 64-bit signature + tag 摘要 + 代际标记；查找/插入语义与 Go 双 map 轮换 1:1（含双判重时机）；
3. 代际轮换用"代际计数器 + 条目代际戳"惰性实现，避免整块清表造成的跨 worker 惊群；
4. `init_process` 的单 worker 强校验改为：**配置含 UDP mieru listener 且无 reuseport → emerg**；纯 TCP 配置放开多 worker；
5. reload 继承行为实测（同名同 size 时 zone 保留，防重放历史不丢）。

**风险**：
- 锁竞争：判重频率 = 每新连接 1 次（metadata）+ 每数据段 1 次（payload）。代理场景单连接 32KB/段，即便 1Gbps 单连接也只有 ~4k 判重/s，shard 后锁竞争可忽略；真正的高并发新连接场景（数千 CPS）shard=64 也绰绰有余。
- shm 满：开地址表满时的驱逐策略需定义（Go 行为是轮换清空 current——shm 版对应"代际翻转即逻辑清空"，语义可对齐）。
- reload 时 size 变更 → zone 重建 → 缓存清零（与 mita 重启一致，可接受，需文档）。

**工作量**：C 约 1-1.5k 行（shm 表 + 锁 + 轮换 + 指令 + init_process 校验改写）+ 多 worker e2e（重放跨 worker 判定、reload 继承、容量翻转）。**约 2-3 周。**

### 3.2 V2b：UDP underlay —— 可行性中等工作量最大

**nginx 侧能力充足**：per-client 报文派发（§2.3.1）、sendto 回写（共享 listen fd）、event timer（5s 清理 ticker、RTO 定时）全部现成。v1 的分层（libc-only 协议核 + nginx 胶水）继续成立：`mieru_packet.c`（报文编解码+判重+分发）与 `mieru_usession.c`（可靠性层）保持 libc-only，胶水层只做"datagram event → packet input"、"sendto"与定时器注册。

**真正的工作量在协议侧的可靠性层**（§2.2.3）：RTT 估计、RTO 退避、early retransmission、CUBIC、sendBuf 有序结构（C 需自实现顺序容器，v1 的 session 队列可复用部分）。这部分**不能字节级对齐**（时序行为），测试策略改为：
- 报文编解码/判重/解密路径 → 黄金向量（goldvec 增加 packet 模式，沿用现有"复制上游私有源码 + 导出 wrapper"手法）；
- 重传/CUBIC → 行为断言测试（受控丢包仿真：stub 层注入丢包/延迟，断言重传次数、退避序列、窗口变化与 Go 参考 trace 比对）；
- 官方客户端 UDP e2e（`portBindings` protocol UDP）作为验收。

**多 worker UDP 的裁定**（建议）：分两步走——

- **V2b.1：单 worker UDP**。保留 `worker_processes=1` 强制（含 UDP listener 时），所有状态进程内，与 Go 语义**完全一致**（含 §2.2.4 的源端口迁移容忍）。
- **V2b.2：多 worker UDP**。要求 `listen ... udp reuseport`，依赖内核 4-tuple 亲和；文档化偏差："客户端源端口迁移即会话终止（Go mita 可容忍）"。同时依赖 V2a 的共享防重放（UDP 判重也是全局语义）。

**风险**：
- 可靠性层的行为兼容性无法黄金向量证明，只能靠受控仿真 + 互操作测试，置信度低于 v1 的字节对齐策略——这是本项目首个"行为对齐"组件，测试基建需新增丢包/延迟仿真；
- `tryDecryptExistingSession` 的 O(会话数) 遍历试解（§2.2.2）在高会话数 + 高 pps 下是 CPU 热点，C 实现应改为"按 (sessionID) 直查 + 按地址索引会话密钥"而非照搬遍历——**刻意偏离 Go 的查找复杂度，但不改变线协议语义**，需在文档注明；
- UDP 对 MTU 敏感（一报文一段，无流式分片），`mieru_mtu` 语义在 UDP 下是硬上限。

**工作量**：V2b.1 约 4-6 周（含测试基建）；V2b.2 在 V2a 落地后约 1 周（主要是 reuseport 校验 + 文档 + e2e 变体）。

### 3.3 V2c：顺带项（可选搭车）

- **per-user quotas**：Go 语义为按 lookback 天数的流量配额（`registry.go:354`）。计数器是 per-user 持久状态——单 worker 可进程内实现；多 worker 下又需 shm 计数（可复用 V2a 的 zone 设施）。建议 V2b.1 之后再评估，避免与 A/B 并行扩大战线。
- **私网/环回 egress 预检**：纯配置层特性，无状态，随时可做（约 200 行 + 测试）。

---

## 4. 推荐路线

```
V2a（多 worker TCP + shm 防重放）  →  V2b.1（单 worker UDP）  →  V2b.2（多 worker UDP）
        2-3 周                              4-6 周                      ~1 周
                                         （V2c 择机搭车）
```

理由：

1. V2a 解除 v1 最硬的部署约束（单 worker），且产出物（shm zone + 锁设施）被 V2b.2 和 V2c 复用；
2. V2b.1 保持单 worker 使 UDP 首版零偏差落地，把风险集中在可靠性层本身；
3. 每步独立可交付、独立可回滚，符合本项目"逐任务审查"的执行方式。

**反对意见自辩**：能否跳过 V2a 直接 V2b.1？可以（两者无依赖），但 V2b.2 依赖 V2a 的 shm 防重放；且多 worker TCP 的用户价值（吞吐、reload 不放大故障域）早于 UDP 兑现。能否永远不做多 worker UDP？可以——reuseport 亲和对"源端口迁移"的偏差是协议鲁棒性回退，若用户群体没有 UDP 大规模多 worker 需求，V2b.2 可无限期推迟。

---

## 5. 结论

| 项 | 可行性 | 主要风险 | 工作量 |
|----|--------|---------|--------|
| V2a 多 worker TCP + shm 防重放 | **高** | 锁竞争（可 shard 化解）、reload 语义测试 | 2-3 周 |
| V2b.1 单 worker UDP | **中高** | 可靠性层只能行为对齐，测试置信度低于 v1 的字节对齐 | 4-6 周 |
| V2b.2 多 worker UDP | **中** | 源端口迁移偏差只能文档化 | ~1 周（V2a 后） |
| V2c quotas / egress 预检 | 高 | quotas 多 worker 需复用 shm 设施 | 各 <1 周 |

全部路径无架构级阻塞项：nginx 能力覆盖需求，Go 侧语义已逐条核实到源码行号。建议按 §4 路线推进。
