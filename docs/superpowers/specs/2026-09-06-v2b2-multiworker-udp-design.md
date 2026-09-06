# V2b.2 多 worker UDP（reuseport 亲和）设计

日期：2026-09-06
状态：草案（待审）
前置：V2a（shm 判重）与 V2b.1（单 worker UDP）均已合并（main @ 5d5eb47）；本规格基于 v2 可行性文档 §3.2 的既定路线做落地设计，每条结论均有 v2b.1 实码或 nginx 源码行号锚点。

## 1. 范围

**做**：
- D6 门禁重设计：多 worker + UDP 的合法条件从"禁止"改为"要求 reuseport"
- e2e 多 worker UDP 验收变体（亲和/分布/迁移致死/跨 worker 判重/reload 继承）
- README/偏差表更新

**不做**（明确排除）：
- shm 会话表共享（reuseport 亲和使其不必要；跨 worker 会话迁移是协议级回退，文档化）
- tag_hash 64-bit、既有会话地址索引直查、容量等价说明（V2b.1 挂账，独立优化项）
- quotas（V2c）
- UDP 数据路径任何改动——**本阶段数据面零代码变更**（见 §3.1）

## 2. 机制地面真值（已核实）

| 结论 | 证据 |
|---|---|
| stream listen 支持 `udp` + `reuseport` 叠加（独立标志位，各置 set+bind） | nginx-1.28.0 `src/stream/ngx_stream_core_module.c:1091-1094` |
| reuseport 每 worker 克隆独立 listen socket | `src/core/ngx_connection.c:439`（`add_reuseport`） |
| 内核按 4-tuple 哈希分发 UDP 报文到 reuseport socket | Linux udp reuseport 查找语义（行为依赖，见 §5 风险） |
| 门禁枚举链可达 per-address reuseport 标志 | 现行 `src/mieru_udp_ngx.c:97` 已读 `addrs[j].opt.type`；同结构 `ngx_stream_listen_opt_t.reuseport` 位域（`src/stream/ngx_stream.h:57`） |
| 会话表 per-worker | V2b.1 既定（#323）：`mieru_packet_t` 实例由 worker 在 init_process 自建（`mieru_udp_ngx.c:583` 起） |
| UDP 判重全局 shm | v2a 设施，V2b.1 已消费（tag=源地址→tag_hash），跨 worker 天然安全 |
| reload 不迁移 UDP 会话 | V2b.1 已文档化并断言（任务 7 R6：重连 + shm 判重继承） |

## 3. 设计

### 3.1 数据面零变更论证

glue 数据通路（双投递 c->buffer / c->udp->buffer、`c->send`=ngx_udp_send、伪连接、deadline timer、sweep）全部**连接局部**；reuseport 只改变"哪个 worker 的 socket 收到报文"，不改变收到之后的任何代码路径。亲和成立时客户端报文流恒落同一 worker，per-worker 会话表语义与单 worker 完全一致。故本阶段 `src/mieru_packet.c` / `mieru_usession.c` / glue 数据路径 **零改动**；唯一 src 改动是门禁函数。

### 3.2 D6-rev 门禁

现行 D6（V2b.1）：存在 UDP mieru listener 且 `worker_processes != 1` → emerg。

改为：

```
若本 cycle 无 UDP mieru listener → 放行（纯 TCP 配置不受限，v2a 成果不回退）
若 worker_processes == 1 → 放行（reuseport 可有可无，无害）
若 worker_processes > 1 → 要求所有 UDP mieru listen 地址均带 reuseport：
    任一不带 → emerg："mieru UDP with multiple workers requires listen ... udp reuseport"
```

- 结构保持两段式：postconfiguration 早段（已解析且违规即拒，reload 优雅）+ init_module 终拒（最终值兜底）；时序语义与 V2b.1 修复轮 2 完全一致，仅谓词从 `!=1` 换成 `>1 && 存在无 reuseport 的 UDP mieru 地址`
- 枚举复用现行 ports→addrs→`opt.type==SOCK_DGRAM`→default_server+servers 链（mieru_udp_ngx.c:89-106），在同一循环内收集 `!opt.reuseport` 的 mieru UDP 地址数
- 非 mieru 的 UDP listen（其他模块）不参与判定
- `worker_processes auto` 展开值按现行语义处理（>1 时按多 worker 判定）

### 3.3 运行语义（文档化，全部已有实现或既有偏差延伸）

| 场景 | 行为 | 出处 |
|---|---|---|
| 源端口稳定 | 4-tuple 亲和 → 恒落同一 worker → 会话正常工作 | §2 内核行为 |
| 源端口迁移（NAT 重绑定）落**同** worker | V2b.1 语义不变：来源缓存解密投递、响应发旧地址、会话实质不可用至 60s 超时 | V2b.1 README / remote lifetime binding |
| 源端口迁移落**异** worker | 该 worker 无此 sessionID → 按既有分发语义回 closeSessionRequest → 会话死亡 | V2b.1 packet 分发（未知 ID data → close 回包）；**多 worker 固有偏差**（#330，Go 单进程可容忍） |
| reload | UDP 会话不迁移（V2b.1 既定）；同 size shm 判重历史继承（v2a 既定，任务 7 R6 已断言单 worker 版） | V2b.1 |
| worker 崩溃 | 该 worker 会话丢失，其余不受影响——与官方 UDP 模块同等暴露面 | v2 可行性 §2.3 |
| 跨 worker 重放 | 判重走全局 shm，worker 无关 | v2a |

## 4. e2e 设计（任务 2 主体）

复用 v2a 基建（$pid 连接日志、worker 审计、reload 分代、端口归属）+ 任务 7 UDP 探针。新增 WORKERS=2 + UDP reuseport 场景：

1. **亲和断言**：单 UDP 客户端连续多报文 → $pid 日志显示全部落同一 worker（与 v2a TCP 的分布断言相反——集中而非分散）
2. **分布断言**：≥4 个不同源端口的客户端 → $pid 覆盖 ≥2 个 worker（内核哈希实测，非保证，故只要求 ≥2 而非均匀）
3. **迁移条件断言**：换源端口重试至多 K=16 次，逐次读 $pid 判定落点：落异 worker → 断言收到 close（致死）；落同 worker → 断言 V2b.1 迁移语义（解密投递、响应旧地址）。两分支都确定性可判（$pid 观测），K 次内未出现异 worker 落点则记 SKIP 并输出警示（概率 ≈ (w-1)/w^16，可忽略但不断言必发生）
4. **跨 worker 判重**：探针录制（落点 worker A，由 $pid 确认）→ 选择哈希到 worker B 的源端口重放 → 0B（shm 全局判重）
5. **reload 继承**：同 size reload 后跨 worker 异源重放 0B（任务 7 R6-rev 矩阵的多 worker 版）
6. **门禁负例**：workers=2 + UDP 无 reuseport → `nginx -t` 拒（前置/后置双变体，沿用任务 7 纪律只测 -t）；workers=2 + UDP 有 reuseport → 放行；workers=1 + UDP 无 reuseport → 放行
7. **TCP 零改动回归**：既有 WORKERS=1/2 TCP 场景原样通过

## 5. 风险

- **内核亲和是行为依赖**：4-tuple 哈希属内核实现细节（Linux udp reuseport），非 nginx 契约。缓解：e2e 实测断言 + README 声明依赖 Linux ≥4.x 的 reuseport UDP 哈希行为
- **迁移偏差是鲁棒性回退**：#330 已裁定"只能文档化"；本阶段不试图消除
- 门禁早段对 `reuseport` 的判定在 parse 期即完整可见（listen 指令在 stream 块内解析，无 core init_conf 依赖）——不存在 V2b.1 修复轮 1 那类时机问题（worker_processes 仍按两段式）

## 6. 刻意偏差汇总

| 偏差 | 理由 | 状态 |
|---|---|---|
| 源端口迁移落异 worker → 会话死亡 | 内核亲和 + per-worker 会话表的固有结果；Go 单进程无此问题 | 文档化（#330 既定） |
| 亲和依赖内核 UDP 哈希行为 | 无 nginx 层替代方案（不引入 shm 会话表） | 文档化 + e2e 实测 |
| Go panic 身份不变量 → 静默丢弃 | V2b.1 C1 修复既定 | 继承 |

## 7. 任务分解（供计划参考）

1. D6-rev 门禁重设计 + test_glue 时序矩阵扩展（reuseport 维度：workers>1 全带/部分带/全不带 × 前置/后置/省略）——中
2. e2e WORKERS=2 UDP 场景（§4 七项）——大（复用面高，探针/渲染器/审计全现成）
3. 文档（README 多 worker UDP 章节、偏差表、迁移致死口径、账本终录）——小
