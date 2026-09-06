# V2b.1 设计规格：单 worker UDP underlay

日期：2026-09-04
状态：草案（待 GO）
上游基线：mieru v3.36.0（/tmp/mieru，只读参考）
本仓库基线：main @ 611f77c（v1 TCP + v2a 多 worker + shm 防重放已交付）
前置文档：docs/superpowers/specs/2026-08-31-v2-feasibility.md §3.2（可行性已批准）

本文所有 Go 语义均对照源码核实，引用到文件:行号。行号基于 v3.36.0。

---

## 1. 背景与范围

V2b.1 为 mieru 模块增加 UDP underlay 服务端支持（`listen ... udp;` + `mieru on;`），
**限定单 worker**：配置含 UDP mieru listener 且 `worker_processes != 1` → emerg。
单 worker 下与 Go mita 语义**完全一致**（含客户端源端口迁移容忍，§3.5）。

明确排除（非目标）：

- V2b.2 多 worker UDP（reuseport 亲和 + 偏差文档化）——待 V2b.1 验收后另行立项；
- V2c（per-user quotas、私网/环回 egress 预检）——用户已裁定不搭车；
- 客户端侧功能（本模块永远是服务端；Go 客户端字段如 `openSessionRequestSent` 不移植）。

## 2. 已批准决策

| # | 决策 | 来源 |
|---|------|------|
| D1 | 仅 V2b.1，单 worker 门禁 | 2026-09-04 用户裁定 |
| D2 | 不搭车 V2c | 2026-09-04 用户裁定 |
| D3 | 可靠性层为"行为对齐"组件（不能黄金向量），测试用受控丢包/延迟仿真 + 互操作 | 可行性 §3.2 |
| D4 | goroutine → nginx 事件回调（v1 既有翻译原则） | 约束 #244 |
| D5 | UDP 判重复用 v2a shm 设施（facade + tag_hash 槽），tag = 来源地址哈希 | 架构 #325/#328，可行性 §3.2 |
| D6 | 新门禁：UDP mieru listener 存在且 worker_processes≠1 → init 阶段 emerg | 本文 §6（v2a 已删除旧单 worker 强制，此为本阶段新增） |

## 3. Go 语义基线（必须 1:1 保留的线协议与行为）

### 3.1 报文格式（underlay_packet.go:38-40）

- 一报文一段，无流式重组。定长头：`packetNonHeaderPosition = nonce(24) + metadata(32) + tag(16) = 72B`；`packetOverhead = 88B`（含 payload tag 16B）。
- cipher 必须 stateless（每段带完整 nonce；`NewPacketUnderlay` 强制 `block.IsStateless()`，:87）。
- metadata 复用 v1 已移植的 sessionStruct / dataAckStruct 编解码（src/mieru_segment.c，含低熵变体 protocol 10/11）。
- padding：sessionStruct 仅 suffix（`ss.suffixLen`，writeOneSegment :670-676）；dataAck 有 prefix+suffix（`das.prefixLen/das.suffixLen`，:703-717，ASCII padding）。
- 接收侧 padding 严格校验（parseSessionSegment :510-543 / parseDataAckSegment :545-604）：
  `payloadLen>0` 时要求 `len(remaining) == payloadLen+16+suffixLen`；`payloadLen==0` 时要求 `suffixLen == len(remaining)`；dataAck 先扣 prefixLen 再按同法校验。不满足 → 丢包继续。
- MTU 是硬上限：低熵报文编码后 >mtu 直接发送失败（:757-759）；接收缓冲按 1500B（:342，"Peer may select a different MTU"）。

### 3.2 判重（readOneSegment :372-379, 437-441）

- 对**每个报文**（不止新会话）在解密前判重：`IsDuplicate(encryptedMeta[:16], addr.String())`——键 = 头部 16B（nonce 前 16B）签名，tag = 来源地址字符串。
- 命中 → 置 `isNewSessionReplay` 标记，**继续走解密**；若解密也成功 → 记指标并丢包（"possible replay attack with payload decrypted"），绝不投递。
- 对应 v2a 设施：`mieru_replay_shm_is_dup(key[16], tag_hash, now_sec)`，tag_hash = 来源地址（IP+端口）的 32-bit 哈希（u32 槽已预留，#325）；tag 真值表遵循 Go replay.go（同签名不同 tag → 判重；同 tag → 放行，#328）。
- **偏差说明（继承 v2a 既定）**：shm 表条目 = 签名 8B + tag_hash 4B（Go 存完整 tag 字符串）；tag_hash 碰撞会把"发送方自己重传"误判为第三方重放而拒绝——v2a 已批准该偏差，V2b.2 再评估 64-bit（README 延后项）。

### 3.3 服务端解密路径（readOneSegment :399-445, tryDecryptExistingSession :801-819）

顺序固定，不得交换：

1. **既有会话试解**：遍历 sessionMap，仅对 `session.RemoteAddr() == addr` 的会话用其 block 试解；成功 → 得 block + policy。
2. 失败 → **新会话用户发现**：`serverUsers.Discover(encryptedMeta, SourceFromAddr(addr), false)`（registry.go:240；来源地址缓存优先、hint、全用户迭代——v1 的 mieru_user.c 已实现 hint/迭代主体，SourceFromAddr 的来源缓存为本阶段新增）。
3. 全失败 → 丢包继续（记指标）。
- 客户端约束（反查用）：客户端丢弃非 serverAddr 来源报文（:352-357）；<72B 报文丢弃（:359-366）。
- `commitServerUserAuthentication`（:287-295）：仅在新会话解析+投递成功后记录认证（来源缓存写入点）。

### 3.4 会话分发与生命周期（RunEventLoop :211-257, onOpenSessionRequest :259-286, cleanSessions :821-840）

- sessionMap 按 **sessionID** 全局索引（不按地址）→ 源端口迁移后数据段仍命中会话（响应发向最新收包地址）。
- `sessionID == 0` 保留，openSessionRequest 携带即拒（:266-268）。
- sessionID 已存在时再收 openSessionRequest → **静默丢包**（:269-273，return nil，不回任何段）。
- dataAck 的 sessionID 未注册：服务端且 `seg.block == nil`（即非既有会话解密命中）→ 静默丢包；客户端或 `seg.block != nil` → 回 closeSessionRequest（seq = das.unAckSeq，:229-247）。
- openSessionRequest → 立即回 openSessionResponse 并置 ESTABLISHED（session.go:1102-1132；配额检查属 V2c，本阶段无 quotas 配置即天然通过）。
- closeSessionRequest → 回 closeSessionResponse（statusOK）后立即 Close（session.go:1181-1202）；closeSessionResponse → 立即 Close。
- 清理：5s 周期 ticker（underlay_base.go:39）；关闭会话或 **idle > 60s**（underlay_packet.go:40 `idleSessionTimeout`，lastRXTime 距今）→ RemoveSession。注意：UDP 有空闲超时，与 TCP 无空闲超时相反（#307 仅限 TCP）。

### 3.5 可靠性层（session.go；TCP 路径完全没有的部分）

容器与常量：

- 四棵有序树（segmentTree，按 seq 排序，容量 `segmentTreeCapacity=4096`，:48）：sendQueue（待发）、sendBuf（已发未确认）、recvBuf（已收未确认）、recvQueue（待应用读）。
- `txCountLimit=20`（segment.go:39）：单段重传 ≥20 次 → 会话判死（closeWithError）。
- `earlyRetransmission=3`、`earlyRetransmissionLimit=1`（:66-68）：ackCount≥3 且 txCount≤1 时立即重传（不等 RTO）。
- `txTimeoutBackOff=1.5`、`maxBackOffDuration=10s`（:70-72）。

发送循环（runOutputOncePacket :779-946，翻译为事件驱动，见 §4.3）：

1. **重传扫描**（到达 nextRetransmissionTime 时）：遍历 sendBuf，满足 early-retransmission 或 `now - txTime > txTimeout` 即重传；重传时 `ackCount=0、txCount++、txTime=now、txTimeout = min(RTO×1.5^txCount, 10s)`；dataAck 段顺带刷新 `unAckSeq = nextRecv`（:827-830）。重传**不受窗口限制**。
2. **新发**：sendQueue 出队条件 `totalTransmissionCount < sendWindowSize()` 且 sendBuf 余量 >1；入 sendBuf（txCount=1、同上超时式）再 output。
3. **ACK/心跳**：`ackOnDataRecv` 或超心跳间隔（5s + ±1s 抖动，:54-56,1425-1427）→ 发纯 ACK 段（seq=nextSend-1、unAckSeq=nextRecv、windowSize=receiveWindowSize()）。ACK **不受窗口限制**。

窗口：

- `sendWindowSize = max(0, min(cwnd - sendBuf.Len, remoteWindowSize))`（:1322-1324）。
- `receiveWindowSize = max(0, 4096 - recvBuf.Len - recvQueue.Len)`（:1327-1329）。

ACK 处理（inputAck :1146-1179；inputData 的 dataAck 分支 :1050-1072 同构）：

- 删除 sendBuf 中 `seq < unAckSeq` 的段，每删一段：`UpdateRTT(now - seg.txTime)` + `cubic.OnAck()`；`remoteWindowSize = das.windowSize`。
- 纯 ACK 额外对 `seq == unAckSeq` 的段 `ackCount++`（early retransmission 计数，:1172-1178）。

接收交付（inputData :1073-1092, moveRecvBufToRecvQueue :1351-1381）：

- `ackOnDataRecv=true`；receiveWindow≤0 丢包；入 recvBuf；按 nextRecv 有序搬移到 recvQueue（`seq < nextRecv` 的迟到段丢弃，`seq == nextRecv` 交付并 nextRecv++）。

RTT（congestion/rtt.go 全文）：

- α=0.125、β=0.25、initial=1s；首次采样 smoothed=sample、meanDev=sample/2；其后按微秒浮点 EWMA（:112-115）。
- `RTO = (smoothed + max(4×meanDev, 10ms) + maxAckDelay) × rtoMultiplier`；本模块 maxAckDelay=0；`rtoMultiplier=1.5`（session.go:183 `SetRTOMultiplier(txTimeoutBackOff)`）；无测量时 RTO=2s（:94-95）。

CUBIC（congestion/cubic.go 全文）：

- β=0.7、C=0.4；minWindow=16、maxWindow=4096（session.go:50-51）。
- 慢启动每 ACK +1；正常态 `cwnd = C(t-k)³ + W_max + accumulatedAcks/16`，`k = cbrt(W_max×(1-β)/C)`，t 为距上次降窗秒数。
- OnLoss → 正常态、cwnd×β、记录 W_max 与降窗时刻；OnTimeout → 慢启动、cwnd=min、W_max=0。
- 触发点：重传扫描中 hasTimeout（超时重传）→ OnTimeout；否则 hasLoss（early）→ OnLoss（:859-863）；每段确认 → OnAck。

### 3.6 用户/策略挂载（session.go input :950-1020）

首段解密成功即定用户：block 用户名一致性校验、userPolicy 快照、userName 记录——v1 TCP 已移植同构逻辑（mieru_session.c），本阶段复用。

## 4. C 架构

### 4.1 模块划分（libc-only 协议核 + nginx 胶水，v1 分层不变）

| 新文件 | 职责 | Go 对应 |
|--------|------|---------|
| `src/mieru_rtt.c/h` | RTTStats（EWMA、RTO） | congestion/rtt.go |
| `src/mieru_cubic.c/h` | CUBIC 双模态 | congestion/cubic.go |
| `src/mieru_useg.c/h` | 有序段容器（sendQueue/sendBuf/recvBuf/recvQueue；按 seq 排序的容量有界树 → C 用有序数组/堆，接口对齐 segmentTree） | segmentTree |
| `src/mieru_usession.c/h` | UDP 会话：四容器 + 重传/ACK/心跳/窗口/有序交付 + 状态机 | session.go PacketTransport 分支 |
| `src/mieru_packet.c/h` | 报文编解码（72B 头、padding 双分支校验）、判重接线（facade + addr tag）、解密路径（既有会话 → 用户发现）、sessionID 分发、清理扫描 | underlay_packet.go |

复用不改动：mieru_segment（编解码）、mieru_cipher、mieru_key、mieru_user（hint/迭代）、mieru_replay_shm（facade）、mieru_egress、mieru_socks。
改动：mieru_user 增 SourceFromAddr 来源缓存（Go source_user_cache.go:96）。

### 4.2 nginx 胶水（ngx_stream_mieru_module.c）

- content_handler 不再对 SOCK_DGRAM 直接 DECLINED：UDP + `mieru on` → 进入 mieru UDP 路径；UDP + `mieru off` → 维持 DECLINED。
- nginx 已为每 UDP listen 提供 per-client rbtree 伪连接派发（ngx_event_udp.c）——mieru 的"按客户端地址汇聚"由内核层保证；每个伪连接 read 事件 = 一个报文（c->udp->buffer，≤64KB）。
- 发送：经伪连接 `c->send`（共享 listen fd sendto 至客户端地址）。
- 每 listen 一张会话表（sessionID → usession），挂于该 server 配置的运行时状态；报文按 sessionID 分发；伪连接 → 来源地址（迁移检测与 tag 哈希）。
- 防重放走 facade（默认表已在 init_process attach，v2a）；tag_hash = hash(IP‖port)。

### 4.3 goroutine → 事件翻译（#244）

| Go | C/nginx |
|----|---------|
| RunEventLoop readOneSegment 循环 | 伪连接 read 事件回调（内核派发） |
| runOutputOncePacket 1ms 轮询（periodicOutputInterval） | 事件驱动：新数据可读（egress）/ 投递事件触发一次 output 扫描；重传用 nginx timer，超时 = nextRetransmissionTime − now |
| sessionCleanTicker 5s | 每 listen 一个 5s 周期 nginx timer |
| 心跳 5s±1s | 每会话 timer（jitter 重算对齐 randomHeartbeatJitter） |
| waitForRecvQueueSpace backpressure 100µs |  recvQueue 满 → 停读对端（既有 v1 背压模式复用） |

### 4.4 与 socks/egress 的接合

会话建立后承载 socks5 协商与 egress 拨号，语义与 v1 TCP 一致（#263 立即响应、dial 失败 error close 不发段等全部保留）；应用层读 = recvQueue 有序字节流（Read 不看 fragment，#308 对 UDP 同样成立——recvBuf 已保证有序）。

## 5. 配置指令

无新增指令。既有 `mieru_mtu` 在 UDP 下语义 = 硬上限（§3.1）；`mieru_user`/`mieru_egress` 等不变。
`listen ... udp;` 由 nginx core 解析；模块门禁见 §6。

## 6. 生命周期与门禁（D6）

- **init（postconfiguration 或 init_module，以可拿到 cmcf 与 worker_processes 为准）**：遍历 servers，`mieru on` 且 listen 含 udp → 若 `worker_processes != 1`（含 auto）→ emerg "mieru UDP requires worker_processes 1"。纯 TCP 配置不受限（v2a 成果不回退）。
- reload：会话表为内存态，reload 即清空（与 Go mita 重启一致；旧 worker 优雅退出期会话随连接存续，新连接落新 worker——单 worker 下无歧义）。shm 防重放继承语义不变（v2a）。
- exit_process：会话表随进程销毁；facade detach 已有。

## 7. 测试策略（D3：首个行为对齐组件）

1. **编解码/判重/解密路径 → 黄金向量**：goldvec 增加 packet 模式（沿用"复制上游私有源码 + 导出 wrapper"手法），覆盖 sessionStruct/dataAck 双 padding 分支、低熵变体、判重 tag 真值表。
2. **可靠性层 → 行为断言 + 受控仿真**：stub 层注入丢包/乱序/延迟，断言：重传次数与 txTimeout 退避序列（1.5 指数、10s 封顶）、early retransmission（ackCount≥3 且 txCount≤1 恰好触发一次）、txCountLimit=20 判死、CUBIC 窗口轨迹（OnAck/OnLoss/OnTimeout 与 Go 参考 trace 比对）、recvBuf 有序交付与迟到段丢弃、RTT EWMA 数值（微秒浮点，与 Go 同式）。
3. **单测**：libc-only 全部走既有 -Wall -Wextra -Werror -std=c11 + ASan/UBSan；fuzz 增 packet 语料模式。
4. **e2e**：官方客户端 `portBindings` protocol=UDP 互操作（回声/大文件/并发）、门禁负例（UDP+多 worker → emerg 断言）、reload 行为、源端口迁移用例（客户端重绑定后会话仍命中——Go 兼容行为验收）。

## 8. 错误语义

- 线协议层全部 fail-closed/丢包继续（与 Go 逐条对应，§3 各 continue 分支）；不发明 Go 没有的响应。
- 内部资源失败（内存、容器满）：会话级 closeWithError 等价路径；不静默降级（#343）。
- 门禁失败 → emerg（§6）。

## 9. 刻意偏差汇总

| 偏差 | 理由 | 状态 |
|------|------|------|
| tag_hash 32-bit（Go 存完整 addr 字符串） | v2a 已批准；V2b.2 评估 64-bit | 已继承：u32 槽与地址编码已核实（src/mieru_replay_shm.c:64、src/mieru_packet.c:88）；碰撞按同 tag 放行（src/mieru_replay_shm.c:351），64-bit 留 v2b.2 |
| tryDecryptExistingSession 用索引直查替代 Range 全扫 | 复杂度优化，不改变线协议语义（可行性 §3.2） | 未实施：既有会话试解保留 Go 地址精确匹配全扫（src/mieru_packet.c:444 注释）；256 桶索引仅用于 sessionID 分发（:140），不构成该偏差；v2b.2 评估 |
| runOutputOncePacket 1ms 轮询 → 事件驱动 + deadline timer | goroutine 消解（#244）；行为等价性由 §7.2 仿真断言背书 | 已实施：事件翻译注释 src/mieru_usession.c:1；advance/deadline 与 worker 汇聚 timer 已接线（src/mieru_udp_ngx.c:422） |
| quotas 检查缺失 | V2c 未做，无 quotas 配置时 Go 行为即通过 | 用户已批准（D2、ER-1）：保持未实现；省略注释 src/mieru_usession.c:1、open 路径 :241 已核实 |

## 10. 工作量分解（供计划阶段参考）

1. mieru_rtt + mieru_cubic（小，可字节级单测对齐数值）
2. mieru_useg 有序容器
3. mieru_usession 可靠性会话核心（最大件）
4. mieru_packet 编解码 + 判重 + 解密路径 + 分发
5. nginx 胶水（content_handler、伪连接、timer、门禁）
6. goldvec packet 模式 + 仿真测试基建
7. e2e UDP 互操作 + 门禁/reload/迁移验收
8. 文档收尾
