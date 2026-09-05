# V2b.1：单 worker UDP underlay 实现计划

> **面向 AI 代理的工作者：** 必需子技能：使用 superpowers:subagent-driven-development（推荐）或 superpowers:executing-plans 逐任务实现此计划。步骤使用复选框（`- [ ]`）语法来跟踪进度。

**目标：** 为 ngx_stream_mieru_module 增加单 worker 限定的 UDP underlay 服务端支持（`listen ... udp;` + `mieru on;`），与 Go mita v3.36.0 的 PacketUnderlay 语义完全一致。

**架构：** 新增 5 个 libc-only 协议核文件（mieru_rtt / mieru_cubic / mieru_useg / mieru_usession / mieru_packet），复用 v1 编解码/密钥/用户发现与 v2a shm 判重 facade；nginx 胶水层把 goroutine 翻译为事件回调 + timer（规格 §4.3）；新门禁：UDP listener + 多 worker → emerg。

**技术栈：** C11（libc-only 核心）、nginx 1.28.0 stream UDP 伪连接派发、libsodium、现有测试基建（tests/ + nginx_stub + e2e + goldvec + fuzz）。

**规格：** `docs/superpowers/specs/2026-09-04-v2b1-udp-underlay-design.md`（实现前必读；Go 语义出处均标注行号）

**执行方式**：子代理驱动（沿用 v1/v2a 惯例）；审查一律 reviewer 代理；分派简报中的协议/语义细节以本计划 + Go 源码为准（#259/#339）。

---

## 文件结构

**创建：**
- `src/mieru_rtt.h/.c` — RTTStats（congestion/rtt.go 1:1）
- `src/mieru_cubic.h/.c` — CUBIC 双模态（congestion/cubic.go 1:1）
- `src/mieru_useg.h/.c` — 有序段容器（segmentTree 语义，segment.go:190-362）
- `src/mieru_usession.h/.c` — UDP 可靠性会话（session.go PacketTransport 分支）
- `src/mieru_packet.h/.c` — 报文编解码/判重/解密路径/分发/清理（underlay_packet.go）
- `tests/test_rtt.c`、`tests/test_cubic.c`、`tests/test_useg.c`、`tests/test_usession.c`、`tests/test_packet.c`
- `tools/goldvec` 增 `packet` 子命令；`tests/vectors/packet_vectors.c`（生成物入库）

**修改：**
- `src/mieru_user.h/.c` — 增 SourceFromAddr 来源缓存（serveruser/source_user_cache.go:96 起；**分派前先读 Go 源码核实语义**，#259）
- `src/ngx_stream_mieru_module.c` — content_handler UDP 分支、伪连接 read/write handler、per-listen 会话表、timer、D6 门禁
- `config`、`tests/Makefile`、`tests/nginx_stub/`（UDP 派发/定时器 stub）
- `tests/e2e/client_config.json.tpl`（portBindings 增 UDP）、`tests/e2e/run_e2e.sh`（UDP 场景）、`tests/e2e/replay_probe.py`（UDP 迁移/重放探测）
- `README.md`

---

## 关键语义基准（所有任务共用，Go 源码已核实）

**报文**：一报文一段；头 72B = nonce(24)+metadata(32)+tag(16)；overhead 88B。<72B 丢包。padding 严格等长校验（规格 §3.1）。

**判重**：每报文解密前 `is_dup(key=头部16B, tag_hash=hash(IP‖port), now)`；命中仍继续解密，解密也成功才丢包（underlay_packet.go:372-441）。tag 真值表按 v2a（规格 §3.2）。

**解密顺序**（不得交换）：既有会话（RemoteAddr==来源）→ 用户发现（来源缓存→hint→迭代）；全失败丢包。

**可靠性**（session.go）：
- 常量：树容量 4096；txCountLimit=20；earlyRetx=ackCount≥3 且 txCount≤1；backoff=1.5；maxBackOff=10s；心跳 5s±1s。
- 重传：`now-txTime > txTimeout` 或 early-retx；重传时 `ackCount=0, txCount++, txTime=now, txTimeout=min(RTO×1.5^txCount, 10s)`；dataAck 顺带 `unAckSeq=nextRecv`。**重传不受窗口限制**。
- RTO：无测量 2s；否则 `(smoothed+max(4×meanDev,10ms))×1.5`（maxAckDelay=0）。EWMA 在**微秒域用 float32** 计算（Go :112-115 的精度来源，C 用 `float` 对齐）。
- CUBIC：β=0.7 C=0.4；min=16 max=4096；慢启动每 ACK +1；正常态 `C(t-k)³+W_max+acks/16`；OnLoss→cwnd×β；OnTimeout→慢启动+min。
- 窗口：sendWindow=`max(0, min(cwnd-sendBuf.Len, remoteWindow))`；recvWindow=`max(0, 4096-recvBuf.Len-recvQueue.Len)`。
- ACK 处理：删 sendBuf 中 seq<unAckSeq（每段 UpdateRTT(now-txTime)+OnAck）；纯 ACK 对 seq==unAckSeq 段 ackCount++；remoteWindow=windowSize。
- 交付：recvBuf 按 nextRecv 有序搬 recvQueue；seq<nextRecv 迟到段丢弃；receiveWindow≤0 丢包。
- ACK/心跳不受窗口限制；心跳间隔 5s+jitter(±1s 毫秒粒度)。
- 生命周期：openSessionRequest→立即 openSessionResponse+ESTABLISHED；closeSessionRequest→回 closeSessionResponse+Close；closeSessionResponse→Close；idle>60s 或已关闭→5s ticker 清理。**UDP 有 60s 空闲超时**（#307 仅限 TCP）。

**门禁（D6）**：postconfiguration 遍历 servers，`mieru on` 且 listen 含 udp 且 `worker_processes != 1`（含 auto）→ 该配置 emerg。纯 TCP 不受影响。

---

## 任务 1：mieru_rtt + mieru_cubic

**文件：**
- 创建：`src/mieru_rtt.h`、`src/mieru_rtt.c`、`src/mieru_cubic.h`、`src/mieru_cubic.c`
- 测试：`tests/test_rtt.c`、`tests/test_cubic.c`；修改 `tests/Makefile`

- [ ] **步骤 1：编写失败的测试**

`test_rtt.c` 用例（数值断言与 Go 同式同精度）：
```c
/* 1. 初始：无测量 → RTO=2s */
/* 2. 首次采样 100ms：smoothed=100ms、meanDev=50ms、RTO=(100+max(200,10))*1.5=450ms */
/* 3. 二次采样 200ms：meanDev=0.75*50+0.25*|100-200|=62.5ms，
 *    smoothed=0.875*100+0.125*200=112.5ms（微秒域 float32 逐步断言） */
/* 4. sample<=0 忽略；minRTT 只降不升 */
/* 5. 长序列随机采样：与 Go rtt_test 同种子序列比对（容差 0，同式同精度） */
```
`test_cubic.c` 用例：
```c
/* 1. 初始 cwnd=16、slow-start；OnAck→17 */
/* 2. OnLoss：cwnd=16→11（16*0.7 取整），mode=normal，记录 W_max/时刻 */
/* 3. 正常态 OnAck：t 秒后用 C(t-k)^3+W_max+acks/16 逐值断言（构造 now 注入） */
/* 4. OnTimeout：mode=slow-start、cwnd=16、W_max=0 */
/* 5. min>max 构造拒绝；cwnd 永远夹在 [16,4096] */
```

- [ ] **步骤 2：运行验证失败** — `make -C tests bin/test_rtt bin/test_cubic` → 编译失败（头文件不存在）

- [ ] **步骤 3：实现**

```c
/* mieru_rtt.h — 全程 int64 微秒域；EWMA 内部用 float 对齐 Go float32 */
typedef struct {
    int     has_measurement;
    int64_t min_rtt_us, latest_rtt_us, smoothed_rtt_us, mean_dev_us;
    double  rto_multiplier;          /* 1.5（session.go:183） */
} mieru_rtt_t;
void    mieru_rtt_init(mieru_rtt_t *r);
int64_t mieru_rtt_rto_us(const mieru_rtt_t *r);   /* 无测量→2000000 */
void    mieru_rtt_update(mieru_rtt_t *r, int64_t sample_us);

/* mieru_cubic.h — now_sec 注入（Go 内部 time.Now()；注入为测试需要，
 * 行为不变；double 秒域与 cubic.go:77 的 UnixMicro/1e6 同精度） */
typedef struct { uint32_t min_window, max_window; int mode;
                 uint32_t cwnd, w_max, accumulated_acks;
                 double last_reduction_sec; } mieru_cubic_t;
#define MIERU_CUBIC_SLOW_START 0
#define MIERU_CUBIC_NORMAL     1
int      mieru_cubic_init(mieru_cubic_t *c, uint32_t minw, uint32_t maxw); /* min>max→-1 */
uint32_t mieru_cubic_on_ack(mieru_cubic_t *c, double now_sec);
uint32_t mieru_cubic_on_loss(mieru_cubic_t *c, double now_sec);
uint32_t mieru_cubic_on_timeout(mieru_cubic_t *c);
```
RTO 式：`smoothed==0 → 2s`，否则 `(smoothed + max(4*meanDev, 10ms)) * 1.5`。CUBIC 正常态 `k=cbrt(W_max*0.3/0.4)`（(1-β)/C 不得折叠为常量，#339——保留计算式）。

- [ ] **步骤 4：运行验证通过** — `make test` 全绿（ASan/UBSan）
- [ ] **步骤 5：Commit** — `git commit -m "feat: add RTT estimator and CUBIC congestion control for UDP underlay"`

---

## 任务 2：mieru_useg 有序段容器

**文件：**
- 创建：`src/mieru_useg.h`、`src/mieru_useg.c`
- 测试：`tests/test_useg.c`；修改 `tests/Makefile`

- [ ] **步骤 1：编写失败的测试**

```c
/* 1. Insert 乱序若干段 → Ascend 严格 seq 升序 */
/* 2. DeleteMin/DeleteMinIf 谓词语义（seq<unAckSeq 批量删除循环） */
/* 3. 满容量（cap=4 小容量构造）Insert 失败返回 0 */
/* 4. 重复 seq Insert 失败（segment.go checkSeq 语义；实现前读 segment.go:198-220 核实） */
/* 5. MinSeq/MaxSeq/Len/Remaining=cap-Len */
/* 6. Ascend 早停（回调返回 0 即停，对齐 :290-300） */
/* 7. DeleteMinIf 返回的段由调用方持有（所有权语义写进头注释） */
```

- [ ] **步骤 2：运行验证失败** — 编译失败
- [ ] **步骤 3：实现**

段节点（与 mieru_usession 共用，放 mieru_useg.h）：
```c
typedef struct mieru_useg_node {
    uint32_t seq;              /* dataAck: seq；session 段不入树 */
    uint8_t  protocol;         /* mieru_protocol_type_t */
    uint32_t unack_seq;        /* dataAck 元数据（重传时刷新） */
    uint16_t window_size;
    uint8_t  status_code;
    uint8_t *payload;          /* 拥有所有权；tree 不管 payload 分配 */
    uint32_t payload_len;
    uint32_t session_id;
    /* 可靠性簿记（session.go segment 的 tx 字段） */
    int64_t  tx_time_us;
    int64_t  tx_timeout_us;
    uint32_t tx_count;
    uint32_t ack_count;
} mieru_useg_node_t;

typedef struct mieru_useg_tree mieru_useg_tree_t;  /* 有序数组+二分即可，cap 4096 有界 */
mieru_useg_tree_t *mieru_useg_new(uint32_t cap);   /* malloc 失败→NULL（fail-closed #343） */
void     mieru_useg_free(mieru_useg_tree_t *t);    /* 不释放节点 payload */
int      mieru_useg_insert(mieru_useg_tree_t *t, mieru_useg_node_t *n); /* 满/重复seq→0 */
mieru_useg_node_t *mieru_useg_delete_min(mieru_useg_tree_t *t);
mieru_useg_node_t *mieru_useg_delete_min_if(mieru_useg_tree_t *t,
                     int (*pred)(const mieru_useg_node_t *, void *), void *ctx);
void     mieru_useg_ascend(mieru_useg_tree_t *t,
                     int (*iter)(mieru_useg_node_t *, void *), void *ctx); /* 0=早停 */
uint32_t mieru_useg_len(mieru_useg_tree_t *t);
uint32_t mieru_useg_remaining(mieru_useg_tree_t *t);
```
实现要点：有序动态数组（二分插入），cap 有界故 O(n) 移动可接受；notifyEmpty/NotEmpty 通道语义**不移植**（goroutine 产物，事件驱动下由调用点显式触发，规格 §4.3）。

- [ ] **步骤 4：运行验证通过** — `make test` 全绿
- [ ] **步骤 5：Commit** — `git commit -m "feat: add ordered segment container for UDP session buffers"`

---

## 任务 3：mieru_usession 可靠性会话核心 + 仿真测试

**文件：**
- 创建：`src/mieru_usession.h`、`src/mieru_usession.c`
- 测试：`tests/test_usession.c`（**仿真基建内建于本任务**：注入时钟 + 拦截 output 回调实现丢包/乱序/延迟）；修改 `tests/Makefile`

- [ ] **步骤 1：编写失败的测试（行为断言，对齐 Go 语义基准节）**

```c
/* 时钟注入：mieru_usession_set_now(us, now_us)；output 回调注入便于拦截 */
/* 1. 出站入队→output 扫描：sendWindow 内发出，sendBuf 计入 */
/* 2. RTO 重传：推进假时钟越过 txTimeout → 重传，txCount=2，
 *    txTimeout=min(RTO*1.5^2,10s) 逐值断言 */
/* 3. 退避序列：连续超时 txTimeout 按 1.5 指数增长并 10s 封顶 */
/* 4. early retx：构造 3 个纯 ACK（seq==unAckSeq）→ ackCount=3 且 txCount≤1
 *    → 立即重传恰好一次；第二次 ackCount=3 不再触发（limit=1） */
/* 5. txCountLimit：重传 20 次 → 会话死亡（close 回调触发） */
/* 6. ACK 处理：dataAck unAckSeq 删 sendBuf 前缀、每段 UpdateRTT/OnAck、
 *    remoteWindow 更新 */
/* 7. 乱序接收：乱序入 recvBuf，按 nextRecv 有序出 recvQueue；
 *    迟到段（seq<nextRecv）丢弃 */
/* 8. receiveWindow=0 时数据段丢弃；纯 ACK 仍处理 */
/* 9. 心跳：5s±jitter 无流量 → 发纯 ACK（seq=nextSend-1, unAckSeq=nextRecv） */
/* 10. openSessionRequest→立即 openSessionResponse+ESTABLISHED；
 *     closeSessionRequest→回 closeSessionResponse+Close；closeSessionResponse→Close */
/* 11. CUBIC 轨迹：受控丢包仿真下 OnLoss/OnTimeout/OnAck 序列与
 *     预计算 Go 参考轨迹比对（参考值用 Go 单测先行跑出并入库） */
/* 12. idle>60s 判定接口（供 packet 层清理扫描查询） */
```

- [ ] **步骤 2：运行验证失败** — 编译失败
- [ ] **步骤 3：实现**

```c
typedef struct mieru_usession mieru_usession_t;
/* output 回调：把编码后的报文交给下层（glue=sendto；测试=拦截器） */
typedef int (*mieru_usession_output_fn)(void *ctx, const uint8_t *pkt, size_t len);
/* close 回调：会话死亡/关闭时通知上层 */
typedef void (*mieru_usession_close_fn)(void *ctx, mieru_usession_t *s, int reason);

/* 构造：id(≠0)、mtu、block cipher（已按用户发现确定的会话密钥）、
 * output/close 回调 + ctx。失败→NULL。 */
mieru_usession_t *mieru_usession_new(uint32_t id, int mtu, ...);
/* 输入：已解密段（metadata+payload+来源地址），由 mieru_packet 投递 */
int  mieru_usession_input(mieru_usession_t *s, const mieru_useg_node_t *seg);
/* 应用层写：socks/egress 数据入 sendQueue */
int  mieru_usession_write(mieru_usession_t *s, const uint8_t *data, size_t len);
/* 应用层读：recvQueue 有序字节流（不看 fragment，#308） */
ssize_t mieru_usession_read(mieru_usession_t *s, uint8_t *buf, size_t len);
/* 定时驱动：now 越过 nextRetransmissionTime/心跳时由 timer 调用
 * （等价 runOutputOncePacket 的一次迭代） */
void mieru_usession_on_timer(mieru_usession_t *s);
int64_t mieru_usession_next_deadline_us(mieru_usession_t *s); /* timer 重设依据 */
void mieru_usession_close(mieru_usession_t *s);
```

实现要点：四树（sendQueue/sendBuf/recvBuf/recvQueue，cap 4096）；状态机 INIT/ATTACHED/ESTABLISHED/CLOSED；单线程事件循环内运行，**无锁**（Go 的 mu/oLock 全部消解，#244）；重传扫描与新发逻辑逐行对齐 session.go:779-946；`shouldDeferNextPacketData` 是客户端专用（服务端恒 false，不移植，注释注明）。

- [ ] **步骤 4：运行验证通过** — `make test` 全绿
- [ ] **步骤 5：Commit** — `git commit -m "feat: add UDP session reliability layer (RTO, early retransmit, CUBIC, ordered delivery)"`

---

## 任务 4：mieru_packet 报文层 + 来源缓存

**文件：**
- 创建：`src/mieru_packet.h`、`src/mieru_packet.c`
- 修改：`src/mieru_user.h/.c`（来源缓存）
- 测试：`tests/test_packet.c`；修改 `tests/Makefile`

- [ ] **步骤 0（必读前置，#259）：** 读 `pkg/protocol/serveruser/source_user_cache.go` 全文与 `registry.go:240` Discover 调用语义，把来源缓存的确切行为（键、容量、TTL、命中/回退顺序）写进任务报告"核实记录"小节后再动手。

- [ ] **步骤 1：编写失败的测试**

```c
/* 编解码： */
/* 1. sessionStruct 段：72B 头 + payload + suffix padding 往返一致 */
/* 2. dataAck 段：prefix+suffix 双 padding 往返一致；prefixLen 先扣再校验 */
/* 3. padding 等长校验：构造 suffixLen 不符/prefixLen 越界 → 丢包（返回码区分） */
/* 4. <72B 报文丢弃 */
/* 判重接线： */
/* 5. 同 key+同 tag 放行；同 key+不同 tag 拒绝（真值表）； */
/*    判重命中但解密失败 → 丢包不告警；命中且解密成功 → 丢包（记日志点） */
/* 解密路径： */
/* 6. 既有会话命中（RemoteAddr 匹配）→ 不走用户发现 */
/* 7. 既有会话失败 → 用户发现（来源缓存→hint→迭代顺序断言） */
/* 8. 全失败 → 丢包；sessionID==0 → 丢包；已存在 ID 的 openSessionRequest → 静默 */
/* 9. 未知 sessionID 的 dataAck：无可识别 block → 静默；有 → 回 closeSessionRequest */
/* 10. 响应发向最新收包地址（迁移容忍：同 sessionID 换源端口仍命中会话） */
/* 11. 低熵变体（protocol 10/11）编解码（复用 mieru_segment 低熵函数） */
```

- [ ] **步骤 2：运行验证失败** — 编译失败
- [ ] **步骤 3：实现**

```c
typedef struct mieru_packet_dispatch mieru_packet_dispatch_t;
/* 每 listen 一张：sessionID → mieru_usession_t；用户表/密钥派生/replay facade
 * 由构造参数注入；时钟注入 */
/* 入口：一个 UDP 报文 + 来源地址（IP+port）→ 完整处理
 * （判重→解密→分发→投递/响应），等价 readOneSegment+RunEventLoop 单迭代 */
int mieru_packet_input(mieru_packet_dispatch_t *d, const uint8_t *pkt, size_t len,
                       const struct sockaddr *src, socklen_t srclen);
/* 清理扫描（5s timer 驱动）：关闭或 idle>60s 的会话移除 */
void mieru_packet_sweep(mieru_packet_dispatch_t *d);
```

实现要点：tag_hash = 对 `IP‖port` 网络字节序字节串做 32-bit 哈希（用 mieru_replay_shm 同源哈希低 32 位；0 重映射对齐 MIERU_REPLAY_EMPTY_TAG 约定）；既有会话查找用**地址索引直查**（规格 §9 偏差：替代 Go Range 全扫，注释+报告注明）；会话创建走 `newSessionWithServerUserPolicy` 等价路径（pendingServerUserPolicies 语义对齐）。

- [ ] **步骤 4：运行验证通过** — `make test` 全绿
- [ ] **步骤 5：Commit** — `git commit -m "feat: add UDP packet codec, dispatch, and replay-checked decrypt path"`

---

## 任务 5：goldvec packet 模式

**文件：**
- 修改：`tools/goldvec`（增 `packet` 子命令 + 注入 export wrapper 的 packet 导出函数）
- 创建：`tests/vectors/packet_vectors.c`（生成物入库，#342 机器无关）
- 修改：`tests/test_packet.c`（加载向量）；`tests/Makefile`

- [ ] **步骤 1：扩展生成器** — `packet` 子命令生成：sessionStruct/dataAck 双 padding 分支、低熵变体、MTU 边界（恰好 1500B 报文）的加密报文向量；输入（用户名/密码/时间窗/nonce 策略）随向量入库，C 侧重算比对（#342）
- [ ] **步骤 2：C 侧校验用例接进 test_packet.c** — 解码结果与向量逐字段比对；编码输出与向量逐字节比对（#340：断言必须能失败，canary 护缓冲）
- [ ] **步骤 3：运行验证通过** — `make -C tests vectors` + `make test` 全绿
- [ ] **步骤 4：Commit** — `git commit -m "test: add golden vectors for UDP packet codec"`

---

## 任务 6：nginx 胶水 + D6 门禁

**文件：**
- 修改：`src/ngx_stream_mieru_module.c`（content_handler UDP 分支、伪连接 handler、per-listen dispatch 挂载、timer、门禁）、`config`
- 修改：`tests/nginx_stub/`（UDP 伪连接/timer/sendto stub）
- 测试：`tests/test_glue.c`（扩展）

- [ ] **步骤 1：编写失败的 glue 测试**

```c
/* 1. UDP+mieru on：content_handler 进入 mieru 路径（不再 DECLINED） */
/* 2. UDP+mieru off：维持 DECLINED */
/* 3. 门禁：UDP listener + worker_processes=2 → 配置校验 NGX_ERROR（emerg 文案断言） */
/* 4. 门禁放行：UDP listener + worker_processes=1 → OK；纯 TCP + 多 worker → OK（v2a 不回退） */
/* 5. 伪连接 read 事件 → mieru_packet_input 投递（stub 注入报文） */
/* 6. output 回调 → c->send（ngx_udp_send 语义：sendto 共享 listen fd 至客户端地址） */
/* 7. 5s 清理 timer 与每会话 deadline timer 的注册/重设 */
```

- [ ] **步骤 2：运行验证失败** — 编译失败（stub 缺 UDP 设施）
- [ ] **步骤 3：实现** — 按规格 §4.2/§4.3/§6；timer 用 `ngx_add_timer`，deadline 取自 `mieru_usession_next_deadline_us`；reload 时会话表随 cycle 销毁（规格 §6）
- [ ] **步骤 4：回归** — `make test` 全绿 + `make module`（动态）+ `--add-module` 静态 configure 冒烟（#314 双路径）
- [ ] **步骤 5：Commit** — `git commit -m "feat: wire UDP underlay into nginx stream with single-worker gate"`

---

## 任务 7：e2e UDP 互操作验收

**文件：**
- 修改：`tests/e2e/client_config.json.tpl`（portBindings 增 `protocol: "UDP"` 条目）、`tests/e2e/run_e2e.sh`、`tests/e2e/replay_probe.py`（UDP 模式）
- 修改：`tests/e2e/selfcheck.sh`（新场景结构断言）

**场景（复用 v2a 进程管理纪律与端口归属纪律，#310/#311 红线不变）：**

- [ ] **步骤 1：UDP 回声 + socks5 协商**（官方客户端 protocol=UDP，对齐既有 TCP 场景断言）
- [ ] **步骤 2：UDP 大文件 + 并发**（100MB SHA-256、50 并发；可通过环境变量在冒烟时降级，对齐 v2a 任务 4 裁定⑦）
- [ ] **步骤 3：门禁负例**——`worker_processes 2` + UDP listener → nginx -t/启动失败且 emerg 文案匹配；随后恢复单 worker 配置
- [ ] **步骤 4：UDP 判重**——replay_probe UDP 模式录制首报文，重放 → 服务端无响应字节（对齐 TCP 场景 3 的 0B 断言与 dump 充分性下限裁定）
- [ ] **步骤 5：源端口迁移**——replay_probe 用不同源端口重发录制报文（同密钥时间窗内）：按 Go 语义应命中既有会话（会话存活证据：后续正常流量仍通）；该用例若实现成本超阈值（需构造合法密文），降级为结构核对并在报告注明
- [ ] **步骤 6：reload 语义**——reload 后旧 UDP 会话断开、客户端重连成功；shm 判重历史继承（同 size）
- [ ] **步骤 7：回归**——默认 TCP 全量零改动通过（WORKERS=1 + WORKERS=2 段）
- [ ] **步骤 8：Commit** — `git commit -m "test: e2e UDP underlay interoperability and gate acceptance"`

---

## 任务 8：文档收尾

- [ ] README：UDP 支持声明、单 worker 门禁（UDP listener 时）、60s 空闲超时、reload 会话清空、刻意偏差（规格 §9 表）、任务 1-7 的 deferred 项清理
- [ ] 账本：`.superpowers/sdd/2026-09-04-v2b1-udp-underlay/progress.md` 全程记录（沿用 v2a 惯例）
- [ ] `git commit -m "docs: v2b.1 UDP underlay support, single-worker gate, semantics"`

---

## 自检结果

**规格覆盖度**：§3.1→任务 4/5；§3.2→任务 4；§3.3→任务 4（来源缓存步骤 0）；§3.4→任务 3/4；§3.5→任务 1/2/3；§3.6→任务 4（复用 v1 逻辑核对）；§4.2/§4.3→任务 6；§4.4→任务 6/7（socks/egress 语义经 e2e 验收）；§6→任务 6/7；§7.1→任务 5；§7.2→任务 3；§7.3→全任务；§7.4→任务 7；§8→任务 3/4/6；§9→各任务报告"偏差"小节。
**占位符扫描**：无 TBD/TODO；任务 4 步骤 0 是核实动作而非占位（产物=核实记录）。
**类型一致性**：mieru_useg_node_t 为任务 2 定义、任务 3/4 复用；facade 函数名与 v2a 现网一致（mieru_replay_shm_is_dup）。
