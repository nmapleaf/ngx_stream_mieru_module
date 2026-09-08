# V2c：per-user 流量配额 + egress 私网/环回预检设计

> 状态：草稿 v1（2026-09-08）
> 依据：V2c 可行性论证（2026-09-08 会话，goref=/tmp/mieru v3.36 行号级核实）+ v2 可行性文档 3.4/3.5
> 前置：V2b.2 已合并 main（a8911cb）

## 1. 背景与范围

v2 路线图收官项。两个子件：

- **配额（quota）**：per-user 上行+下行流量在滚动天数窗口内超限后拒绝新会话
- **egress 预检**：socks 请求目的为私网/环回地址时默认 REJECT，per-user 放行位豁免

**不在范围**：metrics dump 文件持久化（见 §6 偏差 D1）；egress forward-to-proxy（Go 有、本模块 v1 起即不实现的既定范围）；quota 超限对**进行中会话**的中断（Go 也不做——只在 openSession 时检查）。

## 2. Go 地面真值（行号锚定）

### 2.1 配额语义（/tmp/mieru v3.36）

| 语义 | 锚点 | 内容 |
|---|---|---|
| 配置 | pkg/appctl/appctlcommon/server.go:48-54 | `quotas: [{days, megabytes}]`，days>0 且 megabytes>0，否则配置非法 |
| 检查点 | pkg/protocol/session.go:1100-1117 | **仅会话开启时**：收 openSessionRequest、状态 attached、能识别用户后、发 openSessionResponse 前；`userName==""`（不可识别）则跳过检查直接放行 |
| 超限行为 | session.go:1111-1116 | `status=statusQuotaExhausted(1)` → `s.Close()` → 走 closeWithError（:1253）：attached/established 态发 closeSessionRequest（statusCode=1），不等待响应 |
| 状态码 | pkg/protocol/metadata.go:82-83 | statusOK=0 / statusQuotaExhausted=1（sessionStruct.statusCode 字段） |
| 客户端可见 | session.go:1211-1214 | 客户端收到 statusCode==1 的 close 段 → 记录"quota exhausted"并关闭会话 |
| 计量 | pkg/metrics/system_metrics.go:23-26 + session.go:1004-1016 | per-user `mita:user:%s` group 下 `UploadBytes`/`DownloadBytes` 两条 COUNTER_TIME_SERIES；服务端会话 Read（:301 upload）/Write（:377 download）逐字节 Add |
| 窗口判定 | session.go:1411-1417 | 逐条 quota：`total = upload.DeltaBetween(now−days×24h, now) + download.DeltaBetween(...)`；`total/1048576 > megabytes` → 超限（严格大于，单位 MiB 整除取整后比较） |
| 时间序列粒度 | pkg/metrics/counter.go:29-34 | rollup 链：秒（2s 窗口）→ 分（120m）→ 时（120h）→ 天（8×24h）——DeltaBetween 实际精度受 rollup 影响，非精确到 ms |
| 内部错误 | session.go:1107-1109 | metric group 缺失/指标缺失 → 仅日志，**放行（fail-open）** |
| 持久化 | pkg/cli/server.go:455-467 | `/var/lib/mita/metrics.pb` 启动时加载 + 定期 dump——重启后配额历史存活 |

### 2.2 egress 预检语义（/tmp/mieru v3.36）

| 语义 | 锚点 | 内容 |
|---|---|---|
| 决策序 | pkg/socks5/egress.go:82-91 | FindAction 第一步即 rejectPrivateAndLoopbackIPAction；REJECT 则终局，否则进 forwardToProxy（本模块不实现）→ 默认 DIRECT |
| 域名路径 | egress.go:103-132 | FQDN 不 DNS 解析（防泄露）；8 个 well-known 本地名映射：v4 = localhost/localhost4/localhost.localdomain/localhost4.localdomain4 → 127.0.0.1；v6 = localhost6/ip6-localhost/ip6-loopback/localhost6.localdomain6 → ::1；其余域名直接 DIRECT |
| 分类 | egress.go:137-141 | 非私网且非环回 → DIRECT |
| 测试旁路 | egress.go:144-149 | server 级 `AllowLoopbackDestination`：环回直接 DIRECT（官方 e2e 依赖——我方对应物是配置指令或测试钩子，见 §4.3） |
| 用户未知/未注册 | egress.go:151-165 | 无法确定用户或用户未注册 → **REJECT**（fail-closed） |
| per-user 放行位 | egress.go:167-176 + pkg/appctl/proto/base.proto:107-111 | `allowPrivateIP`（字段5）/ `allowLoopbackIP`（字段6），默认 false；对应分类命中且放行位置位 → DIRECT；否则 REJECT |
| REJECT 可观察行为 | pkg/socks5/socks5.go:260-266 | socks5 侧对客户端回 `notAllowedByRuleSet`；**本模块 mieru 服务端侧**：REJECT 与一切 dial 失败走同一静默 error close（mieru_egress_ngx.c:7,671-674 既定） |

## 3. C 侧现状接缝（本仓行号锚定）

- egress 决策入口唯一：`src/mieru_egress_ngx.c:668` `mieru_egress_decide(...)` → 非 DIRECT 静默 fail；预检挂在 decide 前的同一决策点
- per-user 配额检查点：
  - TCP：`src/ngx_stream_mieru_module.c:1002` `on_open_session`（mux 已解析 CONNECT、用户身份在 mux 会话 block 上）
  - UDP：`src/mieru_packet.c:571` `mieru_packet_session_user()` 可取会话属主用户名；检查点 = UDP ready 分发前（`src/mieru_udp_ngx.c:207` ready 回调已携带 `const char *user`）
- 用户名贯通：packet 会话表存 `block.username`（mieru_packet.c:576）；TCP mux 会话有 BlockContext 等价物（任务 4 跨用户注入修复已建立"会话属主"概念）
- shm 设施：V2a replay zone（固定名 zone + shard 锁 + init/attach 按 cycle 条件）可镜像出第二个 zone（配额计数器）
- 配置解析：`mieru_user` 指令（ngx_stream_mieru_module.c）已支持 `name=/password=` kv 对——扩展 `quota_days=N quota_mb=M`（可多条）与 `allow_private_ip/allow_loopback_ip` 为加法改动

## 4. 设计

### 4.1 配额（quota）

**数据结构**：新增 `mieru_quota_shm.{c,h}`（libc-only 逻辑 + nginx 胶水装配，镜像 V2a replay 设施模式）：
- 独立 shm zone（固定名 `mieru_quota`，默认 size 指令 `mieru_quota_shm_size`，默认 1MB 量级）
- 每用户两条日桶计数器：upload/download，各 `days_max+1` 个 u64 桶（按 UTC 日序号取模），`days_max` 取配置中最大 quota days（上限 32 天，超出拒绝配置）
- 当日桶 = 当日累计；`DeltaBetween(now−days×24h, now)` 近似为"最近 days 个完整日桶 + 当日部分"之和（见 §6 D2 偏差）
- 并发：shard 锁复用 V2a 自旋锁模式（或单锁——用户数量级小，单锁即可，避免过度设计；规格定为**单把 zone 级锁**）

**计量点**（对齐 Go Read/Write 语义）：
- upload（客户端→服务端）：TCP mux 会话数据入站 / UDP usession 应用数据消费处——按会话属主记账
- download（服务端→客户端）：出站对称点
- 记账粒度：应用层载荷字节（Go 的 session.Read/Write 计量的是**解密后应用字节**，session.go:301/377 位于 Read/Write 主路径）——C 侧同点对齐

**检查点**（对齐 session.go:1100-1117）：
- TCP：`on_open_session` 回调中、egress_open 前——超限 → 发 closeSessionRequest（statusCode=1）并关闭会话（不 dial、不发 openSessionResponse）
- UDP：usession 收到 openSessionRequest 分发前——超限 → closeSessionRequest(statusCode=1)
- 用户不可识别（不可能发生于已认证会话，防御性）→ 跳过（对齐 Go `userName==""` 放行）
- 内部错误（shm 未 attach/用户无计数器行）→ 仅日志放行（对齐 Go fail-open）

**配置**：`mieru_user "name=... password=... quota_days=7 quota_mb=10240 [quota_days=30 quota_mb=102400] [allow_private_ip] [allow_loopback_ip]"`；days/mb 任一 ≤0 或 days>32 → 配置非法（对齐 appctlcommon 校验，nginx conf 解析期 emerg）

**reload/restart 语义**：
- reload（同 size zone）：shm 继承，配额历史存活（与 V2a replay 继承同机制）
- 进程重启：清零（§6 D1）

### 4.2 egress 预检

**位置**：`mieru_egress_ngx.c` decide 调用点前方新增 `ngx_stream_mieru_egress_precheck(conn, req, user)`；或纯决策部分下沉 libc-only（`mieru_egress.c` 增 `mieru_egress_ip_classify()`）——规格裁定：**IP 分类与 8 域名表进 mieru_egress.c（可单测），用户放行位判定在胶水层**（胶水持有用户表）。

**判定逻辑**（1:1 镜像 egress.go:102-176）：
1. atyp==DOMAIN：与 8 个 well-known 名逐字节比较（host_len 语义，#356）→ 命中映射 127.0.0.1/::1；未命中 → 不预检（DIRECT 路径，继续走原有 decide）
2. atyp==IPv4/IPv6（含 DOMAIN 内容为 IP 文本的既有直解路径）：分类私网/环回（Go net.IP.IsPrivate 语义 = RFC1918+RFC4193+链路本地 169.254/16+fe80::/10；IsLoopback = 127.0.0.0/8+::1）
3. 非公非私 → 不预检
4. 环回 + `mieru_allow_loopback_destination on`（新增 server 级指令，对齐 Go 测试旁路）→ 放行
5. 用户未知 → REJECT（fail-closed，对齐 :151-165）
6. 私网 + 该用户 allow_private_ip → 放行；环回 + allow_loopback_ip → 放行；否则 REJECT
7. REJECT → 与 dec.action!=DIRECT 同一静默 error close 路径（零新增可观察行为）

### 4.3 e2e 接线

- 配额：e2e 场景给小测试用户配低配额（如 quota_days=1 quota_mb=1），跑超 1MiB 流量后开新会话 → 断言收到 statusCode=1 close + 未建联；同日再开（已超限）仍拒；reload 后仍拒（shm 继承）
- 预检：默认配置下连 127.0.0.1/10.0.0.1 → 断言静默断；配 allow_loopback_ip 用户连 127.0.0.1 → 通（需 loopback 上游 + `mieru_allow_loopback_destination on` 或用户位豁免——e2e 全程 loopback，**必须用 per-user 放行位路径**而非全局旁路，以测真实语义；全局旁路指令单独一条配置测试）
- 负例：quota_days=0 / quota_mb=-1 / days=33 → nginx -t 拒绝

## 5. 风险

| 风险 | 缓解 |
|---|---|
| 日桶近似与 Go 滚动窗的边界偏差（D2） | 裁定接受（Go 自身 rollup 链也非精确）；e2e 断言只测稳定区（远超/远低），边界 ±1 日窗不测精确字节线；文档化 |
| 计量点字节口径偏差（Go 计应用字节 vs C 某层密文字节） | 规格钉死计量点 = 应用载荷字节；任务简报要求与 Go Read/Write 位置逐点对齐 |
| UDP/TCP 双检查点行为分叉 | 两处共用同一判定函数；单测双路径 |
| 多 worker 计数竞争 | zone 级单锁 + V2a 自旋锁模式；用户量级小无性能顾虑 |
| shm zone 继承失败（size 变化） | 与 replay zone 同语义：size 变 → 新 zone 清零重来（配额历史丢失，文档化） |

## 6. 刻意偏差（入偏差表）

- **D1 重启清零**：不做 metrics.pb dump 持久化——nginx 模块无状态文件管理面，reload 继承已覆盖主要运维路径；进程重启后配额窗口从零计起（文档化）
- **D2 日桶近似**：DeltaBetween 以 UTC 日桶求和近似 Go 的亚秒级滚动窗——窗口边界处最多 ±1 天的已过期流量可能被计入/漏计（取决于取模方向，规格实现时钉死为**保守方向：多计**——窗口 = 当日部分 + 前 days−1 个完整日，即实际窗口长度 ∈ [days−1, days] 天，不超过 Go 的 days 天上界…… 实现时钉死精确公式并入偏差表）
- **D3 REJECT 静默化**：Go socks5 客户端可见 notAllowedByRuleSet；mieru 链路下本模块沿用"REJECT=dial 失败=静默 error close"既定语义（v1 起既定，非新增偏差，登记引用）

## 7. 任务分解（预登记）

| # | 内容 | 体量 |
|---|---|---|
| 1 | mieru_quota libc-only（日桶计数器 + 判定函数）+ 单测 | 中 |
| 2 | quota shm zone 胶水 + mieru_user 配额配置解析 + TCP/UDP 双检查点接线 + 单测/配置测试 | 中 |
| 3 | egress 预检（IP 分类 + 域名表进 mieru_egress.c；胶水判定 + allow 位 + 全局旁路指令）+ 单测 | 小 |
| 4 | e2e（配额超限/继承/负例 + 预检三态） | 中 |
| 5 | 文档（README 指令/语义 + 偏差表 D1-D3） | 小 |
