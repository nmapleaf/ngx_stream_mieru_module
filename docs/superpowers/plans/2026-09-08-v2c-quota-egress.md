# V2c 实施计划：per-user 流量配额 + egress 私网/环回预检

> 状态：草稿 v1（2026-09-08）
> 规格：`docs/superpowers/specs/2026-09-08-v2c-quota-egress-design.md`（行号锚点以规格为准）
> 纪律：任务合同沿用 V2b 模板（goref=/tmp/mieru v3.36、libc-only、make test 绿、提交-审查-修复轮）；单任务上限 60 分钟（任务 4 e2e 给 90）

## 任务 1：mieru_quota libc-only 日桶计数器（中）

**交付**：`src/mieru_quota.{c,h}` + `tests/unit/test_quota.c`

- R1 数据结构：per-user 上行/下行两条日桶计数（u64 数组，按 UTC 日序号取模），`days_max ≤ 32`；规格 D2 公式钉死：窗口总量 = 当日部分 + 前 days−1 个完整日桶（保守方向：实际窗口 ∈ [days−1, days] 天，不超 Go 的 days 天上界）；跨日写前先按日序号差清过期桶（跳日清零，差 > days_max 全清）
- R2 判定函数：`mieru_quota_check(table, user, now_unix_sec)` → 0 放行 / 1 超限 / -1 内部错误（用户无计数行——对齐 Go fail-open 由调用方处理）；超限判定 = 逐条 quota `total/1048576 > mb`（严格大于，1048576 整除后比较，镜像 session.go:1416）
- R3 记账函数：`mieru_quota_add(table, user, up_bytes, down_bytes, now)`——应用载荷字节口径
- R4 单测矩阵：窗口边界（当日部分计入/前 days 日全计入/第 days+1 日桶不计入）、跳日清零、多 quota 条（短窗超/长窗未超 → 拒；反向 → 放行）、超限严格大于边界（==mb×1048576 放行、+1 拒绝）、用户未注册（-1）、days_max=32 上限
- R5 红线：libc-only、零时钟注入外依赖（now 参数注入）、不改其他任何文件

## 任务 2：quota shm zone + 配置 + 双检查点接线（中）

**交付**：`src/mieru_quota_ngx.c`（胶水）+ `ngx_stream_mieru_module.c` 指令扩展 + TCP/UDP 检查点 + `tests/unit/test_glue.c` 扩展 + 配置测试

- R1 shm zone：固定名 `mieru_quota`、指令 `mieru_quota_shm_size`（默认 1MB，下限校验）、zone init 格式化 + worker init_process attach（镜像 V2a replay 装配 #344/#345：按 cycle 条件、无 zone 返回 OK、块无效 emerg）；zone 级单把自旋锁（规格 §4.1）
- R2 配置解析：`mieru_user` 增 `quota_days=N quota_mb=M`（可成对多条，days∈[1,32]、mb≥1，不成对/越界/≤0 → conf 解析 emerg）；`allow_private_ip`/`allow_loopback_ip` 布尔位（任务 3 消费，本任务先解析入库）
- R3 TCP 检查点：`on_open_session` 中 egress_open 前——超限 → 发 closeSessionRequest(statusCode=1) + 关闭会话（不 dial 不发 openSessionResponse）；用户未知跳过；shm 未 attach → 仅日志放行（fail-open 镜像）
- R4 UDP 检查点：packet ready 分发前同语义（`mieru_udp_ngx.c` ready 路径，user 参数现成）；closeSessionRequest(statusCode=1)
- R5 计量接线：TCP 数据入站（upload）/出站（download）与 UDP 应用数据对称点调用 quota_add——按会话属主记账；计量点与 Go session.Read(:301)/Write(:377) 的应用字节口径逐点对齐
- R6 测试：test_glue 增补（quota 拒绝路径 status=1、fail-open、reload 继承语义单元级）；配置测试（合法多 quota 对、负例矩阵 -t 拒绝）
- R7 红线：fail-open 语义不得翻转为 fail-closed（Go 镜像）；statusCode 必须=1（客户端 quotaExhausted 可见性）；不碰 egress 决策逻辑（任务 3）

## 任务 3：egress 私网/环回预检（小）

**交付**：`src/mieru_egress.c` 增 IP 分类 + well-known 域名表 + `mieru_egress_ngx.c` 预检接线 + 单测/配置测试

- R1 libc-only：`mieru_egress_ip_classify(ip bytes, family)` → PUBLIC/PRIVATE/LOOPBACK——私网 = RFC1918（10/8、172.16/12、192.168/16）+ RFC4193（fc00::/7）+ 链路本地（169.254/16、fe80::/10）；环回 = 127.0.0.0/8 + ::1（对齐 Go net.IP.IsPrivate/IsLoopback 语义）；8 个 well-known 域名表 + host_len 逐字节比较（#356 禁 strcmp）
- R2 胶水判定（镜像 egress.go:102-176 判定序）：DOMAIN 未命中表 → 不预检；命中映射 127.0.0.1/::1；IP 直解路径同分类；非公非私 → 不预检；`mieru_allow_loopback_destination on`（新 server 级指令）+ 环回 → 放行；用户未知 → REJECT；私网+allow_private_ip / 环回+allow_loopback_ip → 放行；否则 REJECT
- R3 REJECT 路径：复用 dec.action!=DIRECT 的静默 error close（mieru_egress_ngx.c:671-674 既定），零新增可观察行为
- R4 单测：分类矩阵（各 RFC 段边界地址）、8 域名全表、内嵌 NUL host、用户三态（未知/无位/有位）、判定序（旁路先于用户检查——:144-149 在 :151 之前）
- R5 红线：FQDN 不做 DNS 解析（防泄露语义镜像）；不引入新配置指令之外的行为变化

## 任务 4：e2e（中，90 分钟）

**交付**：`tests/e2e/` 场景扩展（v2a/v2b 基建复用）

- R1 配额场景：测试用户低配额（quota_days=1 quota_mb=1）→ 官方客户端传 >1MiB → 新会话断言 closeSessionRequest statusCode=1 + 未建联（TCP/UDP 双协议）；已超限再开仍拒；reload 后仍拒（shm 继承断言）
- R2 配额负例：quota_days=0 / quota_mb=0 / days=33 / 不成对 → nginx -t 拒绝（四例）
- R3 预检场景：默认配置连 127.0.0.1/10.x/::1 → 静默断（error close 语义断言）；allow_loopback_ip 用户连 127.0.0.1 → 通（per-user 位路径，e2e 全程 loopback 的真实语义验证）；allow_private_ip 用户连 10.x → 通；`mieru_allow_loopback_destination on` 全局旁路单独一条配置+联通测试
- R4 回归：默认全量零回归（配额未配置 = 无配额语义；预检默认拒绝不影响既有 e2e 的 loopback 直连——**注意：既有 e2e 全走 127.0.0.1 上游，预检默认 REJECT 会打破全部既有场景 → 既有 e2e 配置必须统一加 per-user allow_loopback_ip 或全局旁路；简报须钉死选哪条路**：裁定 = 既有场景统一加全局旁路指令（最小 diff），预检三态用独立场景验证 per-user 位）
- R5 红线：e2e 暴露 src 缺陷停下报告（V2b 惯例）；门禁/判重/迁移既有断言不得削弱

## 任务 5：文档收尾（小）

**交付**：README + 偏差表

- R1 `mieru_user` 新参数（quota 对/allow 位）+ `mieru_quota_shm_size` + `mieru_allow_loopback_destination` 指令文档（条声明条锚点）
- R2 配额语义章节：检查点（仅会话开启）/超限行为（statusCode=1 close）/窗口近似口径/reload 继承/重启清零
- R3 预检语义章节：默认拒绝表/放行位/域名不解析防泄露声明
- R4 偏差表 +3：D1 重启清零、D2 日桶近似、D3 REJECT 静默化（登记引用 v1 既定）
- R5 红线：仅 README + 账本；规格正文不回溯

## 依赖与顺序

任务 1→2（计数器先行）→ 任务 3（独立可并行，但同分支顺序推进避免干扰）→ 任务 4（依赖 2+3 全部接线）→ 任务 5。

## 全程红线汇总

- libc-only 层零 nginx 头（mieru_quota/mieru_egress 扩展）；-Wall -Wextra -Werror -std=c11
- 协议语义以 goref=/tmp/mieru v3.36 为唯一地面真值；每声明带行号锚点
- fail-open（quota 内部错误）/fail-closed（预检用户未知）方向不得翻转
- 数据面热路径（非检查点）零行为变化：无 quota 配置时代码路径与现状逐字节等价
