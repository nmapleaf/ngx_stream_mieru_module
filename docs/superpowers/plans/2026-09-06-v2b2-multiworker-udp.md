# V2b.2：多 worker UDP（reuseport 亲和）实现计划

> **面向 AI 代理的工作者：** 必需子技能：使用 superpowers:subagent-driven-development（推荐）或 superpowers:executing-plans 逐任务实现此计划。步骤使用复选框（`- [ ]`）语法来跟踪进度。

**目标：** 将 UDP underlay 从单 worker 限定（D6 门禁）升级为多 worker 支持：依赖 `listen ... udp reuseport` 的内核 4-tuple 亲和，门禁改为"多 worker + UDP 必须全量 reuseport"，并补齐多 worker UDP e2e 验收与文档。

**架构：** 数据面零变更（规格 §3.1：glue 全连接局部，reuseport 只改落点 worker）；唯一 src 改动是 `mieru_udp_ngx.c` 门禁函数；e2e 复用 v2a（$pid/worker 审计/reload）与任务 7（UDP 探针/渲染器）基建。

**技术栈：** C11、nginx 1.28.0 stream、现有测试基建（test_glue 桩 + e2e）。

**规格：** `docs/superpowers/specs/2026-09-06-v2b2-multiworker-udp-design.md`（实现前必读；含 §2 机制地面真值行号锚点）

**执行方式**：子代理驱动（沿用 v1/v2a/v2b.1 惯例）；审查一律 reviewer 代理；分派简报中的细节以本计划 + 源码为准（#259/#339/#363）。

---

## 文件结构

**修改：**
- `src/mieru_udp_ngx.c` — D6-rev 门禁：枚举循环内收集"无 reuseport 的 mieru UDP 地址"，谓词从 `workers!=1` 改为 `workers>1 && 存在无 reuseport 的 mieru UDP 地址`；两段式结构不动（规格 §3.2）
- `src/mieru_udp_ngx.h` — 如需导出新的判定辅助（仅加法）
- `tests/nginx_stub/*` — 桩配置 fixture 增 `opt.reuseport` 维度（仅加法）
- `tests/test_glue.c` — 门禁时序矩阵扩展（reuseport 维度，规格 §7 任务 1）
- `tests/e2e/render_conf.py` — 增多 worker UDP 场景渲染（workers=2 + UDP + reuseport 参数化）
- `tests/e2e/run_e2e.sh` — 新增 WORKERS=2 UDP 阶段（规格 §4 七项断言）
- `tests/e2e/selfcheck.sh` — 新阶段结构断言
- `README.md` — 多 worker UDP 章节、偏差表、迁移致死口径

**不修改**：`src/mieru_packet.c` / `mieru_usession.c` / glue 数据路径 / v2a shm 设施 / Makefile 自动 glob（不许动根 Makefile 收录逻辑）。

---

## 关键语义基准（所有任务共用）

**门禁谓词（D6-rev）**：

```
无 UDP mieru listener → 放行（纯 TCP 不受限）
workers == 1 → 放行（reuseport 有无均可）
workers > 1 → 所有 UDP mieru listen 地址必须 opt.reuseport，任一缺失 → emerg
emerg 文案："mieru UDP with multiple workers requires listen ... udp reuseport"
```

- 两段式保持：postconfiguration 早段（worker_processes 已解析且违规即拒）+ init_module 终拒；reuseport 标志 parse 期完整可见（listen 指令在 stream 块内解析，无 core init_conf 依赖——不存在 v2b.1 修复轮 1 的时机问题）
- 枚举复用现行链：cmcf→ports→addrs→`opt.type==SOCK_DGRAM`→default_server+servers（mieru_udp_ngx.c:89-106）；per-address `opt.reuseport` 位域（ngx_stream.h:57）
- 非 mieru UDP listen 不参与判定；`auto` 展开值 >1 按多 worker 判定

**e2e 断言语义（规格 §4，行号锚点进任务简报）**：

- 亲和：单 UDP 客户端多报文 → $pid 全同 worker（集中断言，与 TCP 分布断言相反）
- 分布：≥4 源端口 → $pid 覆盖 ≥2 worker
- 迁移：换源端口 ≤16 次，$pid 判落点：异 worker → 收 close（致死）；同 worker → V2b.1 迁移语义（解密投递、响应旧地址）；16 次未现异 worker 落点 → SKIP+警示（不断言必发生）
- 跨 worker 判重：录制于 worker A → 选哈希到 worker B 的源端口重放 → 0B
- reload 继承：同 size reload 后跨 worker 异源重放 0B（R6-rev 多 worker 版：同 tuple >0B 阳性 + 异源 0B）
- 门禁三态负例：仅 `nginx -t`（任务 7 纪律）：workers=2 无 reuseport 拒（前置/后置双变体）；workers=2 有 reuseport 放行；workers=1 无 reuseport 放行
- TCP 零改动回归：WORKERS=1/2 既有场景原样过

---

## 任务 1：D6-rev 门禁重设计 + test_glue 时序矩阵

**交付物**：`src/mieru_udp_ngx.c` 门禁谓词重设计 + `tests/test_glue.c` reuseport 维度矩阵，裸 make test 全绿。

- [ ] **步骤 0**：读现行门禁全文（mieru_udp_ngx.c:76-139）与 stub 的 opt fixture 结构；确认 `opt.reuseport` 在 stub 中的接线点
- [ ] **步骤 1（红）**：test_glue 新增矩阵——workers>1 × UDP mieru × {全带 reuseport / 部分带 / 全不带} × {前置 / 后置 / 省略 worker_processes} + workers=1 无 reuseport 放行 + 纯 TCP workers>1 放行；旧谓词下新断言红（多 worker 有 reuseport 被误拒）
- [ ] **步骤 2（绿）**：门禁谓词重设计（枚举循环内收集无 reuseport 的 mieru UDP 地址计数；两段式仅换谓词）；emerg 文案按"关键语义基准"
- [ ] **步骤 3**：裸 make test 全绿（ASan/UBSan）；单提交 `feat: require reuseport for multi-worker UDP gate`

## 任务 2：e2e WORKERS=2 UDP 场景

**交付物**：render_conf 多 worker UDP 渲染 + run_e2e 新阶段七项断言 + selfcheck 结构断言；专用端口全量 e2e 绿。

- [ ] **步骤 0**：读任务 7 报告与 run_e2e.sh 现行 UDP 阶段结构；读 v2a $pid/分布审计段（跨 worker 硬断言模式可借鉴）
- [ ] **步骤 1**：render_conf 增 `UDP=1 WORKERS=2 REUSEPORT=1` 场景组合（模板变量沿任务 7 模式）
- [ ] **步骤 2**：新阶段依次落地规格 §4 断言 1-5（亲和/分布/迁移条件/跨 worker 判重/reload 继承），每断言失败即红（#310/#340 纪律：绝对时限、0B JSON 严格校验、PID 归属闭合）
- [ ] **步骤 3**：门禁三态负例（仅 -t，任务 7 纪律）；TCP 零改动回归确认
- [ ] **步骤 4**：selfcheck 结构断言；专用端口全量跑绿；单提交 `test: e2e multi-worker UDP with reuseport affinity`

## 任务 3：文档收尾

**交付物**：README 多 worker UDP 章节 + 偏差表 + 账本终录。

- [ ] **步骤 1**：README——多 worker UDP 用法（`listen ... udp reuseport` + workers>1）、亲和依赖声明（Linux 内核 4-tuple 哈希行为）、迁移致死口径（异 worker → closeSessionRequest；同 worker → V2b.1 语义）、worker 崩溃暴露面、reload 语义不变
- [ ] **步骤 2**：偏差表新增两条（迁移致死异 worker / 内核亲和依赖）；D6 旧口径改写为 D6-rev；V2b.1 挂账清单原样保留
- [ ] **步骤 3**：账本终录 + 单提交 `docs: v2b.2 multi-worker UDP support`

---

## 自检

- 规格覆盖：§3.2 门禁→任务 1；§4 e2e→任务 2；§5/§6 风险偏差→任务 3；§3.1 零变更论证→任务 1/2 红线约束
- 依赖序：1（门禁先行，e2e 的放行场景依赖它）→ 2 → 3
- 全部任务以可独立测试交付物结尾；零占位符
