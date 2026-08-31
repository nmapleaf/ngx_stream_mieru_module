# V2a：多 worker TCP + 共享内存防重放 实现计划

> **面向 AI 代理的工作者：** 必需子技能：使用 superpowers:subagent-driven-development（推荐）或 superpowers:executing-plans 逐任务实现此计划。步骤使用复选框（`- [ ]`）语法来跟踪进度。

**目标：** 解除 v1 的 `worker_processes=1` 强制限制，将防重放缓存迁移到 nginx 共享内存 zone，保持与 Go mita 单进程全局缓存一致的判重语义。

**架构：** 新增 nginx-free 的 `mieru_replay_shm` 表核心（开地址哈希、64 shard、mod-4 代际、锁/内存/时钟注入），postconfiguration 注册 shm zone，master 初始化、worker fork 继承；mux 经模块静态 facade 调用。旧进程内 `mieru_replay` 退役，语义测试平移。

**技术栈：** C11（libc-only 核心）、nginx shm zone / ngx_shmtx、现有测试基建（tests/ + nginx_stub + e2e + goldvec）。

**规格：** `docs/superpowers/specs/2026-08-31-v2a-multiworker-shm-replay-design.md`（实现前必读；Go 语义出处均标注行号）

**执行方式**：子代理驱动（沿用 v1 惯例 #250）；审查一律 reviewer 代理（#254）；分派简报中的协议/语义细节以本计划 + Go 源码为准（#259）。

---

## 文件结构

**创建：**
- `src/mieru_replay_shm.h` / `src/mieru_replay_shm.c` — 表核心 + 模块静态 facade（nginx-free）
- `tests/test_replay_shm.c` — 语义单测（平移 + 新增）
- `tests/test_replay_shm_concurrent.c` — pthread 并发测试（TSAN 单独构建）

**修改：**
- `src/ngx_stream_mieru_module.c` — `mieru_replay_shm_size` 指令、main_conf、zone 注册/初始化回调、init_process 改为 attach（**删除** worker==1 emerg）、exit_process detach
- `src/mieru_mux.h` / `src/mieru_mux.c` — `mieru_mux_new` 去掉 replay 参数；两个判重调用点改走 facade
- `config` — srcs 替换 mieru_replay.c → mieru_replay_shm.c
- `tests/Makefile` — 退役 test_replay/test_replay_security，接入新测试；并发测试独立 target
- `tests/nginx_stub/ngx_stub.c` — 提供 malloc 后备的 facade 装配辅助
- `tests/e2e/nginx.conf.tpl`、`tests/e2e/run_e2e.sh` — worker_processes 参数化 + 多 worker 判重/reload 场景
- `tests/e2e/tcp_relay.py` — 增加首段录制能力
- `README.md` — 删除单 worker 限制说明，新增指令/reload 语义/锁崩溃暴露面/容量换算

**退役：**
- `src/mieru_replay.c` / `src/mieru_replay.h`（从 config 与 tests/Makefile 移除；文件本身保留在 git 历史中，工作树删除）
- `tests/test_replay.c` / `tests/test_replay_security.c`（语义用例平移后删除）

---

## 关键语义基准（所有任务共用，Go 源码已核实）

判重真值表（`pkg/replay/replay.go:112-128`，**与直觉相反，实现/测试以此为准**）：

| existingTag | 新 tag | 判定 |
|---|---|---|
| EmptyTag | 任意 | **重复（拒）** |
| 任意 | EmptyTag | **重复（拒）** |
| 非空 A | 非空 A（相等） | 放行 |
| 非空 A | 非空 B（不等） | **重复（拒）** |

查-插顺序：先查 current——命中按上表返回（**不再插入**）；未命中→插入 current→再查 previous→命中按上表返回（条目同时已入 current，与 Go 一致）。

轮换（`replay.go:97-110`）：`now > 当前代截止时间 + interval` → 双清（gen += 2）；否则 `current 满容量 || now > 当前代截止时间` → 轮换一代（gen += 1）。容量=4M、interval=360s（约束 #252）。v1 时钟域约定延续：单调秒、构造时设定首代截止时间。

键：调用方传定长 16 字节密文前缀（沿用 v1 两个调用点的取法）；表内核用**带种子 keyed hash** 得 64-bit signature（种子在 zone 初始化时由 master 从 urandom 读取并**存入 shm 头**——所有 worker 必须共用同一种子，否则跨 worker 判重失效；urandom 失败 → 初始化失败，fail-closed，沿用 v1 约定）。

---

## 任务 1：mieru_replay_shm 表核心 + 语义测试

**文件：**
- 创建：`src/mieru_replay_shm.h`、`src/mieru_replay_shm.c`
- 测试：`tests/test_replay_shm.c`（平移 test_replay.c/test_replay_security.c 语义用例并新增）
- 修改：`tests/Makefile`（接新测试；旧两个 replay 测试暂保留，任务 3 退役）

**布局（写死在头文件注释 + 实现中）：**

```
header:  magic u32=0x4D525931 | layout_version u32=1 | shard_count u32=64
         | buckets_per_shard u64 | expire_interval_sec u64 | seed u64
shard:   lock_shm[16B 保留槽] | gen u8 | pad | expire_sec[4] u64 | fill u32 | pad
         | buckets[buckets_per_shard]
bucket(16B): signature u64 | tag_hash u32 | gen u8 | pad[3]
             gen==0xFF → virgin 空槽（format 时 memset 0xFF）
```

gen 语义：live ⟺ `gen == cur || gen == (cur+3)%4`（previous）；`fill` 只统计 current 代插入数。

- [ ] **步骤 1：编写失败的测试（基本判重 + 真值表）**

`tests/test_replay_shm.c` 核心用例（测试用 malloc 后备 + no-op 锁 + 假时钟；锁类型 `mieru_replay_lock_t { void *ctx; void (*lock)(void*); void (*unlock)(void*); }`）：

```c
/* format + open */
static mieru_replay_shm_t *make_table(void *block, size_t sz, int init);
/* 1. 新 key → 0；同 key → 1（EmptyTag 路径，TCP 语义） */
/* 2. 真值表四行：empty/empty→dup, empty/A→dup, A/A→放行, A/B→dup */
/* 3. 查-插顺序：current 命中不重复插入（Sizes 语义可用调试导出验证） */
/* 4. 容量轮换：灌满 current 代 → fill 达阈值 → 自动轮换，旧代仍可查 */
/* 5. 到期轮换：假时钟越过 expire_sec[cur] → 下一代插入触发轮换 */
/* 6. 双过期：now > expire_sec[cur] + interval → gen+=2，两代全死，
 *    刚记录过的 key 再次放行（对齐 v1 头注释的 fail 语义） */
/* 7. mod-4 回绕：连续 5 次轮换后 live 判断仍正确 */
/* 8. shard 均匀性：100k 随机 key，最大/最小 shard fill 比 < 1.2 */
/* 9. 满表路径：shard 灌到阈值后轮换，极端构造下查插不崩溃不死循环 */
/* 10. 种子在 header：两个 open 同一 block 的描述符判重结果一致 */
```

- [ ] **步骤 2：运行测试验证失败**

运行：`make -C tests bin/test_replay_shm && tests/bin/test_replay_shm`
预期：链接失败/编译失败（`mieru_replay_shm.h` 不存在）

- [ ] **步骤 3：实现表核心**

`src/mieru_replay_shm.h` 公开面：

```c
#define MIERU_REPLAY_SHM_MAGIC   0x4D525931u
#define MIERU_REPLAY_SHM_VERSION 1u
#define MIERU_REPLAY_SHM_SHARDS  64u
#define MIERU_REPLAY_ENTRY_SIZE  16u
#define MIERU_REPLAY_MAX_LOAD_PCT 75u
#define MIERU_REPLAY_EMPTY_TAG   0u          /* 真实 tag 哈希的 0 重映射为 1 */
#define MIERU_REPLAY_LOCK_SHM_BYTES 16u      /* 给 ngx_shmtx_sh_t 的保留槽 */

/* size → buckets_per_shard 换算；不足最小规模返回 0 */
uint64_t mieru_replay_shm_buckets(size_t shm_size);
/* initialize!=0: 全量格式化(含 seed=urandom,失败返回-1);
 * initialize==0: 校验 magic/version/参数一致,不一致返回-1 */
int  mieru_replay_shm_format(void *block, size_t shm_size,
                             uint64_t expire_interval_sec, int initialize);
/* 进程内描述符；locks[64] 由调用方装配（指向 shard 保留槽） */
typedef struct mieru_replay_shm mieru_replay_shm_t;
mieru_replay_shm_t *mieru_replay_shm_open(void *block, size_t shm_size,
                                          mieru_replay_lock_t *locks);
void mieru_replay_shm_close(mieru_replay_shm_t *t);  /* 只释放描述符 */
/* 判重并记录。now_sec 单调。返回 1=重复(拒), 0=新(已记录)。
 * 内部异常(布局校验失败等)返回 1, fail-closed 对齐 v1。 */
int  mieru_replay_shm_check(mieru_replay_shm_t *t, const uint8_t key[16],
                            uint32_t tag_hash, uint64_t now_sec);
```

实现要点：线性探测；插入遇死代/virgin 槽即复用；轮换只在持锁的 check 内触发；keyed hash 用 v1 `mieru_replay.c` 的哈希函数（复制过来，种子来自 header）。

- [ ] **步骤 4：运行测试验证通过**

运行：`make -C tests bin/test_replay_shm && tests/bin/test_replay_shm`
预期：PASS（含 ASan/UBSan 现有测试构建选项下零报告）

- [ ] **步骤 5：Commit**

```bash
git add src/mieru_replay_shm.{h,c} tests/test_replay_shm.c tests/Makefile
git commit -m "feat: add shared-memory replay table core with mod-4 generations"
```

---

## 任务 2：并发正确性（TSAN）

**文件：**
- 测试：`tests/test_replay_shm_concurrent.c`
- 修改：`tests/Makefile`（独立 target `-fsanitize=thread`，与 ASan 构建互斥，单独二进制）

- [ ] **步骤 1：编写并发测试（先失败——target 不存在）**

```c
/* 8 线程 x 50k 次 check，共享同一 malloc 后备 block；
 * 锁注入 = pthread_mutex（每 shard 一把）。
 * 断言 1：同一线程内同 key 第二次起恒重复（无重复放行）；
 * 断言 2：全线程结束后总条目数 == 去重 key 数（不重不漏）；
 * 断言 3：并发期间主线程周期性越过假时钟触发轮换,无死锁
 *        （60s wall 看门狗,超时判 FAIL）；
 * 断言 4：轮换后旧 key 判重仍命中 previous 代（窗口内）。 */
```

- [ ] **步骤 2：接入 Makefile 并验证红→绿**

运行：`make -C tests bin/test_replay_shm_concurrent && tests/bin/test_replay_shm_concurrent`
预期：TSAN 零告警，断言全过；把锁退化成 no-op 重跑应 FAIL（红绿有效性，验证后恢复）

- [ ] **步骤 3：Commit**

```bash
git add tests/test_replay_shm_concurrent.c tests/Makefile
git commit -m "test: add TSAN concurrent coverage for replay shm table"
```

---

## 任务 3：nginx 接线 + 旧实现退役

**文件：**
- 修改：`src/ngx_stream_mieru_module.c`（指令/main_conf/zone/init_process/exit_process）
- 修改：`src/mieru_mux.h:957 区域`、`src/mieru_mux.c:754,893`（facade 化）
- 修改：`config`、`tests/Makefile`、`tests/nginx_stub/ngx_stub.c`（装配辅助）
- 删除：`src/mieru_replay.{c,h}`、`tests/test_replay.c`、`tests/test_replay_security.c`

- [ ] **步骤 1：facade 加入 replay_shm（先做这步，TDD 锚点是 test_glue 编译失败）**

```c
/* mieru_replay_shm.h 追加 */
void mieru_replay_shm_set_default(mieru_replay_shm_t *t); /* worker 静态 */
/* mux 用：默认表 NULL 时恒返回 0（对齐 Go 禁用缓存 + v1 NULL 语义） */
int  mieru_replay_shm_is_dup(const uint8_t key[16], uint32_t tag_hash,
                             uint64_t now_sec);
```

- [ ] **步骤 2：mux 改造**

`mieru_mux_new(users, hint_mandatory, mtu)`（去掉 replay 参数）；两个调用点：

```c
/* :754 */ if (mieru_replay_shm_is_dup(m->metadata_wire, MIERU_REPLAY_EMPTY_TAG, mux_replay_now(m)))
/* :893 */ if (mieru_replay_shm_is_dup(encrypted,          MIERU_REPLAY_EMPTY_TAG, mux_replay_now(m)))
```

`mux_replay_now` 维持秒域不变。同步更新 `test_glue.c`/`test_mux.c` 全部 `mieru_mux_new` 调用点；需要判重行为的 glue 测试在 setup 里 `set_default` 一个 malloc 后备表。

- [ ] **步骤 3：指令与 main_conf**

```c
{ ngx_string("mieru_replay_shm_size"),
  NGX_STREAM_MAIN_CONF|NGX_CONF_TAKE1,
  ngx_conf_set_size_slot, NGX_STREAM_MAIN_CONF_OFFSET,
  offsetof(ngx_stream_mieru_main_conf_t, replay_shm_size), NULL }
/* create_main_conf: replay_shm_size = NGX_CONF_UNSET_SIZE */
/* init_main_conf: 缺省 64m, 下限 1m */
```

- [ ] **步骤 4：zone 注册 + 初始化回调 + 生命周期**

postconfiguration：遍历 `cmcf->servers` 存在 `mieru on` → `ngx_shared_memory_add(cf, &zone_name, size, &ngx_stream_mieru_module)`，zone->init = 回调：

```c
static ngx_int_t mieru_replay_zone_init(ngx_shm_zone_t *zone, void *data) {
    if (data != NULL) {            /* reload 继承：name+tag+size 匹配 */
        zone->data = data;
        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "mieru replay zone inherited across reload");
        return NGX_OK;
    }
    /* format(initialize=1)；然后逐 shard 在 16B 保留槽内
     * ngx_shmtx_create（compile-time assert sizeof(ngx_shmtx_sh_t)<=16）；
     * 失败 → NGX_ERROR（emerg 由调用链上报） */
}
```

init_process：删 `worker_processes != 1` emerg 整段；按名找 zone → glue 装配 64 个 `mieru_replay_lock_t`（ctx=shard 锁槽，lock/unlock 转调 ngx_shmtx_lock/unlock）→ `mieru_replay_shm_open` → `set_default`。zone 缺失/校验失败 → emerg 返回 NGX_ERROR。exit_process：`shm_close` + `set_default(NULL)`。

- [ ] **步骤 5：退役旧实现**

`config` 移除 mieru_replay.c 加入 mieru_replay_shm.c；`git rm src/mieru_replay.{c,h} tests/test_replay.c tests/test_replay_security.c`；tests/Makefile 清理对应行（含 21-23 行的 CORE_SRCS filter 特例）。

- [ ] **步骤 6：全量回归 + Commit**

运行：`make test`（全绿，含 test_glue/test_mux 适配后）&& `make module`（动态）&& 静态构建冒烟（`--add-module` configure 通过即可，不必跑 e2e）
预期：全部通过
```bash
git add -A && git commit -m "feat: wire replay shm zone, drop single-worker restriction, retire in-process cache"
```

---

## 任务 4：e2e 多 worker 判重 + reload 语义（验收）

**文件：**
- 修改：`tests/e2e/nginx.conf.tpl`（`worker_processes @WORKERS@;` 占位）
- 修改：`tests/e2e/tcp_relay.py`（`--dump-first-bytes <file> <dir> <n>`：把 client→server 方向前 n 字节落盘后照常转发）
- 修改：`tests/e2e/run_e2e.sh`（新增场景段；reuse 现有自检/清理/PID 纪律——**不得**新引入本轮已修复过的进程管理反模式，参考 task-13 报告的 7 项 Major 教训）
- 新建：`tests/e2e/replay_probe.py`（读 dump 文件，原字节裸发到 mieru 端口，报告收到字节数）

- [ ] **步骤 1：录制-重放辅助（单测级自验）**

replay_probe 行为：连接 → 发送 dump 字节 → recv 至超时 3s → 打印 `RECV_BYTES=<n>`。黑hole=0。先对单 worker 场景手工验证：首段重放 → 0 字节（被判重）；篡改 1 字节 → 0 字节（AEAD 失败黑洞，existing 行为）。

- [ ] **步骤 2：多 worker 判重场景（核心验收）**

run_e2e.sh 新增段：

```bash
# WORKERS=2 起 nginx；经 tcp_relay dump 真实客户端首段（建立一次正常会话）
# 30 次：各异源端口新连接 replay_probe 发同一段 → 全部 RECV_BYTES=0
#   （per-worker 缓存破碎假设下约半数穿透，30/30 全拒 p<1e-9）
# 对照：同一轮里真实客户端正常会话仍成功（防假绿：证明服务存活）
```

- [ ] **步骤 3：reload 语义对**

```bash
# a) nginx -s reload（size 不变）→ 再重放同段 → 仍 RECV_BYTES=0（zone 继承）
# b) 改 mieru_replay_shm_size 64m→32m + reload → 重放同段 → RECV_BYTES>0
#    （zone 重建清空,等价 mita 重启；响应是加密段,探测端只看字节存在性）
# c) 恢复 64m reload 收尾；b 之后必须重新录制新段才能继续后续用例
```

- [ ] **步骤 4：多 worker 正常流量冒烟**

WORKERS=2 下跑通现有 echo/哈希校验链路的精简版（确认 accept 分布下功能正常），随后全量 e2e 回归（WORKERS=1 默认路径不变）。

- [ ] **步骤 5：Commit**

```bash
git add tests/e2e/ && git commit -m "test: e2e multi-worker replay rejection and reload semantics"
```

---

## 任务 5：文档收尾

**文件：** `README.md`、`.superpowers/sdd/2026-08-31-v2a/progress.md`（账本）

- [ ] **步骤 1：README 更新**

删除单 worker 限制段落；新增：`mieru_replay_shm_size` 指令说明（默认 64m ≈ 3.1M 条目 ≈ Go 4M 的 78%，≥4M 严格对齐用 96m；换算公式 `条目数 ≈ size×0.75/16B`）；reload 语义（同 size 继承 / size 变更重建清空）；锁崩溃暴露面（worker 崩溃持锁 → shard 死锁直至 reload，与官方模块一致）；多 worker TCP 支持声明（UDP 仍不支持，SOCK_DGRAM 继续 DECLINED）。

- [ ] **步骤 2：技术债务/延后项记账**

V2b.2 评估 tag_hash 升 64-bit；shard 级容量与 Go 全局容量的统计等价说明；任务 13 e2e 基建遗留项复查是否影响新场景。

- [ ] **步骤 3：最终验证 + Commit**

运行：`make test` && `bash tests/e2e/run_e2e.sh` && `make module` 全绿
```bash
git add -A && git commit -m "docs: v2a multi-worker support, replay shm directive, reload semantics"
```

---

## 自检结果

- **规格覆盖**：§3 语义→任务 1；§4 指令→任务 3 步骤 3；§5 布局/代际→任务 1；§6 生命周期→任务 3 步骤 4；§7 重构→任务 2/3；§8 错误语义→任务 1(fail-closed)/3(emerg)/5(文档)；§9 测试→任务 1/2/4/5 步骤 3；§2 决策 1-4→任务 3(统一 shm)/3 步骤 3(指令)/1(预留 tag)/5(锁文档化)。无遗漏。
- **占位符**：无 TODO；测试代码骨架与命令均具体。
- **类型一致性**：`mieru_replay_shm_*` 命名全文一致；mux 新签名与任务 3 步骤 2 一致；facade 函数名任务 3 步骤 1 定义、步骤 2 使用，一致。
- **沿用教训**：e2e 改动显式援引 task-13 进程管理纪律（任务 4 文件段）；seed 共享、tag 真值表、mod-4 双清均已在共用基准段写死。
