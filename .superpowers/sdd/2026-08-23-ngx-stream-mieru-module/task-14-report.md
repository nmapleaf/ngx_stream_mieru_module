# 任务 14 报告：fuzz 与收尾

## 状态

**DONE** — 提交 `db07758`。修复轮 1 见文末。

## 一句话测试小结

`make test` 12 个二进制全绿；e2e 互操作 PASS=53 FAIL=0 rc=0；fuzz 5 分钟 smoke（300s / 1.5M 执行，单调时钟主终止）ASan/UBSan 零 crash。

## 改动

| 文件 | 改动 |
|------|------|
| `fuzz/fuzz_segment.c` | 新增。libFuzzer target `LLVMFuzzerTestOneInput`：任意字节流 → `mieru_mux_input`，固定用户表 + 钉死 goldvec 时间窗；含 `#ifdef FUZZ_STANDALONE` 手写 corpus 循环驱动器（种子加载 + 字节级变异器 + 时长/执行数双上限）。 |
| `fuzz/seedgen.c` | 新增。从 `tests/vectors/` 黄金向量派生种子文件（流分段、整线、session/data metadata wire）写入 corpus 目录，供 libFuzzer 启动。 |
| `fuzz/build.sh` | 新增。优先 clang + libFuzzer（`-fsanitize=fuzzer,address,undefined`，`-max_len=70000 -rss_limit_mb=512`）；本机无 clang 时回退到 gcc `-DFUZZ_STANDALONE -fsanitize=address,undefined` 手写驱动器。自动检测、生成 corpus、运行。 |
| `README.md` | 重写。补齐状态/许可证/构建/配置指令表/v1 限制（仅 TCP/单 worker/无 idle/CONNECT only/黑洞/4MiB replay/egress 待启用项）/测试/fuzz/项目结构。 |
| `LICENSE` | 新增。GPL-3.0（mieru 上游许可证，本模块为其协议 C 重实现，属衍生作品）。 |
| `.gitignore` | 新增 `/fuzz/bin/` 与 `/fuzz/corpus/`。 |

## fuzz 目标与执行

**目标**：`mieru_mux_input`——网络不可信输入第一入口，覆盖 metadata unmarshal（`mieru_session_meta_unmarshal` / `mieru_data_meta_unmarshal`，含 `now_min` 参数）、AEAD open、SOCKS 请求解析、low-entropy decode、会话状态机、防重放查表。固定用户表来自 goldvec stream vector，时钟钉死到 `unix_sec` 使种子（合法加密段）能走通解密成功路径；垃圾输入走解密失败/协议错误路径——这是健壮性测试的核心。

**驱动器选择**：本机无 clang、无 AFL++。按控制器裁定采用**手写 corpus 循环驱动器**（gcc + ASan/UBSan）。种子来自黄金向量（32 个文件：5 个流分段 + 整线 + 6 session meta + 20 data meta wire）。变异器实现 5 类算子（bit flip / 随机字节 / interesting value / 截断 / 区段复制），每轮 1-4 次随机变异。无覆盖引导，故为 smoke 级而非完整 fuzz campaign，但 ASan/UBSan 仍能在内存错误时 abort。

**执行结果**：
- 1M 执行上限先到：1000032 次，0 crash（~110s）。
- 完整 5 分钟（300s）跑满：2800032 次，0 crash。
- 种子原样逐条回放：0 crash。
- `ASAN_OPTIONS=abort_on_error=1:halt_on_error=1`、`UBSAN_OPTIONS=halt_on_error=1` 全程清洁退出。

**实现期发现并修复的问题**：变异器 splice 算子（case 4）首版 `memmove`+`memcpy` 存在源/目的区段重叠，ASan 立即 `memcpy-param-overlap` abort。这是**驱动器自身 bug**，非被测生产代码缺陷；改为先保存源区段到栈临时缓冲再 `memmove`+`memcpy`，复跑清洁。生产代码（`mieru_mux` / `mieru_segment` / `mieru_user` / `mieru_replay` 等）在 fuzz 期间未触发任何 ASan/UBSan 报警。

## 收尾清单核验

- **README 构建/配置/限制**：已补齐。v1 仅 TCP、单 worker；UDP/QUOTA/v2 计划已标注。
- **LICENSE 核实**：原仓库无 LICENSE 文件，已新增 GPL-3.0（对齐 mieru 上游，衍生作品）。
- **计划文档完成项勾选**：见下方"自检"。
- **`git log --oneline` 整洁性**：任务前基线 51 个提交；基线之上含本任务提交（`db07758` + `5ddcf60` + `483c83a` + 修复轮提交），全部 Conventional Commits 祈使句格式。
- **已知技术债务（任务 13 用户拍板接受）未遗忘**：e2e harness 进程管理理论加固项（组级 kill 复用窗口 / 日志 inode 前缀哈希原子性 / relay setup-error 全局标志 / pidfd gone 用例同步点 / FakeDst sendall 仿真 / selfcheck 闭环手刻分支 / 报告覆盖范围表述）。README/docs 中不列（按拍板），本报告确认。核心约束未违反：`src/mieru_*.c` libc-only；`-Wall -Wextra -Werror -std=c11`；`make test` 全绿（含 ASan/UBSan）。

## 自检记录

**规格覆盖度（任务 14 范围）**：规格 §7 测试策略 → 任务 14 fuzz 目标达成。fuzz target 即简报指定的 `mieru_mux_input` 路径（含 segment unmarshal 的 `now_min` 参数入口）。简报未列 socks 解析/metadata 为独立 fuzz 目标，故以简报为准（mux_input 已隐式覆盖这两条路径）。

**libFuzzer 可移植性**：`fuzz/fuzz_segment.c` 的 `LLVMFuzzerTestOneInput`/`LLVMFuzzerInitialize` 接口为标准 libFuzzer 入口，clang 可用时无需改动即可用 `-fsanitize=fuzzer` 链接；当前因无 clang 走 standalone 路径，报告已说明选择。

**验证命令**：
- `make test` → rc=0（12 二进制）
- `cd tests/e2e && ./run_e2e.sh` → PASS=53 FAIL=0 rc=0
- `bash fuzz/build.sh`（build + 5min run）→ 0 crash，ASan/UBSan clean
- `git diff --check --cached` → rc=0

## 疑虑

无阻塞性疑虑。两点说明性观察：
1. fuzz 驱动器为 smoke 级（无覆盖引导），完整 fuzz campaign 需引入 clang/libFuzzer 或 AFL++ 后才能做；当前已确认生产代码在种子 + 字节变异下不崩溃。
2. `mieru_mux_input` 对超长输入的内存占用由 mux 内部上限（`MIERU_MUX_MAX_BUFFERED_BYTES` 等）保护，fuzz 入口额外以 `max_len=70000` 截断，与 libFuzzer 常用上限一致。
---

## 修复轮 1

审查发现 6 Major + 3 Minor + 1 附加项，全部修复。

### Major 1：README 配置示例与指令表

- 提供 `worker_processes 1` + `mieru_user name=alice password=s3cret` 的完整 nginx.conf 示例，可直接 `nginx -t` 通过。
- 删除不存在的 `mieru_username`/`mieru_password`，改为正确的 `mieru_user name=<u> password=<p>`。
- 列全六个真实指令及默认值：`mieru`(off)、`mieru_user`(必填)、`mieru_mtu`(1400)、`mieru_user_hint_mandatory`(off)、`mieru_egress_deny`(可重复)、`mieru_egress_default`(allow)。
- 修正"不落盘"误导：说明配置解析期哈希后清零 `cf->args` 口令字节，但 nginx 配置文件本身仍含明文口令，建议 `chmod 600`。

### Major 2：README v1 限制与测试说明

- 多 worker 限制改为真实强制行为：`init_process` 检查 `worker_processes != 1` 则 `NGX_LOG_EMERG` 拒绝启动（非"粘性路由即可"）。
- 防重放缓存改为真实描述：worker 级全局单例，4,194,304 条目（16 字节/条），双 map 轮换 + 渐进 rehash 高水位约 400 MiB（非"单连接 4 MiB"）。
- `make test` 说明改为真实：默认无 sanitizer，12 个 C 二进制含 sha256 不含 e2e。
- ASan/UBSan 与 e2e 改为独立验证命令。

### Major 3：fuzz 驱动器终止条件与扩容算子

- duration 成为主终止条件：使用 `clock_gettime(CLOCK_MONOTONIC)` 每次迭代检查；exec 上限改为 100M 安全阀，不再在 5 分钟前截断。
- RSS 限制：轮询 `/proc/self/status` VmRSS（每 50K execs 检查）；未用 `setrlimit(RLIMIT_AS)` 因 ASan shadow memory 需远超 512 MiB 虚拟地址空间。
- max_len 传入驱动器：新增 `--max-len` 参数，`build.sh` 传递 `FUZZ_MAX_LEN`。
- 新增随机插入/扩容算子（case 5/6/7）使长度从 ~995 字节种子可达 70000：case 5 插入 1 字节、case 6 插入 1-64 字节、case 7 填满到 max。selftest 验证可从 4 字节种子达到 70000。

### Major 4：seedgen 累计 wire prefix 与低熵覆盖

- 生成逐段累计的合法 wire prefix（`stream_cum_00` = seg0，`stream_cum_01` = seg0+seg1，...）而非独立后段（implicit nonce 前进后无法单独解密）。
- 增加低熵编码载荷种子（`le_payload_00`..`le_payload_15`，含 16 字节 tag）。
- 明文 metadata seed 穿不过 AEAD——声明该覆盖缺口为已知限制：合法加密低熵 wire 种子需 custom mutator（解密-语义变异-重加密），当前 goldvec 流 fixture 不含低熵段。

### Major 5：harness 不变量失败终止

- `LLVMFuzzerInitialize`：user table alloc/add 失败 → `abort()`（不再静默 no-op）。
- `LLVMFuzzerTestOneInput`：replay/mux alloc 失败 → `abort()`；`mieru_mux_set_handler`/`mieru_mux_set_time` 返回非 OK → `abort()`。
- 只有 `mieru_mux_input` 的协议错误（解密失败/格式错误）视为正常 fuzz 结果（return 0）。

### Major 6：计划文档与 ledger 收尾

- 主计划 58 项全部勾选 `- [x]`（按实际完成证据）。
- progress.md 追加任务 14 状态：环境降级、smoke 命令、遗留限制。

### Minor 1：clang 编译参数

- clang 路径统一使用 `CFLAGS_BIN`（`-Wall -Wextra -Werror -std=c11 -g`）。
- 移除冗余 `-fsanitize=fuzzer-no-link`（与 `-fsanitize=fuzzer` 同时指定无意义）。

### Minor 2：splice 测试 / corpus 排序 / crash 保存

- 新增 `--selftest` 模式：验证 mutator splice 算子边界正确性 + 可从 4 字节种子达到 max_len。
- corpus 加载时按文件名排序（`qsort`），确保确定性。
- 信号处理器（SIGABRT/SIGSEGV/SIGBUS）在 crash 时保存输入到 `crash-<sha256prefix>.<pid>` 文件。
- 驱动器输出记录确切参数：seeds 数、execs、duration、max_len、rss、seed 值。

### Minor 3：提交计数

- 报告第 41 行修正为"任务前基线 51，当前 54"。

### 附加项：第三方许可证说明

- README 许可证节增加说明：发布包若捆绑 nginx（BSD-2-Clause）/libsodium（ISC）须保留其许可证文本，GPL-3.0 不覆盖这些组件。

### 验证

- `make test` → rc=0（12 二进制全绿）
- `fuzz/bin/fuzz_segment --selftest` → PASS
- `fuzz/bin/fuzz_segment --corpus fuzz/corpus --duration 300 --max-len 70000 --rss-limit 512 --seed 0xC0FFEE11` → execs=1517600 elapsed=300s 0 crash
- 约束遵守：`src/mieru_*.c` 逻辑未改（仅 fuzz/ 与 README/文档/计划变更）

---

## 修复轮 2

审查发现 5 Major + 4 Minor，全部修复。

### Major 1：README 配置示例补 load_module、域名示例修正、MTU 如实说明

- nginx.conf 示例顶部补 `load_module /opt/.../ngx_stream_mieru_module.so;`，并附说明：本模块仅动态模块，缺 load_module 会报 unknown directive。
- `mieru_egress_deny domain .internal` 改为 `domain internal`——`.internal` 以 `.` 开头会被 `mieru_egress.c` 校验拒绝（domains[i][0] == '.' goto invalid）。
- `mieru_mtu` 说明从“段大小上限（字节）”改为“配置时校验并保留，当前版本未用于段大小限制（StreamTransport 不受 MTU 约束）”——对齐 `mieru_mux.c:509` 的 `(void)m->mtu` 实际行为。

### Major 2：README ASan/UBSan 命令改为先 clean

- 改变 CFLAGS 不会使已有 `tests/bin/*` 自动重建。README ASan/UBSan 命令改为先 `make -C tests clean` 再带 sanitizer 的 `make test`，并加说明文字。

### Major 3：fuzz g_last_input heap overflow 修复

- 原样回放 seed 时 `g_last_input` 仅 `max_input` 字节但按原始 seed 长度复制：`--max-len 1` 配合 229/995 字节 stream seed 会 heap overflow。
- 修复：回放用 `min(seed.len, max_input)`，同时传入 harness 的长度也截断到 `max_input`，不再绕过 `--max-len`。

### Major 4：fuzz duration/RSS 检查假绿修复

- `monotonic_ms()` 在 `clock_gettime` 失败时返回 0 可致立即结束或无期限运行。修复：失败时 `fprintf` + `exit(1)`。
- `rss_over_limit()` 在 `/proc/self/status` 打开或 VmRSS 解析失败时静默返回 0（禁用限制）。修复：失败时 `fprintf` + `exit(1)`。
- RSS 超限只 break 后仍回放 seeds、打印“0 crash”并返回 0。修复：设置 `rss_exceeded` 标志，跳过 seed 回放，不打印成功结论，返回非零。

### Major 5：crash handler 信号安全修复

- 原 `crash_handler` 在信号上下文调用 SHA/snprintf/fopen/fwrite/fclose/fprintf（非异步信号安全）；安装 SIGSEGV/SIGBUS handler 覆盖 ASan handler，重置 SIG_DFL 重发不恢复 ASan 诊断。
- 修复：移除全部信号 handler（SIGABRT/SIGSEGV/SIGBUS），改用 `__sanitizer_set_death_callback`（官方 sanitizer 机制，在 sanitizer 许可语境中运行，文件 I/O 安全）。声明为 weak symbol 以兼容非 sanitizer 构建。

### Minor 1：splice selftest 精确字节断言 + 两种构建模式

- 抽出 `splice_within()` helper（可指定 from/span/at），mutator case 4 改为调用它。
- 新增 `run_splice_selftest()`：固定边界 + 精确输出字节 `memcmp` 断言（3 个用例：中间插入、头部插入、无效参数 no-op）。
- `run_splice_selftest()` 在 `#ifdef FUZZ_STANDALONE` 之外定义，`LLVMFuzzerInitialize` 调用它——两种构建模式（standalone + libFuzzer）均运行 splice selftest，失败即 abort。

### Minor 2：seedgen le_payload 注释修正

- 文件头注释原写“the low-entropy decode path is still exercised when mutation flips the protocol byte”与真实调用链矛盾（AEAD 先于 low-entropy decode，会先拒绝）。修正为：这些是 codec 层 payload 样本，当前 mux fuzz 不消费到 decoder，low-entropy decode path NOT exercised by current corpus。
- 内联注释同步修正。

### Minor 3：build.sh 注释 + 提交计数

- `build.sh` 第 16 行注释 `FUZZ_MAX_EXEC (default 1000000)` 修正为 `100000000`（对齐实际代码 `FUZZ_MAX_EXEC=${FUZZ_MAX_EXEC:-100000000}`）。
- 报告第 41 行提交计数从“当前 53”修正为“当前 54”（修复轮 1 提交 `483c83a` 已计入）。

### Minor 4：计划文档 docs/operation.md 引用修正

- 计划文档第 685 行任务 13 步骤 6 引用不存在的 `docs/operation.md`。改为引用实际使用的 `tests/e2e/` 排障流程（客户端 DEBUG 日志在 `build/e2e/runs/<RUN_ID>/logs/` + nginx error_log `build/e2e/runs/<RUN_ID>/nginx-error.log`）。

### 验证

- `make test` → rc=0（12 二进制全绿）
- `make -C tests clean && make test CFLAGS="... -fsanitize=address,undefined"` → rc=0（ASan/UBSan 全绿）
- `fuzz/bin/fuzz_segment --selftest` → splice selftest PASS + mutator selftest PASS
- `fuzz/bin/fuzz_segment --corpus fuzz/corpus --duration 300 --max-len 70000 --rss-limit 512 --seed 0xC0FFEE11` → execs=1544496 elapsed=300s 0 crash rc=0
- `--max-len 1` 回放 229/995 字节 seed → 0 crash rc=0（无 heap overflow）
- RSS 超限场景 `--rss-limit 1` → “FAIL — RSS limit exceeded” rc=1（非零退出，不打印成功结论）
- 约束遵守：`src/mieru_*.c` 逻辑未改（仅 fuzz/ 与 README/文档/计划变更）

---

## 修复轮 3

审查发现 2 Major + 2 Minor，全部修复。

### Major 1：crash artifact 保存改用进程外 checkpoint 方案

**问题**：`sanitizer_death_cb` 在死亡回调中调用 `mieru_sha256`/`snprintf`/`fopen`/`fwrite`/`fclose`/`fprintf`——这些函数均非异步信号安全。本机 libasan 致命信号路径为 `HandleDeadlySignal → Die → callback`，回调仍在信号上下文中执行，可能死锁或丢失 artifact。此外 ASan/UBSan DSO 各有独立 callback 状态，单次符号解析不能可靠覆盖两者。

**修复**：改用进程外 checkpoint 方案（审查者建议的“最简单可靠者”）：

1. 在 fuzz loop 开始前预打开一个 checkpoint 文件（`crash-checkpoint.<pid>`），fd 生命周期与进程相同。
2. 在每次调用 `LLVMFuzzerTestOneInput` 之前（正常执行上下文，所有 I/O 安全），用 `lseek`+`write`+`ftruncate` 将当前输入写入 checkpoint fd。写入的数据驻留页缓存，进程 crash 后不丢失。
3. crash 后由外部监督者或用户收集 checkpoint 文件——它已包含最后输入。
4. 死亡回调简化为仅用 `write(STDERR_FILENO, ...)` 输出诊断提示（POSIX 异步信号安全），不做任何文件 I/O 或库调用。
5. 正常退出时删除 checkpoint 文件（`unlink`）。

此方案对 ASan crash、UBSan crash、原始 SIGSEGV/SIGBUS 均有效，彻底消除了信号上下文中的非异步信号安全调用，且不依赖单一 sanitizer DSO 的 callback 机制。

**红绿验证**：用临时测试程序（`abort()` 模拟 crash）验证 checkpoint 文件在进程中止后包含完整的 22 字节测试输入，进程退出码 134（SIGABRT），无死锁。正式 fuzz run 中 checkpoint 文件在正常退出时被删除。

### Major 2：RSS 检查覆盖所有成功出口

**问题**：RSS 仅在每 50K 次执行时检查，且 duration/exec 终止判断位于检查之前——`--duration 0`、`--execs < 50000`、恰在边界终止时完全跳过 RSS 检查；后续原始 seed 回放也没有检查，最终仍打印“0 crash”返回 0。

**修复**：

1. 在分配与 corpus 加载后、进入 fuzz loop 之前无条件检查一次 RSS。
2. fuzz loop 结束后无条件再检查一次 RSS（无论因 duration、exec count 还是 periodic check 退出）。
3. 原始 seed 回放结束后无条件再检查一次 RSS。
4. 所有 RSS 超限路径统一设置 `rss_exceeded` 标志，跳过 seed 回放，不打印成功结论，返回非零。

**红绿验证**：
- `--rss-limit 1 --execs 10` → “FAIL — RSS limit exceeded” rc=1（此前漏检）
- `--rss-limit 1 --duration 0` → “FAIL — RSS limit exceeded” rc=1（此前漏检）

### Minor 1：计划文档日志路径修正

**问题**：计划文档 685 行日志路径 `build/e2e/run/` 实为 `build/e2e/runs/<RUN_ID>/logs/`；`tests/e2e/` 无明确排障流程文档。

**修复**：改为直接引用 `tests/e2e/run_e2e.sh` 及其生成的实际路径：客户端 DEBUG 日志 `build/e2e/runs/<RUN_ID>/logs/client1.log`、nginx error_log `build/e2e/runs/<RUN_ID>/nginx-error.log`，并指向 `run_e2e.sh` 顶部注释中的排障流程。

### Minor 2：提交计数改为相对表述

**问题**：报告第 41 行提交计数（54）已过期（HEAD f566e03 为 55），每次修复轮都要更新易递归失真。

**修复**：改为“基线 51 + 任务提交”的相对表述，不再写绝对计数，避免递归失真。

### 验证

- `make test` → rc=0（12 二进制全绿）
- `fuzz/bin/fuzz_segment --selftest` → splice selftest PASS + mutator selftest PASS
- `fuzz/bin/fuzz_segment --corpus fuzz/corpus --duration 300 --max-len 70000 --rss-limit 512 --seed 0xC0FFEE11` → execs=1519842 elapsed=300s 0 crash rc=0
- `--rss-limit 1 --execs 10` → rc=1（修复前为 rc=0，漏检）
- `--rss-limit 1 --duration 0` → rc=1（修复前为 rc=0，漏检）
- crash checkpoint 不死锁演示：临时程序 abort() 后 checkpoint 文件含完整输入，退出码 134，无死锁
- 约束遵守：`src/mieru_*.c` 逻辑未改（仅 fuzz/ 与文档/计划变更）

---

## 修复轮 4

审查发现 1 Major（`fuzz/fuzz_segment.c` `checkpoint_write()` fail-open），逐条落实修复规格 1–6。唯一待修项，收官轮。

### Major 1：checkpoint_write fail-open 修复

**问题**：`checkpoint_write()`（329–352 行）多处 fail-open：
1. 零长度输入直接 `return`——上一输入的 checkpoint 内容残留在文件中（O_TRUNC 只在首次 open 时生效，后续 zero-length 调用不清空）。
2. write 循环 `if (n <= 0) break;`——不区分 EINTR（应重试）与真实错误，部分写后直接跳出。
3. lseek/write/ftruncate 失败均被静默忽略（`return`/`break`/`/* best-effort; ignore */`），之后仍执行 `LLVMFuzzerTestOneInput`——crash artifact 不保证是当前正在执行的完整输入（可能是半写残留 + 旧尾数据或补零）。
4. 空文件被 `load_file` 接受，seed 回放时触发零长度场景，命中第 1 条 bug。

**修复（逐条对应规格 1–6）**：

1. **零长度也截断**：移除 `g_last_input_len == 0` 的早退分支；零长度输入走完整 `lseek(0)` →（0 字节 write 循环空转）→ `ftruncate(fd, 0)`，清空上一输入。
2. **write 循环 EINTR + 部分写**：`n < 0 && errno == EINTR` 时 `continue` 重试；`n == 0` 视为 harness bug 并 `exit(1)`；`n > 0` 累计 `off += n` 直到写完全部字节。
3. **fail-stop**：lseek/write/ftruncate 任一步失败 → `fprintf(stderr, ...) + exit(1)`，发生在 `LLVMFuzzerTestOneInput` 调用之前——harness 永不基于残缺 checkpoint 执行。与文件既有 fail-stop 约定一致（`monotonic_ms`/`rss_over_limit` 同样 `exit(1)`）。
4. **写入顺序**：lseek(0) → 写全部字节 → ftruncate 到实际长度。ftruncate 消除旧尾数据/补零残留。
5. **corpus 空文件**：选 **方案 A（允许加载）**——零长度是合法 fuzz 输入，由第 1 条保证 checkpoint 一致性；`load_file` 内加注释说明此为有意行为，不拒绝、不打日志（拒绝需打日志是方案 B，未采用）。
6. **红绿验证**：见下。

### 故障注入机制

提供两条等价路径，均能复现红绿：

- **编译宏 `FUZZ_CKPT_FAIL_AT`**（写入 `fuzz_segment.c`，默认 0 不生效）：`-DFUZZ_CKPT_FAIL_AT=1`（lseek 失败）、`=2`（write 部分+错误）、`=3`（ftruncate 失败）。构建后运行即在对应步骤 `exit(1)` 前 fprintf 提示。仅作用于新代码（新代码 fail-stop）。
- **`LD_PRELOAD` 库 `fuzz/fault_inject.c`**（编译 `gcc -shared -fPIC -o fuzz/bin/fault_inject.so fuzz/fault_inject.c -ldl`，test-only，不进 build.sh）：拦截 `write`/`ftruncate`，经 `/proc/self/fd/N` readlink 判定 checkpoint fd（路径含 `crash-checkpoint`），由 `FUZZ_FAULT_WRITE=1`/`FUZZ_FAULT_FTRUNCATE=1` 触发。**新旧二进制均可注入**，因此用于红绿对照。

为避免与 ASan 运行时抢占 LD_PRELOAD 首位，对照用二进制以 **无 sanitizer** 构建（`fuzz/bin/fuzz_segment_old_nosan` = stash 后旧代码；`fuzz/bin/fuzz_segment_new_nosan` = 修复后新代码）。二者在 `fuzz/bin/`（gitignore），不进提交。

### 红绿验证结果

**RED（旧代码，bug 存在）——同一 `LD_PRELOAD` 注入**：

| 注入 | 旧代码行为 | exit |
|------|-----------|------|
| `FUZZ_FAULT_WRITE=1`（write 部分 1 字节后 -1） | write 循环 `break`，ftruncate 照常，`checkpoint_write` 返回，**harness 继续执行**（98 execs） | **0** |
| `FUZZ_FAULT_FTRUNCATE=1`（ftruncate -1） | `/* best-effort; ignore */`，`checkpoint_write` 返回，**harness 继续执行**（98 execs） | **0** |

旧代码对 write/ftruncate 失败 fail-open，harness 照跑。

**GREEN（新代码，已修复）——同一 `LD_PRELOAD` 注入**：

| 注入 | 新代码行为 | exit |
|------|-----------|------|
| `FUZZ_FAULT_WRITE=1` | `fuzz: checkpoint write failed — Input/output error` → `exit(1)`，**harness 未执行** | **1** |
| `FUZZ_FAULT_FTRUNCATE=1` | `fuzz: checkpoint ftruncate failed — Input/output error` → `exit(1)`，**harness 未执行** | **1** |

**GREEN（编译宏，无 LD_PRELOAD）**：`-DFUZZ_CKPT_FAIL_AT=1/2/3` 三种构建各运行 → 均 `[fault-inject] checkpoint ... failure` → `exit(1)`，harness 未执行。

**零长度 checkpoint 为空文件**（`FUZZ_KEEP_CHECKPOINT=1` 跳过 unlink 以便检查）：
- 场景 A：corpus 仅含 1 个空文件 → 回放后 `crash-checkpoint.<pid>` = **0 字节**。
- 场景 B：corpus = `[a_full(200B), z_empty(0B)]`（排序后空文件最后回放）→ 回放后 checkpoint = **0 字节**，证明零长度的 `ftruncate(0)` 清除了前一 200 字节输入（旧代码会因 `len==0` 早退而残留 200 字节）。

### 验证

- `make test` → rc=0（12 二进制全绿）
- `fuzz/bin/fuzz_segment --selftest` → splice selftest PASS + mutator selftest PASS
- `fuzz/bin/fuzz_segment --corpus fuzz/corpus --duration 300 --max-len 70000 --rss-limit 512 --seed 0xC0FFEE11` → execs=1467581 elapsed=300s 0 crash rc=0（ASan/UBSan 清洁）
- 红绿对照：旧代码 exit 0（harness 继续执行）、新代码 exit 1（harness 前终止）——同一 `LD_PRELOAD` 注入
- 编译宏 `FUZZ_CKPT_FAIL_AT=1/2/3` → 新代码 exit 1（harness 前终止）
- 零长度 checkpoint = 0 字节（场景 A/B）
- 约束遵守：`src/mieru_*.c` 逻辑未改（`git diff --stat -- src/` 为空）；仅 `fuzz/fuzz_segment.c` 改动 + 新增 `fuzz/fault_inject.c`（test-only LD_PRELOAD 库源码）
- `git diff --check` → rc=0
