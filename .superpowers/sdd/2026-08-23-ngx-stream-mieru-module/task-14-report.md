# 任务 14 报告：fuzz 与收尾

## 状态

**DONE** — 提交 `db07758`。

## 一句话测试小结

`make test` 12 个二进制全绿；e2e 互操作 PASS=53 FAIL=0 rc=0；fuzz 5 分钟 smoke（300s / 2.8M 执行 + 1M 执行上限触达）ASan/UBSan 零 crash。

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
- **`git log --oneline` 整洁性**：51 个提交全部 Conventional Commits 祈使句格式，无杂质。本任务提交 `db07758 test: add libFuzzer target for segment parser; docs: build and config guide`。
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