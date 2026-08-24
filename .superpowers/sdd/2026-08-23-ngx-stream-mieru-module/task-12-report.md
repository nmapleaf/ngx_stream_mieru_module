# 任务 12 报告：nginx 胶水层接线

状态：**DONE**

提交：
- `aaea459` feat: wire mieru data plane into nginx stream content handler
- `201d461` test: add nginx stub harness for the glue layer

## 0. 一句话结论

前一位实现者留下的中间产物整体方向正确、与组件接口对齐良好，但存在两类必须修复的缺陷：(1) 编译阻断（stub 与胶水层的 `ngx_memzero` 误用三参、stub 缺 `u_short`、test_glue 缺特性宏导致 `CLOCK_MONOTONIC`/`in6addr_loopback` 不可见、若干 `-Werror` 未用形参）；(2) 一个隐藏的测试缺陷导致 REJECT 路径在非 ASan 构建里从未被真正执行（反而崩溃），以及 merge 错误路径的配置构件泄漏。均已修复，`make test` 与 ASan/UBSan（含 LeakSanitizer）全绿，`make module`（真实 nginx 1.28.0）与 `nginx -t` 通过。

## 1. 对前人中间产物的评估

### 1.1 架构与接口对齐（正确，保留）

- `src/ngx_stream_mieru_module.c` 参照 `ngx_stream_proxy_module.c` 结构，但**不走 `ngx_stream_upstream`**，理由在文件头注释中写明且成立：一条下游连接上 mux 复用多条 mieru 会话，每条会话需独立 upstream TCP 连接，`ngx_stream_upstream` 与 stream 会话 1:1 绑定并接管 finalize，不适用；改用裸 `ngx_event_connect_peer` 自管（`mieru_egress_ngx.c`）。此选择与控制器"二选一，报告说明依据"的要求一致。
- 时钟域：统一用 `CLOCK_MONOTONIC`（`ngx_stream_mieru_monotonic_ms`），与 mux/replay 生产时钟域一致；对"用 `ngx_current_msec`"建议的有意偏离，理由记录于模块头注释与本文 §3。
- 指令集合、`init_process` 单 worker 强制、配置 pool+cleanup、黑洞语义、PROXY v1 不可表达（egress 仅暴露 `mieru_egress_deny`/`mieru_egress_default`，规则动作只能是 DIRECT/REJECT）——均与控制器裁定一致。
- 与 `mieru_mux.h`/`mieru_egress.h`/`mieru_socks.h`/`mieru_user.h`/`mieru_replay.h` 的调用契约对齐：`mieru_mux_new(user_table, replay, hint_mandatory, mtu)`、open 响应由 mux 在 accept 时即排队（`on_open_session` 在此之后）、`mieru_mux_session_upstream_result(sid, status)` 完成异步拨号（非零即静默 error close）、`host_len` 界定 host（内嵌 NUL 安全）。
- 回调栈内不销毁 mux/session、`on_close_session` 由 mux 延迟回收的约束在胶水层被遵守（`usess_fail` 只调 `session_upstream_result`，真正的 `close_usess` 释放由 `on_close_session` 重入完成）。

### 1.2 必须修复的缺陷（已修复）

**编译阻断类：**
- `ngx_memzero(&x, 0, sizeof(x))`：`ngx_memzero` 宏只取两参 `(s,n)`，三参调用在 `tests/nginx_stub/ngx_stub.c`（2 处）与 `src/mieru_egress_ngx.c`（1 处）。意图是清零整个结构，应为 `ngx_memzero(&x, sizeof(x))`。已修正。
- stub `ngx_core.h` 的 `ngx_resolver_addr_t` 使用 `u_short` 但 `ngx_config.h` 未定义（真实 nginx 在平台头定义）。已在 stub `ngx_config.h` 补 `typedef unsigned short u_short;`。
- `tests/test_glue.c` 在 `ngx_stub.h`（及其 `ngx_config.h` 定义 `_POSIX_C_SOURCE`/`_GNU_SOURCE`）之前已包含 `<stdio.h>`/`<string.h>`，glibc 在首次系统头包含时锁定特性集，导致 `CLOCK_MONOTONIC`、`in6addr_loopback` 不可见。已在文件最顶端、任何包含之前定义 `_GNU_SOURCE`/`_POSIX_C_SOURCE 200809L`。
- `-Werror` 下未用形参：`mieru_user`/`mieru_egress_deny`/`mieru_egress_default` 的 `cmd` 形参（nginx 指令回调签名要求保留）、`preread_can_peek` 的 `c`（仅 `NGX_STREAM_SSL` 分支使用，stub 下编译去除）、`resolve_handler` 的 `conn`（仅出现在被 stub 的 `ngx_log_debug2` 丢弃的 log 形参中）。均补 `(void) x;`，真实构建亦通过。

**测试缺陷（导致 REJECT 路径从未被执行 + 非 ASan 崩溃）：**
- `test_dp_egress_reject` 手工搭建夹具时**未 `memset(&f, 0, ...)`**（`dp_fxt_init` 走的是 `memset`）。`f.sess_ctx` 为栈垃圾 → `content_handler` 防御性检查 `ngx_stream_get_module_ctx != NULL` 命中垃圾 → 直接返回 `NGX_DONE` 而**不设置 `c->read->handler`** → 随后 `dp_feed` 调用空 `read->handler` → 段错误。ASan 构建因内存布局恰好使垃圾为 NULL 而"通过"，掩盖了该 REJECT 用例从未真正执行的事实。已在函数开头补 `memset(&f, 0, sizeof(f))`，REJECT 路径现被真实执行并通过。

**配置构件泄漏（违反"reload 无泄漏"）：**
- `merge_srv_conf` 原在构建 user_table/egress **之后**才注册 pool cleanup。当 egress 规则非法（如 `999.0.0.0/8`、`.example.com`）导致 `add_rule` 失败时，已 `malloc` 的 `user_table`/`egress` 未注册 cleanup，pool 销毁时不回收 → 泄漏。LSan 在 `test_conf_egress` 的多个错误子用例上报 6 处泄漏。已将 cleanup 注册前移至"启用且无用户"校验之后、构建之前，使任何中途失败仍由 pool 销毁回收。

**stub 上游连接泄漏 + 测试缓冲泄漏：**
- stub 的 `ngx_close_connection` 刻意不释放对象（避免已投递事件 use-after-free），故 `ngx_event_connect_peer` 创建的 upstream stub 连接需在安全点统一回收。原 `ngx_stub_connect_reset` 只清零数组不释放。已改为先 `ngx_stub_conn_free` 释放上一轮连接再清零；并在 `main` 末尾补一次 `ngx_stub_connect_reset()` 回收最后一个测试的连接。
- `test_takeover_preread_buffer` 的 `buf->start`（4096）由测试拥有，`ngx_stub_conn_free` 只释放 `buf` 结构本身，已补 `free(buf->start)`。

**stub 立即失败语义：**
- `test_dp_connect_fail` 的"立即失败"用例期望 `connect_count == 1`，但原 stub 在 `connect_mode==2` 时于计数前 `return NGX_ERROR`。已将目标地址记录与计数前移至失败模式判断之前（不创建连接对象），对齐真实 nginx"peer 已选定并 connect()"的可观察语义。

**前人线索核实：** 简报提到 `tests/Makefile` 疑似笔误 `-Ingix_stub` 应为 `-Inginx_stub`。当前文件已是 `-Inginx_stub`（正确），未发现 `-Ingix`，无需改动；该线索所指的笔误在到达我之前已被前人自纠或在更早中间态存在。

### 1.3 保留未改的设计点（经评估正确）

- `on_close_session` 回调忽略 `status` 形参：v1 黑洞语义下 close 响应不携带业务状态码，仅拆除 upstream，符合裁定。
- 下游/上游背压门限常量、wire 高水位、tick 周期等均在 `ngx_stream_mieru_module.h` 集中定义且数值合理。
- preread peek/非 peek 双路径处理对齐 `ngx_stream_preread_can_peek` 同款条件。

## 2. 验证

| 验证 | 命令 | 结果 |
|---|---|---|
| 标准测试套件 | `make test` | 11 个测试二进制全绿，含 `bin/test_glue: ALL OK`，exit 0 |
| ASan/UBSan + LeakSanitizer | `make -C tests run CFLAGS='-O0 -fsanitize=address,undefined -fno-omit-frame-pointer'`（CORE_SRCS 同顶层） | 全绿，test_glue `ALL OK`，无 ASan/UBSan/泄漏报告，exit 0 |
| 真实 nginx 编译 | `make module`（nginx 1.28.0 源码 `./configure --add-dynamic-module` + `make modules`，`-Werror`） | 编译链接通过，产出 `build/ngx_stream_mieru_module.so`，exit 0 |
| 配置语法 | `nginx -t` 加载模块 + mieru 指令 | `syntax is ok` / `test is successful`，exit 0 |
| 错误配置拒绝 | `nginx -t`（`mieru on` 无 `mieru_user`） | `[emerg] mieru is on but no mieru_user configured`，exit 1 |

本机有 nginx 1.28.0 源码（`build/nginx-1.28.0`），故 `make module` 与 `nginx -t` 均实测通过。

## 3. 设计偏离记录

- **时钟域**：未用派发补充上下文建议的 `ngx_current_msec`（墙钟，gettimeofday），改用 `CLOCK_MONOTONIC`。原因：mux 生产模式内部以 `clock_gettime(CLOCK_MONOTONIC)` 采样 replay now 与会话期限（`mieru_mux.c` `mux_refresh_time`/`mux_replay_now`）；若本层注入墙钟毫秒，防重放判重的过期比较将跨时钟域，可能误判。与 `mieru_replay` 头文件"now 必须单调非递减、与 cache 初始 now 同域"的契约一致。
- **REJECT 行为**：不序列化 socks5 reply 字节，与 dial 失败共用静默 error close（`mieru_mux_session_upstream_result(sid, 1)`）。mux 在 accept 时已排队的 openSessionResponse（status 0）因连接级隐式 nonce 序列不可丢弃而保留——这是 mux 级 ack，非 socks5 reply，符合裁定"v1 不做 socks5 reply 字节"。
- **无 idle/connect 超时**：对齐 Go `readOneSegmentTimeout` 超时不语义化断连（retry）与 `net.Dialer{}` 无超时；`mux_tick` 的 1s close 冲刷由 `NGX_STREAM_MIERU_TICK_MS` 定时器驱动。
- **PROXY 动作**：v1 配置层无任何指令可产生 PROXY 规则（`mieru_egress_deny` 只能产出 REJECT，`mieru_egress_default` 只能 allow/deny），天然满足"配置解析拒绝 PROXY，报 not supported in v1"；egress_ngx 对 `dec.action != DIRECT` 一律 fail-closed 静默 error close。

## 4. 疑虑

- 真实 nginx 端到端（带真实 mieru 客户端的流经测试）属任务 13 范畴，本任务仅以 stub 单测 + 编译/`nginx -t` 验证；stub 与真实 nginx 的行为差异（如事件投递、resolver 真实解析、`ngx_event_connect_peer` 失败时连接对象生命周期）未在真实运行时覆盖。
- stub 的 `ngx_log_debug2` 宏丢弃 log 形参（仅取 level 与变参），导致胶水层中若干 `conn->c->log` 表达式在 stub 构建下不被求值；已以 `(void) conn;` 规避，真实构建下这些表达式正常求值，但意味着 stub 未验证这些日志形参的正确性。
- `test_takeover_preread_buffer` 复用 `f.cf` 配置夹具并以 `f2.cf = f.cf` 结构体拷贝共享所有权，依赖测试顺序（f 的 pool 在 f 销毁前一直有效）；该模式可读性一般但行为正确，未改。
---

## 修复轮 1

状态：**DONE**

针对审查的 Critical 1/2、Important 1/2/3/4 逐项修复，`make test`（含 ASan/UBSan/LSan）全绿，真实 nginx 1.28.0 `make module`（-Werror）+ `nginx -t` 复验通过。

### Critical 1：接管未注册下游读事件

`src/ngx_stream_mieru_module.c` `ngx_stream_mieru_content_handler`：接管时仅设置 `c->read->handler`，未调用 `ngx_handle_read_event`。普通 accepted socket 在 phase engine 首次执行时通常 `read->ready=0`、尚未 active，仅设置 handler 不会让客户端数据到达时唤醒模块（非 deferred-accept 场景核心不替本模块注册），连接只能被 tick 无限保活。

修复：设置 handler 后无条件调用 `ngx_handle_read_event(c->read, 0)`；当前 `ready` 时先 post 事件；注册失败置 `conn->closing=1` 并 post `c->read` 延迟到事件层 teardown。

测试：新增 `test_takeover_event_registration`（stub 记录 `ngx_handle_read_event` 计数与目标事件）。模拟 `ready=0` 的 accepted socket，断言接管后 `ngx_handle_read_event` 被调用且目标为下游读事件；新增注册失败用例（`ngx_stub_handle_read_fail` 旋钮），断言置 closing 并由 posted 事件驱动 finalize。`dp_feed()` 不再能掩盖“首次 read event 未注册”问题——stub 现区分事件注册与直接调用。

### Critical 2：异步 connect 失败后旧连接泄漏 / UAF

`src/mieru_egress_ngx.c` `ngx_stream_mieru_try_next_connect`：异步 connect 经 `SO_ERROR` 判定失败后，handler 调用 `try_next_connect()`，后者立即 `ngx_memzero(&usess->pc, ...)` 丢失当前失败连接指针，却未先 `ngx_close_connection(c)`。socket/connection pool 槽泄漏，旧事件仍持有 `c->data == usess`，后续地址连接成功关闭会话后旧事件再次投递解引用已释放的 usess 形成 UAF；reload 时也可能拖住旧 worker。

修复：`try_next_connect` 开头先把上一轮失败连接分离（`c->data = NULL`）、`ngx_close_connection(c)`、`pc.connection = NULL`，之后才 `ngx_memzero` 重置 peer 尝试下一地址。stub 的 `ngx_close_connection` 对齐真实 nginx，从 posted 队列移除本连接的 read/write 事件，避免关闭后残留事件解引用已释放对象。

测试：新增 `test_dp_connect_fail_multi_addr`（stub resolver 支持多地址 `ngx_stub_resolve_ok_multi`）。两地址：第一条 `NGX_AGAIN` 后异步 `SO_ERROR` 失败，第二条成功。断言旧连接已 `closed`、旧 read/write 不在 posted 队列、第二连接存活、连接整体存活。

### Important 1：ngx_snprintf 后 ngx_strlen 越界读

`src/mieru_egress_ngx.c` `ngx_stream_mieru_egress_open`：真实 nginx 的 `ngx_snprintf()` 返回结束指针但不保证写 NUL，随后 `ngx_strlen()` 越过 malloc 缓冲读未初始化内存。stub 用 libc vsnprintf 自动补 NUL 掩盖了差异。

修复：`u_char *last = ngx_snprintf(...)`，`name.len = last - name.data`，并显式 `*last = '\0'`（容量 `name_len+8` 足以容纳 `":65535"+NUL`）。不再对 nginx 格式化结果调用 `ngx_strlen()`。缓冲分配从 `name_len+7` 改为 `name_len+8`。

### Important 2：口令明文常驻 cf->pool

`src/ngx_stream_mieru_module.c`：原实现把口令复制到 `pair->password.data`，merge 后只清零该副本；原始 `password=...` 参数的 `value[i].data` 是 nginx 配置解析器在 `cf->pool` 分配的另一份明文，驻留整个配置周期，未达到“哈希后避免明文常驻”；配置构建错误提前返回时部分副本也可能未清零。

修复（采纳审查“最稳妥”方案）：指令回调 `ngx_stream_mieru_user` 中立即计算 `mieru_hash_password(name, password, hashed)`，只把 32 字节哈希存进 `pair->password`，并立即 `ngx_explicit_memzero(password.data, password.len)` 清除原参数明文字节；本地 `hashed` 用后即清。所有成功/失败路径均无明文残留（pair 中只剩哈希）。`merge_srv_conf` 改为直接用预哈希构建用户表，不再在 merge 中哈希或清零（无明文可清）。`ngx_stream_mieru_user_pair_t.password` 语义变更为哈希。

测试夹具：`conf_directive` 把参数复制到可写 pool 内存（对齐真实 nginx `cf->args` 在 cycle pool 分配），避免向只读字符串字面量写入触发段错误。`test_conf_users` / `test_conf_disabled_wipes_password` 改为断言 `pair->password.len == MIERU_SHA256_LEN` 且哈希与 `mieru_hash_password` 结果一致。新增 `test_conf_password_plaintext_wiped`：用可写缓冲构造 `password=s3cret`，断言回调返回后口令字节已清零、`password=` 前缀保留、pair 存 32 字节哈希。

### Important 3：上游 handler 未维护 read/write 事件

`src/mieru_egress_ngx.c` `ngx_stream_mieru_upstream_read`/`_write`：上游 handler 处理结束后未按 nginx 惯例维护 read/write event。write backlog 清空后未 `ngx_handle_write_event`：select/poll level-trigger 后端持续报告可写空转；connect 的 write event 也可能残留。read handler 高水位直接 `return` 且不处理事件状态，level-trigger/eventport 后端空转或无法正确重挂。

修复：与下游 handler 一致，正常出口（`NGX_AGAIN`/高水位/`!ready`）统一 `break` 到 handler 末尾调用并检查 `ngx_handle_read_event(rev, 0)`；高水位暂停改为 `break`（不再裸 `return`），由 `egress_pump` 在低水位恢复时 post。`upstream_write` 末尾调用并检查 `ngx_handle_write_event(wev, 0)`。注册失败按 upstream 故障 `usess_fail`。覆盖 level-trigger、clear-event、eventport 语义（参照 `ngx_stream_proxy_module.c` 事件维护方式）。

### Important 4：测试未真正证明三点

- ① REJECT 下游线内容：`test_dp_egress_reject` 新增 socks5 reply 检查——在下游输出中搜索典型 socks5 failure reply 明文模式（`05 01 00 01 00 00 00 00 00 00` 通用失败、`05 05 00 01 00 00 00 00 00 00` 连接拒绝），断言不存在。下游输出仅来自 `mieru_mux_drain_output`（加密 mux 帧），与明文 socks5 模式碰撞概率可忽略（1/2^80）；错误实现即便额外发送 socks5 reply 也会被本断言拒绝。并断言 open 响应已出（mux 级 ack，非 socks5）。
  - 说明：mux 帧含 `/dev/urandom` 随机填充，输出字节与长度均非确定，故无法逐字节比较参考输出；改为针对“socks5 reply 明文”这一具体 bug 类型的模式搜索（审查选项 b 的变体），对加密输出误报可忽略。
- ② 首次 read event 未注册：见 Critical 1，stub 记录 `ngx_handle_read_event` 调用，`test_takeover_event_registration` 从 `ready=0` 的 accepted connection 驱动并断言注册被调用。`dp_feed()` 仍直接调 handler，但接管阶段的事件注册现已被独立验证。
- ③ 异步失败切换下一地址：见 Critical 2，`test_dp_connect_fail_multi_addr` 覆盖两地址首条 `NGX_AGAIN` 后异步 `SO_ERROR` 失败、第二条成功，断言旧连接已关闭、无残留 posted event。

### 已裁定保留未动

stub `ngx_log_debug2` 丢弃 log 形参、`test_takeover_preread_buffer` 的 `cf` 所有权共享——均按裁定未改。

### 验证

| 验证 | 命令 | 结果 |
|---|---|---|
| 标准测试套件 | `make test` | 全部 11 个测试二进制绿，`bin/test_glue: ALL OK`，exit 0 |
| ASan/UBSan + LeakSanitizer | `make test CFLAGS='-O0 -fsanitize=address,undefined -fno-omit-frame-pointer'` | 全绿，无 ASan/UBSan/泄漏报告，exit 0 |
| 真实 nginx 编译 | `make module`（nginx 1.28.0，`-Werror`） | 编译链接通过，产出 `build/ngx_stream_mieru_module.so`，无 warning/error，exit 0 |
| 配置语法 | `nginx -t` 加载模块 + mieru 指令 | `syntax is ok` / `test is successful` |
| 错误配置拒绝 | `nginx -t`（`mieru on` 无 `mieru_user`） | `[emerg] mieru is on but no mieru_user configured`，exit 1 |
| 事件注册确定性 | `bin/test_glue` 连续运行 5 次 | `evt-reg` / `reject` / `multi` 断言全绿，无随机失败 |

### 提交

- `fix: register downstream read event on takeover and close failed connect` — Critical 1/2 + Important 1/3 源码修复
- `test: harden glue layer tests for event registration and password wiping` — Important 2/4 测试与 stub 增强

---

## 修复轮 2

状态：**DONE**

提交：`8fd86c9` fix: wipe password on all failure paths and propagate write event errors

针对复审 Major 1/2、Minor 1/2/3/4 逐项修复，`make test`（含 ASan/UBSan/LSan）全绿，真实 nginx 1.28.0 `make module`（-Werror）+ `nginx -t` 复验通过。

### Major 1：所有失败路径清除口令明文

`src/ngx_stream_mieru_module.c` `ngx_stream_mieru_user()`：原实现中 `invalid parameter`、空 name、超长 name、创建用户数组失败、重复用户等路径在 `ngx_explicit_memzero(password.data, ...)` 之前直接 `return NGX_CONF_ERROR`，原始 cf->args 中的口令明文残留到 pool 销毁。

修复：引入 `fail:` 统一清理出口。所有返回 `NGX_CONF_ERROR` 的路径改为 `goto fail`。`fail:` 标签检查 `password.data != NULL && password.len > 0` 时执行 `ngx_explicit_memzero`，并始终清零本地 `hashed` 缓冲（未计算时清的是未初始化栈，无害）。哈希后置 `password.len = 0` 标记已清零。

测试：新增 `test_conf_password_wiped_on_failure`，覆盖 4 个失败路径：
- password= 后跟非法 key（foo=bar）
- 空 name（仅提供 password=，不提供 name=）
- 超长 name（65 字符 > MIERU_MAX_USERNAME_LEN=64）
- 重复用户（先成功添加 alice，再尝试同名第二条）

每个用例用 malloc 可写缓冲构造 password= 参数，断言回调返回 NGX_CONF_ERROR 后口令字节已全部清零。

**红绿验证证据**：将 `ngx_stream_mieru_user` 中哈希前的 6 处 `goto fail` 改回 `return NGX_CONF_ERROR`（模拟旧代码），运行测试：
```
FAIL wipe-fail: password zeroed on invalid key: got 0 want 1
FAIL wipe-fail: password zeroed on empty name: got 0 want 1
FAIL wipe-fail: password zeroed on long name: got 0 want 1
FAIL wipe-fail: password zeroed on duplicate: got 0 want 1
FAILED: 4 check(s)
```
恢复修复后：`ALL OK`。

### Major 2：up_flush 传播写事件注册失败 + usess_fail 修复

`src/mieru_egress_ngx.c`：

**up_flush() NGX_AGAIN 分支**：原以 `(void) ngx_handle_write_event(...)` 忽略注册失败。修复为检查返回值，失败时返回 `NGX_ERROR`，使所有调用方（`egress_session_data`、`connect_complete`、`upstream_write`）执行 `usess_fail()`。

**usess_fail() 连接后故障修复**（根因发现）：原 `usess_fail` 仅调用 `session_upstream_result(sid, 1)`。当连接已建立（`connect_complete` 已调用 `session_upstream_result(sid, 0)`，`upstream_result_received=1`）后，第二次调用返回 `MIERU_SESSION_DROPPED` 而非触发 `session_fail`——会话状态保持 ESTABLISHED，`on_close_session` 不被调用，上游连接永不关闭。

修复：`usess_fail` 检查 `session_upstream_result` 返回值。`MIERU_MUX_OK` 表示拨号期失败（`on_close_session` 已重入释放 usess）；否则（DROPPED 或 mux 自身失败）直接调用 `close_usess` 关闭上游连接并释放 usess。mux 会话保留 ESTABLISHED 直到 teardown 回收（后续 `on_session_data`/`on_close_session` 查 `find_usess` 返回 NULL 即安全返回）。

测试：新增 `test_dp_upstream_write_event_fail`——连接建立后 stall 上游 send + 设置 `ngx_stub_handle_write_fail`，喂入客户端数据触发 `egress_session_data → up_flush → NGX_AGAIN → handle_write_event 失败 → NGX_ERROR → usess_fail`。断言上游连接已关闭（`up->closed`）、连接整体存活（`finalize_count==0`）。

stub 增强：新增 `ngx_stub_handle_write_fail` 旋钮（与 `ngx_stub_handle_read_fail` 对称），非零时 `ngx_handle_write_event` 返回 NGX_ERROR。

### Minor 1：REJECT 搜索所有非零 REP

`tests/test_glue.c` `test_dp_egress_reject()`：原仅搜索 `05 01 00 01...` 和 `05 05 00 01...` 两种固定模式。实际策略拒绝码是 `MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET==2`，命令拒绝是 7。错误实现发送 `05 02 00 01...` 时旧测试通过。

修复：搜索所有 `05 [非零 REP] 00 01 00 00 00 00 00 00` 模式（VER=05、REP 非零、RSV=00、ATYP=01、BND.ADDR/PORT 全零），覆盖 1-0xFF 全部失败码。

### Minor 2：posted event 断言非空

`tests/test_glue.c` `test_dp_connect_fail_multi_addr()`：原"旧连接无残留 posted event"断言是空断言——stub 的 `ngx_event_connect_peer` 从不投递 upstream read/write event。

修复：在触发异步失败前显式 `ngx_post_event(up0->c.read, &ngx_posted_events)` 和 `ngx_post_event(up0->c.write, &ngx_posted_events)` 投递旧连接事件，先断言事件已在队列，再触发 `ngx_close_connection` 后断言事件已移除。`ngx_close_connection` 的 posted 队列移除逻辑已存在（修复轮 1），现被非空验证。

### Minor 3：高水位/低水位/注册失败测试

`tests/test_glue.c`：

1. **`test_dp_upstream_stall` 增强**：新增 `ngx_stub_handle_write_count > 0` 和 `ngx_stub_last_handle_write == up->c.write` 断言，验证 up_flush 的 NGX_AGAIN 分支调用了 `ngx_handle_write_event` 并注册了正确的上游写事件。

2. **`test_dp_upstream_high_water` 新增**：喂入 4MB 上游数据 + 停滞下游 send，使 `mux_pending_output_size >= NGX_STREAM_MIERU_WIRE_HIGH_WATER(3MB)`。断言：
   - 高水位命中：`handle_read_event` 被调用且目标为上游读事件
   - 未消费全部上游数据（高水位中断读循环）
   - 连接存活
   - 下游 unstall + flush 后 `egress_pump` 重新投递上游读事件（`ngx_stub_posted_has(up->c.read)`）

3. **`test_dp_upstream_write_event_fail` 新增**：见 Major 2。

### Minor 4：ngx_snprintf 不自动补 NUL 验证

stub 增强：新增 `ngx_stub_snprintf_no_nul` 旋钮。非零时 `ngx_snprintf` 不写 NUL，并在格式化内容后填充剩余缓冲为 0xFD 哨兵——模拟真实 nginx `ngx_snprintf` 不保证写 NUL 的行为。

测试：新增 `test_dp_egress_name_formatter`——启用 no-NUL 模式，调用 `egress_open` 构造 name（host + ":65535"）。断言：
- `name.len == 17`（11 + 6，指针算术而非 ngx_strlen）
- `name.data[name.len] == '\0'`（生产代码显式写 NUL）
- `name.data[name.len + 1] == 0xFD`（哨兵未被改写，证明无越界写）

旧代码用 `ngx_strlen` 在 no-NUL 模式下会读越界（0xFD 哨兵不是 NUL，继续读到分配外 → ASan heap-buffer-overflow 或错误长度），形成红绿差异。

### 验证

| 验证 | 命令 | 结果 |
|---|---|---|
| 标准测试套件 | `make test` | 全部测试二进制绿，`bin/test_glue: ALL OK`，exit 0 |
| ASan/UBSan + LeakSanitizer | `make test CFLAGS='-O0 -fsanitize=address,undefined -fno-omit-frame-pointer'` | 全绿，无 ASan/UBSan/泄漏报告，exit 0 |
| 真实 nginx 编译 | `make module`（nginx 1.28.0，-Werror） | 编译链接通过，无 warning/error，exit 0 |
| 配置语法 | `nginx -t` 加载模块 + mieru 指令 | `syntax is ok` / `test is successful` |
| 错误配置拒绝 | `nginx -t`（mieru on 无 mieru_user） | `[emerg] mieru is on but no mieru_user configured`，exit 1 |
| 确定性 | `bin/test_glue` 连续运行 5 次 | 全绿，无随机失败 |
| Major 1 红绿 | 旧代码（pre-hash goto fail → return NGX_CONF_ERROR） | 4 个 wipe-fail 断言全红；恢复后全绿 |

---

## 修复轮 3

状态：**DONE**

提交：
- `16b72cf` fix: re-lookup usess after mux callbacks and wipe every password arg
- `b81917a` test: cover reentrant usess release, stub event states, and high-water edges

针对复审 Critical 1、Major 1、Minor 1/2/3 逐项修复，`make test`（含 ASan/UBSan/LSan）全绿，真实 nginx 1.28.0 `make module`（-Werror）+ `nginx -t` 复验通过。

### Critical 1：mux 回调重入释放 usess 后的 UAF

`src/mieru_egress_ngx.c`：修复轮 2 新增的 `usess_fail()` 在已连接会话收到 DROPPED 时直接 `close_usess` 释放 usess。立即成功拨号（NGX_OK）发生在 `notify_session()` 的 on_open_session 回调栈内；若 open payload 在 SOCKS 请求后有尾随数据，`connect_complete()` 内 `mieru_mux_session_upstream_result(...,0)` 会再次同步进入 `notify_session()` → on_session_data → `egress_session_data`；此时 upstream send() 返回 NGX_AGAIN 且写事件注册失败会重入 `usess_fail()` 释放 usess，返回后 `connect_complete()` 仍执行 `up_flush(usess)`，形成 UAF。

修复（采纳审查方案二"重查确认存活"）：
- `usess_fail()`：先保存 `conn`/`sid`，调用 mux 后一律 `find_usess(conn, sid)` 重查——NULL 说明 on_close_session 已重入释放（拨号期失败路径），直接返回；非 NULL 才 `close_usess`（已连接故障/mux 自身失败路径）。不再依赖返回值分支判断 usess 存亡，对 notify 重入的所有情形统一安全。
- `connect_complete()`：mux 拨号完成调用前保存 `conn`/`sid`；OK 分支重查，NULL 即返回（回调栈内已被 usess_fail 释放）；非 OK 防御分支同样先重查再 `close_usess`，避免 notify 重入已释放时的 double-free。
- `src/mieru_*.c` 保持 libc-only 未动（修复全部在胶水层完成，无需 mux/session 接口变更）。

测试：新增 `test_dp_open_trailing_data_reentrant_free`——手工构造 open 段（借用 test_mux 同款 client cipher/segment 助手，SOCKS5 CONNECT 127.0.0.1:80 + 尾随 `PAYLOAD-TAIL!`），stub 旋钮 `ngx_stub_connect_mode=1`（NGX_OK 立即连通）+ 新增 `ngx_stub_connect_send_stall`（新 upstream 连接 send 立即 AGAIN）+ `ngx_stub_handle_write_fail=1`。断言：upstream 被重入关闭、未发出字节、usess 链表已空、连接整体存活、EOF 后正常 finalize。

**红绿验证证据**：临时回退 `usess_fail`/`connect_complete` 为修复轮 2 形态，ASan 构建运行：
```
==1783950==ERROR: AddressSanitizer: heap-use-after-free ... in ngx_stream_mieru_up_flush
    #0 ngx_stream_mieru_up_flush
    #1 ngx_stream_mieru_connect_complete
    #2 ngx_stream_mieru_try_next_connect
    #3 ngx_stream_mieru_egress_open
    #4 ngx_stream_mieru_on_open_session
    #5 notify_session
    #6 dispatch_session_segment ... #9 mieru_mux_input
```
与复审给出的调用链完全一致。恢复修复后：`ALL OK`（ASan/UBSan/LSan 无报告）。

### Major 1：失败出口与成功路径统一遍历清零所有 password= 参数

`src/ngx_stream_mieru_module.c`：原 `fail:` 只清当前 `password` 指针指向的一个参数——`mieru_user foo=bar password=s3cret` 在非法 key 处早退时 password 尚未赋值；`password=one password=two` 循环覆盖只清第二个。

修复：新增 `ngx_stream_mieru_wipe_password_args(cf)`，遍历 `cf->args` 对每个 `password=` token 清零其后缀（幂等）。成功路径（哈希后）与 `fail:` 出口统一调用，替代单指针清零；移除已无意义的 `password.len = 0` 标记。

测试：`test_conf_password_wiped_on_failure` 新增两案——
- Case 5：非法 key 在 password= 之前（`foo=bar` + `password=s3cret`），断言错误返回且口令已清零；
- Case 6：多个 password= 参数（`name=multi password=one password=two`），断言成功返回、两个口令缓冲均已清零、pair 哈希取最后一个（`mieru_hash_password("multi","two")`）。

**红绿验证证据**：临时回退为修复轮 2 单指针清零，ASan 构建运行：
```
FAIL wipe-fail: password zeroed when invalid key first: got 0 want 1
FAIL wipe-fail: first password zeroed on success: got 0 want 1
FAILED: 2 check(s)
```
（其余 4 个旧用例仍绿，证明回退精确对应本轮修补的两个缺口。）恢复修复后：`ALL OK`。

### Minor 1：SOCKS5 failure frame 按 ATYP 解析可变长度

`tests/test_glue.c` `test_dp_egress_reject()`：原匹配仅覆盖 ATYP=IPv4 且绑定字段全零的固定 10 字节形态。修复：扫描候选位置按 ATYP 解析——VER=5、REP 非零、RSV=0、ATYP∈{1,3,4}，帧长按 ATYP 计算（IPv4=10、IPv6=22、DOMAIN=7+len 可变）且不越出缓冲即判 failure frame。加密 mux 输出与该结构碰撞概率可忽略；错误实现发出任意 ATYP/绑定字段的 socks5 reply 都会被拒绝。

### Minor 2：stub 事件状态机

`tests/nginx_stub/`：
- `ngx_event_t` 新增 `active`/`posted`/`closed` 标志；`ngx_handle_read/write_event` 成功时置 active（失败保持不活跃）。
- `ngx_stub_post_event` 按 posted 标志去重（对齐真实 `ngx_post_event`）；`ngx_stub_drain_posted` 出队清 posted，并对 `closed` 事件判 stale 跳过不派发。
- `ngx_close_connection` 除既有的 posted 队列摘除外，清除 read/write 的 active/posted 并标记 closed。
- `ngx_event_connect_peer` 的 NGX_AGAIN 分支自动把 read/write 注册到事件后端（对齐真实 nginx）；新增 `ngx_stub_connect_auto_post` 旋钮（默认 0，保持既有测试的连接完成时机由 `dp_complete_connect` 手工驱动），非零时自动投递 read/write；新增 `ngx_stub_posted_count()` 查询。
- 新增 `test_stub_event_state` 自测：post 去重、close 前后队列状态（摘除/标志清除/不再派发）、drain stale 跳过、AGAIN connect 自动注册与 auto_post 投递后恰好派发一次。
- `test_dp_connect_fail_multi_addr` 增补断言：首连接事件自动注册（active）、关闭后 closed 标记与 active 清除。

### Minor 3：高水位断言直接化 + 读事件失败注入

`tests/test_glue.c`：
- `test_dp_upstream_high_water` 重写断言：高水位断点前后直接检查 `mieru_mux_pending_output_size(conn->mux)`（>= HIGH_WATER 命中、flush 后 < HIGH_WATER）；高水位期间断言 posted 队列无 upstream read（无重复投递）；解除停滞后断言 `ngx_stub_posted_count(up->c.read) == 1`（恰好重新投递一次）再 drain。
- 新增 `test_dp_upstream_read_event_fail`：高水位 break 出口注入 `ngx_stub_handle_read_fail=1`，断言 pending 达高水位、upstream 连接被 `usess_fail` 关闭、连接整体存活、EOF 后正常 finalize。

### 验证

| 验证 | 命令 | 结果 |
|---|---|---|
| 标准测试套件 | `make test` | 12 个测试二进制全绿，`bin/test_glue: ALL OK`，exit 0 |
| ASan/UBSan + LeakSanitizer | `make test CFLAGS='-O0 -fsanitize=address,undefined -fno-omit-frame-pointer'` | 全绿，无 ASan/UBSan/泄漏报告，exit 0 |
| 真实 nginx 编译 | `make module`（nginx 1.28.0，-Werror） | 编译链接通过，产出 `build/ngx_stream_mieru_module.so`，无 warning/error，exit 0 |
| 配置语法 | `nginx -t` 加载模块 + mieru 指令 | `syntax is ok` / `test is successful`，exit 0 |
| 错误配置拒绝 | `nginx -t`（mieru on 无 mieru_user） | `[emerg] mieru is on but no mieru_user configured`，exit 1 |
| 确定性 | `bin/test_glue` 连续运行 5 次 | 全部 `ALL OK`，无随机失败 |
| Critical 1 红绿 | 回退为轮 2 形态 + ASan | `heap-use-after-free in ngx_stream_mieru_up_flush`（栈与复审调用链一致）；恢复后全绿 |
| Major 1 红绿 | 回退为轮 2 单指针清零 | 2 个新用例红（非法 key 在前 / 多 password），恢复后全绿 |
