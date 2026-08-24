# 任务 13 报告：端到端互操作测试（验收任务）

状态：**DONE**

提交：
- `b489af4` fix: send socks5 success reply after dial for official client interop
- `bdbbe4d` test: add end-to-end interop test with official mieru client

## 0. 一句话结论

首次端到端联调暴露了一个真实协议层缺陷——模块拨号成功后未向会话写回 socks5 成功响应，官方客户端（两种握手模式）在转发载荷前都必须先读到格式合法的 socks5 响应，缺失时把上游首字节（如 `HTTP/1.1`）当响应头解析，报 "unrecognized address type" 并断开会话。已按官方服务端 `handleConnect` 行为修复（成功响应作为会话下行首批载荷），红绿单测回归齐全；修复后 `tests/e2e/run_e2e.sh` 全链路 25 项断言连续 3 次全绿（含 100MB 哈希比对、50 并发、错误密码/畸形数据黑洞、reload 换密码、干净停止）。

## 1. 端到端暴露的协议 bug 与修复（红绿证据）

### 1.1 现象与定位

首次联调：`curl -x socks5h://127.0.0.1:11080 http://127.0.0.1:18080/known.txt` → `curl: (52) Empty reply from server`。

官方客户端 DEBUG 日志（`build/e2e/run/client1.log`）给出决定性证据链：
- underlay 建立、会话 2445558817 加入、以 HANDSHAKE_NO_WAIT 发出 socks5 请求 `[5 1 0 1 127 0 0 1 70 160]`（127.0.0.1:18080，正确）——说明 AEAD/认证/防重放全部通过（否则连接级黑洞，客户端不可能收到任何会话级响应）；
- 随后 `Remote requested to shut down Session` + `failed to read connection response from the server: unrecognized address type`。

对照上游源码确认协议要求：
- 服务端：`/tmp/mieru/pkg/socks5/handler.go` `handleConnect` 在拨号成功后执行 `WriteSocks5Response(proxyConn, Socks5ReplySuccess, bind)`（bind = upstream 连接本地地址）；
- 客户端：`/tmp/mieru/pkg/socks5/copy.go` `BidiCopySocks5`——**即使 HANDSHAKE_NO_WAIT**（对下行 socks5 应用伪造响应）也仍然 `model.ReadSocks5Response(proxyConn)` 读取并丢弃服务端响应；`handler.go` `proxySocks5ConnReq` 的 STANDARD 模式同样必读。响应缺失时，上游目标的首批字节（`HTTP/1.1 200 ...`）被当作响应头解析，ATYP=`0x50`('P') → "unrecognized address type" → 会话拆除。

根因：任务 12 的"v1 不序列化 socks5 reply 字节"裁定本意是失败路径（REJECT/dial 失败）黑洞语义，但实现把成功路径的成功响应也一并省略了——官方客户端无法工作。这是 stub 单测（自造客户端）无法覆盖、只有真实客户端才能暴露的互操作缺陷，正是本验收任务的存在意义。

### 1.2 修复内容（`b489af4`）

- **`src/mieru_socks.h/.c`**：新增 `mieru_socks_write_reply(reply, family, addr, port, out, outcap, outlen)`，逐字节对齐 Go `Response.WriteToSocks5` + `AddrSpec.WriteToSocks5`：`[0x05, reply, 0x00]` + 绑定地址（IPv4=10 字节 / IPv6=22 字节）；v4-mapped IPv6 按 Go `net.IP.To4()` 语义折叠为 IPv4 形式；family=0 输出零绑定 `0.0.0.0:0`（对齐 Go `zeroBindAddr()`）。
- **`src/mieru_egress_ngx.c`**：`connect_complete` 在 `mieru_mux_session_upstream_result(sid, 0)` 成功并按 conn/sid 重查存活后，调用新的 `ngx_stream_mieru_send_socks_reply()`：`getsockname(upstream fd)` 取本地地址作 bind（失败/未知族退回零绑定），经 `mieru_mux_session_write` 排队 + `down_flush` 立即下发——先于任何上游数据（上游读事件此刻刚安装，无数据抢先）；`session_write` 内经 `notify_session` 可能重入释放 usess，返回后再次重查（沿用修复轮 3 的重查纪律）；硬错误置 `conn->closing` 并整体 teardown，DROPPED（会话关闭中）跳过响应。
- **不变的部分**：REJECT 与一切 dial 失败维持 v1 黑洞语义（零响应字节、静默断开），错误密码/畸形数据的连接级黑洞不变。e2e 实测客户端对失败黑洞的表现为 socks5 失败/超时，符合预期。

### 1.3 单测回归（红绿）

- **`tests/test_socks.c`**（新增 `test_write_reply`，24 项断言）：IPv4/IPv6/v4-mapped/零绑定逐字节精确比对；零绑定忽略调用方 addr/port；缓冲不足（9/21 字节边界）、NULL 参数、非法 family 全部拒绝且不写字节；恰好够大缓冲成功。
- **`tests/test_glue.c`**（新增 `test_dp_connect_sends_socks5_reply`，两场景 36 项断言）：手工构造加密 open 段（黄金向量凭据，静态 IPv4 目标）驱动完整数据面，**解密下游 wire**（新增 `glue_decrypt_open_resp`/`glue_decrypt_data_seg` 助手，处理 72/48 字节元数据 + 随机 prefix/suffix 填充）断言：拨号完成前下行恰好止于 open 响应（响应不得抢跑）；拨号完成后紧跟一个 `DATA_SERVER_TO_CLIENT` 段，payload 逐字节等于期望 socks5 成功响应。场景 A：stub 假 fd（getsockname EBADF）→ 零绑定 `05 00 00 01 00..00`；场景 B：真实 loopback TCP 连接顶替 stub fd（stub 从不对 fd 做真实 IO，安全）→ bind == 该连接真实本地地址。
- **红绿证据**：在未修复的 egress 上运行（编码器已存在，connect_complete 未调用）：
  ```
  FAIL reply-zero-bind: downstream grew after dial: got 0 want 1
  FAIL reply-real-bind: downstream grew after dial: got 0 want 1
  ```
  恢复修复后：两场景全绿，`test_glue: ALL OK`（连续 5 次确定性运行均绿）。

## 2. e2e 测试资产（`bdbbe4d`）

提交至 `tests/e2e/`（均为小文本；运行期产物——二进制、100MB 随机文件、日志、pid——全部在 `build/e2e/`，已被 `/build/` gitignore 覆盖，未入库）：

- `run_e2e.sh`（可重复执行，全套约 10s）：编排 `nginx -t` → python http.server 目标 → nginx 单 worker（`mieru on`）→ 官方客户端 → 断言 → reload → 干净停止。外部依赖全部环境变量参数化（`MIERU_SRC` 默认 /tmp/mieru 只读、`MIERU_BIN` 缺失时 `go build -o` 出树构建、不写上游目录；`NGINX_BIN`/`MODULE_SO`/四个端口/文件大小/并发数均可覆盖）。EXIT trap 保证清理（客户端 `mieru stop` + pkill 兜底、nginx `-s stop`、杀 HTTP 目标、端口占用预检）。
- `nginx.conf.tpl` / `client_config.json.tpl`：占位符模板（`@MODULE_SO@`/`@PORT_*@`/`@MIERU_USER@`/`@MIERU_PASSWORD@`），客户端配置含 `advancedSettings.noCheckUpdate`（避免外网更新检查）、`loggingLevel DEBUG`、`MULTIPLEXING_HIGH`、`HANDSHAKE_NO_WAIT`。
- `www/known.txt`：已知内容小文件。

**与简报的偏离**：简报指定的路径是 `tests/integration/run_interop.sh`，控制器补充上下文明确要求"测试脚本放 tests/e2e/（shell 脚本，可重复执行；外部依赖路径参数化）"——以后者为准。断言集合（known.txt 一致、100MB sha256、并发 50、错误密码黑洞、reload 换密码）与简报步骤 5 完全一致，另按控制器补充上下文增加了畸形数据 nc 探测、无残留连接/进程检查、error_log 无异常检查。

### 踩到的脚本自身 bug（已修复）

首版并发步骤用裸 `wait` 等待并发 curl 子进程——它同时等待常驻的后台 python http.server 子进程，导致脚本挂死 600s。已改为收集并发子进程 PID 逐个等待。另：手工排障时 `pkill -f "build/e2e/bin/mieru"` 会匹配到包裹它的外层 bash 命令行导致自杀，脚本内的 pkill 模式（`$MIERU_BIN run`）不会匹配脚本自身，无此问题。

## 3. 验证

| 验证 | 命令 | 结果 |
|---|---|---|
| 标准测试套件 | `make test` | 12 个测试二进制全绿，exit 0 |
| ASan/UBSan + LeakSanitizer | `make test CFLAGS='-O0 -fsanitize=address,undefined -fno-omit-frame-pointer'` | 12 个二进制全部 rc=0，无 ASan/UBSan/泄漏报告 |
| 真实 nginx 编译 | `make module`（nginx 1.28.0，-Werror） | 通过，产出含修复的 `build/ngx_stream_mieru_module.so` |
| 修复红绿 | 未修复代码 + 新 test_glue | 2 项 FAIL（见 §1.3）；修复后 ALL OK ×5 |
| 端到端 | `./tests/e2e/run_e2e.sh` | **连续 3 次 PASS=25 FAIL=0**，exit 0 |
| e2e 关键证据 | 客户端 DEBUG 日志 | `HANDSHAKE_NO_WAIT mode socks5 server reply: [5 0 0 1 127 0 0 1 232 130]`——模块发出的成功响应带真实 bind 地址，客户端解析通过 |
| 大文件 | 100MB 随机文件经代理下载 | sha256 两端一致 |
| 并发 | 50 并发 | 全部成功 |
| 错误路径 | 错误密码客户端 / nc 2048 随机字节 | 零字节响应、静默断开、nginx 存活、error_log 无异常 |
| reload | 换密码后 `-s reload` | 新密码通、旧密码黑洞、master 不变 |
| 停止 | `-s quit` | master/worker 退出码 0，无残留进程与 ESTABLISHED 连接 |

e2e 三次运行分别用时约 10s；全部端口与进程在退出后确认释放。

## 4. 疑虑

- **UDP_ASSOCIATE / BIND 命令未覆盖**：mieru 客户端对 HTTP 代理只发 CONNECT，e2e 不含 UDP 关联场景（模块 v1 也不支持 UDP over TCP 的完整语义，属既定范围）。
- **失败路径黑洞 vs 官方失败响应**：官方服务端 dial 失败会回 socks5 失败码（客户端立即报错），v1 裁定黑洞（客户端表现为超时/socks5 错误）。e2e 实测错误密码场景客户端在 ~2s 内报错返回（连接级黑洞触发 EOF），未观察到挂死；但若未来要对齐失败响应语义，需另开任务。
- **低熵（low-entropy）模式未在 e2e 覆盖**：客户端配置默认不启用 low-entropy 输出；goldvec 已覆盖四种模式的编解码，e2e 未叠加该维度。
- 100MB 下载在本机 0.2s 内完成（loopback + 页缓存 + XChaCha20 高速），流控/背压在大数据量下的慢路径（高水位暂停/恢复）由 stub 单测覆盖（test_dp_upstream_high_water 等），e2e 未构造人为慢上游。

---

# 修复轮 1：e2e 脚本加固（针对审查发现 Important 1-4 / Minor 1-3）

## 修复清单

- **Important 1（旧模块假绿）**：`run_e2e.sh` 验收模式无条件 `make module` 重建（增量，源码未变时秒级完成）；外部覆盖的 `MODULE_SO` 用本轮构建产物强制刷新；每轮输出并汇总被测 `.so` 的 sha256 指纹（`1578702e…bf67`）。
- **Important 2（负路径断言非服务端字节）**：新增 `tests/e2e/tcp_relay.py`——计数 TCP relay，错误密码/旧密码场景的客户端改经 relay 连接 nginx，逐方向累计真实应用字节并原子落盘：断言 `c2s>0`（尝试真实到达服务端，排除假阴性）且 `s2c==0`（服务端零应用载荷，真黑洞），辅以目标 HTTP 访问日志行数不变（未发生上游拨号）。新增 `tests/e2e/raw_probe.py` 取代 `head|timeout nc|wc -c` 管道（无 pipefail、退出码来自 wc、EOF/超时不可分）：探测器直接充当服务端 TCP 对端，分类 `eof/reset/timeout` 并精确计数下行字节——`eof/reset + 0 字节` 才算静默断开，`timeout` 判 FAIL。
- **Important 3（quit 失败被 stop 兜底掩盖）**：`-s quit` 发送失败立即记 FAIL，不再回退；停止前预记录 worker PID，轮询 master 与 worker 双双退出，并核对 error_log 中 SIGQUIT 与 `worker process <pid> exited with code 0`；`-s stop` 仅保留在 EXIT trap 作失败兜底清理。
- **Important 4（全局 pkill 误伤）**：删除一切全局 pkill；端口预检只报占用者 PID 并退出；每步用 `ss -tlnp` 做端口所有权断言（HTTP 目标/relay/nginx/客户端 socks5 的监听者必须 ∈ 本轮 PID 集合）；清理只 `kill` 本轮显式记录 PID（客户端 daemon 以"二进制全路径 + 启动前后差集"认定）。
- **Minor 1（日志跨轮追加）**：每轮独立 `RUN_DIR=runs/<时间戳>-<pid>`，nginx/error_log/客户端日志均落在本轮目录，grep 只读本轮内容。
- **Minor 2（客户端无版本校验）**：`go version -m` 读取二进制 vcs.revision/modified，与 `MIERU_SRC` 的 git HEAD/dirty 状态比对，不符即出树重建并在日志打印指纹；`MIERU_EXPECT_REV` 可固定 revision 强校验；`/tmp/mieru` 缺失且需构建时给出明确 clone/路径指引后 die。
- **Minor 3**：已由 `c248fc6` 完成（socks5 回复编码器毒化检查），本轮未改动。

## 本轮修复的脚本自身缺陷

`relay_count` 用 `grep -oE '[0-9]+'` 二次提取时把键名 `c2s`/`s2c` 中的数字一并抠出，返回多行值导致整数比较报错、真实 c2s 被误判为 0（首轮 4 项 FAIL）。改为 sed 只提取冒号后的数值后修复。

## 重跑验证（连续 3 次）

```
RUN1: PASS=41 FAIL=0 rc=0   错误密码 relay 实测 c2s=218/s2c=0；旧密码 c2s=274/s2c=0；畸形 outcome=eof bytes=0；worker 1870518 exited with code 0
RUN2: PASS=41 FAIL=0 rc=0   错误密码 c2s=245/s2c=0；旧密码 c2s=295/s2c=0；worker 1874145 exited with code 0
RUN3: PASS=41 FAIL=0 rc=0   错误密码 c2s=238/s2c=0；旧密码 c2s=290/s2c=0；worker 1877665 exited with code 0
三轮 module sha256 均为 1578702eb116a59e153a7962190de3cb799467772a38fffc6ce59fafa246bf67
```

- `make test` 全绿（未改 src/，协议语义不变）；退出后五个端口全部释放、无本轮残留进程。
- 断言数由 25 增至 41（新增：端口所有权 ×6、relay c2s/s2c ×4、HTTP 零新请求 ×2、worker 退出轮询与日志核对 ×3、模块/客户端指纹等）。

---

# 修复轮 2：e2e 观测与进程身份基建修复（Major 1-4 / Minor 1）

## 修复清单

- **Major 1（relay 自造 EOF / 计数口径 / 停止未排空）**：`tcp_relay.py` 重写停止语义。upstream socket 只在 connect 阶段用 5s 超时，`create_connection` 成功后 `settimeout(None)` 恢复阻塞——服务端静默不再被 relay 自身的 I/O 超时伪装成 EOF；`pipe` 在 `sendall` 成功之后才按实际转发字节计数（收到 ≠ 到达）；每条连接逐方向记录 `eof/reset/timeout/oserror:<errno>` 事件并随计数原子落盘；SIGTERM/SIGINT 处理改为先关监听 socket 停 accept（主循环 accept 重试即 EBADF 退出），再按 `--drain-timeout`（默认 5s）等待全部双向转发线程结束（含停止瞬间新注册的线程），**未排空落 `"stop":"stuck"` 且 exit 3**——`run_e2e.sh` 的 `relay_stop` 对 rc=3 明确记 FAIL，杜绝把"服务端保持连接/延迟响应"误判为真黑洞；rc=0 时落 `"stop":"clean"`。
- **Major 2（probe 空闲超时可被 dribble 吊死）**：`raw_probe.py` 的 `--read-timeout` 改为 `time.monotonic()` 绝对期限（sendall 完成后起算），每次 `recv` 只设剩余超时——服务端每隔数秒发一字节不再让探测永久挂起；新增 `--max-bytes`（默认 1MB）接收上限，超限以 `outcome=maxbytes` 结束；socket 改 `with` 上下文管理，所有路径保证关闭。`run_e2e.sh` 调用侧加 `timeout 20` 外层兜底：rc=124 记 FAIL（非静默通过），其他非零仍 die（探测基建自身故障）。
- **Major 3（进程身份与清理）**：删除全机 `pgrep` 前后差集认定。`record_client_pids` 从本轮 SOCKS5/RPC 监听端口直接取 owner，且 `/proc/<pid>/exe` 必须解析为本轮 `MIERU_BIN`（含 `readlink -f` 物理路径与 `(deleted)` 后缀容忍），保存 **PID + starttime（/proc/stat 第 22 字段，剥括号法）+ exe 三元组**；`client_start_checked` 在 `mieru start` 返回后、socks5/RPC readiness 前后反复幂等记录，**readiness 失败路径 die 之前也已记录**，cleanup 不再只靠可能同样失败的 RPC stop；cleanup 开头补记一次（守护进程可能在失败路径之后才绑定端口）；`kill_verified` 杀前复核 starttime+exe 与记录一致（PID 复用误伤防护），杀后轮询等待退出（僵尸以 /proc state 判别，不再被 `kill -0` 误判存活）；`client_stop` 只在 RPC 端口 owner ∈ 本轮客户端集合时才发 RPC stop，否则跳过并留日志；`assert_port_owned_by` 改为 `require_port_owned_by`——**任何所有权不符（含预检后抢占竞态）记 bad 后立即 die**，不再软断言继续执行；每次客户端启动后 socks5/RPC 双端口均做硬校验，reload 后 nginx 端口也重新硬校验。
- **Major 4（reload/停止 worker 核对不全）**：reload 前用 `pgrep -P master` 记录全部旧 worker PID；reload 后轮询旧代**全部**退出（10s 窗口，僵尸安全），并逐个核对 error_log 中 `worker process <pid> exited with code 0`（退出码 1 仅 notice 级，原 error/signal grep 捕获不到），缺失时把日志实况打进输出再记 FAIL；旧代退完再启动新密码客户端（顺带消除"新密码连接被旧 worker 接住"的竞态）。quit 前同样记录全部存活 worker 到 `QUIT_WORKERS`（不再 `head -1` 只取首个），逐 PID 轮询退出、逐 PID 核对 exit code 0。
- **Minor 1（客户端版本校验）**：仓库识别改为 `git rev-parse --show-toplevel` 与 `MIERU_SRC` 物理路径比对（worktree/submodule 的 .git 文件形式不再绕过）；dirty 工作树内容无法用 HEAD+vcs.modified 指纹标识——普通模式**始终重建**（日志明示），`MIERU_EXPECT_REV` 强校验模式**直接拒绝** dirty 树；源码缺失但二进制存在时，只有二进制 `vcs.revision` 精确匹配 `MIERU_EXPECT_REV` 且 `vcs.modified=false` 才允许采用并明示日志，否则明确报错给出修复指引。

生产代码（src/）零改动：三轮被测模块 sha256 与修复轮 1 完全相同（`1578702e…bf67`），协议语义不变。

## 针对性微验证（修复机制本身）

- `raw_probe.py` 绝对期限：对每 1.5s 发 1 字节的 dribble 服务端探测，`--read-timeout 4` → `outcome=timeout bytes=3`，实测耗时 4.03s（旧实现会永久挂起）。
- `tcp_relay.py` 排空失败路径：目标服务端接受后永不响应/关闭，客户端保持连接，SIGTERM → relay 在 2s drain 期限后 `exit=3`，落盘 `{"c2s": 5, "s2c": 0, "stop": "stuck"}`——shell 侧此时记 FAIL，观测截断不再被当黑洞。

## 重跑验证（连续 3 次）

```
RUN1: PASS=51 FAIL=0 rc=0   错误密码 relay c2s=302/s2c=0 双向 eof stop=clean；旧密码 c2s=306/s2c=0 同；畸形 outcome=eof bytes=0；旧 worker 1897797 exited code 0；quit worker 1898378 退出+日志核对
RUN2: PASS=51 FAIL=0 rc=0   错误密码 c2s=362/s2c=0；旧密码 c2s=418/s2c=0；畸形 eof/0；旧 worker 1901784 exited code 0；quit worker 1902332 退出+日志核对
RUN3: PASS=51 FAIL=0 rc=0   错误密码 c2s=233/s2c=0；旧密码 c2s=218/s2c=0；畸形 eof/0；旧 worker 1905744 exited code 0；quit worker 1906300 退出+日志核对
三轮 module sha256 均为 1578702eb116a59e153a7962190de3cb799467772a38fffc6ce59fafa246bf67（与修复轮 1 相同）
客户端指纹 c8731463… buildvcs.modified=false（三轮均未触发重建）
```

- 断言数由 41 增至 51（新增：每客户端 socks5+RPC 所有权 ×8、reload 旧 worker 退出+exit code ×2、reload 后端口所有权 ×1、quit 逐 worker 退出+日志核对 ×2 等；计数 relay 每轮输出 `events` 与 `stop` 状态入日志）。
- relay 事件证实黑洞语义为真：服务端方向 `s2c` 的结束事件是 `eof`（模块主动静默断开）而非 relay 自造；cleanup 中 RPC owner 已退出时跳过 RPC stop 的日志按预期出现 4 次/轮。
- 退出后五个端口全部释放、无本轮残留进程；`bash -n` / `py_compile` 通过。

---

# 修复轮 3：计数口径 / 线程屏障 / 进程身份权威化 / worker 权威清单（Major 1-5 / Minor 1-2）

## 修复清单

- **Major 1（部分发送漏计 / 黑洞断言口径）**：`tcp_relay.py` 的 `pipe` 改为 `send(memoryview)` 循环，按每次 `send()` 返回值累计 forwarded——`sendall` 中途失败时已部分发送的字节不再漏计；received 与 forwarded 分别计数（`<dir>_recv` / `<dir>`）。`run_e2e.sh` 黑洞断言改为 **`s2c_recv==0`**（服务端未下发任何字节），不再仅断言 forwarded；`s2c`（forwarded）作辅助信息一并输出；新增 `relay_flagged_events`，每条断言输出附带非 eof 事件（reset/oserror/timeout/dial-failed）。
- **Major 2（handler 线程未跟踪 / join 未启动线程 / shell 无界等待）**：relay 跟踪 handler 与 pipe 两级线程；线程一律**先 start() 后注册**，排空循环不会 join 未启动线程；停止为同步屏障"停 accept → 等全部 handler 完成 connect 与 pipe 注册（阶段 1）→ 排空全部 pipe（阶段 2）"，任一环节未在 drain 期限内结束落 `"stop":"stuck"` 且 exit 3——停止瞬间刚 accept 的连接不再被"clean exit 0"丢弃。shell 侧 `relay_stop` 改为 12s 有界轮询（`pid_alive` 僵尸安全），超时 SIGKILL 并记 FAIL，绝不无界阻塞。
- **Major 3/4（进程身份权威化，按控制器裁定①②③）**：
  - **①身份在 spawn 时刻确立**：客户端改以 `setsid` 独立会话/进程组启动（`$!` 即 pgid）；上游 `pkg/cli/client.go clientStartFunc` 以 `exec.Command(self, "run")` 直接 spawn daemon（无二次 setsid），daemon 留在本组。`record_client_pids` 改为枚举组内成员（`/proc/exe` 必须为本轮 `MIERU_BIN`），**不依赖端口发现/readiness**——daemon 已启动但未绑定端口（Major 4）也能记录；cleanup 有界重试补记（6×0.5s）+ 进程组兜底（组内至少一名成员 exe 校验通过才组级 SIGKILL，组号复用不误伤外部进程）。
  - **②每次发信号前重新核对完整三元组**：`client_stop` 的 RPC stop 不再只查 PID membership，先用 pidfd 复核 starttime+exe；`kill_verified` 同理。
  - **③pidfd 消除 check-to-kill 窗口**：新增 `tests/e2e/pidfd_sig.py`——`pidfd_open` 钉住 struct pid（持有 fd 期间数字 PID 不可复用），核对 `/proc/stat` starttime + `/proc/exe` 后原子发信号；rc：0 已发信号/核对通过、3 身份不符（拒杀）、4 已退出。本机 Python 3.11 构建缺 `os.pidfd_open` 包装，已实现 ctypes 直发 `SYS_pidfd_open`(434) 回退（实测系统调用可用）。
- **Major 5（reload/quit worker 核对不全）**：以 error_log `start worker process <pid>` 为 worker 诞生的**权威清单**，按 reload 日志边界行号分代；pgrep 在信号前后持续收集取并集作补充（覆盖日志未落盘尾巴）；存活性核对改用 `pid_is_nginx`（`/proc/exe` 比对，防 PID 复用假存活）。reload：应退出清单 = 边界前日志 worker ∪ pgrep 并集 − 当前代，补等 5s 后逐一核对 `exited with code 0`。quit：权威清单 = pgrep 并集 ∪ 边界后日志 worker，逐一核对退出与退出码。
- **Minor 1（raw_probe 严格上限）**：`--max-bytes` 非正值拒绝（rc=2）；每次 `recv(min(65536, max_bytes-n))`，上限严格（设 1 不会再收 65536）。
- **Minor 2（自检入库）**：新增 `tests/e2e/selfcheck.sh` + `tests/e2e/fixtures/`（dribble/silent/blast/echo 四个最小夹具），覆盖：dribble 绝对期限（outcome=timeout bytes=2 elapsed≈4.03s，旧实现永久挂起）、maxbytes 严格上限（bytes 恰好=1000）与非法值拒绝、relay stuck（exit=3/stop=stuck/c2s_recv=5）、relay clean（exit=0/双向计数对称）、pidfd_sig 五项（核对通过/复用拒绝×2/信号送达/gone 识别）。`run_e2e.sh` 每轮开头自动执行自检（失败即 die；`E2E_SKIP_SELFCHECK=1` 跳过；`run_e2e.sh selfcheck` 单独执行）。执行命令：`./tests/e2e/selfcheck.sh`，本轮输出：`PASS=12 FAIL=0`。

生产代码（src/）零改动：三轮被测模块 sha256 与修复轮 1/2 完全相同（`1578702e…bf67`）。

## 重跑验证（连续 3 次，每轮含自检 12 项）

```
RUN1: PASS=51 FAIL=0 rc=0   错误密码 c2s=220 c2s_recv=220 s2c_recv=0（事件均 eof，stop=clean）；旧密码 c2s=282 s2c_recv=0；reload 权威清单=1926540 exited code 0；quit 权威清单=1927096 exited code 0
RUN2: PASS=51 FAIL=0 rc=0   错误密码 c2s=224 s2c_recv=0；旧密码 c2s=324 s2c_recv=0；reload 1930877 / quit 1931393 exited code 0
RUN3: PASS=51 FAIL=0 rc=0   错误密码 c2s=223 s2c_recv=0；旧密码 c2s=241 s2c_recv=0；reload 1934986 / quit 1935538 exited code 0
三轮 module sha256 均为 1578702eb116a59e153a7962190de3cb799467772a38fffc6ce59fafa246bf67；自检 12 项每轮全绿
```

- 断言总数保持 51（项内口径升级：s2c_recv 断言、权威清单核对），每轮 relay 事件与 stop 状态入日志；cleanup 中 RPC owner 已退出时跳过 RPC stop 的日志按预期出现。
- 退出后五个端口全部释放、无本轮残留进程；`bash -n` / `py_compile` 通过。

---

# 修复轮 4：原子发信号 / 有界期限 / 实例级 worker 审计 / 红面用例（Major 1-4 / Minor 1-2）

## 修复清单

- **Major 1（pidfd 持有 ≠ 原子发信号）**：`pidfd_sig.py` 持有 pidfd 后仍用 `os.kill(pid, signum)` 经数值 PID 发信号——持有 pidfd 只阻止 struct pid 释放（PID 不可被新进程复用），但 `os.kill` 走的是 PID 查找路径，不是 fd 路径，"原子发信号"不成立。改为经 `pidfd_send_signal(fd, signum, NULL, 0)`（x86_64 syscall 424，Python 3.11 无 `os.pidfd_send_signal` 包装时 ctypes 直发；有包装优先用之）。ESRCH→rc=4（gone），其他错误→rc=2；**禁止回退数值 PID os.kill**。新增 `--trace` 向 stderr 输出信号方法（测试断言 pidfd 路径被调用）、`--pre-signal-sleep` 在核对后发信号前睡眠（测试核对后目标退出的 ESRCH 路径）。
- **Major 2（cleanup 组级裸 PGID 信号）**：`run_e2e.sh` cleanup 的进程组兜底只检查某成员 exe 后 `kill -KILL -- "-$pgid"`——绕过三元组核验，组号复用误杀新组。改为有界循环枚举组成员，逐个补记三元组后以 `kill_verified`（pidfd_sig.py）清理，身份不符跳过；**不再使用裸数值 PGID 发信号**。
- **Major 3（自检红路径无外层期限）**：`selfcheck.sh` 的 raw_probe 调用、relay `wait`、cleanup `wait` 均无外层期限——旧版 dribble 行为或 relay 屏障回归死锁会永久阻塞自检而非 FAIL。改为：raw_probe 调用包裹 `timeout`（rc=124 判 FAIL）；relay 停止等待改用 `relay_bounded_wait`（有界 `pid_alive` 轮询 + 超时 SIGKILL + 记 FAIL）；cleanup `wait` 同样有界（`bounded_wait`）。
- **Major 4（worker 核对不全）**：`run_e2e.sh` 的 GEN_AFTER_RELOAD 只在 SIGQUIT 前读一次（快照后短命 worker 漏核）；`sort -u` 按 PID 去重丢失 PID 复用实例；`pid_is_nginx` 只比 exe；行号边界未检测日志截断/轮转。四重修复：
  - **①master 退出后再次解析至最终 EOF**：quit 段在 master 退出、日志落稳后重新 `log_workers $((RELOAD_BOUNDARY+1)) ""` 读至 EOF，与 SIGQUIT 前快照取并集——快照后诞生的短命 worker 不再漏核。
  - **②按"诞生日志行号+PID"保留实例**：新增 `tests/e2e/worker_audit.py`——按 `(birth_line, pid)` 逐实例关联其退出记录（birth_line 之后的第一个匹配 `exited with code N`），`sort -u` 按 PID 去重合并 PID 复用实例的缺陷被消除（实例 A 退出 code 0、PID 复用实例 B 退出 code 1，旧 grep 只命中 A 的 code 0 假绿；审计逐实例判定 B 为 exited-1 FAIL）。退出记录从 birth_line 解析至 EOF（旧代 worker 的 exit 行在 reload 边界之后）。
  - **③活体额外记 starttime**：新增 `record_worker_st` + `WORKER_ST` 关联数组——首次见到存活 worker 时钉住 `/proc/stat` starttime，`pid_is_nginx` 复核 exe + starttime（PID 复用后 starttime 不同即判不存活）；reload/quit 段每次 pgrep 发现 worker 时调用 `record_worker_st`。
  - **④边界绑定 inode/字节偏移**：新增 `log_inode_size` + `check_log_integrity`——reload 边界时记录 inode + 字节偏移，后续核对 inode 不变且字节偏移不缩小；轮转（inode 变化）或截断（偏移缩小）直接判 FAIL（权威清单失效）。
- **Minor 1（红面用例）**：
  - **部分发送后失败**：新增 selfcheck 第 7 节——直接驱动 `tcp_relay.pipe()`，造一个先返回 3 字节再抛 `BrokenPipeError` 的假 socket，断言 `forwarded=3`（部分发送计入）、`recv=10`（全计）、事件=reset。**红面证据**：同样的假 socket 在旧 sendall 计数口径下 `forwarded=0`（`sendall` 抛错前计数从未执行，10 字节全部漏计）——旧代码假绿、新代码正确区分 recv/forwarded。
  - **pidfd 路径验证**：信号发送测试加 `--trace`，断言 trace 输出含 `pidfd_send_signal`（实测 `method=syscall(434)+pidfd_send_signal:syscall(424)`），排除回退数值 PID `os.kill`。新增第 6 节：核对通过后、发信号前目标退出（`--pre-signal-sleep 0.8` + 目标 SIGKILL），`pidfd_send_signal` 返回 ESRCH → rc=4（gone）。
- **Minor 2（pipe 线程注册时序）**：`tcp_relay.py` `handle` 中两个 pipe 线程统一在 `t2.start()` 后才注册——t2 启动失败时 t1 永远不入列，handler 结束后屏障可能错误写 `stop=clean`。改为**每个线程成功 `start()` 后立即单独注册**；启动异常捕获后记录 `setup-error` 事件并关闭对应 socket（t2 失败时 t1 已注册在列，屏障会等 t1 结束）。

生产代码（src/）零改动：三轮被测模块 sha256 与修复轮 1/2/3 完全相同（`1578702e…bf67`），`make test` 全绿。

## 针对性微验证（修复机制本身）

- **pidfd_send_signal 原子性**：`pidfd_sig.py --trace --sig TERM` 输出 `method=syscall(434)+pidfd_send_signal:syscall(424)`——信号经 fd 发送而非数值 PID。核对后目标退出路径：`--pre-signal-sleep 0.8`，目标在核对通过后、发信号前被 SIGKILL，`pidfd_send_signal` 返回 ESRCH → rc=4/gone（pidfd 钉住的原 struct pid 已不存在）。
- **部分发送红面**：旧 sendall 口径 `c2s=0 c2s_recv=10`（forwarded 漏计）；新 send 循环口径 `c2s=3 c2s_recv=10`（部分发送 3 字节计入 forwarded）。自检断言后者通过，前者会被判 FAIL。
- **worker_audit 实例隔离**：合成日志 `start 100 / 100 exited code 0 / start 100 / 100 exited code 1`，审计输出实例 1 `exited-0` PASS、实例 2 `exited-1` FAIL（旧 `sort -u` + grep 只命中第一个 code 0 假绿）。
- **日志完整性**：reload 边界 inode=7751584 bytes=1328，reload 后 inode 不变 bytes=2069（增长，未截断/轮转）→ 通过。

## 重跑验证（连续 3 次，每轮含自检 15 项 + e2e 53 项）

```
RUN1: 自检 PASS=15 FAIL=0；e2e PASS=53 FAIL=0 rc=0
      reload 旧代 worker 审计：pid=1963764 birth=7 exit=26 code=0 exited-0（PASS=2 FAIL=0）
      quit 新代 worker 审计：pid=1964341 birth=21 exit=35 code=0 exited-0（PASS=2 FAIL=0）
      reload日志完整性：inode=7751584 bytes=2069>=1328 OK；quit日志完整性：bytes=2720>=1328 OK
      错误密码 c2s=220 s2c_recv=0；旧密码 c2s=256 s2c_recv=0；module sha256=1578702e…bf67
RUN2: 自检 PASS=15 FAIL=0；e2e PASS=53 FAIL=0 rc=0
      reload 旧代 birth=7 exit=26 code=0；quit 新代 birth=21 exit=35 code=0；日志完整性均 OK
RUN3: 自检 PASS=15 FAIL=0；e2e PASS=53 FAIL=0 rc=0
      reload 旧代 birth=7 exit=26 code=0；quit 新代 birth=21 exit=35 code=0；日志完整性均 OK
```

- 断言数由 51 增至 53（新增：日志完整性 ×2、worker 逐实例退出码核验 ×2；reload/quit 旧的逐 PID grep 核对被 worker_audit 替代）。自检由 12 项增至 15 项（新增：pidfd_send_signal 方法追踪、核对后目标退出返回 gone、部分发送红面）。
- 退出后五个端口全部释放、无本轮残留进程；`bash -n` / `py_compile` 通过；`make test` 全绿。

---

# 定向修复（用户拍板）：三项真实 bug

用户裁定只修第 4 轮复审中的三个假绿通道 bug，其余审查发现记技术债务不动代码。以下为逐项修复与红绿证据。

## Bug 1（sed $p 展开）

**文件**：`tests/e2e/run_e2e.sh` `log_workers` 函数

**根因**：EOF 路径写 `local range="${1},$p"`，双引号内 `$p` 被 shell 当变量展开（空或遗留全局值），sed 收到无效地址 `"4,"` 而非预期的 `"4,$p"`（$=末行, p=打印）。错误被 `2>/dev/null` 吞掉、管道无 pipefail，下游 grep/awk/sort 静默返回空集合——"master 退出后重读 EOF 取并集"实际从未生效，SIGQUIT 后诞生的短命 worker 漏核。

**修复**：`range="${1},\$p"`（转义 $ 使 sed 收到 `N,$p`）；sed 输出捕获到变量后检查返回码，失败时输出诊断到 stderr 并 return 非零，禁止静默空结果。

**红绿验证**：构造"前 3 行旧代 worker + reload 边界后追加 2 行新代 worker"日志夹具。旧代码 `range="4,"` → sed 失败 → 重读仍为空（假绿）；新代码 `range="4,$p"` → 重读取到追加行 200/201。

```
旧代码重读结果: ''（仍为空——'master 退出后重读 EOF' 未生效）
新代码重读结果: '200\n201'（取到追加的 200/201）
PASS: Bug 1 红绿验证——旧代码 EOF 快照为空（假绿），新代码取到追加行 200/201
```

## Bug 2（worker_audit 退出记录不消费不配对）

**文件**：`tests/e2e/worker_audit.py` 主循环

**根因**：每个 birth 独立查找 `birth_line` 之后的第一个 exit，不消费退出记录——同 PID 实例 A（缺退出行）与实例 B（正常退出）同时匹配 B 的退出行，两实例均判 exited-0（假绿）。

**修复**：退出记录一对一消费。每个 PID 维护退出消费指针；逐实例查找第一个未消费且在 `(birth_line, next_birth_line)` 区间内的退出记录，找到即消费（指针前移，不再对后续实例可见）。退出在 birth 之前/同行的跳过；退出 >= 下一次同 PID birth 的不消费（属于下一实例）。无匹配则判 missing-exit。

**红绿验证**：构造夹具 `start 100 / start 100 / 100 exited code 0`（实例 A birth=L1 缺退出，实例 B birth=L3 正常退出 L4）。旧代码两实例均 exited-0（假绿）；新代码 A 判 missing-exit（FAIL）、B 判 exited-0。

```
RED:   实例 A: exited-0（应 missing-exit，旧代码假绿）  实例 B: exited-0  ← 假绿
GREEN: pid=100 birth=1 exit=- status=missing-exit
       pid=100 birth=3 exit=4 code=0 status=exited-0
PASS: Bug 2 红绿验证——旧代码两实例均 exited-0（假绿），新代码 A 判 missing-exit（FAIL）
```

## Bug 3（selfcheck rc=124 误判 + bounded_wait SIGKILL 后无界 wait）

**文件**：`tests/e2e/selfcheck.sh`

### Bug 3a：rc=124 被转为 rc=2 当 PASS

**根因**：maxbytes 红路径 `[ "$rc" -eq 124 ] && rc=2`——`--max-bytes 0` 若因回归挂死 10s 触发 timeout（rc=124），被转为 rc=2 当作"参数拒绝"PASS，假绿。

**修复**：rc=124 明确判 FAIL（超时挂死绝非拒绝路径），只有真正的 argparse 拒绝（rc=2）才 PASS。

### Bug 3b：SIGKILL 后立即无界 wait 可永久阻塞

**根因**：`bounded_wait` 和 `relay_bounded_wait` 在 SIGKILL 后立即 `wait "$p"`——进程处于不可中断睡眠（D 状态）时 SIGKILL 不会立即生效，wait 永久阻塞。

**修复**：SIGKILL 后做第二段有界 `pid_alive` 轮询（3s = 30×0.1s），确认进程真正退出（变僵尸/消失）后才 `wait` 收割。

**红绿验证**：

- Part A：旧代码 `rc=124 -> rc=2 -> PASS`（假绿）；新代码 `rc=124 -> FAIL`、`rc=2 -> PASS`。
- Part B：新代码 SIGKILL 路径 rc=137，第二段轮询确认退出后才 wait；外层 timeout(10s) 未触发（rc=137 非 124），证明有界等待不阻塞。

```
Part A: 旧代码判定: PASS（rc=124 被转为 rc=2 当拒绝路径）← 假绿
        新代码判定: FAIL（rc=124 = 超时挂死，绝非拒绝路径）
Part B: 新代码 SIGKILL 路径: rc=137，第二段轮询确认退出后才 wait
        外层 timeout(10s) rc=137（非124=未超时，证明有界等待不阻塞）
PASS: Part A 旧代码 rc=124 假绿、新代码判 FAIL；Part B 新代码 SIGKILL 后有界轮询再 wait
```

## 重跑验证

```
selfcheck: PASS=15 FAIL=0 rc=0
    maxbytes：非正值被拒绝（rc=2）  ← Bug 3a 修复后正确判 PASS
    pidfd_sig / partial-send 等 15 项全绿

e2e: PASS=53 FAIL=0 rc=0
    reload 旧代 worker 审计：pid=2019909 birth=7 exit=27 code=0 exited-0（PASS=2 FAIL=0）
    quit 新代 worker 审计：pid=2020436 birth=22 exit=36 code=0 exited-0（PASS=2 FAIL=0）
      ← log_workers EOF 重读生效（Bug 1 修复），worker_audit 一对一消费（Bug 2 修复）
    module sha256=1578702e…bf67（生产代码零改动）
```

生产代码（src/）零改动，模块 sha256 与修复轮 1-4 完全相同。`bash -n` / `py_compile` 通过。

---

# 定向修复轮 2：三项闭环收尾（同一批准范围）

上一轮定向修复三项各差一步，本轮逐项闭环。

## 闭环 1（Bug 2 跨范围误配）

**文件**：`tests/e2e/worker_audit.py` `parse_log` + `main`

**上一轮残留缺口**：`parse_log` 在构建 `birth_next` 前已丢弃 `to_line` 之后的 birth——若 A 在审计范围内、同 PID 的 B 在上界外、随后仅有 B 的正常退出，A 的 `next_bl` 为 None，B 的退出仍被匹配给 A（假绿）。

**修复**：`parse_log` 改为返回 `(all_births, audited_births, exits)`——`all_births` 解析完整日志全部 birth（不受 `to_line` 限制），`audited_births` 只含 `[from_line, to_line]` 区间内的 birth。`birth_next` 从 `all_births` 建立（全局同 PID 下一 birth），主循环只迭代 `audited_births`。这样范围外同 PID 的 birth 仍会约束范围内实例的 `next_bl`，B 的退出 ≥ B 的 birth = A 的 `next_bl` → A 判 missing-exit（FAIL）。

**红绿验证**（selfcheck 第 8 节）：构造夹具——PID 100 在范围内 birth（L2），同 PID 100 在上界外 birth（L5），仅 L6 有 B 的正常退出，`--born-in 1:3 --require-exit`。

```
新代码（GREEN）：pid=100 birth=2 exit=- code=- status=missing-exit  ← 正确 FAIL
旧逻辑（RED）：  OLD pid=100 birth=2 exit=6 code=0 status=exited-0  ← 假绿
```

## 闭环 2（Bug 3b 仍有界缺口）

**文件**：`tests/e2e/selfcheck.sh` `bounded_wait` / `relay_bounded_wait`

**上一轮残留缺口**：第二段轮询结束后没有再次检查 `pid_alive`，而是无条件 `wait "$p"`——进程超 3 秒仍处 D 状态时 SIGKILL 不会立即生效，`wait` 永久阻塞（只是延后 3 秒）。

**修复**：第二段轮询后再次检查 `pid_alive`；仍存活则记 FAIL（`bad`）并直接 `return 137`，**绝不调用 `wait`**；确认僵尸或消失后才 `wait` 收割。两个等待函数（`bounded_wait`、`relay_bounded_wait`）都处理。

**红绿验证**（selfcheck 第 9 节）：覆盖 `pid_alive`（始终返回存活）+ `kill`（始终 no-op，模拟 SIGKILL 对 D 状态无效），在测试作用域内启动真实 `sleep 60 &` 子进程作为 `wait` 目标。

```
新代码（GREEN）：SIGKILL 后仍存活→放弃 wait 返回 rc=137（不阻塞，耗时 < 1s）
旧代码（RED）：  无条件 wait 永久阻塞→timeout 3s 触发 rc=124
```

## 闭环 3（Bug 1 调用点忽略状态）

**文件**：`tests/e2e/run_e2e.sh` 第 1051、1092 行

**上一轮残留缺口**：`log_workers` 虽已返回 sed 非零状态，但两个命令替换调用点 `GEN_...=$(log_workers ...)` 忽略该状态（脚本只有 `set -u`，无 pipefail），空结果继续使用——worker 漏核。

**修复**：两处改为显式 `if ! GEN_...=$(log_workers ...); then bad ...; fi`，读取失败纳入最终 FAIL。失败时 `GEN_...` 置空并记 `bad`，后续逻辑以空清单继续（不会 die，但 FAIL 已记录）。

**红绿验证**（selfcheck 第 10 节）：复刻 `log_workers` 逻辑为 `mini_log_workers`，注入 sed 失败（日志文件不存在）。

```
旧代码（RED）：  sed 失败→空结果静默继续（old_silent=silent，假绿）
新代码（GREEN）：if ! ...=$(mini_log_workers ...); then new_fail_reported=1  → 记 FAIL
```

## Minor 1（报告补充说明）

上一轮 Bug 1 红绿证据用旧范围 `"4,"` 只证明了 `p` 为空的隔离情形（sed 收到字面 `"4,"` 无 `$p` 展开）。真实脚本中全局 `p` 是遗留的数字 PID 值（非空），`"${1},$p"` 会展开为 `"N,<数字>"`——sed 将其解释为行地址 `N,<数字>`（从第 N 行到第 <数字> 行），若追加的 worker birth 行号超过该数字，则仍被截断漏读。本轮修复（转义 `\$p`）后 sed 正确收到 `"N,$p"`（$=末行，p=打印），覆盖至 EOF。夹具置空 `p` 验证的适用边界：仅证明 `$p` 为空时 sed 收到 `"N,"` 的失败路径；真实遗留数字 PID 场景已由 selfcheck 第 10 节 `mini_log_workers` 用正常路径（日志存在、sed 范围有效）覆盖——正常路径返回非空结果、失败路径返回非零。

## 重跑验证

```
selfcheck: PASS=21 FAIL=0 rc=0
    新增第 8 节：worker_audit 跨范围误配（A missing-exit / 旧逻辑假绿 exited-0）
    新增第 9 节：bounded_wait D 状态（新代码 rc=137 不阻塞 / 旧代码 timeout rc=124）
    新增第 10 节：log_workers 调用点（旧代码静默 / 新代码记 FAIL / 正常路径返回 PID）

e2e: PASS=53 FAIL=0 rc=0（连续 3 次）
    reload 旧代 worker 审计：birth=7 exit=27 code=0 exited-0（PASS=2 FAIL=0）
    quit 新代 worker 审计：birth=19 exit=33 code=0 exited-0（PASS=2 FAIL=0）
    module sha256=1578702eb116a59e153a7962190de3cb799467772a38fffc6ce59fafa246bf67（生产代码零改动）
```

生产代码（src/）零改动，模块 sha256 与修复轮 1-4 完全相同。`bash -n` / `py_compile` 通过。
