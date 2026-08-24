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
