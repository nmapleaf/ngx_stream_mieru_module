# V2c 任务 2：修复轮 2

基线：`feat/v2c-quota-egress`，`730dc9e`。

## 修复范围

本轮仅处理 TCP upload 在 SOCKS 解析失败时把未消费尾部也计入的 Major。

- `src/mieru_socks.h` / `src/mieru_socks.c`：新增兼容的 `mieru_socks_read_request_ex`；旧 API 包装新 API。可选 `consumed_on_error` 每次先置零，非法版本报告 3、未知 ATYP 报告 4、非法 API 参数报告 0。成功和 NEED_MORE 返回语义不变，失败不修改请求输出。
- 当前解析器不存在域名长度越界的 MALFORMED 分支：一字节长度最大 255，`host[256]` 恒可容纳；声明长度超过现有输入仍返回 NEED_MORE，保持原行为。
- `src/mieru_session.c`：先解析再决定计量。已接纳 NEED_MORE 的新字节计一次，重新解析 buffered 前缀不重复计；MALFORMED 仅增加 `max(consumed_on_error - socks_buffer_len, 0)`。成功继续计本次整个 payload。未接纳输入、分配失败及缓冲容量拒绝不新增计量。

计量依据直接采用任务提供的 Go 地面真值：`session.Read` 实际返回字节，SOCKS 头消费 3 字节、未知 ATYP 在第 4 字节终止。

## 红绿证据

先只把 `tests/test_mux.c` 原有非法 ATYP 断言从 10 改为 4，并将被忽略的 `feed_random_slices` 返回值改为断言 0，生产代码尚未修改时运行：

```sh
make -C tests bin/test_mux CORE_SRCS="$(git ls-files 'src/*.c' | sed '/ngx_stream_mieru_module.c/d; /mieru_egress_ngx.c/d; /mieru_udp_ngx.c/d; /mieru_quota_ngx.c/d; s|^|../|' | tr '\n' ' ')" && ./tests/bin/test_mux
```

退出 1，仅以下两个失败，完整 feed 断言均通过：

```text
FAIL invalid SOCKS exact upload: got 10 want 4
FAIL split invalid SOCKS exact upload: got 10 want 4
2 mux test(s) failed
```

完成实现与测试后 `make test` 退出 0，同一完整/分片断言通过，全套默认 `-fsanitize=address,undefined`，无 sanitizer 错误。

## 回归覆盖

- `tests/test_mux.c`：非法输入 `05 01 00 63 7f 00 00 01 00 50` 完整及两包 `05 01 00` + `63 7f 00 00 01 00 50` 均计 4；`04 ...` 计 3；完整 feed 成功；重复 open 和关闭/未知 session data 不计，非法请求不拨号。
- `tests/test_glue.c`：同一非法输入经真实 UDP 应用逐字节 SOCKS 读取；配额预置到距离边界 `expected + 1` 字节，处理后仍未耗尽，再加 1 后刚好耗尽，以相邻阈值同时排除过计和少计。非法 ATYP 精确 4，版本错精确 3，与 TCP 对照一致。
- `tests/test_socks.c`：所有非法版本/ATYP 输入前缀与带尾部输入逐一验证返回值、错误消费数、输出不变；NULL 参数、可选计数指针、成功重置计数。原有合法域名边界等测试保留。

## 验证与限制

- `make test`：全绿，ASan/UBSan。
- `git diff --check`：通过。
- 无容量或日志实现改动；未重核 Go 源码，未运行外部部署/E2E。
- 独立 reviewer gate 由父会话组织，本文不代替独立复审结论。
