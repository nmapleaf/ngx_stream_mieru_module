# ngx_stream_mieru_module 设计规格

日期：2026-08-23
状态：已批准（设计草案经用户确认）
仓库：本模块独立建仓；/tmp/mieru 仅作为上游源码参考
上游基线：mieru v3.36.0（git HEAD b9bbc41）

## 1. 目标与范围

将 mieru 代理协议的**服务端**（mita 角色）以 C 语言重写为 nginx stream 动态模块 `ngx_stream_mieru_module`，使官方 mieru / mihomo 客户端可以直接连接 nginx 并获得代理服务。

### 已确认的决策

| 决策点 | 结论 |
|---|---|
| 移植范围 | 仅服务端。客户端仍是用户设备上的官方 mieru/mihomo |
| 协议兼容性 | 严格兼容 v3.36 协议，与官方客户端直接互通 |
| 传输协议 | v1 仅 TCP underlay；UDP 推迟到 v2 评估 |
| 并发模型 | v1 强制 `worker_processes 1`，全部状态进程内 |

### v1 明确不做

- gRPC 管理面（由 nginx 配置 + `nginx -s reload` 替代）
- metrics 导出（v1.1 以 nginx 变量/stub_status 风格补充）
- UDP underlay
- 流量配额（quotas）

## 2. 架构

自包含 content handler，全权拥有数据面：模块注册到 stream 的 content phase，直接持有下游连接，自行完成段解析、解密、会话重组；收到 `openSessionRequest` 后解析其 socks5 格式 payload 获得目标地址，用 `ngx_event_connect_peer` 建立到目标的上游连接，双向转发。代码组织模式参照官方 `ngx_stream_proxy_module.c`。

被否决的替代方案：

- **解密前端 + loopback 二跳**：明文过 loopback（性能与安全双输）、内部端口管理负担、会话级错误码被二跳截断。
- **注入 ngx_stream_proxy_module 内部状态机**：与其 buffer 处理耦合太深，等于维护 nginx 内部实现的 fork，不可持续。
- **cgo 嵌入 Go 运行时**：Go runtime 在 fork 后不可用，信号处理与 nginx 冲突，无生产案例。

## 3. 配置设计

```nginx
worker_processes 1;   # v1 强制单 worker
stream {
    server {
        listen 8443;
        mieru on;
        mieru_user alice <password>;      # 可多条，对应多用户
        mieru_user bob <password>;
        mieru_mtu 1400;                    # 可选，默认 1400（common.DefaultMTU）
        mieru_user_hint_mandatory off;     # 对应 advancedSettings
    }
}
```

单 worker 强约束：模块在 `init_process` 校验 `worker_processes == 1`，否则写 emerg 日志并拒绝启动。这使防重放缓存、会话表全部保持进程内，与 Go 版语义一致，消除共享内存需求。多 worker + shared memory zone 推迟到 v2 评估。

## 4. 组件分解（一文件一职责）

| 文件 | 职责 | 对应 Go 源码 |
|---|---|---|
| `ngx_stream_mieru_module.c` | nginx 胶水：指令解析、phase 注册、content handler | `apis/server/server.go` |
| `mieru_key.c` | hashedPassword / timeSalt / PBKDF2-SHA256 密钥派生，最多 3 个时间窗尝试 | `pkg/cipher/keygen.go` |
| `mieru_cipher.c` | XChaCha20-Poly1305 封装（libsodium）、nonce 递增、user hint 替换末 4 字节 | `pkg/cipher/cipher.go` |
| `mieru_segment.c` | 段解析/序列化：padding、三类 metadata、low-entropy 4 模式编解码 | `pkg/protocol/segment.go` `metadata.go` `low_entropy.go` `padding.go` |
| `mieru_session.c` | 会话状态机：open/close、序列号、unack/window 流控、分片（≤32768，LOW_ENTROPY_MODE_32 为 32764）与重组、idle 定时器 | `pkg/protocol/session.go` |
| `mieru_mux.c` | 每下游连接的会话表与读写调度 | `pkg/protocol/mux.go` `scheduler.go` |
| `mieru_replay.c` | 双 map 轮换防重放缓存 | `pkg/replay/replay.go` |
| `mieru_user.c` | 用户表 + user hint 哈希加速查找 | `pkg/protocol/serveruser/` |
| `mieru_egress.c` | `ngx_event_connect_peer` 目标连接、双向 pipe、egress allow/deny 策略 | `pkg/egress/` |
| `mieru_socks.c` | socks5 请求/地址编解码（openSession payload） | `apis/model/socks.go` `addr.go` |

外部依赖仅 libsodium（`crypto_aead_xchacha20poly1305_ietf_*`）与 nginx 自身。OpenSSL 无原生 XChaCha20-Poly1305，不使用。

## 5. 数据流

```
downstream read event
  → 接收 buffer 累积
  → 段定位与解密（首段提取 nonce，后续递增；AEAD 失败 → 黑洞断开，不发任何响应）
  → metadata 分发：
      openSessionRequest → 解析 socks5 目标 → 防重放检查 → 用户认证
                         → egress connect → openSessionResponse(成功/失败状态码)
      dataClientToServer → 重组 → 写入 upstream
      closeSessionRequest → 关闭 upstream，回 closeSessionResponse
upstream read event → 分片(≤32768) → 加密 → dataServerToClient → downstream
```

## 6. 错误处理与安全语义

- 所有解密/认证/协议错误：**静默关闭**（抗探测要求与 Go 版一致，不返回任何可识别内容）。
- 客户端与服务器时差 >4 分钟 → 解密必然失败 → 黑洞。
- egress 连接失败 → `closeSessionResponse` 携带对应状态码。
- 段解析器是最大暴露面：对 padding 试探次数、buffer 上限设硬约束（与 Go 版对齐，防 CPU/内存放大攻击）。

## 7. 测试策略

- **黄金向量对齐**：编写 Go 工具（直接 import mieru 库）生成覆盖全部分支的段流文件——三类 metadata、padding 边界、low-entropy 4 模式、32768/32764 分片边界、nonce 推进、多用户 hint——C 侧单元测试逐字节比对解密与重组结果。这是"严格兼容"的验收基础。
- **互操作测试**：官方 mieru 客户端 → nginx 模块 → 目标 HTTP 服务器，经 socks5 验证全链路。
- **fuzz**：`mieru_segment.c` 接 libFuzzer。
- **性能基准**：同机对比 mita 与模块的吞吐/CPU。

## 8. 主要风险

1. ~~段边界试探解析~~ 经源码核实不成立：TCP 模式段边界由定长 metadata 单元（32+16，首段+24）与 metadata 内 prefixLen/payloadLen/suffixLen 驱动（`underlay_stream.go` `readOneSegment`），无试探解析。原风险已消除；防重放需同时覆盖 metadata 单元与 payload 密文两个检查点（`underlay_stream.go:391/492/570`）。
2. 单 worker 的吞吐上限（代理场景单核通常足够；多 worker 需共享内存重做防重放，留待 v2）。
3. 协议是活协议（上游持续演进 padding、nonce 生成等），需建立跟进上游 release 的维护机制。

## 9. 后续阶段

- v1.1：metrics（nginx 变量）、egress socks5 上级代理
- v2：UDP underlay（需解决多 worker 会话亲和性）、多 worker + 共享内存防重放
