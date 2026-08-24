# ngx_stream_mieru_module

[mieru](https://github.com/enfein/mieru) v3.36 代理协议服务端的 nginx stream
动态模块实现。服务端协议逻辑用 C 重写（libc + libsodium），以 nginx stream
content handler 形态接入，作为单一 worker 事件循环的一部分运行。

## 状态

**v1**：仅 TCP、单 worker。功能完整并与官方 mieru 客户端互操作验证通过。
UDP/无状态模式、多 worker、QUOTA/配额、v2 协议扩展为后续计划。

## 许可证

GPL-3.0。本模块是 mieru 协议的 C 重实现（衍生上游 Go 实现），沿用上游
许可证，见 [LICENSE](LICENSE)。

## 依赖

Debian/Ubuntu:

```bash
sudo apt-get install -y build-essential libpcre2-dev zlib1g-dev curl
```

libsodium（二选一）：

- **系统包**：`sudo apt-get install -y libsodium-dev`
- **本地构建**（无 sudo）：`scripts/fetch-libsodium.sh` 会下载 libsodium 1.0.20 stable 源码，编译并安装到 `build/deps/`（不污染系统）。`make module` 会自动调用该脚本；检测到系统已安装 libsodium-dev 时自动跳过。

## 支持的 nginx 版本

nginx **1.25+**（动态模块，`--with-stream`）。

## 构建

```bash
make module        # 下载 nginx 源码并编译 build/ngx_stream_mieru_module.so
```

`NGINX_VERSION` 环境变量可覆盖默认版本（默认 1.28.0）。

## 配置

在 `nginx.conf` 顶层：

```nginx
load_module /path/to/ngx_stream_mieru_module.so;

stream {
    server {
        listen 9000;
        mieru on;
        proxy_pass 127.0.0.1:8080;
    }
}
```

### 指令

| 指令 | 上下文 | 说明 |
|------|--------|------|
| `mieru on\|off` | stream server | 启用 mieru 代理接入；`off` 时该 server 退回普通 stream 代理 |
| `mieru_username <name>` | stream server | 用户名（对齐上游 `User.Name`） |
| `mieru_password <pwd>` | stream server | 密码（内存中哈希后即清零，不落盘） |

用户名/密码用于 AEAD 密钥派生与 user hint 匹配，语义对齐 mieru v3.36
`pkg/cipher`。多对 `mieru_username`/`mieru_password` 可在同一 server 内声明，
按声明顺序匹配。

## v1 限制

- **仅 TCP**：StreamUnderlay 隐式 nonce 模式；UDP/无状态 nonce 模式为 v2 计划。
- **单 worker**：协议状态机、防重放缓存与会话表均按单线程事件循环设计；
  `worker_processes` 应设为 1（多 worker 下每个 worker 独立持有状态，
  连接需经粘性路由保持到同一 worker，否则跨 worker 会话会丢失）。
- **无 idle 超时 / 无 ACK 段 / 无窗口门控**：对齐 Go stream 路径事实。
- **CONNECT only**：SOCKS 命令仅 `CONNECT` 被会话层接受。
- **黑洞语义**：错误密码/畸形数据/上游失败均静默丢弃，不回显错误
  （对齐 v1 裁定）。
- **内存**：单连接防重放缓存容量上限 4 MiB（`MIERU_REPLAY_SERVER_CAPACITY`）。
- **egress**：DNS hosts map 与规则决策支持，私网/环回预检
  （`rejectPrivateAndLoopbackIPAction`）待引入 per-user 配置后启用。

## 测试

```bash
make test          # 编译并运行全部单测（含 ASan/UBSan）
```

单测覆盖 12 个二进制（key/cipher/segment/mux/session/replay/socks/user/
egress/replay_security/glue + e2e）。黄金向量由 `make vectors` 从上游
真实 Go 实现生成。

### 端到端互操作

```bash
cd tests/e2e && ./run_e2e.sh
```

使用官方 mieru 客户端经 nginx 模块代理访问本地 HTTP 目标，覆盖正常代理、
大文件分片、50 并发、错误密码黑洞、畸形数据静默断开、reload 换密码、
优雅退出等 9 类场景，53 项断言。

## Fuzz

```bash
fuzz/build.sh      # 构建并跑 5 分钟 smoke
```

对 `mieru_mux_input`（网络不可信输入第一入口，含 metadata unmarshal /
AEAD open / SOCKS 解析 / low-entropy decode / 会话状态机）做模糊测试。
优先使用 clang + libFuzzer（`-fsanitize=fuzzer,address,undefined`）；
本机无 clang 时回退到手写 corpus 循环驱动器（gcc + ASan/UBSan），
从黄金向量派生的种子做字节级变异。详见 [fuzz/build.sh](fuzz/build.sh)。

## 项目结构

```
src/            模块源码（mieru_*.c libc-only；ngx_stream_mieru_module.c 胶水）
tests/          单测与黄金向量
tests/e2e/      端到端互操作测试
fuzz/           libFuzzer target 与 corpus 循环驱动器
tools/goldvec/  黄金向量生成器（Go）
scripts/        nginx / libsodium 源码获取脚本
docs/           设计规格与实现计划
```