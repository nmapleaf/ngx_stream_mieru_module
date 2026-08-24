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

> **注意：** 如果以二进制发布包形式捆绑 nginx（BSD-2-Clause）或
> libsodium（ISC），须在发布物中保留两者的许可证文本。本模块的
> GPL-3.0 不覆盖这些第三方组件。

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

### 动态模块（默认）

```bash
make module        # 下载 nginx 源码并编译 build/ngx_stream_mieru_module.so
```

`NGINX_VERSION` 环境变量可覆盖默认版本（默认 1.28.0）。

### 静态构建（`--add-module`，适用于 nginx / Angie 源码构建）

```bash
./configure ... --with-stream --add-module=/path/to/ngx_stream_mieru_module
make
```

链接系统 libsodium（需先安装 libsodium-dev）。使用本地构建的 libsodium 时，
在 **configure 时**传入覆盖变量：

```bash
MIERU_SODIUM_LIBS=/path/to/libsodium.a \
MIERU_SODIUM_INCS=/path/to/include \
./configure ... --add-module=/path/to/ngx_stream_mieru_module
```

静态构建不需要 `load_module` 指令；`--with-compat` 仅对动态模块有意义。

## 配置

在 `nginx.conf` 顶层（可直接 `nginx -t` 通过）：

```nginx
load_module /opt/ngx_stream_mieru_module/ngx_stream_mieru_module.so;

worker_processes 1;          # 模块强制单 worker，否则启动失败

events {}

stream {
    server {
        listen 9000;
        mieru on;
        mieru_user name=alice password=s3cret;
        # mieru_mtu 1400;                  # 可选，默认 1400
        # mieru_user_hint_mandatory off;   # 可选，默认 off
        # mieru_egress_default allow;      # 可选，默认 allow
        # mieru_egress_deny cidr 10.0.0.0/8;
        # mieru_egress_deny domain internal;
        proxy_pass 127.0.0.1:8080;
    }
}
```

> `load_module` 路径需改为 `build/ngx_stream_mieru_module.so` 的实际绝对路径。本模块为动态模块，不提供静态编译选项；缺少 `load_module` 指令会报 `unknown directive "mieru"`。

### 指令

| 指令 | 上下文 | 默认 | 说明 |
|------|--------|------|------|
| `mieru on\|off` | stream server | `off` | 启用 mieru 代理接入；`off` 时该 server 退回普通 stream 代理 |
| `mieru_user name=<u> password=<p>` | stream server | —（`on` 时必填） | 用户凭证，可重复声明多对，按声明顺序匹配 |
| `mieru_mtu <size>` | stream server | `1400` | 配置时校验并保留，当前版本未用于段大小限制（StreamTransport 不受 MTU 约束） |
| `mieru_user_hint_mandatory on\|off` | stream server | `off` | 为 `on` 时要求 nonce user hint 必须命中已声明用户，否则拒绝 |
| `mieru_egress_deny cidr\|domain <value>` | stream server | — | 出口拒绝规则，可重复，按配置顺序首命中生效 |
| `mieru_egress_default allow\|deny` | stream server | `allow` | 无规则命中时的默认出口动作 |

用户名/密码用于 AEAD 密钥派生与 user hint 匹配，语义对齐 mieru v3.36
`pkg/cipher`。

**关于密码安全：** `mieru_user` 指令在配置解析期即把明文口令哈希为
`SHA256(password ‖ 0x00 ‖ username)` 并立即清除 `cf->args` 中的口令字节，
配置结构中仅保存哈希。但 **nginx 配置文件本身仍包含明文口令**——请确保
配置文件权限仅限管理员可读（`chmod 600 nginx.conf`）。

## v1 限制

- **仅 TCP**：StreamUnderlay 隐式 nonce 模式；UDP/无状态 nonce 模式为 v2 计划。
- **单 worker（强制）**：`init_process` 在启动时检查 `worker_processes`，
  若不为 1 则以 `NGX_LOG_EMERG` 拒绝启动（非“建议设为 1”）。协议状态机、
  防重放缓存与会话表均按单线程事件循环设计，多 worker 无法工作。
- **无 idle 超时 / 无 ACK 段 / 无窗口门控**：对齐 Go stream 路径事实。
- **CONNECT only**：SOCKS 命令仅 `CONNECT` 被会话层接受。
- **黑洞语义**：错误密码/畸形数据/上游失败均静默丢弃，不回显错误
  （对齐 v1 裁定）。
- **防重放缓存**：replay 缓存为 **worker 级全局单例**（非单连接），
  容量 `MIERU_REPLAY_SERVER_CAPACITY = 4,194,304` 条目（16 字节/条），
  双 map 轮换 + 渐进 rehash 期间内存高水位约 400 MiB。
- **egress**：DNS hosts map 与规则决策支持，私网/环回预检
  （`rejectPrivateAndLoopbackIPAction`）待引入 per-user 配置后启用。

## 测试

### 单元测试

```bash
make test          # 编译并运行全部单测（12 个 C 二进制）
```

默认编译参数为 `-Wall -Wextra -Werror -std=c11 -g`，不含 sanitizer。
单测覆盖 12 个二进制：`test_sha256`、`test_key`、`test_cipher`、
`test_segment`、`test_mux`、`test_session`、`test_replay`、`test_socks`、
`test_user`、`test_egress`、`test_replay_security`、`test_glue`。
黄金向量由 `tools/goldvec` 从上游真实 Go 实现生成。

### ASan/UBSan 验证（独立命令）

改变 CFLAGS 不会自动重建已有 `tests/bin/*`——先清理再带 sanitizer 编译，否则会复用无 sanitizer 的旧二进制：

```bash
make -C tests clean
make test CFLAGS="-Wall -Wextra -Werror -std=c11 -g -fsanitize=address,undefined"
```

### 端到端互操作（独立命令）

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