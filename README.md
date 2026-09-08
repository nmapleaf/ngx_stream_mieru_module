# ngx_stream_mieru_module

[mieru](https://github.com/enfein/mieru) v3.36 代理协议服务端的 nginx stream
动态模块实现。服务端协议逻辑用 C 重写（libc + libsodium），以 nginx stream
content handler 形态接入；每条连接在其所属 worker 的单线程事件循环中处理。
TCP 与 UDP underlay 均支持多个 worker；多 worker UDP 的每条 mieru UDP
listen 必须带 `reuseport`（[门禁](src/mieru_udp_ngx.c#L75)、[矩阵回归](tests/test_glue.c#L2965)）。

## 状态

**V2c**：per-user quotas 与私网/环回出口预检已实现（[TCP 配额准入](src/mieru_mux.c#L650)、
[UDP 配额准入](src/mieru_udp_ngx.c#L217)、[预检入口](src/mieru_egress_ngx.c#L712)）。
在 v2a TCP 多 worker、共享内存防重放与 v2b.1 UDP underlay
基础上，已支持多 worker UDP（`listen ... udp reuseport;` + `mieru on;`），
单 worker 仍可不带 `reuseport`（[门禁矩阵](tests/test_glue.c#L2973)）。官方 mieru
客户端 `portBindings` 的 `"protocol": "UDP"` 互操作及多 worker reload 后重连
已有 e2e 断言（[多 worker 验收阶段](tests/e2e/run_e2e.sh#L1463)、
[客户端重连](tests/e2e/run_e2e.sh#L1515)）。
该客户端配置只保留 UDP binding，不以 TCP 回退充当成功（[UDP 接入](src/ngx_stream_mieru_module.c#L906)、
[配置生成](tests/e2e/render_conf.py#L36)、[互操作断言](tests/e2e/run_e2e.sh#L1385)）。
TCP 多 worker 能力保留；配额计数跨 worker 共享
（[共享计数](src/mieru_quota_ngx.c#L242)、[跨 worker 拒绝断言](tests/e2e/assert_quota_egress.py#L75)）。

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

worker_processes auto;       # TCP 支持多 worker

events {}

stream {
    mieru_replay_shm_size 64m;  # 可选，默认 64m

    server {
        listen 9000;
        mieru on;
        mieru_user name=alice password=s3cret;
        # 如需每日配额和私网放行，以上行替换为：
        # mieru_user name=alice password=s3cret quota_days=1 quota_mb=1024 allow_private_ip;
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

### UDP Underlay

启用多 worker UDP 时，将顶层 `worker_processes 2;` **写在 `stream {}` 之前**，
并使每条启用 mieru 的 UDP listen 都带 `reuseport`（示例沿用上文的
`load_module` 与 `events {}`；替换 worker/stream 配置，不重复声明）：

```nginx
worker_processes 2;

stream {
    server {
        listen 9000 udp reuseport;
        mieru on;
        mieru_user name=alice password=s3cret;
        mieru_mtu 1400;
    }
}
```

单 worker 的 `listen 9000 udp;` 仍合法；多个 UDP listen 仅部分带
`reuseport` 不足以通过多 worker 门禁（[实现](src/mieru_udp_ngx.c#L97)、
[配置生成](tests/e2e/render_conf.py#L17)、[全带/部分/不带矩阵](tests/test_glue.c#L2973)）。

**内核亲和依赖**：依赖 Linux ≥4.x 的 `SO_REUSEPORT` UDP 4-tuple 哈希行为：
在 worker/socket 集合稳定、源/目的地址及目的端口不变时，同一源端口的报文
恒落同一 worker。这是内核行为依赖，不是协议保证或 nginx 层硬保证；也不保证
不同源端口均匀分布。e2e 实测同源亲和及至少四个源端口覆盖至少两个 worker，
reload 后重新观测落点，不假设跨代亲和不变
（[亲和](tests/e2e/multiworker_udp.py#L175)、[分布](tests/e2e/multiworker_udp.py#L163)、
[跨代重测](tests/e2e/multiworker_udp.py#L266)）。

官方客户端对应 `portBindings: [{"port": 9000, "protocol": "UDP"}]`。
这里的 UDP 是客户端到代理的 **underlay**；代理请求仍仅支持 SOCKS5
`CONNECT`，不是 `UDP ASSOCIATE` 或 `BIND`（[客户端配置](tests/e2e/render_conf.py#L36)、
[命令校验](src/mieru_udp_ngx.c#L397)）。

### 指令

| 指令 | 上下文 | 默认 | 说明 |
|------|--------|------|------|
| `mieru_replay_shm_size <size>` | stream | `64m` | 防重放共享内存 zone 总大小，最小 `1m`；仅在至少一个 server 配置 `mieru on` 时分配 |
| `mieru_quota_shm_size <size>` | stream | `16m` | 配额共享内存 zone 总大小，最小 `64k`（[上下文](src/ngx_stream_mieru_module.c#L91)、[默认/最小值](src/ngx_stream_mieru_module.c#L204)） |
| `mieru_allow_loopback_destination on\|off` | stream server | `off` | 对齐 Go AllowLoopbackDestination，允许环回目标通过预检；仍须通过后续规则（[上下文](src/ngx_stream_mieru_module.c#L119)、[默认](src/ngx_stream_mieru_module.c#L530)、[旁路](src/mieru_egress_ngx.c#L653)、[规则入口](src/mieru_egress_ngx.c#L716)） |
| `mieru on\|off` | stream server | `off` | 启用 mieru 代理接入；`off` 时该 server 退回普通 stream 代理 |
| `mieru_user name=<u> password=<p>` | stream server | —（`on` 时必填） | 用户凭证，可重复声明多对，按声明顺序匹配 |
| `mieru_mtu <size>` | stream server | `1400` | TCP 不用于段大小限制；UDP 普通分片为 `mtu-88`，低熵编码报文另校验总长不超过 MTU（[分片](src/mieru_usession.c#L262)、[编码上限](src/mieru_packet.c#L313)） |
| `mieru_user_hint_mandatory on\|off` | stream server | `off` | 为 `on` 时要求 nonce user hint 必须命中已声明用户，否则拒绝 |
| `mieru_egress_deny cidr\|domain <value>` | stream server | — | 出口拒绝规则，可重复，按配置顺序首命中生效 |
| `mieru_egress_default allow\|deny` | stream server | `allow` | 无规则命中时的默认出口动作 |

用户名/密码用于 AEAD 密钥派生与 user hint 匹配，语义对齐 mieru v3.36
`pkg/cipher`。

**关于密码安全：** `mieru_user` 指令在配置解析期即把明文口令哈希为
`SHA256(password ‖ 0x00 ‖ username)` 并立即清除 `cf->args` 中的口令字节，
配置结构中仅保存哈希。但 **nginx 配置文件本身仍包含明文口令**——请确保
配置文件权限仅限管理员可读（`chmod 600 nginx.conf`）。

### Per-user quotas

`mieru_user` 支持成对的 `quota_days=<days> quota_mb=<MiB>`；上面的注释示例
设置 `quota_days=1 quota_mb=1024`，同时以裸标志 `allow_private_ip` 放行私网。
`allow_private_ip` / `allow_loopback_ip` 仅出现即生效，无值
（[参数解析及范围](src/ngx_stream_mieru_module.c#L305)、[裸标志](src/ngx_stream_mieru_module.c#L323)、
[配对校验](src/ngx_stream_mieru_module.c#L339)）。

- **仅开启会话时检查**：TCP 在 `on_admit_session`、UDP 在 ready 回调中检查；
  超限发送 `closeSessionRequest status=1`，不发 `openResponse`，会话立即关闭。
  进行中的会话不会因传输中超额而被中断（[TCP](src/mieru_mux.c#L650)、
  [UDP](src/mieru_udp_ngx.c#L217)、[先传完再拒新会话](tests/e2e/quota_egress.sh#L55)）。
- **整数 MiB 与日桶（D2）**：上传和下行合计后，只有 `total/1048576 > mb`
  才拒绝；除法截断，故 `quota_mb=1` 时 1.5 MiB 仍允许，2.5 MiB 才超限。
  UTC 窗口包含当日已计流量及前 `days` 个完整日，即 `[days, days+1)` 天，
  相比 Go 滚动窗口为保守多计方向（[日切](src/mieru_quota.c#L29)、
  [窗口与判定](src/mieru_quota.c#L177)、[e2e 阈值](tests/e2e/quota_egress.sh#L51)）。
- **计量口径**：累计应用层实际消费/写入的明文字节（上传 + 下行），含 SOCKS
  CONNECT 请求及回复；UDP 分片、重传、framing 和 AEAD tag 不重复或额外计入
  （[TCP 消费](src/mieru_session.c#L285)、[TCP 下行](src/mieru_mux.c#L1294)、
  [UDP 上传](src/mieru_udp_ngx.c#L396)、[UDP 下行](src/mieru_udp_ngx.c#L306)）。
- **多 worker 共享**：同一用户的 shm 计数跨 worker 共享；e2e 采样新连接/UDP
  socket，并要求两个初始 worker 都拒绝同一超额用户
  （[共享更新](src/mieru_quota_ngx.c#L242)、[采样](tests/e2e/quota_egress.sh#L60)、
  [逐 worker 断言](tests/e2e/assert_quota_egress.py#L75)）。
- **生命周期（D1）**：完整 stop/start 重启清零，不跨进程重启持久化，这是与
  Go `metrics.pb` 的刻意偏差。相同 size 的 reload 继承计数；用户配额规则
  不变的行保留，修改/移除的行重置，改变 zone size 则使用新 zone
  （[继承/新建](src/mieru_quota_ngx.c#L48)、[行同步契约](src/mieru_quota.h#L62)、
  [reload 拒绝断言](tests/e2e/quota_egress.sh#L72)）。

### 私网/环回出口预检

- **默认拒绝**私网与环回目标；每用户的 `allow_private_ip` / `allow_loopback_ip`
  分别放行对应类别，server 级 `mieru_allow_loopback_destination on` 可旁路环回预检。
  对私网/环回且未被该全局环回开关放行的目标，用户未知、空名或 NULL 均
  REJECT（fail-closed）；这不是对公网或普通 FQDN 的用户检查
  （[默认标志](src/ngx_stream_mieru_module.c#L289)、[判定顺序](src/mieru_egress_ngx.c#L651)）。
- **分类边界**：私网只含 RFC1918（10/8、172.16/12、192.168/16）及 ULA
  `fc00::/7`；环回为 `127/8` 和 `::1`，IPv4-mapped IPv6 按 IPv4 分类。
  链路本地 `169.254/16`、`fe80::/10` 不在预检范围，对齐 Go `netip.IsPrivate`
  （[分类器](src/mieru_egress.c#L15)、[边界矩阵](tests/test_egress.c#L782)）。
- **FQDN 不做 DNS 解析**，避免预检泄露目的域名；仅将八个 well-known 本地域名
  `localhost`、`localhost4`、`localhost.localdomain`、`localhost4.localdomain4`、
  `localhost6`、`ip6-localhost`、`ip6-loopback`、`localhost6.localdomain6`
  映射为环回后判定，匹配大小写敏感。此约束限预检阶段
  （[域名表/精确匹配](src/mieru_egress.c#L35)、[预检](src/mieru_egress_ngx.c#L622)）。
- **DOMAIN IP 文本偏差**：DOMAIN 内容若为 IP 文本，C 也解析并分类预检；
  比 Go 严格，Go `addr.go:119` 对 DOMAIN 仅查本地域名表，不解析 IP 文本
  （[C 文本分类](src/mieru_egress_ngx.c#L635)、[偏差回归](tests/test_glue.c#L3902)）。
- **先预检，后既有 egress 规则引擎**；预检放行仍受原规则控制，规则引擎
  语义不变（[调用顺序](src/mieru_egress_ngx.c#L712)）。

## 限制与运维语义

- **多 worker TCP**：纯 TCP 配置不受 UDP 门禁限制；各 worker 共享同一
  防重放表（[门禁回归](tests/test_glue.c#L3051)、[共享表并发契约](src/mieru_replay_shm.h#L68)）。
- **UDP 多 worker 门禁（D6-rev）**：最终解析的 `worker_processes > 1`
  且存在未带 `reuseport` 的 mieru UDP listen 地址时，记录 emerg
  `mieru UDP with multiple workers requires listen ... udp reuseport` 并拒配置。
  单 worker 可不带 `reuseport`；`auto` 按展开值检查，非 mieru UDP 不参与判定
  （[枚举与早段](src/mieru_udp_ngx.c#L75)、[auto/顺序矩阵](tests/test_glue.c#L2965)、
  [非 mieru 回归](tests/test_glue.c#L2992)）。
  门禁仍分两段：postconfiguration 对已解析且违规的配置即拒，UNSET 留待
  init_module 终校验；省略 worker 指令由 core 默认补为 1 后放行。
  终段在无 reuseport 的 mieru UDP 存在时，对仍未解析的 worker 值也 fail-closed
  （[终段](src/mieru_udp_ngx.c#L131)、[默认/UNSET 断言](tests/test_glue.c#L2979)）。
  **优先前置 `worker_processes`**：前置误配在 parse 期优雅拒绝，reload
  保留旧 master；后置于 stream 的非法值会落入 init_module 失败，nginx 将
  fatal 退出，不能承诺旧 master 存活。测试覆盖两段返回值及 `nginx -t`
  双负例，不把后置失败当安全 reload
  （[注册](src/ngx_stream_mieru_module.c#L148)、[时序断言](tests/test_glue.c#L3020)、
  [真实负例](tests/e2e/run_e2e.sh#L1300)）。
- **UDP 会话与 reload**：空闲条件是距最后接收严格 **超过 60s**，每 5s
  sweep 清理，并非精确第 60s 触发；这是 UDP 特有行为，TCP 的无 idle 超时
  裁定不适用（[空闲判定](src/mieru_packet.c#L526)、[清扫定时器](src/mieru_udp_ngx.c#L497)）。
  UDP 会话是 worker 私有内存态，reload 不迁移到新 worker，客户端需重连；
  旧代退出后会话清空，但同 size 的 shm 判重历史继承
  （[新建实例](src/mieru_udp_ngx.c#L576)、[销毁](src/mieru_udp_ngx.c#L634)、
  [reload 与重连断言](tests/e2e/run_e2e.sh#L1434)）。多 worker 下同样成立
  （[继承断言](tests/e2e/multiworker_udp.py#L283)、[重连](tests/e2e/run_e2e.sh#L1515)）。
- **UDP worker 崩溃暴露面**：会话表由各 worker 自建、只在该 worker 内存中，
  worker 崩溃会丢失该 worker 的 UDP 会话，需重连；就会话丢失而言，与 nginx
  官方 UDP 模块同等暴露面，不提供会话高可用或跨 worker 接管
  （[worker 初始化](src/mieru_udp_ngx.c#L512)、[私有 packet 实例](src/mieru_udp_ngx.c#L576)）。
  这不豁免下文共享判重锁的崩溃风险。
- **源端口迁移的已知偏差**：单 worker（或多 worker 落同一 worker）时，
  NAT 重绑定后的**新报文**可经用户发现解密，
  按 sessionID 投递，但 remote lifetime binding 不更新，响应仍发旧地址。
  因而不能宣称迁移可用；旧地址不可达时会话实际不可用，须重连或等待清理
  （若持续有有效收包仍会刷新 idle，也可能先因重传失败关闭）。
  [绑定与投递](src/mieru_packet.c#L472)、[发送目标](src/mieru_packet.c#L361)、
  [新包迁移测试](tests/test_packet.c#L453)、[胶水回归](tests/test_glue.c#L3441)。
  多 worker 时还取决于新源端口落点：落**异 worker** 时该 worker 无原
  sessionID，新鲜 data 触发服务端回 authenticated `closeSessionRequest`，
  导致客户端会话死亡；并非原 worker 会话状态已同步删除。落**同 worker**
  则沿用上述 V2b.1 语义：解密投递、响应旧地址、新源端口 0B
  （[未知 ID 关闭](src/mieru_packet.c#L506)、[迁移分支断言](tests/e2e/multiworker_udp.py#L190)、
  [e2e 阶段](tests/e2e/run_e2e.sh#L1463)）。迁移探针至多采样 16 次，
  未遇异 worker 则记 SKIP 并警告，不把采样未命中当迁移可用
  （[采样边界](tests/e2e/multiworker_udp.py#L32)）。
  **异源端口重放已录制报文**是另一回事：同签名异 tag 在 replay 判定后
  即使解密成功也不投递，新端口 0B（R5-rev）。同签名同 tag 则由 replay
  放行；R4 的 0B 是既有会话去重，reload 后同 tuple 可重新建会话并响应，
  异源端口仍 0B 才证明 shm 历史继承（R6-rev）。
  [tag 真值表](src/mieru_replay_shm.c#L351)、[解密后丢弃](src/mieru_packet.c#L462)、
  [R4/R5/R6 断言](tests/e2e/run_e2e.sh#L1424)。
- **防重放共享内存与容量**：`mieru_replay_shm_size` 配置 stream 级共享内存
  zone 的总大小，固定 zone 名为 `mieru_replay`。两半区分别承载 current 和
  previous generation；容量对照 Go 的单一 current generation，按每半区 75%
  装载率保守估算为 `size × 0.375 / 16B`（扣除固定 4136B 头部后实际略低）。
  默认 `64m` 约可容纳 157 万条 current-generation 条目，约为 Go 4M 的 39%。
  需要保守接近 Go 单代 4M 容量时使用约 `192m` 档位（名义约 472 万条）。该
  换算是容量近似，64 个 shard 的独立轮换和热点偏斜可能使单个 shard 更早轮换；
  nginx slab 元数据前缀也会进一步减少可用空间。若没有任何 `mieru on` server，
  则完全不注册该 zone，不分配 replay 共享内存。
- **reload 语义**：zone 名与 size 均不变时继承原防重放表；修改 size 会重建
  zone 并清空历史。后者从防重放记忆看等价于重启，旧窗口内已见条目不再保留，
  不应把容量调整当作无状态热变更。
- **锁崩溃暴露面**：每个 shard 使用 replay block 内 shm 槽上的跨进程
  自旋锁。worker 若在持锁时崩溃，对应 shard 会卡住；同 size reload 会继承
  原 block 和锁字，不能恢复。需变更 `mieru_replay_shm_size` 后 reload 以创建
  fresh zone（同时清空防重放历史），或完整 stop/start。该自定义锁不属于 nginx
  slab mutex，master 不会对它执行 force-unlock，也不做 stale-lock 恢复。
- **TCP 无 idle 超时 / 无 ACK 段 / 无窗口门控**；UDP 则有 ACK、窗口、
  重传和心跳，不能把 TCP 限定推广到 UDP（[UDP 发送循环](src/mieru_usession.c#L365)）。
- **CONNECT only**：UDP 会话同样只接受 `CONNECT`（[命令校验](src/mieru_udp_ngx.c#L397)）。
- **错误语义**：TCP 保持错误密码/畸形数据/上游失败的既有黑洞裁定。
  UDP 未认证或畸形报文丢弃；已建 UDP 会话 dial/egress 失败走
  `close(reason=1)`，尝试发送 closeSessionRequest，**仍省略 SOCKS 失败 reply**，
  不能写成所有 UDP 错误都不发段（[报文拒绝](src/mieru_packet.c#L462)、
  [egress 分流](src/mieru_egress_ngx.c#L101)、[错误关闭](src/mieru_usession.c#L142)）。
- **egress**：DNS hosts map、规则决策与 per-user 私网/环回预检均已实现；
  预检先于规则引擎执行（[入口](src/mieru_egress_ngx.c#L712)）。

### 刻意偏差与规格勘误

- **V2b.2 迁移致死（异 worker）**：reuseport 亲和与 per-worker 会话表的
  固有偏差，是 #330 既定文档化路线的多 worker 延伸；不引入共享会话表修复。
  新鲜 data 落无该 sessionID 的 worker 时回 authenticated close，客户端会话死亡
  （[分发](src/mieru_packet.c#L506)、[认证 close 断言](tests/e2e/multiworker_udp.py#L201)）。
- **V2b.2 内核亲和依赖**：依赖内核 UDP 4-tuple 哈希行为而非协议硬保证，
  以文档声明与 e2e 实测约束，不宣称 nginx 层提供跨代或均匀分布保证
  （[分布/亲和断言](tests/e2e/multiworker_udp.py#L163)、[跨代重测](tests/e2e/multiworker_udp.py#L266)）。

- **继承 v2a**：地址 tag 仍压缩为 32-bit，非完整地址字符串；哈希碰撞可能把
  异源误当同源而放行，不是把同源误拒（[地址编码注释](src/mieru_packet.c#L88)、
  [u32 槽](src/mieru_replay_shm.c#L62)、[真值表注释](src/mieru_replay_shm.c#L351)）。
- **索引直查未实施**：既有会话试解仍是 Go 式地址精确匹配全表扫描，源码
  注释明确为 registry scan；256 桶索引仅用于 sessionID 分发，不能据此
  把规格 §9 的 tryDecryptExistingSession 优化标为完成
  （[全扫注释](src/mieru_packet.c#L444)、[ID 查询](src/mieru_packet.c#L140)）。
- **事件驱动已实施**：用事件触发 output 扫描及最近 deadline 的 nginx timer
  代替 1ms goroutine 轮询，单线程、非重入；定时器由 worker 汇聚，不是每会话
  一个 nginx timer（[核心注释](src/mieru_usession.c#L1)、[驱动与定时](src/mieru_udp_ngx.c#L431)、
  [deadline 计算](src/mieru_usession.c#L411)）。
- **quotas 已实现；D1/D2 偏差保留**：完整重启清零、同 size reload 继承未变更
  用户的计数，不使用 Go `metrics.pb` 持久化；日桶窗口 `[days, days+1)` 天
  比滚动窗口保守多计（[生命周期](src/mieru_quota_ngx.c#L48)、
  [行继承](src/mieru_quota.h#L62)、[窗口](src/mieru_quota.c#L177)）。
- **DOMAIN IP 文本预检**：C 分类 DOMAIN 中的 IP 文本，比 Go 仅查本地域名表
  更严格，作为刻意偏差保留（[实现](src/mieru_egress_ngx.c#L635)、
  [回归](tests/test_glue.c#L3902)）。

**ER-1 勘误**：历史规格中的 `sendTimeout=15s/maxTry=3`、`init 64s/2`
及 keepAliveRetries 不作为实施依据。实际是收数据置 `ackOnDataRecv` 触发 ACK，
或距发送超过 `5s + ±1s` 抖动时发送心跳；重传受 deadline 门控，优雅 close 入队最多等 1s，
错误 close 直接尝试输出。客户端专属超时/延迟发送不移植到服务端
（[心跳与重传](src/mieru_usession.c#L365)、[抖动](src/mieru_udp_ngx.c#L241)、
[close](src/mieru_usession.c#L142)、[省略项注释](src/mieru_usession.c#L1)）。
quota 由 mux/nginx 胶水在会话开启时检查，不在 usession 核心内实现
（[TCP](src/mieru_mux.c#L650)、[UDP](src/mieru_udp_ngx.c#L217)）。
同时按 ER-2/3/4 执行：退避先截断 `1.5^txCount` 再乘 RTO、封顶 10s；
maxAckDelay 为 1ms；普通分片为 `mtu-88`，队列压力返回 EAGAIN
（[退避注释](src/mieru_usession.c#L331)、[RTT](src/mieru_rtt.c#L28)、
[分片/背压](src/mieru_usession.c#L262)）。规格正文保留为历史工件，实际语义以此勘误为准。

**ER-5 勘误（V2c 规格 §4.2）**：将链路本地列入私网分类是笔误。
Go `netip.IsPrivate` 仅覆盖 RFC1918 + ULA，链路本地属于
`IsLinkLocalUnicast`，不在本预检范围；C 实现按 Go 对齐
（[分类器](src/mieru_egress.c#L15)、[分类断言矩阵](tests/test_egress.c#L782)、
[胶水放行矩阵](tests/test_glue.c#L3896)）。规格正文保留为历史工件。

### 延后项与闭环

- **任务 1-7 后续接线已闭环**：RTT/CUBIC 接入可靠性层、packet AEAD/黄金向量、
  nginx SOCKS/egress/timer、官方 UDP 客户端互操作均已有实现/测试；不能继续
  写成“UDP 尚未接入”（[可靠性初始化](src/mieru_usession.c#L102)、
  [黄金向量入口](tests/test_packet.c#L1198)、[胶水应用层](src/mieru_udp_ngx.c#L353)、
  [e2e](tests/e2e/run_e2e.sh#L1385)）。D6-rev 顺序、remote binding、R5/R6
  判重口径与 ER-1 至 ER-4 已按上文裁定闭环，不表示未实现的优化已完成。
- **v2b.2 评估清单**：tag_hash 升 64-bit；shard 容量统计与 Go 单代容量的
  等价说明/热点验证（目前只有上文保守估算）；既有会话试解的地址索引；
  多 worker UDP；后置非法 worker 配置的 reload fatal 边界加固
  （[tag](src/mieru_replay_shm.c#L64)、[容量/轮换注释](src/mieru_replay_shm.h#L15)、
  [全扫](src/mieru_packet.c#L444)、[单 worker 终拒](src/mieru_udp_ngx.c#L124)）。
  **状态澄清**：以上保留 V2b.1 挂账原文；多 worker UDP 已完成（V2b.2），
  原“单 worker 终拒”已由 D6-rev 替代，其余挂账不视为完成
  （[现行终段](src/mieru_udp_ngx.c#L131)、[多 worker 验收](tests/e2e/run_e2e.sh#L1514)）。
- **仍保留的验证边界**：容器构造器 calloc 失败的独立注入、libm/Go CUBIC
  全部浮点边界不能据有限测试宣称覆盖；列入 v2b.2 测试评估
  （[容器构造](src/mieru_useg.c#L17)、[CUBIC 测试](tests/test_cubic.c#L6)）。
  SOCKS `UDP ASSOCIATE`/`BIND` 未实现；活跃 NAT 迁移、UDP 大文件/并发、
  low-entropy 线上 e2e 与人为慢上游列入 v2b.2 测试评估。
  已有 LE codec 向量/单测并不等于这些 e2e 维度已验收
  （[CONNECT 限制](src/mieru_udp_ngx.c#L397)、[LE 单测入口](tests/test_packet.c#L866)、
  [现有 UDP e2e 场景](tests/e2e/run_e2e.sh#L1385)）。
- **已批准而非待修复**：来源缓存简化为 4096 直映射桶、每桶 4 用户、600s TTL；
  没有 traffic-pattern 配置、无块输出直接失败而非 ErrNotReady 重试。
  保留这些边界，不把候选加速缓存当认证绕过，也不扩展为客户端功能
  （[缓存常量](src/mieru_packet.c#L8)、[发现流程注释](src/mieru_packet.c#L148)、
  [padding 映射注释](src/mieru_packet.c#L305)、[无块失败注释](src/mieru_packet.c#L267)）。

## 测试

### 单元测试

```bash
make test          # 编译并运行默认单测（17 个 C 二进制）
```

默认编译参数为 `-Wall -Wextra -Werror -std=c11 -g`，并启用 ASan/UBSan、
frame pointer 与 non-PIE（[构建参数](tests/Makefile#L2)）。
默认单测覆盖 17 个二进制：`test_sha256`、`test_key`、`test_cipher`、
`test_segment`、`test_mux`、`test_session`、`test_replay_shm`、`test_socks`、
`test_user`、`test_egress`、`test_glue`、`test_rtt`、`test_cubic`、`test_useg`、
`test_usession`、`test_packet`、`test_quota`；前 16 项通过 `test_*.c` 自动注册，
`test_quota` 从 `unit/test_quota.c` 单独注册（[注册](tests/Makefile#L11)、
[quota 构建](tests/Makefile#L65)）。
TSAN 并发测试 `test_replay_shm_concurrent` 独立运行
（[注册与排除规则](tests/Makefile#L11)）：

```bash
make -C tests tsan
```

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

使用官方 mieru 客户端经 nginx 模块代理访问本地 HTTP 目标。默认
`WORKERS=1` 同时运行 TCP 回归与 UDP 互操作、D6-rev 前置/后置门禁负例、
R4/R5/R6 判重及 reload 重连；`WORKERS=2` 保留 TCP 回归，并增加 UDP
亲和、分布、条件迁移、跨 worker 判重、同 size reload 继承与 fresh-zone
反例及官方客户端重连（[配置分流](tests/e2e/render_conf.py#L17)、
[UDP 基线](tests/e2e/run_e2e.sh#L1385)、[多 worker 阶段](tests/e2e/run_e2e.sh#L1463)）。
任务 7 最终全量结果为 PASS=76/FAIL=0，selfcheck 为 37/0；该全量包含
100MB SHA-256 与 50 并发的 TCP 测试，**不等于 UDP 已跑相同负载**
（[UDP 结束后切回 TCP](tests/e2e/run_e2e.sh#L1528)、
[负载场景](tests/e2e/run_e2e.sh#L1551)）。这些是既有验收结果，非文档任务重新运行。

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