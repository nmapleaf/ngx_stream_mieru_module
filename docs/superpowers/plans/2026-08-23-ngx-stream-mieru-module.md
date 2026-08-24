# ngx_stream_mieru_module 实现计划

> **面向 AI 代理的工作者：** 必需子技能：使用 superpowers:subagent-driven-development（推荐）或 superpowers:executing-plans 逐任务实现此计划。步骤使用复选框（`- [ ]`）语法来跟踪进度。

**目标：** 用 C 在 nginx stream 框架上实现 mieru v3.36 协议服务端（mita 角色），与官方 mieru/mihomo 客户端严格互通。

**架构：** 自包含 content handler（方案 1，见规格 `docs/superpowers/specs/2026-08-23-nginx-stream-mieru-module-design.md`）。核心协议代码（`src/mieru_*.c`）只用 libc + libsodium，不 include nginx 头文件，可脱离 nginx 独立单元测试；`src/ngx_stream_mieru_module.c` 是唯一的 nginx 胶水层。

**技术栈：** C11、libsodium（仅 XChaCha20-Poly1305）、nginx ≥1.25 动态模块（`--with-stream`、`--add-dynamic-module`）、Go 1.20+（仅黄金向量工具）、自实现 SHA-256/HMAC/PBKDF2（避免引入 OpenSSL 依赖）。

**上游源码参考（ground truth）：** `/tmp/mieru` @ b9bbc41。注意 /tmp 易失；若丢失重新 `git clone https://github.com/enfein/mieru && git checkout v3.36.0`（或更新 tag 并记录差异）。

---

## 关键协议事实（实现依据，已全部从源码核实）

| 事实 | 值 / 出处 |
|---|---|
| hashedPassword | `SHA256(password \|\| 0x00 \|\| username)`，`pkg/cipher/keygen` 系列；调用点 `appctlcommon/user.go:41` |
| timeSalt | `t.Round(2min)` 后取 {t-2m, t, t+2m}，各为 `SHA256(bigendian_uint64(unix秒))`，共 3 个盐 |
| PBKDF2 | SHA-256，iter=**64**，keylen=**32**（`KeyIter=64`，`DefaultKeyLen=32`） |
| AEAD | XChaCha20-Poly1305，nonce 24B，tag(Overhead) 16B |
| TCP implicit nonce | 首段携带 24B nonce，之后每次加密/解密前 `increaseNonce()`：**从末字节向前大端 +1**（`cipher.go increaseNonce`） |
| user hint | `nonce[20:24] = SHA256(username \|\| nonce[0:16])[:4]`（`NoncePrefixLenForUserHint=16`，`NonceSuffixLenForUserHint=4`，`MaxUserNameLen=64`） |
| metadata 单元 | 定长读：`MetadataLength(32) + Overhead(16)`，首段外加 nonce 24B（`underlay_stream.go:361` `readOneSegment`） |
| TCP 段线序 | session 类：`[nonce?] encMeta+tag, encPayload+tag, suffixPadding`；data 类：`[nonce?] encMeta+tag, prefixPadding, encPayload+tag, suffixPadding`（`writeOneSegment`）。**无 padding 0**，段边界由解密后 metadata 内的 prefixLen/payloadLen/suffixLen 驱动 |
| protocolType | closeConnRequest=0, closeConnResponse=1, openSessionRequest=2, openSessionResponse=3, closeSessionRequest=4, closeSessionResponse=5, dataC2S=6, dataS2C=7, ackC2S=8, ackS2C=9, dataC2SLowEntropy=10, dataS2CLowEntropy=11 |
| session metadata(32B) | protocol(1), unused(1), timestamp(4), sessionID(4), seq(4), statusCode(1), payloadLen(2), suffixLen(1), unused(14) |
| data metadata(32B) | protocol(1), unused/lowEntropyMode(1), timestamp(4), sessionID(4), seq(4), unAckSeq(4), windowSize(2), fragment(1), prefixLen(1), payloadLen(2), suffixLen(1), unused(7)；low-entropy 时 unused(7) 替换为 mask(4)+extractedPayloadLen(2)+maskRotation(1) |
| 分片上限 | 普通 32768；LOW_ENTROPY_MODE_32 为 32764 |
| 防重放 | `streamReplayCache = NewCache(4*1024*1024, 6min)`（`underlay_stream.go:44`）；对 **metadata 单元前 16B**（首段即 nonce 前 16B，`:391`）和 **payload 密文前 16B**（`:492`/`:570`）都做 `IsDuplicate` 检查；双 map 轮换 + 过期清理见 `pkg/replay/replay.go` |
| 服务端首段解密 | 无 `t.recv` 时遍历用户×3 盐尝试解密 metadata（`serverInitRecvBlockCipherAndDecryptMetadata`）；user hint 命中则直接定位用户 |
| 目标地址 | openSessionRequest 的 payload 为 socks5 请求格式（`apis/model/socks.go:56` `ReadFromSocks5`） |
|  socks5 UDP associate | TCP 上传输时封装为 `0x00 + len(2B) + data + 0xff`（`apis/common/packet_over_stream.go`） |

## 文件结构

```
ngx_stream_mieru_module/
├── Makefile                       # build/test 入口
├── config                         # nginx 动态模块构建脚本
├── src/
│   ├── ngx_stream_mieru_module.c  # nginx 胶水（唯一 include ngx_* 的文件）
│   ├── mieru_sha256.c/.h          # SHA-256 + HMAC + PBKDF2
│   ├── mieru_key.c/.h             # hashedPassword / timeSalt / 密钥派生
│   ├── mieru_cipher.c/.h          # AEAD 封装、implicit nonce、user hint
│   ├── mieru_replay.c/.h          # 防重放缓存
│   ├── mieru_socks.c/.h           # socks5 请求/地址编解码
│   ├── mieru_segment.c/.h         # metadata/段编解码、padding、low-entropy
│   ├── mieru_session.c/.h         # 会话状态机、重组、流控
│   ├── mieru_mux.c/.h             # 会话表与调度
│   ├── mieru_user.c/.h            # 用户表 + hint 查找
│   └── mieru_egress.c/.h          # 目标连接与双向转发（含 egress 策略）
├── tests/
│   ├── test_main.c                # 极简测试 runner
│   ├── test_*.c                   # 每组件一组
│   └── vectors/                   # goldvec 生成（git 管理，二进制+manifest.json）
├── tools/goldvec/                 # Go 黄金向量生成器
└── docs/superpowers/{specs,plans}/
```

---

---

### 任务 0：构建脚手架与空模块骨架

**文件：**
- 创建：`Makefile`、`config`、`src/ngx_stream_mieru_module.c`
- 创建：`scripts/fetch-nginx.sh`

- [x] **步骤 1：nginx 源码获取脚本**

`scripts/fetch-nginx.sh`：

```bash
#!/usr/bin/env bash
set -euo pipefail
NGINX_VERSION="${NGINX_VERSION:-1.28.0}"
cd "$(dirname "$0")/.."
mkdir -p build
if [ ! -d "build/nginx-$NGINX_VERSION" ]; then
    curl -fsSL "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" | tar -xz -C build/
fi
echo "build/nginx-$NGINX_VERSION"
```

- [x] **步骤 2：依赖安装说明写入 README.md**：`sudo apt-get install -y build-essential libsodium-dev libpcre2-dev zlib1g-dev curl`，声明支持的 nginx 版本范围 1.25+。

- [x] **步骤 3：空模块骨架** `src/ngx_stream_mieru_module.c`：

```c
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

typedef struct {
    ngx_flag_t enable;
} ngx_stream_mieru_srv_conf_t;

static void *ngx_stream_mieru_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_mieru_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);
static ngx_int_t ngx_stream_mieru_postconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_stream_mieru_content_handler(ngx_stream_session_t *s);

static ngx_command_t ngx_stream_mieru_commands[] = {
    { ngx_string("mieru"),
      NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, enable),
      NULL },
    ngx_null_command
};

static ngx_stream_module_t ngx_stream_mieru_module_ctx = {
    NULL, ngx_stream_mieru_postconfiguration,
    NULL, NULL,
    ngx_stream_mieru_create_srv_conf, ngx_stream_mieru_merge_srv_conf
};

ngx_module_t ngx_stream_mieru_module = {
    NGX_MODULE_V1, &ngx_stream_mieru_module_ctx, ngx_stream_mieru_commands,
    NGX_STREAM_MODULE, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

static void *
ngx_stream_mieru_create_srv_conf(ngx_conf_t *cf)
{
    ngx_stream_mieru_srv_conf_t *conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    if (conf == NULL) return NULL;
    conf->enable = NGX_CONF_UNSET;
    return conf;
}

static char *
ngx_stream_mieru_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_stream_mieru_srv_conf_t *prev = parent, *conf = child;
    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    return NGX_CONF_OK;
}

static ngx_int_t
ngx_stream_mieru_postconfiguration(ngx_conf_t *cf)
{
    ngx_stream_core_main_conf_t *cmcf =
        ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    ngx_stream_handler_pt *h =
        ngx_array_push(&cmcf->phases[NGX_STREAM_CONTENT_PHASE].handlers);
    if (h == NULL) return NGX_ERROR;
    *h = ngx_stream_mieru_content_handler;
    return NGX_OK;
}

static ngx_int_t
ngx_stream_mieru_content_handler(ngx_stream_session_t *s)
{
    ngx_stream_mieru_srv_conf_t *conf =
        ngx_stream_get_module_srv_conf(s, ngx_stream_mieru_module);
    if (!conf->enable || s->connection->type == SOCK_DGRAM) {
        return NGX_DECLINED;   /* v1 仅 TCP */
    }
    /* 任务 12 接入真实数据面 */
    return NGX_DECLINED;
}
```

- [x] **步骤 4：动态模块 `config` 脚本**

```sh
ngx_addon_name=ngx_stream_mieru_module
if test -n "$ngx_module_link"; then
    ngx_module_type=STREAM
    ngx_module_name=ngx_stream_mieru_module
    ngx_module_srcs="$ngx_addon_dir/src/ngx_stream_mieru_module.c"
    ngx_module_libs="-lsodium"
    . auto/module
else
    echo "ngx_stream_mieru_module: only dynamic module build is supported" >&2
    exit 1
fi
```

- [x] **步骤 5：Makefile**

```make
NGINX_VERSION ?= 1.28.0
NGINX_SRC := build/nginx-$(NGINX_VERSION)
NGINX_PREFIX := $(CURDIR)/build/nginx-install
CORE_SRCS := $(filter-out src/ngx_stream_mieru_module.c,$(wildcard src/*.c))

.PHONY: module test clean

module: $(NGINX_SRC)/configure
	cd $(NGINX_SRC) && ./configure --prefix=$(NGINX_PREFIX) \
	    --with-stream --without-http_rewrite_module \
	    --add-dynamic-module=$(CURDIR) && make modules
	cp $(NGINX_SRC)/objs/ngx_stream_mieru_module.so build/

$(NGINX_SRC)/configure:
	./scripts/fetch-nginx.sh

test:
	$(MAKE) -C tests run CORE_SRCS="$(addprefix ../,$(CORE_SRCS))"

clean:
	rm -rf build
```

- [x] **步骤 6：验证构建** — 运行 `./scripts/fetch-nginx.sh && make module`，预期 `build/ngx_stream_mieru_module.so` 生成；`objs/ngx_stream_mieru_module.so` 存在且 `ldd` 显示链接 libsodium。

- [x] **步骤 7：验证加载** — 用 `build/nginx-install` 临时安装（`cd $NGINX_SRC && make install`），写最小 nginx.conf（`worker_processes 1; events{}; stream { server { listen 18999; mieru on; proxy_pass 127.0.0.1:80; } }`），`nginx -t -c` 通过。当前 handler 恒 `NGX_DECLINED`，流量落到 proxy_pass——此行为符合预期。

- [x] **步骤 8：Commit**

```bash
git add Makefile config src/ scripts/ README.md
git commit -m "feat: add dynamic module build scaffold with empty content handler"
```

---

### 任务 1：SHA-256 / HMAC / PBKDF2（mieru_sha256）

**文件：**
- 创建：`src/mieru_sha256.c`、`src/mieru_sha256.h`
- 测试：`tests/test_sha256.c`

说明：自实现 FIPS 180-4 SHA-256（约 80 行）+ RFC 2104 HMAC + RFC 2898 PBKDF2-HMAC-SHA256，避免 OpenSSL 依赖。接口：

```c
/* src/mieru_sha256.h */
#ifndef MIERU_SHA256_H
#define MIERU_SHA256_H
#include <stddef.h>
#include <stdint.h>

#define MIERU_SHA256_LEN 32

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} mieru_sha256_ctx_t;

void mieru_sha256_init(mieru_sha256_ctx_t *ctx);
void mieru_sha256_update(mieru_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void mieru_sha256_final(mieru_sha256_ctx_t *ctx, uint8_t out[MIERU_SHA256_LEN]);
void mieru_sha256(const uint8_t *data, size_t len, uint8_t out[MIERU_SHA256_LEN]);

void mieru_hmac_sha256(const uint8_t *key, size_t keylen,
                       const uint8_t *msg, size_t msglen,
                       uint8_t out[MIERU_SHA256_LEN]);

/* 对齐 Go pbkdf2.Key(password, salt, 64, 32, sha256.New) 的语义 */
int mieru_pbkdf2_sha256(const uint8_t *password, size_t passlen,
                        const uint8_t *salt, size_t saltlen,
                        uint32_t iterations,
                        uint8_t *out, size_t outlen);
#endif
```

- [x] **步骤 1：编写失败测试** `tests/test_sha256.c`（main 函数返回非 0 即失败）：
  - SHA-256 标准向量：`""` → `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`；`"abc"` → `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`；56 字节边界（padding 跨块）用 `"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"`。
  - HMAC 用 RFC 4231 Test Case 1（key=20×0x0b, data="Hi There"）与 Case 2（key="Jefe"）。
  - PBKDF2 用 `password`/`salt`/1 次/32B → `120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b`，及 2 次迭代向量 `ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43`；再验证 64 次迭代输出长度与稳定性（与 Go `pbkdf2.Key([]byte("password"),[]byte("salt"),64,32,sha256.New)` 生成值对比——该值由任务 2 的 goldvec 生成后回填常量）。

- [x] **步骤 2：运行测试确认编译/断言失败**（`make -C tests test_sha256 && ./tests/bin/test_sha256`，预期 FAIL）。

- [x] **步骤 3：实现** — 标准 FIPS 180-4 压缩函数（K[64] 常量、rotr、Σ/σ、ch/maj），HMAC 用 blocksize=64 的 ipad/opad；PBKDF2 按 `U_1 = PRF(P, S || INT_32_BE(i))` 迭代异或。注意：每次调用完成后用 `volatile` 清零 ctx（服务端处理密钥材料的基本卫生）。

- [x] **步骤 4：运行测试确认通过**。

- [x] **步骤 5：Commit** `git add src/mieru_sha256.* tests/test_sha256.c && git commit -m "feat: add SHA-256/HMAC/PBKDF2 primitives"`

---

### 任务 2：黄金向量生成工具 goldvec（key + cipher）

**文件：**
- 创建：`tools/goldvec/go.mod`、`tools/goldvec/main.go`
- 输出：`tests/vectors/key_vectors.c`（含 `pbkdf2_64_password_salt` 回填常量）、`tests/vectors/cipher_vectors.c`

设计要点：goldvec **只使用 mieru 导出 API**（`cipher.HashPassword`、`cipher.BlockCipherFromPassword`），外加按"关键协议事实"表复现的 `saltFromTime`（10 行）。向量以 **C 源文件**形式输出（`static const` 数组），测试直接编译，避免在 C 里解析 JSON。

- [x] **步骤 1：`tools/goldvec/go.mod`**

```
module goldvec

go 1.20

require github.com/enfein/mieru/v3 v3.36.0
```

- [x] **步骤 2：实现 main.go**，子命令：
  - `goldvec key <out.c>`：固定用户名/密码（`alice`/`correct horse battery staple` 等 3 组）、固定 unixTime（如 `1756000000`）→ 输出 hashedPassword、3 个 timeSalt（复现 `t.Round(2m)` + {t-2m,t,t+2m} + `sha256(be64(unix))`）、3 个派生 key；另输出 `password/salt/64/32` 的 PBKDF2 常量（回填任务 1 测试）。
  - `goldvec cipher <out.c>`：用固定 key（key 向量之一）构造 XChaCha20-Poly1305：含显式 nonce 加解密对、**implicit nonce 序列**（首 nonce + 连续 +1 的 5 段密文）、user hint 替换前后期望值。生成后做**自检**：用 `cipher.BlockCipherFromPassword`（非 stateless）对同明文加密，与复现算法结果不一致则退出非 0。

- [x] **步骤 3：运行生成并目检** `cd tools/goldvec && go run . key ../../tests/vectors/key_vectors.c && go run . cipher ../../tests/vectors/cipher_vectors.c`。

- [x] **步骤 4：Commit** `git add tools/goldvec tests/vectors && git commit -m "test: add golden vector generator for key and cipher"`

---

### 任务 3：mieru_key.c（密钥派生）

**文件：**
- 创建：`src/mieru_key.c`、`src/mieru_key.h`
- 测试：`tests/test_key.c`（读 key_vectors.c）

接口：

```c
#define MIERU_KEY_LEN 32
#define MIERU_KEY_ITER 64
#define MIERU_KEY_REFRESH_SEC 120

void mieru_hash_password(const char *username, const char *password,
                         uint8_t out[MIERU_SHA256_LEN]); /* SHA256(password || 0x00 || username) */

/* 对齐 saltFromTime：Go time.Round 就近舍入（t%%120 < 60 向下，>=60 向上），
   rounded = ((t + 60) / 120) * 120；输出 rounded-120, rounded, rounded+120 三个盐 */
void mieru_time_salts(uint64_t unix_sec, uint8_t salts[3][MIERU_SHA256_LEN]);

void mieru_derive_key(const uint8_t hashed[MIERU_SHA256_LEN],
                      const uint8_t salt[MIERU_SHA256_LEN],
                      uint8_t key[MIERU_KEY_LEN]);
```

- [x] **步骤 1：失败测试** — 对向量中每组 (username,password,unixTime) 断言 hashedPassword、3 盐、3 key 逐字节相等；断言 `t % 120` 边界（如 unixTime 恰好整除 120 时 rounded == t）。
- [x] **步骤 2：运行确认失败 → 步骤 3：实现（30 行）→ 步骤 4：通过 → 步骤 5：Commit** `git commit -m "feat: add mieru key derivation (PBKDF2, 3 time windows)"`

---

### 任务 4：mieru_cipher.c（AEAD + implicit nonce + user hint）

**文件：**
- 创建：`src/mieru_cipher.c`、`src/mieru_cipher.h`
- 测试：`tests/test_cipher.c`（读 cipher_vectors.c）

```c
#define MIERU_NONCE_LEN 24
#define MIERU_TAG_LEN 16
#define MIERU_HINT_PREFIX_LEN 16
#define MIERU_HINT_SUFFIX_LEN 4
#define MIERU_MAX_USERNAME_LEN 64

typedef struct {
    uint8_t  key[MIERU_KEY_LEN];
    uint8_t  implicit_nonce[MIERU_NONCE_LEN];
    int      has_implicit_nonce;   /* 0 = 下次加/解密先从数据里读 nonce */
    char     username[MIERU_MAX_USERNAME_LEN + 1];  /* 空串 = 不加 hint */
} mieru_cipher_t;

void mieru_cipher_init(mieru_cipher_t *c, const uint8_t key[MIERU_KEY_LEN],
                       const char *username);
/* TCP implicit nonce 模式：首段从 in 读取 24B nonce，之后自动 increaseNonce */
int  mieru_cipher_decrypt(mieru_cipher_t *c, const uint8_t *in, size_t inlen,
                          uint8_t *out, size_t *outlen);  /* 0 ok / -1 AEAD 失败 */
int  mieru_cipher_encrypt(mieru_cipher_t *c, const uint8_t *in, size_t inlen,
                          uint8_t *out, size_t *outlen);  /* 首段写出 nonce */
/* UDP/无状态（v1 仅存根测试，接线在 v2） */
int  mieru_cipher_decrypt_with_nonce(const uint8_t key[MIERU_KEY_LEN],
                                     const uint8_t *in, size_t inlen,
                                     uint8_t *out, size_t *outlen);
void mieru_cipher_nonce_user_hint(const char *username, const uint8_t nonce_prefix[16],
                                  uint8_t hint[4]);
```

- [x] **步骤 1：失败测试** — 断言：显式 nonce 加解密对；implicit 序列 5 段连续解密与向量一致（验证 increaseNonce 大端 +1、跨字节进位如 `...ff 00 → ...00+1`）；user hint 写入 nonce[20:24]；错误 tag 返回 -1 且不写出明文。
- [x] **步骤 2-5：失败 → 实现（libsodium `crypto_aead_xchacha20poly1305_ietf_{encrypt,decrypt}`）→ 通过 → Commit** `git commit -m "feat: add XChaCha20-Poly1305 cipher with implicit nonce and user hint"`

注意：实现 `increaseNonce` 必须与 Go 一致——`for i := 23; i >= 0; i-- { nonce[i]++; if nonce[i] != 0 { break } }`。

---

### 任务 5：mieru_replay.c（防重放缓存）

**文件：**
- 创建：`src/mieru_replay.c`、`src/mieru_replay.h`
- 测试：`tests/test_replay.c`

对齐 `pkg/replay/replay.go` 的双 map 轮换语义：当前 map 满（达到 capacity）时，previous = current，current 清空；`IsDuplicate` 查两个 map；另有 `expireInterval` 到期清理。**服务端实例参数固定为 `capacity = 4*1024*1024`、`expireInterval = 6min`**（`underlay_stream.go:44`）。

```c
typedef struct mieru_replay_cache mieru_replay_cache_t; /* 不透明 */
mieru_replay_cache_t *mieru_replay_new(size_t capacity);
void  mieru_replay_free(mieru_replay_cache_t *rc);
/* 返回 1 = 重复（拒绝），0 = 新条目（已记录）。key 为 encryptedMeta 前 16 字节。 */
int   mieru_replay_is_dup(mieru_replay_cache_t *rc, const uint8_t key[16]);
```

- [x] **步骤 1：失败测试** — 插入 N=capacity+10 个随机 key，断言：插入中无假阳性；容量触发轮换后旧 key 仍可判重；轮换两次后最旧 key 不再判重（与 Go 行为一致）；重复插入同一 key 返回 1。底层哈希表用开放寻址（16B key 定长，FNV-1a），容量参数化。
- [x] **步骤 2-5：失败 → 实现（约 120 行）→ 通过 → Commit** `git commit -m "feat: add replay cache with double-map rotation"`

---

### 任务 6：mieru_socks.c（socks5 请求/地址编解码）

**文件：**
- 创建：`src/mieru_socks.c`、`src/mieru_socks.h`
- 测试：`tests/test_socks.c`

对齐 `apis/model/socks.go` 与 `addr.go`。服务端只需解析（WriteToSocks5 仅响应需要）：

```c
typedef enum { MIERU_SOCKS_CMD_CONNECT = 1, MIERU_SOCKS_CMD_UDP_ASSOCIATE = 3 } mieru_socks_cmd_t;
typedef enum { MIERU_ADDR_IPV4 = 1, MIERU_ADDR_DOMAIN = 3, MIERU_ADDR_IPV6 = 4 } mieru_addr_type_t;

typedef struct {
    mieru_socks_cmd_t cmd;
    mieru_addr_type_t atyp;
    char     host[256];   /* IPv4/IPv6 文本或域名 */
    uint16_t port;
} mieru_socks_request_t;

/* 解析 socks5 请求（版本5、无认证协商，mieru 内嵌格式与标准 socks5 请求一致）。
   返回消费字节数；<0 = 格式错误。in 为 openSessionRequest 的 payload。 */
int mieru_socks_read_request(const uint8_t *in, size_t inlen, mieru_socks_request_t *out);
```

- [x] **步骤 1：失败测试** — 用例：IPv4 CONNECT、IPv6 CONNECT、域名 CONNECT（255 字节域名边界）、UDP_ASSOCIATE、坏版本号、截断输入逐字节前缀（对每个合法用例的所有前缀长度断言返回"长度不足"而非崩溃/误解析）。
- [x] **步骤 2-5：失败 → 实现 → 通过 → Commit** `git commit -m "feat: add socks5 request parser for session open payload"`

---

### 任务 7：mieru_segment.c（metadata/段编解码 + padding + low-entropy）

**文件：**
- 创建：`src/mieru_segment.c`、`src/mieru_segment.h`
- 修改：`tools/goldvec/main.go`（新增 `goldvec segment` 子命令）
- 测试：`tests/test_segment.c`、输出 `tests/vectors/segment_vectors.c`

这是协议编解码核心。结构：

```c
#define MIERU_METADATA_LEN 32
#define MIERU_MAX_PAYLOAD 32768
#define MIERU_MAX_PAYLOAD_LE32 32764

typedef enum { /* 0..11 与 Go protocolType 完全一致 */ ... } mieru_protocol_type_t;

typedef struct {  /* session metadata */
    uint8_t  protocol;      /* 0..5 */
    uint32_t timestamp_min; /* 自 epoch 的分钟数 */
    uint32_t session_id;
    uint32_t seq;
    uint8_t  status_code;
    uint16_t payload_len;
    uint8_t  suffix_len;
} mieru_session_meta_t;

typedef struct {  /* data/ack metadata；low-entropy 扩展字段仅 type 10/11 有效 */
    uint8_t  protocol;      /* 6..11 */
    uint8_t  low_entropy_mode; /* 0 禁用；1..4 = 32/40/48/56 */
    uint32_t timestamp_min;
    uint32_t session_id;
    uint32_t seq;
    uint32_t unack_seq;
    uint16_t window_size;
    uint8_t  fragment;
    uint8_t  prefix_len;
    uint16_t payload_len;
    uint8_t  suffix_len;
    uint32_t le_mask;
    uint16_t le_extracted_len;
    uint8_t  le_mask_rotation;
} mieru_data_meta_t;

/* 大端序编解码，布局见"关键协议事实"表 */
void mieru_session_meta_marshal(const mieru_session_meta_t *m, uint8_t out[32]);
int  mieru_session_meta_unmarshal(const uint8_t in[32], mieru_session_meta_t *m);
void mieru_data_meta_marshal(const mieru_data_meta_t *m, uint8_t out[32]);
int  mieru_data_meta_unmarshal(const uint8_t in[32], mieru_data_meta_t *m);

/* low-entropy 载荷编解码（先 AEAD 再编码；tag 不编码紧跟其后） */
int mieru_low_entropy_encode(uint8_t mode, uint32_t half_mask, uint8_t rotation,
                             uint8_t pad_bit,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen);
int mieru_low_entropy_decode(const mieru_data_meta_t *m,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen);

/* padding 生成：分布对齐 pkg/protocol/padding.go（printable ASCII 与随机混合策略），
   解码侧只需按 prefix_len/suffix_len 跳过，不验证内容 */
size_t mieru_padding_generate(uint8_t *out, size_t maxlen, int prefer_ascii);
```

low-entropy 编解码规则（逐条来自 `docs/protocol.md` 与 `pkg/protocol/low_entropy.go`，实现时以 `low_entropy.go` 为准）：
- mode 1..4 对应每 64-bit chunk 源容量 C = 4/5/6/7 字节；`payload_len = ceil(N/C)*8`；尾部不满 chunk 也占 8 字节。
- 32 位 half-mask 重复成 64 位初始 mask；chunk i 使用初始 mask 按 `i * R` 位旋转，方向由 `le_mask_rotation` 高/低 4 位编码（低 4 位右旋，高 4 位=16×(1..15) 左旋，0 不旋转）。
- 源 chunk 大端序放入低位，逐 bit 沉积到 mask 的 1 位；其余位置填统一 padding bit；解码方从 chunk 0 推断 padding bit 并要求所有 chunk 一致，不一致/模式非法/旋转非法/mask 1 位数与 mode 不符/长度不自洽 → 段非法。
- 编码只作用于密文体，16 字节 tag 原样跟随且不计入 payload_len；`le_extracted_len` 为编码前密文体长度。

- [x] **步骤 1：扩展 goldvec** — `goldvec segment <out.c>` 用 Go 的 `metadata.Marshal/Unmarshal` 与 low-entropy 编码路径生成向量：三类 metadata 全类型往返、prefix/payload/suffix 组合、low-entropy 4 模式 × 2 旋转方向 × 尾部长短（整 chunk / 部分 chunk）、mode=0 禁用。**自检**：Go 侧 marshal→unmarshal 往返一致才输出。
- [x] **步骤 2：失败测试** — C 侧对每条向量断言 marshal/unmarshal 与编码/解码逐字节一致；外加负向用例（坏 mode、mask 1 位数错误、padding bit 不一致、extracted 与 encoded 长度不自洽 → 返回错误）。
- [x] **步骤 3：运行确认失败。**
- [x] **步骤 4：实现编解码。**
- [x] **步骤 5：运行确认通过。**
- [x] **步骤 6：padding 生成器** — 读 `pkg/protocol/padding.go` 的 `newPadding`/`buildRecommendedPaddingOpts`/`asciiPaddingOpts` 的分布（随机数据长度、最小连续 ASCII 长度约束），在 C 侧实现同等分布；用统计性测试断言（10000 样本：长度 ∈ [0,max]，ASCII 模式下可打印字符比例与最小连续长度达标）。**注意：padding 分布不影响互通，但影响抗识别能力，不得退化为全 0。**
- [x] **步骤 7：Commit** `git commit -m "feat: add segment/metadata codec with low-entropy encoding and padding"`

---

### 任务 8：mieru_user.c（用户表 + hint 查找）

**文件：**
- 创建：`src/mieru_user.c`、`src/mieru_user.h`
- 测试：`tests/test_user.c`

```c
typedef struct {
    char     name[MIERU_MAX_USERNAME_LEN + 1];
    uint8_t  hashed_password[MIERU_SHA256_LEN];
    uint8_t  keys[3][MIERU_KEY_LEN];   /* 3 个时间窗，惰性按秒刷新 */
    uint64_t keys_valid_at;
} mieru_user_t;

typedef struct { mieru_user_t *users; size_t n; } mieru_user_table_t;

/* 命中返回用户指针；未命中 NULL。先按 user hint 定位，未命中且 !hint_mandatory 时遍历。 */
mieru_user_t *mieru_user_find_by_hint(mieru_user_table_t *t, const uint8_t nonce[24]);
/* 遍历尝试：对每用户 3 个 key 尝试 AEAD 解密 metadata，成功则初始化 recv cipher */
mieru_user_t *mieru_user_try_decrypt_meta(mieru_user_table_t *t, int hint_mandatory,
                                          const uint8_t nonce[24],
                                          const uint8_t *enc_meta, size_t len,
                                          uint8_t plain_meta[32], mieru_cipher_t *recv_out);
```

- [x] **步骤 1：失败测试** — 3 用户表：hint 命中直接定位；篡改 hint 后 `hint_mandatory=1` 拒绝；`hint_mandatory=0` 遍历成功；时间跨越 2 分钟边界后 key 自动轮换仍可解密（用任务 3 的时间窗逻辑 + 可调时钟注入 `uint64_t now` 参数）。
- [x] **步骤 2-5：失败 → 实现 → 通过 → Commit** `git commit -m "feat: add server user table with hint lookup and iterate-decrypt fallback"`

---

### 任务 9：mieru_session.c（会话状态机）

**文件：**
- 创建：`src/mieru_session.c`、`src/mieru_session.h`
- 测试：`tests/test_session.c`

对齐 `pkg/protocol/session.go`。职责：单会话的序列号/确认/窗口、乱序重组（`segment.Less` 排序 + fragment 重组）、状态码。

```c
typedef enum { MIERU_SESSION_OPENING, MIERU_SESSION_ESTABLISHED, MIERU_SESSION_CLOSING, MIERU_SESSION_CLOSED } mieru_session_state_t;

typedef struct {
    uint32_t id;
    mieru_session_state_t state;
    uint32_t recv_next_seq;      /* 期望的下一个 c2s data seq */
    uint32_t send_next_seq;      /* s2c 方向 */
    uint32_t recv_unack;         /* 发给对端的 unack */
    uint16_t peer_window;        /* 对端通告窗口，限制 s2c 发送 */
    uint16_t self_window;        /* 本端通告窗口 */
    mieru_segment_queue_t *pending;  /* 乱序暂存（按 seq 小根堆/有序链表） */
    /* 分片重组缓冲：fragment 编号 0..n 聚齐后按序交付 */
    uint64_t last_active_ms;
} mieru_session_t;
```

- [x] **步骤 1：失败测试（纯内存，无网络）** — 用例：按序交付；乱序（seq 3 先于 2 到达，2 到齐后依次交付）；fragment 重组（同一 seq 的 fragment 0,1 聚齐按序拼接，对应 Go 的 32768 分片路径）；重复 seq 丢弃；窗口为 0 时 s2c 暂停出队；`unack_seq` 推进语义与 `session.go` 的 ack 逻辑一致（逐条对照 Go 源码注释到测试名）。
- [x] **步骤 2-5：失败 → 实现 → 通过 → Commit** `git commit -m "feat: add session state machine with reordering and flow control"`

**注意：** Go 版以 goroutine+channel 驱动，C 版是事件驱动——session 不持有连接，只产出"待发送段队列"和"已重组字节流"两个队列，由 mux（任务 10）与 egress（任务 11）消费。实现前先把 `session.go` 的 `Read`/`Write`/`runInputOnce`/`runOutputOnce` 的状态迁移整理成状态机表（作为本任务步骤 0 的分析笔记附在 commit message）。

---

### 任务 10：mieru_mux.c（连接级会话表与调度）

**文件：**
- 创建：`src/mieru_mux.c`、`src/mieru_mux.h`
- 测试：`tests/test_mux.c`

对齐 `pkg/protocol/mux.go` + `underlay_stream.go` 的**单下游连接**部分（Go 的 Mux 还聚合监听，C 版不需要——nginx 持有监听）。

```c
typedef struct mieru_mux mieru_mux_t;  /* 一个下游 TCP 连接一个 mux */

mieru_mux_t *mieru_mux_new(mieru_user_table_t *users, mieru_replay_cache_t *replay,
                           int hint_mandatory, uint16_t mtu);
void mieru_mux_free(mieru_mux_t *m);

/* 喂入下游收到的字节流；内部完成：定长 metadata 单元切割 → 解密 → 段重组。
   输出通过回调投递（由调用方接 nginx 事件）： */
typedef struct {
    void (*on_open_session)(mieru_mux_t *m, uint32_t session_id,
                            const mieru_socks_request_t *req, void *ctx);
    void (*on_session_data)(mieru_mux_t *m, uint32_t session_id,
                            const uint8_t *data, size_t len, void *ctx);
    void (*on_close_session)(mieru_mux_t *m, uint32_t session_id, uint8_t status, void *ctx);
    void (*on_protocol_error)(mieru_mux_t *m, void *ctx);  /* 调用方静默关闭连接 */
    void *ctx;
} mieru_mux_handler_t;

int mieru_mux_input(mieru_mux_t *m, const uint8_t *data, size_t len);
/* 出方向：session 写数据 → 分片 ≤32768 → 加密 → 段字节流（调用方写 socket） */
int mieru_mux_session_write(mieru_mux_t *m, uint32_t session_id,
                            const uint8_t *data, size_t len,
                            uint8_t *out, size_t *outlen);
int mieru_mux_open_session_resp(mieru_mux_t *m, uint32_t session_id, uint8_t status_code,
                                uint8_t *out, size_t *outlen);
int mieru_mux_close_session(mieru_mux_t *m, uint32_t session_id);
```

- [x] **步骤 1：失败测试** — 端到端字节级：**用 goldvec 新增 `goldvec stream` 子命令**（Go 侧跑一对内存 pipe 的 client/server underlay，录制 client→server 的原始字节流），C 测试把字节流（含半包：按随机切片分多次 `mieru_mux_input`）喂入，断言回调序列与 Go 侧预期一致（open(sessionID, 目标), data(内容×N), close）；反向用 `mieru_mux_session_write` 生成字节流后由 goldvec 校验 Go 客户端能解开。
- [x] **步骤 2-5：失败 → 实现 → 通过 → Commit** `git commit -m "feat: add stream mux with segment reassembly"`

**关键实现约束**（防放大攻击，与 Go 对齐）：
- 接收缓冲上限：单 metadata 单元 48B（首段 72B）；payload 单元 ≤ 32768+16；缓冲总量设上限（参考 `underlay_stream.go` 的 `readOneSegmentTimeout` 与缓冲行为），超限 → on_protocol_error。
- 解密失败计数：与 Go 一样首段允许遍历尝试，后续段失败即协议错误。

---

### 任务 11：mieru_egress.c（目标连接与转发策略）

**文件：**
- 创建：`src/mieru_egress.c`、`src/mieru_egress.h`
- 测试：`tests/test_egress.c`

```c
typedef enum { MIERU_EGRESS_ALLOW, MIERU_EGRESS_DENY } mieru_egress_action_t;

typedef struct mieru_egress_rule mieru_egress_rule_t; /* CIDR/域名后缀列表，v1 仅 ACL */

/* 策略判定：对齐 pkg/egress/controller.go 的 Action 语义（v1 只实现 ALLOW/DENY，
   PROXY 上级转发留 v1.1）。默认动作可配，默认 ALLOW（对齐 Go 默认）。 */
mieru_egress_action_t mieru_egress_check(const mieru_egress_rule_t *rules,
                                         const mieru_socks_request_t *req,
                                         mieru_egress_action_t default_action);
```

域名规则在解析后匹配后缀；CIDR 规则对 IPv4/IPv6 做前缀匹配（域名目标在 DNS 解析前只能匹配域名规则——与 Go 行为对齐后写入注释）。UDP_ASSOCIATE 命令：v1 返回拒绝状态码（mieru 状态码表取自 `pkg/protocol/session.go`，核实后写入）。

- [x] **步骤 1：失败测试** — 规则表：IPv4 CIDR 命中/未命中、IPv6 CIDR、域名后缀（`example.com` 命中 `a.b.example.com` 与 `example.com` 本身，不命中 `notexample.com`）、默认动作兜底、UDP_ASSOCIATE 拒绝。
- [x] **步骤 2-5：失败 → 实现 → 通过 → Commit** `git commit -m "feat: add egress ACL policy"`

---

### 任务 12：ngx 胶水层接线（ngx_stream_mieru_module.c + mieru_egress 事件部分）

**文件：**
- 修改：`src/ngx_stream_mieru_module.c`
- 修改：`src/mieru_egress.c`（追加 nginx 事件驱动的 connect/转发，此部分可 include ngx 头，单独编译单元 `src/mieru_egress_ngx.c`）
- 创建：`src/mieru_egress_ngx.c`
- 测试：任务 13 的端到端测试

要点：
1. **指令**：`mieru on`、`mieru_user name password`、`mieru_mtu`、`mieru_user_hint_mandatory`、`mieru_egress_deny cidr|domain value`（多条）、`mieru_egress_default allow|deny`。`mieru_user` 在 `merge_srv_conf` 时构建用户表（密码 → hashedPassword 在配置加载期完成，避免明文常驻）。`init_process` 校验 `worker_processes == 1`，否则 `ngx_emerg` 返回 `NGX_ERROR`。
2. **content handler**：为下游连接分配 `mieru_mux_t`（用 `ngx_pool` 之外的显式 malloc，与核心代码的内存所有权一致，连接关闭时统一 free）；挂 `c->read->handler`；每次可读时 `ngx_recv` → `mieru_mux_input`。
3. **open_session 回调**：egress ACL 检查 → `ngx_event_connect_peer` 到目标（域名用 `ngx_resolver`）→ 成功后 `mieru_mux_open_session_resp(status=0)`；失败回对应状态码。
4. **双向转发**：upstream `read` → `mieru_mux_session_write` → `ngx_send` 下游；`on_session_data` → `ngx_send` upstream。写事件 `handle_write_event`/`NGX_AGAIN` 排队（每会话出向缓冲队列，上限对齐 session 窗口语义）。
5. **关闭路径**：`on_close_session` → 关 upstream → 回 closeSessionResponse；下游 EOF/错误 → 关全部会话；upstream 异常 → closeSessionResponse(状态码)。所有协议错误：直接 `ngx_stream_finalize_session(s, NGX_STREAM_OK)`，不回任何字节（黑洞语义）。
6. **readOneSegmentTimeout 对应**：下游读超时定时器（Go 默认从 `underlay_stream.go` 核实值），超时无数据不断连（Go 行为是 retry），仅用于 idle 会话回收（`session.last_active_ms`）。

- [x] **步骤 1：实现指令解析与 merge_srv_conf（密码即时哈希并清零明文）。**
- [x] **步骤 2：实现 content handler + 下游读事件 + mux 接入。**
- [x] **步骤 3：实现 egress connect（静态 IP 目标先行）+ 双向转发。**
- [x] **步骤 4：实现 resolver 域名目标、关闭路径、超时定时器。**
- [x] **步骤 5：`make module` 编译通过、`nginx -t` 通过。**
- [x] **步骤 6：Commit** `git commit -m "feat: wire mieru data plane into nginx stream content handler"`

---

### 任务 13：端到端互操作测试（验收任务）

**文件：**
- 创建：`tests/integration/run_interop.sh`、`tests/integration/nginx.conf`、`tests/integration/client_config.json`

拓扑：`mieru 客户端(官方) → nginx+模块(127.0.0.1:18999) → 本地目标 HTTP(127.0.0.1:18080)`

- [x] **步骤 1：准备官方客户端** — `cd /tmp/mieru && go build -o $PWD/bin/ ./cmd/mieru`（若 /tmp/mieru 丢失，用 release v3.36.0）。
- [x] **步骤 2：起本地目标** — `python3 -m http.server 18080 --directory tests/integration/www`（放置已知内容文件）。
- [x] **步骤 3：起 nginx** — `nginx -c $PWD/tests/integration/nginx.conf`（`worker_processes 1; mieru on; mieru_user alice ...`）。
- [x] **步骤 4：起客户端** — `client_config.json` 指向 127.0.0.1:18999，`mieru start` 后 socks5 监听 127.0.0.1:11080。
- [x] **步骤 5：断言**：
  - `curl -x socks5h://127.0.0.1:11080 http://127.0.0.1:18080/known.txt` 输出与文件一致；
  - 大文件（100MB 随机）下载 sha256 一致（覆盖分片与流控）；
  - 并发 50 连接全部成功（覆盖多会话复用）；
  - 错误密码客户端连接被静默关闭且 nginx 无 crash（黑洞语义）；
  - `nginx -s reload` 后新配置生效（改用户密码再连）。
- [x] **步骤 6：失败排查用客户端 DEBUG 日志（`tests/e2e/run_e2e.sh` 生成的 `build/e2e/runs/<RUN_ID>/logs/client1.log`） + nginx error_log（`build/e2e/runs/<RUN_ID>/nginx-error.log`）——详见 `tests/e2e/run_e2e.sh` 顶部注释中的排障流程。**
- [x] **步骤 7：Commit** `git commit -m "test: add end-to-end interop test with official mieru client"`

---

### 任务 14：fuzz 与收尾

**文件：**
- 创建：`fuzz/fuzz_segment.c`（libFuzzer target：任意字节流 → `mieru_mux_input`，固定用户表与 key）
- 创建：`fuzz/build.sh`（clang `-fsanitize=fuzzer,address,undefined`）

- [x] **步骤 1：实现 fuzz target**（解密必然大量失败——这正是要测的路径：解析器对垃圾输入的健壮性；另用合法向量变异作为 seed corpus 以覆盖解密成功后的路径）。
- [x] **步骤 2：跑 5 分钟 smoke**，无 crash/oom（设 `-max_len=70000 -rss_limit_mb=512`）。
- [x] **步骤 3：跑 `make test` 全量 + 任务 13 互操作，确认全绿。**
- [x] **步骤 4：更新 README**（构建、配置、限制：v1 仅 TCP/单 worker）。
- [x] **步骤 5：Commit** `git commit -m "test: add libFuzzer target for segment parser; docs: build and config guide"`

---

## 自检记录

**规格覆盖度：** 规格 §4 全部 10 个组件 → 任务 0-12 全覆盖（`mieru_sha256.c` 为规格未列出的拆分，属 `mieru_key.c` 的支撑，已显式列出）；§5 数据流 → 任务 10/12；§6 错误处理 → 任务 12 黑洞语义 + 各组件负向测试；§7 测试策略 → 任务 2/7（黄金向量）、13（互操作）、14（fuzz）；性能基准降级为 v1.1（单 worker 定性评估即可，spec 更新时再细化）。§3 单 worker 强约束 → 任务 12 步骤 1。

**已知风险修正：** 规格 §8 风险 1 的"段边界试探解析"经源码核实不成立——TCP 模式段边界由定长 metadata 单元 + metadata 内长度字段驱动（`readOneSegment`），实现难度低于预估；对应余量转移到任务 9（流控语义对齐）与任务 10（半包切割）。

**类型一致性：** `mieru_cipher_t`/`mieru_mux_*`/`mieru_session_*` 命名在任务 4/9/10/12 间一致；goldvec 三个子命令（key/cipher/segment/stream）在任务 2/7/10 定义与引用一致。
