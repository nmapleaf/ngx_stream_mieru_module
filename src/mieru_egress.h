/* mieru 出口策略：DNS 静态映射 + 出口规则决策（DIRECT/PROXY/REJECT）。
 * 以 mieru v3.36 为基线，并吸纳上游 97a652b67a / 80aa487cd2 的出口
 * 域名规则规范化修复：
 *   - 决策语义：pkg/socks5/egress.go（Server.FindAction →
 *     forwardToProxyAction / matchEgressRule），动作枚举对齐
 *     pkg/appctl/appctlpb/servercfg.pb.go 的 EgressAction
 *     （PROXY=0 / DIRECT=1 / REJECT=2）；
 *   - 配置校验：pkg/appctl/server.go ValidateServerConfigPatch
 *     第 4 节（egress proxy）与第 5 节（egress rule）；
 *   - DNS 静态映射：pkg/appctl/appctlcommon/dns.go TransformDNSHosts
 *     （条目校验）+ apis/common/dns.go HostMapResolver /
 *     NormalizeDomainName（查询规范化与精确匹配）。
 *
 * 仅依赖 libc；允许 include mieru_socks.h；不 include nginx 头，
 * 不链接 libsodium。
 *
 * 官方服务器端当前禁用 egress（apis/server/server.go
 * validateServerConfig：config.Egress != nil → "egress is not
 * allowed"）。本模块的 egress 是 v2 前瞻能力：默认空配置
 * （无规则）时 decide 恒返回 DIRECT，与 Go "If no rule is matched,
 * the default action is DIRECT" 一致。
 *
 * 决策管线（对齐 Go FindAction 的顺序语义）：
 *   1. 命令字：仅 CONNECT 进入规则评估。UDP_ASSOCIATE / BIND /
 *      未知命令一律 REJECT 且 socks5_reply = 7
 *      （Socks5ReplyCommandNotSupported）。
 *      核实记录：pkg/protocol 的会话层 statusCode 表
 *      （metadata.go:79-90）只有 0=statusOK 与
 *      1=statusQuotaExhausted，没有"命令不支持/规则拒绝"码；
 *      Go 实际通过会话内 socks5 响应字节传达拒绝——规则拒绝用 2
 *      （Socks5ReplyNotAllowedByRuleSet，socks5.go REJECT 分支），
 *      不支持的命令用 7（handler.go:58/117）。Go 服务端原生支持
 *      UDP_ASSOCIATE；本模块 v1 无 UDP 转发路径，故一并拒绝
 *      （偏离点，刻意为之）。
 *   2. 目标分类：atyp 为 IPv4/IPv6 走 CIDR 分支（把 host 文本解析
 *      回二进制；v4-mapped 情形见 decide 注释，对齐 Go 的
 *      net.IP.To4 归一）；atyp 为 DOMAIN 走域名分支，
 *      比较严格按 host_len 界定（host 可能含内嵌 NUL，不得依赖
 *      NUL 终止）。域名目标在 DNS 解析前只能匹配域名规则，
 *      CIDR 规则对其不可见（对齐 Go matchEgressRule 的
 *      addr != nil / domain != "" 二选一分支）。
 *   3. 规则按添加顺序评估，首个命中规则即生效（对齐 Go 的
 *      for range rules 首命中返回）。无命中 → 默认动作
 *      （可配，默认 DIRECT）。
 *
 * 规则命中条件（对齐 matchEgressRule）：
 *   - IP 目标：规则任一 ipRange 命中——"*" 精确串匹配所有 IP
 *     （v4/v6 皆可），否则按 CIDR 前缀匹配（族必须一致；
 *     非规范 CIDR 如 10.0.0.1/8 合法，按掩码后比较，对齐
 *     net.ParseCIDR + IPNet.Contains）；
 *   - 域名目标：规则任一 domainNames 命中。规则域名存储前转为
 *     ASCII 小写；匹配目标按 NormalizeDomainName 的 ASCII 实用
 *     子集规范化（去除恰好一个尾部 '.'，比较时按 ASCII 小写）。
 *     "*" 精确串先判，匹配所有非空原始域名（包括 "."）；其余
 *     规则做规范化后的精确匹配或带点标签边界后缀匹配（故
 *     EXAMPLE.COM. 命中 example.com，example.com.. 与
 *     notexample.com 不命中，内嵌 NUL 按长度比较不截断）。
 *   - 空域名目标（host_len == 0）：对齐 Go 的
 *     len(addr)==0 && domain=="" 提前返回 DIRECT，不进规则评估
 *     （"*" 也不命中）。
 *
 * PROXY 动作：从规则的 proxyNames 中按调用方注入的随机数取模
 * 选取（对齐 Go mrand.Intn），再在代理表中按名字查找。本模块
 * 只产出决策与所选代理描述；实际的上级转发（dial、socks5 握手、
 * BidiCopy）由 nginx 接线层实现（v1.1）。握手线序（核实自
 * pkg/socks5/handler.go handleForwarding + auth.go
 * clientNegotiateAuthentication）：
 *   1. 问候：05 01 <method>，method = 00（无认证）或 02
 *      （用户名/密码，仅当代理同时配置了 user 与 password）；
 *   2. 服务端必须原样回 05 <method>，否则失败；
 *   3. 有凭据时子协商：01 ulen user plen pass（user/pass 各
 *      <=255 字节），服务端回 01 00 为成功；
 *   4. 随后把原始 socks5 请求字节（req.Raw，即 05 CMD 00 ATYP
 *      ... DST.PORT）原样写给上级代理；CONNECT 立即 BidiCopy
 *      （上级代理的响应经隧道回流给客户端），UDP_ASSOCIATE 先读
 *      响应。
 *
 * 与 Go 的已知偏离（均有意）：
 *   - FindAction 的私网/环回预检由 nginx 胶水层在规则决策前执行；
 *     libc 分类器严格对齐 Go IsPrivate/IsLoopback（不含链路本地）。
 *   - C API 的规则动作是显式参数，不存在 Go proto 中 action 未设
 *     置时 GetAction() 回退为 PROXY(0) 的隐式默认；
 *   - add_rule 在构建期强制 PROXY 规则引用已定义代理（对齐
 *     ValidateServerConfigPatch 5.3）；Go 匹配期容忍缺失并返回
 *     PROXY+nil（调用方按握手失败处理）。本模块保留 PROXY 且
 *     proxy==NULL 的 fail-closed 路径（理论不可达）。
 *
 * 输入可信但可能恶意（客户端可能被攻破）：所有长度先查后读。 */
#ifndef MIERU_EGRESS_H
#define MIERU_EGRESS_H

#include <stddef.h>
#include <stdint.h>

#include "mieru_socks.h"

typedef enum { MIERU_IP_PUBLIC, MIERU_IP_PRIVATE, MIERU_IP_LOOPBACK } mieru_ip_class_t;
/* len 4/16; other lengths (or NULL) classify as PUBLIC. IPv4-mapped IPv6
 * is classified as IPv4, matching Go net.IP. */
mieru_ip_class_t mieru_egress_ip_classify(const uint8_t *ip, size_t len);
/* ASCII case-insensitive after stripping exactly one trailing '.'; returns
 * 1 on match, fills 4/16 mapped bytes. Returns 0 on miss without changing
 * outputs. No DNS lookup. */
int mieru_egress_wellknown_local(const uint8_t *host, size_t host_len,
                                 uint8_t *mapped, size_t *mapped_len);

/* socks5 响应码（apis/constant/socks5.go），REJECT 决策时由
 * socks5_reply 输出，接线层据此序列化 socks5 响应（线序：
 * 05 <reply> 00 01 00 00 00 00 00 00，zero bind addr 对齐
 * handler.go zeroBindAddr = 0.0.0.0:0）。 */
#define MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET 2
#define MIERU_SOCKS5_REPLY_COMMAND_NOT_SUPPORTED 7

/* 动作枚举值对齐 appctlpb.EgressAction 的 proto 编号。 */
typedef enum {
    MIERU_EGRESS_PROXY = 0,  /* 经上级 socks5 代理转发 */
    MIERU_EGRESS_DIRECT = 1, /* 直连（对齐 Go 默认） */
    MIERU_EGRESS_REJECT = 2  /* 拒绝 */
} mieru_egress_action_t;

/* 通用返回码。 */
#define MIERU_EGRESS_OK 0
#define MIERU_EGRESS_ERR_INVALID (-1) /* 参数非法（含 CIDR/域名/端口/动作） */
#define MIERU_EGRESS_ERR_NAME (-2)    /* 名字冲突或引用了未定义的名字 */
#define MIERU_EGRESS_ERR_NOMEM (-3)

/* ------------------------------------------------------------------ */
/* DNS 静态映射（类似 /etc/hosts）。                                   */
/* ------------------------------------------------------------------ */

/* 域名最大长度（对齐 socks5 FQDN 1 字节长度上限；DNS 名上限 253）。 */
#define MIERU_DNS_NAME_MAX 255

typedef struct mieru_dns_map mieru_dns_map_t; /* 不透明 */

mieru_dns_map_t *mieru_dns_map_new(void);
void mieru_dns_map_free(mieru_dns_map_t *m); /* NULL 安全 */

/* 添加静态映射 name -> ip_text。校验对齐 TransformDNSHosts：
 *   - name 不得以 '.' 开头或结尾；长度 1..MIERU_DNS_NAME_MAX；
 *   - 规范化（ASCII 小写；Go 还会 TrimSuffix 一个尾部 '.'，但尾部
 *     '.' 已被前条拒绝，故条目规范化等价于纯小写）后不得与既有
 *     条目重复；
 *   - ip_text 必须可解析为 IPv4 或 IPv6 文本地址（inet_pton）。
 * 返回 MIERU_EGRESS_OK / ERR_INVALID / ERR_NAME（规范化后重复）/
 * ERR_NOMEM。m 或参数为 NULL → ERR_INVALID。 */
int mieru_dns_map_add(mieru_dns_map_t *m, const char *name,
                      const char *ip_text);

/* 查询静态映射。查询名先规范化（对齐 NormalizeDomainName：ASCII
 * 小写 + 去除恰好一个尾部 '.'），再做精确匹配——无后缀匹配、无
 * 通配（与 Go HostMapResolver 一致）。
 * query/query_len 按长度界定（可含内嵌 NUL，与 socks host_len
 * 契约一致）；规范化后为空或长度 > MIERU_DNS_NAME_MAX → 未命中。
 * 命中返回 1：out_addr 输出二进制地址，*out_len 为 4（IPv4）或
 * 16（IPv6）。未命中返回 0。m/query/out_addr/out_len 为 NULL
 * 返回 0。
 * 注意：IPv4-mapped 的 IPv6 文本（如 "::ffff:1.2.3.4"）按 16 字节
 * 存储与返回（保留文本族），不做 Go net.IP.To4 归一；需要该语义
 * 的调用方自行检测前 12 字节前缀。 */
int mieru_dns_map_lookup(const mieru_dns_map_t *m, const char *query,
                         size_t query_len, uint8_t out_addr[16],
                         size_t *out_len);

/* ------------------------------------------------------------------ */
/* 出口策略与决策。                                                    */
/* ------------------------------------------------------------------ */

typedef struct mieru_egress mieru_egress_t; /* 不透明 */

/* 决策输出。 */
typedef struct {
    mieru_egress_action_t action;
    /* action == MIERU_EGRESS_PROXY 时为所选代理（指向策略内部存储，
     * 生命周期同 mieru_egress_t，调用方不得释放或修改）；其余动作
     * 恒为 NULL。PROXY 而 proxy == NULL：对齐 Go "egress action is
     * PROXY but proxy info is unavailable"，调用方必须按握手失败
     * 处理（fail-closed，断开连接）。 */
    const struct mieru_egress_proxy_info *proxy;
    /* action == REJECT 时建议回发的 socks5 响应码（见上方
     * MIERU_SOCKS5_REPLY_*）；其余动作无意义（置 0）。 */
    uint8_t socks5_reply;
} mieru_egress_decision_t;

/* 上级代理描述（决策输出用；字段指向策略内部存储）。 */
typedef struct mieru_egress_proxy_info {
    const char *name;
    const char *host;
    uint16_t port;
    const char *user;     /* NULL = 无认证（此时 password 亦为 NULL） */
    const char *password; /* user/pass 必须同时设置或同时为空 */
} mieru_egress_proxy_info_t;

mieru_egress_t *mieru_egress_new(void); /* 默认动作 DIRECT，空规则表 */
void mieru_egress_free(mieru_egress_t *eg); /* NULL 安全 */

/* 设置无规则命中时的默认动作。仅允许 DIRECT / REJECT（PROXY 无
 * 代理可指，无意义）。默认 DIRECT（对齐 Go）。 */
int mieru_egress_set_default(mieru_egress_t *eg,
                             mieru_egress_action_t action);

/* 注册上级代理。校验对齐 ValidateServerConfigPatch 4.1-4.6：
 *   - name 非空且唯一（ERR_NAME）；
 *   - host 非空；port 1..65535（uint16_t 下即 port != 0）；
 *   - user 与 password 必须同时为空（NULL 或 ""，表示无认证）或
 *     同时非空；非空时各 <= 255 字节（socks5 认证协议上限，Go 在
 *     握手期检查，本模块提前到注册期 fail-fast）。
 * 协议字段不建模：Go 的 EgressProxy.protocol 当前只有 socks5 一种
 * 有效值，本模块只实现 socks5 上级代理。
 * 返回 MIERU_EGRESS_OK / ERR_INVALID / ERR_NAME / ERR_NOMEM。 */
int mieru_egress_add_proxy(mieru_egress_t *eg, const char *name,
                           const char *host, uint16_t port,
                           const char *user, const char *password);

/* 追加一条规则（决策按添加顺序首命中生效）。校验对齐
 * ValidateServerConfigPatch 5.1-5.3：
 *   - cidrs：每项为 "*" 或可解析的 CIDR（v4/v6 皆可；非规范形式
 *     如 10.0.0.1/8 合法，按掩码比较）；前缀长度 0..32 / 0..128；
 *   - domains：每项非空、不以 '.' 开头/结尾（"*" 合法，表示匹配
 *     所有非空域名）；长度 <= MIERU_DNS_NAME_MAX；校验通过后以
 *     ASCII 小写规范化存储（"*" 不变）；
 *   - action 必须是三个枚举值之一；
 *   - action == PROXY：proxy_names 非空且每个名字必须引用已注册
 *     的代理（须先 add_proxy 再 add_rule；未定义 → ERR_NAME）；
 *   - action != PROXY：proxy_names 必须为空。
 * cidrs/domains 可同时为空（规则永不命中，对齐 Go 空列表行为）；
 * 数组指针为 NULL 时对应计数必须为 0。
 * 返回 MIERU_EGRESS_OK / ERR_INVALID / ERR_NAME / ERR_NOMEM。 */
int mieru_egress_add_rule(mieru_egress_t *eg,
                          const char *const *cidrs, size_t n_cidrs,
                          const char *const *domains, size_t n_domains,
                          mieru_egress_action_t action,
                          const char *const *proxy_names,
                          size_t n_proxy_names);

/* 出口决策。语义见文件头注释。
 * rand32：PROXY 规则含多个候选代理时的选择随机源
 * （idx = rand32 % n_proxy_names，对齐 Go mrand.Intn 的选取语义；
 * 取模存在模偏差，上界 ~n/2^32，n 很小可忽略，有意不做拒绝采样；
 * 调用方每次调用应传入新鲜随机数，nginx 接线用 ngx_random()；
 * 测试可传固定值保证确定性）。
 * out 恒被填充（out 为 NULL 除外，直接返回）。防御性回退对齐
 * Go "DIRECT is used for all invalid inputs"：eg 或 req 为 NULL
 * → DIRECT。空策略（无规则）→ 恒 DIRECT（v2 前瞻能力的默认
 * 安全姿态：全直连，不改变现有行为）。 */
void mieru_egress_decide(const mieru_egress_t *eg,
                         const mieru_socks_request_t *req,
                         uint32_t rand32, mieru_egress_decision_t *out);

#endif /* MIERU_EGRESS_H */
