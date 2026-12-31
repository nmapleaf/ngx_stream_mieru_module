/* mieru 出口策略实现：DNS 静态映射 + DIRECT/PROXY/REJECT 决策。
 * 对齐语义与偏离说明见 mieru_egress.h 头注释。
 * 仅依赖 libc；不 include nginx 头，不链接 libsodium。 */
#define _POSIX_C_SOURCE 200809L /* inet_pton（arpa/inet.h） */
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include "mieru_egress.h"

/* ------------------------------------------------------------------ */
/* 公共小工具                                                          */
/* ------------------------------------------------------------------ */

/* Go net.IP semantics: RFC1918 + ULA only; link-local is public here. */
mieru_ip_class_t mieru_egress_ip_classify(const uint8_t *ip, size_t len) {
    static const uint8_t mapped_prefix[12] = {0,0,0,0,0,0,0,0,0,0,255,255};
    static const uint8_t loopback[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (ip == NULL) return MIERU_IP_PUBLIC;
    if (len == 16 && memcmp(ip, mapped_prefix, 12) == 0) {
        ip += 12;
        len = 4;
    }
    if (len == 4) {
        if (ip[0] == 127) return MIERU_IP_LOOPBACK;
        if (ip[0] == 10 || (ip[0] == 172 && (ip[1] & 0xf0) == 16) ||
            (ip[0] == 192 && ip[1] == 168)) return MIERU_IP_PRIVATE;
    } else if (len == 16) {
        if (memcmp(ip, loopback, 16) == 0) return MIERU_IP_LOOPBACK;
        if ((ip[0] & 0xfe) == 0xfc) return MIERU_IP_PRIVATE;
    }
    return MIERU_IP_PUBLIC;
}

static size_t normalize_name(const char *in, size_t len, char *out);

int mieru_egress_wellknown_local(const uint8_t *host, size_t host_len,
                                 uint8_t *mapped, size_t *mapped_len) {
    static const char *const names[] = {
        "localhost", "localhost4", "localhost.localdomain", "localhost4.localdomain4",
        "localhost6", "ip6-localhost", "ip6-loopback", "localhost6.localdomain6"
    };
    char norm[MIERU_DNS_NAME_MAX + 1];
    size_t nlen;
    size_t i;
    if (!host || !mapped || !mapped_len) return 0;
    if (host_len == 0 || host_len > MIERU_DNS_NAME_MAX ||
        memchr(host, '\0', host_len) != NULL) return 0;
    nlen = normalize_name((const char *) host, host_len, norm);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (nlen != strlen(names[i]) || memcmp(norm, names[i], nlen)) continue;
        *mapped_len = i < 4 ? 4 : 16;
        memset(mapped, 0, *mapped_len);
        if (i < 4) mapped[0] = 127;
        mapped[*mapped_len - 1] = 1;
        return 1;
    }
    return 0;
}

static char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

/* 名字规范化（对齐 apis/common/dns.go NormalizeDomainName 的实用
 * 子集）：ASCII 小写 + 去除恰好一个尾部 '.'。Go 的 strings.ToLower
 * 是 Unicode 感知；域名实为 ASCII（IDN 以 punycode 传输），非 ASCII
 * 字节原样保留（偏离点，见头文件）。out 容量须 >= len。 */
static size_t normalize_name(const char *in, size_t len, char *out) {
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)in[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (unsigned char)(ch - 'A' + 'a');
        }
        out[i] = (char)ch;
    }
    if (len > 0 && out[len - 1] == '.') {
        len--;
    }
    return len;
}

/* ------------------------------------------------------------------ */
/* DNS 静态映射                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    char *name;      /* 规范化后的名字（NUL 终止） */
    uint8_t addr[16];
    size_t addr_len; /* 4 或 16 */
} dns_entry_t;

struct mieru_dns_map {
    dns_entry_t *entries;
    size_t n;
    size_t cap;
};

mieru_dns_map_t *mieru_dns_map_new(void) {
    return calloc(1, sizeof(mieru_dns_map_t));
}

void mieru_dns_map_free(mieru_dns_map_t *m) {
    size_t i;
    if (m == NULL) {
        return;
    }
    for (i = 0; i < m->n; i++) {
        free(m->entries[i].name);
    }
    free(m->entries);
    free(m);
}

int mieru_dns_map_add(mieru_dns_map_t *m, const char *name,
                      const char *ip_text) {
    char norm[MIERU_DNS_NAME_MAX + 1];
    size_t nlen, i;
    uint8_t addr[16];
    size_t addr_len;
    dns_entry_t *entries;
    char *copy;

    if (m == NULL || name == NULL || ip_text == NULL) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    /* 校验对齐 TransformDNSHosts：原始名不得以 '.' 开头/结尾。 */
    nlen = strlen(name);
    if (nlen == 0 || nlen > MIERU_DNS_NAME_MAX) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    if (name[0] == '.' || name[nlen - 1] == '.') {
        return MIERU_EGRESS_ERR_INVALID;
    }
    /* 条目规范化：尾部 '.' 已被拒绝，等价于纯小写。 */
    nlen = normalize_name(name, nlen, norm);
    norm[nlen] = '\0';
    if (nlen == 0) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    /* 规范化后重复检查（对齐 TransformDNSHosts duplicate）。 */
    for (i = 0; i < m->n; i++) {
        if (strcmp(m->entries[i].name, norm) == 0) {
            return MIERU_EGRESS_ERR_NAME;
        }
    }
    /* 值必须是可解析的 IP（对齐 Go net.ParseIP；inet_pton 对前导零
     * 等非规范形式更严格，属配置可接受的子集）。 */
    if (inet_pton(AF_INET, ip_text, addr) == 1) {
        addr_len = 4;
    } else if (inet_pton(AF_INET6, ip_text, addr) == 1) {
        addr_len = 16;
    } else {
        return MIERU_EGRESS_ERR_INVALID;
    }

    if (m->n == m->cap) {
        size_t ncap = m->cap == 0 ? 4 : m->cap * 2;
        entries = realloc(m->entries, ncap * sizeof(*entries));
        if (entries == NULL) {
            return MIERU_EGRESS_ERR_NOMEM;
        }
        m->entries = entries;
        m->cap = ncap;
    }
    copy = xstrdup(norm);
    if (copy == NULL) {
        return MIERU_EGRESS_ERR_NOMEM;
    }
    m->entries[m->n].name = copy;
    memcpy(m->entries[m->n].addr, addr, addr_len);
    m->entries[m->n].addr_len = addr_len;
    m->n++;
    return MIERU_EGRESS_OK;
}

int mieru_dns_map_lookup(const mieru_dns_map_t *m, const char *query,
                         size_t query_len, uint8_t out_addr[16],
                         size_t *out_len) {
    char norm[MIERU_DNS_NAME_MAX + 1];
    size_t nlen, i;

    if (m == NULL || query == NULL || out_addr == NULL || out_len == NULL) {
        return 0;
    }
    if (query_len > MIERU_DNS_NAME_MAX) {
        return 0;
    }
    /* 查询规范化：小写 + 去恰好一个尾部 '.'（对齐
     * NormalizeDomainName）。 */
    nlen = normalize_name(query, query_len, norm);
    if (nlen == 0) {
        return 0;
    }
    /* 精确匹配：按长度 + 字节比较（查询可含内嵌 NUL，条目不可能
     * 含 NUL，故长度门已排除误命中）。无后缀匹配、无通配。 */
    for (i = 0; i < m->n; i++) {
        const char *en = m->entries[i].name;
        if (strlen(en) == nlen && memcmp(en, norm, nlen) == 0) {
            memcpy(out_addr, m->entries[i].addr, m->entries[i].addr_len);
            *out_len = m->entries[i].addr_len;
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 出口策略存储                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t addr[16];
    uint8_t prefix;    /* 前缀位数 */
    uint8_t is_v6;     /* 1 = IPv6 CIDR（addr 16 字节），0 = v4（4 字节） */
    uint8_t match_all; /* 1 = "*" 精确串（匹配所有 IP 目标） */
} egress_cidr_t;

typedef struct {
    egress_cidr_t *cidrs;
    size_t n_cidrs;
    char **domains; /* NUL 终止副本；"*" 在匹配期识别 */
    size_t n_domains;
    mieru_egress_action_t action;
    char **proxy_names;
    size_t n_proxy_names;
} egress_rule_t;

/* 代理节点直接复用公开的信息结构（字段为指向 const 的指针，指针
 * 本身可变；字符串由策略持有，释放时需 cast 掉 const）。
 * 决策输出的 proxy 指针直接指向表内节点；配置期后不得再增删
 * （realloc 会移动节点），运行期决策为瞬态，天然满足。 */
typedef mieru_egress_proxy_info_t egress_proxy_t;

struct mieru_egress {
    egress_proxy_t *proxies;
    size_t n_proxies;
    size_t cap_proxies;
    egress_rule_t *rules;
    size_t n_rules;
    size_t cap_rules;
    mieru_egress_action_t default_action;
};

static void free_strv(char **v, size_t n) {
    size_t i;
    if (v == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        free(v[i]);
    }
    free(v);
}

static void rule_reset(egress_rule_t *r) {
    free(r->cidrs);
    free_strv(r->domains, r->n_domains);
    free_strv(r->proxy_names, r->n_proxy_names);
    r->cidrs = NULL;
    r->domains = NULL;
    r->proxy_names = NULL;
}

mieru_egress_t *mieru_egress_new(void) {
    mieru_egress_t *eg = calloc(1, sizeof(*eg));
    if (eg != NULL) {
        eg->default_action = MIERU_EGRESS_DIRECT; /* 对齐 Go 默认 */
    }
    return eg;
}

void mieru_egress_free(mieru_egress_t *eg) {
    size_t i;
    if (eg == NULL) {
        return;
    }
    for (i = 0; i < eg->n_proxies; i++) {
        free((void *)eg->proxies[i].name);
        free((void *)eg->proxies[i].host);
        free((void *)eg->proxies[i].user);
        free((void *)eg->proxies[i].password);
    }
    free(eg->proxies);
    for (i = 0; i < eg->n_rules; i++) {
        rule_reset(&eg->rules[i]);
    }
    free(eg->rules);
    free(eg);
}

int mieru_egress_set_default(mieru_egress_t *eg,
                             mieru_egress_action_t action) {
    if (eg == NULL) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    /* PROXY 无代理可指，不作为默认动作（Go 的默认恒为 DIRECT；
     * 可配默认是本模块按简报扩展的能力）。 */
    if (action != MIERU_EGRESS_DIRECT && action != MIERU_EGRESS_REJECT) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    eg->default_action = action;
    return MIERU_EGRESS_OK;
}

/* ------------------------------------------------------------------ */
/* 代理注册                                                            */
/* ------------------------------------------------------------------ */

int mieru_egress_add_proxy(mieru_egress_t *eg, const char *name,
                           const char *host, uint16_t port,
                           const char *user, const char *password) {
    int has_user = (user != NULL && user[0] != '\0');
    int has_pass = (password != NULL && password[0] != '\0');
    egress_proxy_t *proxies;
    egress_proxy_t *p;
    size_t i;

    /* 校验对齐 ValidateServerConfigPatch 4.1-4.6。 */
    if (eg == NULL || name == NULL || name[0] == '\0' || host == NULL ||
        host[0] == '\0' || port == 0) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    if (has_user != has_pass) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    if (has_user && (strlen(user) > 255 || strlen(password) > 255)) {
        /* socks5 认证协议上限（Go 在握手期检查，提前到注册期）。 */
        return MIERU_EGRESS_ERR_INVALID;
    }
    for (i = 0; i < eg->n_proxies; i++) {
        if (strcmp(eg->proxies[i].name, name) == 0) {
            return MIERU_EGRESS_ERR_NAME;
        }
    }

    if (eg->n_proxies == eg->cap_proxies) {
        size_t ncap = eg->cap_proxies == 0 ? 4 : eg->cap_proxies * 2;
        proxies = realloc(eg->proxies, ncap * sizeof(*proxies));
        if (proxies == NULL) {
            return MIERU_EGRESS_ERR_NOMEM;
        }
        eg->proxies = proxies;
        eg->cap_proxies = ncap;
    }
    p = &eg->proxies[eg->n_proxies];
    p->name = NULL;
    p->host = NULL;
    p->user = NULL;
    p->password = NULL;
    p->name = xstrdup(name);
    p->host = xstrdup(host);
    if (has_user) {
        p->user = xstrdup(user);
        p->password = xstrdup(password);
    }
    if (p->name == NULL || p->host == NULL ||
        (has_user && (p->user == NULL || p->password == NULL))) {
        free((void *)p->name);
        free((void *)p->host);
        free((void *)p->user);
        free((void *)p->password);
        return MIERU_EGRESS_ERR_NOMEM;
    }
    p->port = port;
    eg->n_proxies++;
    return MIERU_EGRESS_OK;
}

static const egress_proxy_t *find_proxy(const mieru_egress_t *eg,
                                        const char *name) {
    size_t i;
    for (i = 0; i < eg->n_proxies; i++) {
        if (strcmp(eg->proxies[i].name, name) == 0) {
            return &eg->proxies[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* 规则配置                                                            */
/* ------------------------------------------------------------------ */

/* 解析 CIDR 文本。"*" 由调用方先行识别。对齐 net.ParseCIDR 的实用
 * 子集：恰好一个 '/'；地址部分 v4/v6 文本；前缀为纯十进制数字
 * （允许前导零；不接受符号——Go strconv.Atoi 接受符号，此处为
 * 更严格子集）且 <= 32/128。
 * 非规范形式（主机位非零，如 10.0.0.1/8）合法，匹配时按掩码比较
 * （对齐 IPNet.Contains 对掩码后网络号的比较语义）。 */
static int parse_cidr(const char *s, egress_cidr_t *out) {
    char buf[40]; /* 地址部分上限：INET6_ADDRSTRLEN - 1 = 39 */
    const char *slash = strchr(s, '/');
    const char *p;
    size_t alen;
    uint32_t prefix = 0;

    if (slash == NULL || strchr(slash + 1, '/') != NULL) {
        return -1;
    }
    alen = (size_t)(slash - s);
    if (alen == 0 || alen >= sizeof(buf)) {
        return -1;
    }
    p = slash + 1;
    if (*p == '\0') {
        return -1;
    }
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        prefix = prefix * 10 + (uint32_t)(*p - '0');
        if (prefix > 128) {
            return -1;
        }
    }
    memcpy(buf, s, alen);
    buf[alen] = '\0';
    if (inet_pton(AF_INET, buf, out->addr) == 1) {
        if (prefix > 32) {
            return -1;
        }
        out->is_v6 = 0;
    } else if (inet_pton(AF_INET6, buf, out->addr) == 1) {
        if (prefix > 128) {
            return -1;
        }
        out->is_v6 = 1;
    } else {
        return -1;
    }
    out->prefix = (uint8_t)prefix;
    out->match_all = 0;
    return 0;
}

int mieru_egress_add_rule(mieru_egress_t *eg,
                          const char *const *cidrs, size_t n_cidrs,
                          const char *const *domains, size_t n_domains,
                          mieru_egress_action_t action,
                          const char *const *proxy_names,
                          size_t n_proxy_names) {
    egress_rule_t tmp;
    egress_rule_t *rules;
    size_t i;

    memset(&tmp, 0, sizeof(tmp));
    if (eg == NULL || (cidrs == NULL && n_cidrs > 0) ||
        (domains == NULL && n_domains > 0) ||
        (proxy_names == NULL && n_proxy_names > 0)) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    if (action != MIERU_EGRESS_PROXY && action != MIERU_EGRESS_DIRECT &&
        action != MIERU_EGRESS_REJECT) {
        return MIERU_EGRESS_ERR_INVALID;
    }
    /* 对齐 ValidateServerConfigPatch 5.3：PROXY 必须带非空且已定义
     * 的代理名单；非 PROXY 不得带代理名单。 */
    if (action == MIERU_EGRESS_PROXY) {
        if (n_proxy_names == 0) {
            return MIERU_EGRESS_ERR_INVALID;
        }
        for (i = 0; i < n_proxy_names; i++) {
            if (proxy_names[i] == NULL ||
                find_proxy(eg, proxy_names[i]) == NULL) {
                return MIERU_EGRESS_ERR_NAME;
            }
        }
    } else if (n_proxy_names > 0) {
        return MIERU_EGRESS_ERR_INVALID;
    }

    /* CIDR 列表（对齐 5.1："*" 或可解析 CIDR）。 */
    if (n_cidrs > 0) {
        tmp.cidrs = malloc(n_cidrs * sizeof(*tmp.cidrs));
        if (tmp.cidrs == NULL) {
            return MIERU_EGRESS_ERR_NOMEM;
        }
        for (i = 0; i < n_cidrs; i++) {
            if (cidrs[i] == NULL) {
                goto invalid;
            }
            if (strcmp(cidrs[i], "*") == 0) {
                tmp.cidrs[i].match_all = 1;
                tmp.cidrs[i].is_v6 = 0;
                tmp.cidrs[i].prefix = 0;
                memset(tmp.cidrs[i].addr, 0, sizeof(tmp.cidrs[i].addr));
            } else if (parse_cidr(cidrs[i], &tmp.cidrs[i]) != 0) {
                goto invalid;
            }
        }
        tmp.n_cidrs = n_cidrs;
    }

    /* 域名列表（对齐 5.2：非空、不以 '.' 开头/结尾；"*" 合法），
     * 校验通过后按 normalize_name 转为 ASCII 小写存储。 */
    if (n_domains > 0) {
        tmp.domains = calloc(n_domains, sizeof(*tmp.domains));
        if (tmp.domains == NULL) {
            rule_reset(&tmp);
            return MIERU_EGRESS_ERR_NOMEM;
        }
        /* calloc 成功后立即登记 n_domains：校验失败走 goto invalid
         * 时也由 rule_reset 释放已 strdup 的前缀；尾部未填充槽位
         * 为 calloc 零值，free(NULL) 安全。 */
        tmp.n_domains = n_domains;
        for (i = 0; i < n_domains; i++) {
            char norm[MIERU_DNS_NAME_MAX + 1];
            size_t dl, nlen;
            if (domains[i] == NULL) {
                goto invalid;
            }
            dl = strlen(domains[i]);
            if (dl == 0 || dl > MIERU_DNS_NAME_MAX ||
                domains[i][0] == '.' || domains[i][dl - 1] == '.') {
                goto invalid;
            }
            /* 尾部 '.' 已被拒绝，normalize_name 等价于纯 ASCII 小写。 */
            nlen = normalize_name(domains[i], dl, norm);
            norm[nlen] = '\0';
            tmp.domains[i] = xstrdup(norm);
            if (tmp.domains[i] == NULL) {
                rule_reset(&tmp);
                return MIERU_EGRESS_ERR_NOMEM;
            }
        }
    }

    if (n_proxy_names > 0) {
        tmp.proxy_names = calloc(n_proxy_names, sizeof(*tmp.proxy_names));
        if (tmp.proxy_names == NULL) {
            rule_reset(&tmp);
            return MIERU_EGRESS_ERR_NOMEM;
        }
        for (i = 0; i < n_proxy_names; i++) {
            tmp.proxy_names[i] = xstrdup(proxy_names[i]);
            if (tmp.proxy_names[i] == NULL) {
                tmp.n_proxy_names = i;
                rule_reset(&tmp);
                return MIERU_EGRESS_ERR_NOMEM;
            }
        }
        tmp.n_proxy_names = n_proxy_names;
    }
    tmp.action = action;

    if (eg->n_rules == eg->cap_rules) {
        size_t ncap = eg->cap_rules == 0 ? 4 : eg->cap_rules * 2;
        rules = realloc(eg->rules, ncap * sizeof(*rules));
        if (rules == NULL) {
            rule_reset(&tmp);
            return MIERU_EGRESS_ERR_NOMEM;
        }
        eg->rules = rules;
        eg->cap_rules = ncap;
    }
    eg->rules[eg->n_rules++] = tmp;
    return MIERU_EGRESS_OK;

invalid:
    rule_reset(&tmp);
    return MIERU_EGRESS_ERR_INVALID;
}

/* ------------------------------------------------------------------ */
/* 决策                                                                */
/* ------------------------------------------------------------------ */

/* 把 IP 目标的文本还原为二进制。返回字节数（4/16），0 = 解析失败。
 * 输入用 host_len 定界复制到本地缓冲再调 inet_pton：IP 目标的
 * host 按契约 NUL 终止，但结构体可被调用方手构，这里不依赖该契约
 * （host_len > 39 必非合法 IP 文本，直接失败）。
 * v4-mapped 归一（对齐 Go net.IP.To4 在 IPNet.Contains 中的行为）：
 *   - 本模块 socks 解析器把 v4-mapped IPv6 文本化为点分十进制
 *     （atyp 仍为 IPV6，见 mieru_socks.c fmt_ipv6），AF_INET6 解析
 *     失败后按 v4 再试；
 *   - 十六进制形态 "::ffff:a.b.c.d"（手构请求）解析成功后再按
 *     前 12 字节前缀归一为 4 字节。 */
static size_t parse_target_ip(const mieru_socks_request_t *req,
                              uint8_t out[16]) {
    static const uint8_t v4mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };
    char buf[40];

    if (req->host_len == 0 || req->host_len >= sizeof(buf)) {
        return 0;
    }
    memcpy(buf, req->host, req->host_len);
    buf[req->host_len] = '\0';

    if (req->atyp == MIERU_ADDR_IPV4) {
        return inet_pton(AF_INET, buf, out) == 1 ? 4 : 0;
    }
    /* MIERU_ADDR_IPV6 */
    if (inet_pton(AF_INET6, buf, out) == 1) {
        if (memcmp(out, v4mapped_prefix, 12) == 0) {
            memmove(out, out + 12, 4);
            return 4;
        }
        return 16;
    }
    return inet_pton(AF_INET, buf, out) == 1 ? 4 : 0;
}

/* CIDR 匹配。iplen == 0（IP 文本解析失败）时恒不命中——包括 "*"
 * （该情形在 Go 中不可能出现：目标是构造期保证的二进制 IP；
 * 这里选择 fail 到默认动作而非误判）。 */
static int cidr_match(const egress_cidr_t *c, const uint8_t *ip,
                      size_t iplen) {
    size_t clen, full, i;

    if (c->match_all) {
        return iplen > 0;
    }
    clen = c->is_v6 != 0 ? 16 : 4;
    /* 族长度门对齐 Go Contains：v4 目标先经 To4 归一（见
     * parse_target_ip），余下长度不符即不命中。 */
    if (iplen == 0 || clen != iplen) {
        return 0;
    }
    full = c->prefix / 8;
    for (i = 0; i < full; i++) {
        if (ip[i] != c->addr[i]) {
            return 0;
        }
    }
    if (c->prefix % 8 != 0) {
        uint8_t mask = (uint8_t)(0xffu << (8 - c->prefix % 8));
        if ((ip[full] & mask) != (c->addr[full] & mask)) {
            return 0;
        }
    }
    return 1;
}

/* 域名匹配（对齐上游规范化后的 matchEgressRule 域名分支，取
 * NormalizeDomainName 的 ASCII 实用子集）：
 *   - 规则域名 d 在 add_rule 时已存为 ASCII 小写；
 *   - d == "*" 先判，命中所有非空原始域名目标（包括 "."）；
 *   - 其余规则先去除目标至多一个尾部 '.' 得到有效长度 eff_len，
 *     再做 ASCII 大小写不敏感的精确或带点标签边界后缀比较。
 * 全程零拷贝、严格按长度比较（可含内嵌 NUL），不写入固定栈缓冲；
 * 调用方须保证 host[0..host_len) 有效（mieru_socks_request_t 为 256 字节）。 */
static int domain_match(const char *d, const char *host,
                        size_t host_len) {
    size_t dl = strlen(d);
    size_t eff_len = host_len;
    size_t off, i;

    if (dl == 1 && d[0] == '*') {
        return 1;
    }
    if (eff_len > 0 && host[eff_len - 1] == '.') {
        eff_len--;
    }
    if (eff_len == dl) {
        off = 0;
    } else if (eff_len > dl && host[eff_len - dl - 1] == '.') {
        off = eff_len - dl;
    } else {
        return 0;
    }
    for (i = 0; i < dl; i++) {
        unsigned char ch = (unsigned char)host[off + i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (unsigned char)(ch - 'A' + 'a');
        }
        if (ch != (unsigned char)d[i]) {
            return 0;
        }
    }
    return 1;
}

void mieru_egress_decide(const mieru_egress_t *eg,
                         const mieru_socks_request_t *req,
                         uint32_t rand32, mieru_egress_decision_t *out) {
    uint8_t ip[16];
    size_t iplen = 0;
    int is_ip_target = 0;
    size_t i;

    if (out == NULL) {
        return;
    }
    /* 无效输入回退 DIRECT（对齐 Go FindAction 头注释）。 */
    out->action = MIERU_EGRESS_DIRECT;
    out->proxy = NULL;
    out->socks5_reply = 0;
    if (eg == NULL || req == NULL) {
        return;
    }

    /* v1 仅 CONNECT；UDP_ASSOCIATE / BIND / 未知命令一律拒绝。
     * mieru 会话层 statusCode 表（pkg/protocol/metadata.go
     * 79-90）只有 0=OK / 1=QuotaExhausted，无拒绝码；对齐 Go 实际
     * 行为，拒绝经会话内 socks5 响应码 7（CommandNotSupported）
     * 传达（handler.go:58/117）。 */
    if (req->cmd != MIERU_SOCKS_CMD_CONNECT) {
        out->action = MIERU_EGRESS_REJECT;
        out->socks5_reply = MIERU_SOCKS5_REPLY_COMMAND_NOT_SUPPORTED;
        return;
    }

    if (req->atyp == MIERU_ADDR_IPV4 || req->atyp == MIERU_ADDR_IPV6) {
        is_ip_target = 1;
        iplen = parse_target_ip(req, ip);
    } else if (req->atyp == MIERU_ADDR_DOMAIN && req->host_len == 0) {
        /* 对齐 Go forwardToProxyAction：len(addr)==0 && domain==""
         * 提前 DIRECT（"*" 规则也不命中）。 */
        return;
    }

    /* 规则按添加顺序首命中生效（对齐 Go for range rules）。 */
    for (i = 0; i < eg->n_rules; i++) {
        const egress_rule_t *r = &eg->rules[i];
        int matched = 0;
        size_t j;

        if (is_ip_target) {
            for (j = 0; j < r->n_cidrs && !matched; j++) {
                matched = cidr_match(&r->cidrs[j], ip, iplen);
            }
        } else if (req->atyp == MIERU_ADDR_DOMAIN) {
            for (j = 0; j < r->n_domains && !matched; j++) {
                matched = domain_match(r->domains[j], req->host,
                                       req->host_len);
            }
        }
        if (!matched) {
            continue;
        }
        out->action = r->action;
        if (r->action == MIERU_EGRESS_PROXY) {
            /* 对齐 Go mrand.Intn 的选取语义；rand32 % n 存在模偏差
             * （上界 ~n/2^32），n 为代理个数（很小）时偏差可忽略，
             * 有意接受之而不做拒绝采样。add_rule 已保证
             * n_proxy_names > 0 且名字均已注册，find_proxy 理论
             * 不可达 NULL（保留 fail-closed 路径）。 */
            size_t idx = (size_t)(rand32 % (uint32_t)r->n_proxy_names);
            out->proxy = find_proxy(eg, r->proxy_names[idx]);
        } else if (r->action == MIERU_EGRESS_REJECT) {
            /* 对齐 socks5.go REJECT 分支：
             * Socks5ReplyNotAllowedByRuleSet。 */
            out->socks5_reply = MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET;
        }
        return;
    }

    /* 无命中 → 默认动作（对齐 Go：恒 DIRECT；本模块可配）。 */
    out->action = eg->default_action;
    if (out->action == MIERU_EGRESS_REJECT) {
        out->socks5_reply = MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET;
    }
}
