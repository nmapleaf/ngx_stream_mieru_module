/* Tests for src/mieru_egress.c：DNS 静态映射 + DIRECT/PROXY/REJECT
 * 出口规则决策。行为对齐 mieru v3.36 pkg/socks5/egress.go、
 * pkg/appctl/appctlcommon/dns.go、apis/common/dns.go（语义逐条见
 * src/mieru_egress.h 头注释）。
 * main() returns non-zero on failure. */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include "../src/mieru_egress.h"

static int failures = 0;

static void check_int(const char *name, int got, int want) {
    if (got != want) {
        printf("FAIL %s: got %d want %d\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_size(const char *name, size_t got, size_t want) {
    if (got != want) {
        printf("FAIL %s: got %zu want %zu\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_str(const char *name, const char *got, const char *want) {
    int ok;
    if (got == NULL || want == NULL) {
        ok = (got == want);
    } else {
        ok = (strcmp(got, want) == 0);
    }
    if (!ok) {
        printf("FAIL %s: got %s want %s\n", name,
               got ? got : "(null)", want ? want : "(null)");
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        size_t i;
        printf("FAIL %s\n  got  ", name);
        for (i = 0; i < len; i++) printf("%02x", got[i]);
        printf("\n  want ");
        for (i = 0; i < len; i++) printf("%02x", want[i]);
        printf("\n");
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

/* 构造请求结构体（绕过线上解析，直接填字段；host_len 显式传入以
 * 支持内嵌 NUL 用例）。 */
static mieru_socks_request_t mk_req(uint8_t cmd, uint8_t atyp,
                                    const char *host, size_t host_len,
                                    uint16_t port) {
    mieru_socks_request_t r;
    memset(&r, 0, sizeof(r));
    r.cmd = (mieru_socks_cmd_t)cmd;
    r.atyp = (mieru_addr_type_t)atyp;
    r.host_len = host_len;
    if (host_len > 0) {
        memcpy(r.host, host, host_len);
    }
    r.host[host_len] = '\0';
    r.port = port;
    return r;
}

static mieru_socks_request_t mk_conn(int atyp, const char *host) {
    return mk_req(MIERU_SOCKS_CMD_CONNECT, (uint8_t)atyp, host,
                  strlen(host), 443);
}

/* 便捷决策：返回 action，并可选输出 decision 本体。 */
static mieru_egress_action_t decide(const mieru_egress_t *eg,
                                    const mieru_socks_request_t *req,
                                    uint32_t rand32,
                                    mieru_egress_decision_t *out) {
    mieru_egress_decision_t d;
    mieru_egress_decide(eg, req, rand32, &d);
    if (out != NULL) {
        *out = d;
    }
    return d.action;
}

/* ------------------------------------------------------------------ */
/* DNS 静态映射                                                        */
/* ------------------------------------------------------------------ */

static void test_dns_map(void) {
    mieru_dns_map_t *m = mieru_dns_map_new();
    uint8_t addr[16];
    size_t len = 0;
    static const uint8_t want_v4[4] = {192, 0, 2, 1};
    static const uint8_t want_v6[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                        0, 0, 0, 0, 0, 0, 0, 1};
    static const char query_nul[] = "example.comXYZ";

    check_int("dns new nonnull", m != NULL, 1);

    /* 空表未命中；NULL 参数防御。 */
    check_int("dns empty miss", mieru_dns_map_lookup(m, "a.com", 5,
                                                     addr, &len), 0);
    check_int("dns null map miss", mieru_dns_map_lookup(NULL, "a.com", 5,
                                                        addr, &len), 0);
    check_int("dns null query miss", mieru_dns_map_lookup(m, NULL, 5,
                                                          addr, &len), 0);
    mieru_dns_map_free(NULL); /* NULL 安全 */

    /* 条目规范化：大小写不敏感存储；查询小写命中。 */
    check_int("dns add mixed case",
              mieru_dns_map_add(m, "Example.COM", "192.0.2.1"),
              MIERU_EGRESS_OK);
    check_int("dns lookup lower",
              mieru_dns_map_lookup(m, "example.com", 11, addr, &len), 1);
    check_size("dns lookup v4 len", len, 4);
    check_bytes("dns lookup v4 bytes", addr, want_v4, 4);
    /* 查询规范化：大写 + 一个尾部点。 */
    check_int("dns lookup upper+dot",
              mieru_dns_map_lookup(m, "EXAMPLE.COM.", 12, addr, &len), 1);
    /* 只去一个尾部点：两个尾部点规范化后仍带点，不命中。 */
    check_int("dns lookup two dots miss",
              mieru_dns_map_lookup(m, "example.com..", 13, addr, &len), 0);
    /* 精确匹配：子域/父域均不命中。 */
    check_int("dns subdomain miss",
              mieru_dns_map_lookup(m, "www.example.com", 15, addr, &len),
              0);
    check_int("dns parent miss",
              mieru_dns_map_lookup(m, "com", 3, addr, &len), 0);
    /* 长度语义：按 query_len 界定，不依赖 NUL 终止。 */
    check_int("dns lookup len-bounded",
              mieru_dns_map_lookup(m, query_nul, 11, addr, &len), 1);
    /* 规范化后为空（"."）→ 未命中。 */
    check_int("dns lookup dot miss",
              mieru_dns_map_lookup(m, ".", 1, addr, &len), 0);
    check_int("dns lookup empty miss",
              mieru_dns_map_lookup(m, "", 0, addr, &len), 0);

    /* 规范化后重复（对齐 TransformDNSHosts duplicate 检查）。 */
    check_int("dns dup normalized",
              mieru_dns_map_add(m, "EXAMPLE.com", "192.0.2.2"),
              MIERU_EGRESS_ERR_NAME);

    /* 非法条目（对齐 TransformDNSHosts 校验）。 */
    check_int("dns add leading dot",
              mieru_dns_map_add(m, ".example.com", "192.0.2.3"),
              MIERU_EGRESS_ERR_INVALID);
    check_int("dns add trailing dot",
              mieru_dns_map_add(m, "example2.com.", "192.0.2.3"),
              MIERU_EGRESS_ERR_INVALID);
    check_int("dns add bad ip",
              mieru_dns_map_add(m, "bad.example", "999.0.0.1"),
              MIERU_EGRESS_ERR_INVALID);
    check_int("dns add bad ip text",
              mieru_dns_map_add(m, "bad2.example", "not-an-ip"),
              MIERU_EGRESS_ERR_INVALID);
    check_int("dns add null name",
              mieru_dns_map_add(m, NULL, "192.0.2.3"),
              MIERU_EGRESS_ERR_INVALID);
    check_int("dns add null ip",
              mieru_dns_map_add(m, "x.example", NULL),
              MIERU_EGRESS_ERR_INVALID);

    /* IPv6 条目：16 字节存储返回。 */
    check_int("dns add v6",
              mieru_dns_map_add(m, "v6.example", "::1"),
              MIERU_EGRESS_OK);
    check_int("dns lookup v6",
              mieru_dns_map_lookup(m, "V6.EXAMPLE", 10, addr, &len), 1);
    check_size("dns lookup v6 len", len, 16);
    check_bytes("dns lookup v6 bytes", addr, want_v6, 16);

    /* 第二条 IPv4 条目共存。 */
    check_int("dns add second",
              mieru_dns_map_add(m, "other.example", "203.0.113.7"),
              MIERU_EGRESS_OK);
    check_int("dns first still hit",
              mieru_dns_map_lookup(m, "example.com", 11, addr, &len), 1);
    check_int("dns second hit",
              mieru_dns_map_lookup(m, "other.example", 13, addr, &len), 1);

    mieru_dns_map_free(m);
}

/* ------------------------------------------------------------------ */
/* 代理注册校验                                                        */
/* ------------------------------------------------------------------ */

static void test_proxy_validation(void) {
    mieru_egress_t *eg = mieru_egress_new();
    check_int("eg new nonnull", eg != NULL, 1);

    check_int("proxy ok",
              mieru_egress_add_proxy(eg, "wrap", "127.0.0.1", 6789,
                                     NULL, NULL),
              MIERU_EGRESS_OK);
    check_int("proxy dup name",
              mieru_egress_add_proxy(eg, "wrap", "127.0.0.2", 6789,
                                     NULL, NULL),
              MIERU_EGRESS_ERR_NAME);
    check_int("proxy empty name",
              mieru_egress_add_proxy(eg, "", "127.0.0.2", 6789,
                                     NULL, NULL),
              MIERU_EGRESS_ERR_INVALID);
    check_int("proxy null host",
              mieru_egress_add_proxy(eg, "p2", NULL, 6789, NULL, NULL),
              MIERU_EGRESS_ERR_INVALID);
    check_int("proxy empty host",
              mieru_egress_add_proxy(eg, "p2", "", 6789, NULL, NULL),
              MIERU_EGRESS_ERR_INVALID);
    check_int("proxy port 0",
              mieru_egress_add_proxy(eg, "p2", "127.0.0.2", 0,
                                     NULL, NULL),
              MIERU_EGRESS_ERR_INVALID);
    /* user/password 必须同时设置或同时为空（对齐 Go 校验）。 */
    check_int("proxy user w/o password",
              mieru_egress_add_proxy(eg, "p2", "127.0.0.2", 6789,
                                     "u", NULL),
              MIERU_EGRESS_ERR_INVALID);
    check_int("proxy password w/o user",
              mieru_egress_add_proxy(eg, "p2", "127.0.0.2", 6789,
                                     NULL, "p"),
              MIERU_EGRESS_ERR_INVALID);
    check_int("proxy empty user w/ password",
              mieru_egress_add_proxy(eg, "p2", "127.0.0.2", 6789,
                                     "", "p"),
              MIERU_EGRESS_ERR_INVALID);

    /* 认证代理注册成功；user/pass 内容经决策输出验证（见下文）。 */
    check_int("proxy with auth",
              mieru_egress_add_proxy(eg, "auth", "10.0.0.1", 1080,
                                     "alice", "secret"),
              MIERU_EGRESS_OK);

    mieru_egress_free(eg);
    mieru_egress_free(NULL); /* NULL 安全 */
}

/* ------------------------------------------------------------------ */
/* 规则配置校验                                                        */
/* ------------------------------------------------------------------ */

static void test_rule_validation(void) {
    mieru_egress_t *eg = mieru_egress_new();
    static const char *const one_proxy[] = {"wrap"};
    static const char *const bad_cidr[] = {"10.0.0/8"};
    static const char *const bad_cidr2[] = {"10.0.0.0/33"};
    static const char *const bad_cidr3[] = {"2001:db8::/129"};
    static const char *const bad_cidr4[] = {"10.0.0.0/x"};
    static const char *const ok_cidr[] = {"10.0.0.0/8"};
    static const char *const dot_lead[] = {".example.com"};
    static const char *const dot_trail[] = {"example.com."};
    static const char *const empty_dom[] = {""};
    static const char *const ok_dom[] = {"example.com"};
    static const char *const undef_proxy[] = {"ghost"};
    static const char *const multi_dom_dot[] = {"ok.example", ".bad"};
    static const char *const multi_dom_null[] = {"ok.example", NULL};

    check_int("rule: proxy must be registered first",
              mieru_egress_add_rule(eg, ok_cidr, 1, NULL, 0,
                                    MIERU_EGRESS_PROXY, one_proxy, 1),
              MIERU_EGRESS_ERR_NAME);
    check_int("add wrap",
              mieru_egress_add_proxy(eg, "wrap", "127.0.0.1", 6789,
                                     NULL, NULL),
              MIERU_EGRESS_OK);

    check_int("rule bad cidr short",
              mieru_egress_add_rule(eg, bad_cidr, 1, NULL, 0,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule bad cidr prefix33",
              mieru_egress_add_rule(eg, bad_cidr2, 1, NULL, 0,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule bad cidr v6 prefix129",
              mieru_egress_add_rule(eg, bad_cidr3, 1, NULL, 0,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule bad cidr mask text",
              mieru_egress_add_rule(eg, bad_cidr4, 1, NULL, 0,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule domain leading dot",
              mieru_egress_add_rule(eg, NULL, 0, dot_lead, 1,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule domain trailing dot",
              mieru_egress_add_rule(eg, NULL, 0, dot_trail, 1,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule domain empty",
              mieru_egress_add_rule(eg, NULL, 0, empty_dom, 1,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    /* 泄漏回归（修复轮 1）：多元素域名数组第 2 项非法（含首点或
     * NULL）时，错误路径必须一并释放已 strdup 的第 1 项。旧代码在
     * goto invalid 时 n_domains 仍为 0，rule_reset 漏放第 1 项，
     * ASan/LSan 下应报泄漏。 */
    check_int("rule multi-domain 2nd leading dot",
              mieru_egress_add_rule(eg, NULL, 0, multi_dom_dot, 2,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule multi-domain 2nd null",
              mieru_egress_add_rule(eg, NULL, 0, multi_dom_null, 2,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule invalid action",
              mieru_egress_add_rule(eg, ok_cidr, 1, NULL, 0,
                                    (mieru_egress_action_t)99, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule PROXY empty proxy_names",
              mieru_egress_add_rule(eg, ok_cidr, 1, NULL, 0,
                                    MIERU_EGRESS_PROXY, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule PROXY undefined proxy",
              mieru_egress_add_rule(eg, ok_cidr, 1, NULL, 0,
                                    MIERU_EGRESS_PROXY, undef_proxy, 1),
              MIERU_EGRESS_ERR_NAME);
    check_int("rule DIRECT with proxy_names",
              mieru_egress_add_rule(eg, ok_cidr, 1, NULL, 0,
                                    MIERU_EGRESS_DIRECT, one_proxy, 1),
              MIERU_EGRESS_ERR_INVALID);
    check_int("rule null cidr ptr with count",
              mieru_egress_add_rule(eg, NULL, 1, NULL, 0,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_ERR_INVALID);

    /* 合法规则：CIDR + 域名同条；空表规则合法（永不命中）。 */
    check_int("rule ok",
              mieru_egress_add_rule(eg, ok_cidr, 1, ok_dom, 1,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);
    check_int("rule empty lists ok",
              mieru_egress_add_rule(eg, NULL, 0, NULL, 0,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_OK);
    check_int("rule proxy ok",
              mieru_egress_add_rule(eg, NULL, 0, ok_dom, 1,
                                    MIERU_EGRESS_PROXY, one_proxy, 1),
              MIERU_EGRESS_OK);

    /* 默认动作设置。 */
    check_int("set default REJECT",
              mieru_egress_set_default(eg, MIERU_EGRESS_REJECT),
              MIERU_EGRESS_OK);
    check_int("set default PROXY invalid",
              mieru_egress_set_default(eg, MIERU_EGRESS_PROXY),
              MIERU_EGRESS_ERR_INVALID);
    check_int("set default invalid enum",
              mieru_egress_set_default(eg, (mieru_egress_action_t)42),
              MIERU_EGRESS_ERR_INVALID);

    mieru_egress_free(eg);
}

/* ------------------------------------------------------------------ */
/* CIDR 决策                                                           */
/* ------------------------------------------------------------------ */

static void test_cidr_decision(void) {
    mieru_egress_t *eg = mieru_egress_new();
    static const char *const r4[] = {"10.0.0.0/8"};
    static const char *const r6[] = {"2001:db8::/32"};
    mieru_socks_request_t req;
    mieru_egress_decision_t d;

    check_int("add v4 rule",
              mieru_egress_add_rule(eg, r4, 1, NULL, 0,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);
    check_int("add v6 rule",
              mieru_egress_add_rule(eg, r6, 1, NULL, 0,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);

    req = mk_conn(MIERU_ADDR_IPV4, "10.1.2.3");
    check_int("ipv4 cidr hit", decide(eg, &req, 0, &d),
              MIERU_EGRESS_REJECT);
    check_int("ipv4 cidr hit reply", d.socks5_reply,
              MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET);
    check_int("ipv4 cidr hit proxy null", d.proxy == NULL, 1);

    req = mk_conn(MIERU_ADDR_IPV4, "11.0.0.1");
    check_int("ipv4 cidr miss -> default DIRECT", decide(eg, &req, 0, &d),
              MIERU_EGRESS_DIRECT);
    check_int("default DIRECT reply 0", d.socks5_reply, 0);

    /* 边界：网络号与广播地址本身都在前缀内。 */
    req = mk_conn(MIERU_ADDR_IPV4, "10.0.0.0");
    check_int("ipv4 cidr network addr hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV4, "10.255.255.255");
    check_int("ipv4 cidr broadcast hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);

    req = mk_conn(MIERU_ADDR_IPV6, "2001:db8::1");
    check_int("ipv6 cidr hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV6, "2001:db9::1");
    check_int("ipv6 cidr miss", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);

    /* 跨族不命中（对齐 Go Contains 的长度门）。 */
    req = mk_conn(MIERU_ADDR_IPV6, "a00:101:203::"); /* 纯 v6 文本 */
    check_int("v6 target vs v4 cidr no match", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);

    mieru_egress_free(eg);

    /* v4-mapped IPv6 目标对齐 Go 的 To4 归一：可命中 v4 CIDR。
     * 两种形态都测：本模块 socks 解析器文本化 v4-mapped 后输出点分
     * 十进制（atyp 仍为 IPV6）；手写请求也可能给十六进制形态。 */
    eg = mieru_egress_new();
    check_int("add v4 rule (mapped test)",
              mieru_egress_add_rule(eg, r4, 1, NULL, 0,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV6, "10.1.2.3");
    check_int("v4-mapped as dotted (atyp v6) hits v4 cidr",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV6, "::ffff:10.1.2.3");
    check_int("v4-mapped hex form hits v4 cidr",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    /* 而 v6 CIDR 不命中 v4 目标（对齐 Go：v4 目标 To4 后长度不符）。 */
    mieru_egress_free(eg);

    eg = mieru_egress_new();
    check_int("add v6 mapped-form rule",
              mieru_egress_add_rule(eg, (const char *const[]){"::ffff:10.0.0.0/104"},
                                    1, NULL, 0, MIERU_EGRESS_REJECT,
                                    NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV4, "10.1.2.3");
    check_int("v4 target vs v6 cidr no match (Go To4 长度不符)",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    mieru_egress_free(eg);

    /* 非规范 CIDR（主机位非零）按掩码比较（对齐 net.ParseCIDR）。 */
    eg = mieru_egress_new();
    check_int("non-canonical cidr accepted",
              mieru_egress_add_rule(eg, (const char *const[]){"10.0.0.1/8"},
                                    1, NULL, 0, MIERU_EGRESS_REJECT,
                                    NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV4, "10.9.8.7");
    check_int("non-canonical cidr masked match",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    mieru_egress_free(eg);

    /* 全前缀与零前缀。 */
    eg = mieru_egress_new();
    check_int("add /32 and /0 rules",
              mieru_egress_add_rule(eg,
                                    (const char *const[]){"192.0.2.1/32"},
                                    1, NULL, 0, MIERU_EGRESS_REJECT,
                                    NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV4, "192.0.2.1");
    check_int("/32 exact hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV4, "192.0.2.2");
    check_int("/32 miss", decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    mieru_egress_free(eg);

    eg = mieru_egress_new();
    check_int("add 0.0.0.0/0",
              mieru_egress_add_rule(eg, (const char *const[]){"0.0.0.0/0"},
                                    1, NULL, 0, MIERU_EGRESS_REJECT,
                                    NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV4, "203.0.113.9");
    check_int("/0 matches any v4", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV6, "2001:db8::5");
    check_int("v4 /0 does not match v6", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    mieru_egress_free(eg);
}

/* ------------------------------------------------------------------ */
/* 域名后缀决策                                                        */
/* ------------------------------------------------------------------ */

static void test_domain_decision(void) {
    mieru_egress_t *eg = mieru_egress_new();
    static const char *const doms[] = {"example.com"};
    mieru_socks_request_t req;

    check_int("add domain rule",
              mieru_egress_add_rule(eg, NULL, 0, doms, 1,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);

    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com");
    check_int("domain exact hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "a.b.example.com");
    check_int("domain suffix hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "notexample.com");
    check_int("domain partial suffix miss", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "fooexample.com");
    check_int("domain nosubstring miss", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    /* 规范化：大小写不敏感 + 去除恰好一个尾部 '.'。 */
    req = mk_conn(MIERU_ADDR_DOMAIN, "EXAMPLE.COM");
    check_int("domain upper exact hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "ExAmPlE.cOm");
    check_int("domain mixed case exact hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com.");
    check_int("domain trailing dot hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "EXAMPLE.COM.");
    check_int("domain upper trailing dot hit", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "Sub.Example.COM.");
    check_int("domain mixed subdomain trailing dot hit",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "sub.EXAMPLE.COM.");
    check_int("domain mixed sub2 trailing dot hit",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    /* 只去一个尾部点，双点规范化后仍带尾点，不命中。 */
    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com..");
    check_int("domain double trailing dot miss", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "EXAMPLE.COM..");
    check_int("domain upper double trailing dot miss",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "NOTEXAMPLE.COM.");
    check_int("domain partial suffix upper dot miss",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, ".");
    check_int("dot domain misses normal rule", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    /* 域名规则对 IP 目标不可见。 */
    req = mk_conn(MIERU_ADDR_IPV4, "93.184.216.34");
    check_int("domain rule invisible to ip target",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    /* 内嵌 NUL：按 host_len 精确比较，不得提前截断命中。 */
    req = mk_req(MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN,
                 "example.com\0evil", 16, 443);
    check_int("domain embedded NUL no exact match",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    req = mk_req(MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN,
                 "EXAMPLE.COM\0evil", 16, 443);
    check_int("domain upper embedded NUL no exact match",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    req = mk_req(MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN,
                 "a.example.com\0.evil", 19, 443);
    check_int("domain embedded NUL no suffix match",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);

    mieru_egress_free(eg);
}

static void test_domain_rule_normalization(void) {
    mieru_egress_t *eg = mieru_egress_new();
    mieru_socks_request_t req;

    check_int("add mixed-case domain rule",
              mieru_egress_add_rule(eg, NULL, 0,
                                    (const char *const[]){"ExAmPlE.CoM"}, 1,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com");
    check_int("mixed rule lower target exact",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "EXAMPLE.COM");
    check_int("mixed rule upper target exact",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "WWW.Example.Com");
    check_int("mixed rule mixed subdomain",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "www.example.com.");
    check_int("mixed rule lower subdomain dot",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com..");
    check_int("mixed rule double dot miss",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);

    /* 手工构造 host_len=256（> MIERU_DNS_NAME_MAX）且不写 NUL：
     * 验证零拷贝逐字节比较小写化不依赖固定栈缓冲，也不越界。
     * 直接填 req.host[0..255]，避开 mk_req 的 host[host_len] 写入。 */
    memset(&req, 0, sizeof(req));
    req.cmd = MIERU_SOCKS_CMD_CONNECT;
    req.atyp = MIERU_ADDR_DOMAIN;
    req.port = 443;
    req.host_len = 256;
    memset(req.host, 'A', 256);
    memcpy(req.host + 256 - 11, "EXAMPLE.COM", 11);
    check_int("overlong label without dot boundary miss",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    req.host[256 - 12] = '.';
    check_int("overlong label with dot boundary hit",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);

    mieru_egress_free(eg);
}

/* ------------------------------------------------------------------ */
/* 通配与规则顺序                                                      */
/* ------------------------------------------------------------------ */

static void test_wildcard_and_order(void) {
    mieru_egress_t *eg = mieru_egress_new();
    mieru_socks_request_t req;

    /* "*" 语义（对齐 Go：精确串 "*" 才是通配；ipRanges 的 "*" 只对
     * IP 目标生效，domainNames 的 "*" 只对域名目标生效）。 */
    check_int("add ip-star rule",
              mieru_egress_add_rule(eg, (const char *const[]){"*"}, 1,
                                    NULL, 0, MIERU_EGRESS_REJECT,
                                    NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV4, "203.0.113.1");
    check_int("ip star matches v4", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV6, "2001:db8::1");
    check_int("ip star matches v6", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com");
    check_int("ip star does not match domain",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    mieru_egress_free(eg);

    eg = mieru_egress_new();
    check_int("add domain-star rule",
              mieru_egress_add_rule(eg, NULL, 0,
                                    (const char *const[]){"*"}, 1,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_DOMAIN, "anything.example");
    check_int("domain star matches", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, ".");
    check_int("domain star matches single dot", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "EXAMPLE.COM.");
    check_int("domain star matches normalized domain",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_IPV4, "203.0.113.1");
    check_int("domain star does not match ip",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    /* 空域名目标：对齐 Go 提前 DIRECT，"*" 也不命中。 */
    req = mk_req(MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN, "", 0, 443);
    check_int("empty domain target DIRECT despite star",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    /* "x.*" 不是通配，按字面匹配。 */
    mieru_egress_free(eg);

    eg = mieru_egress_new();
    check_int("add literal x.* rule",
              mieru_egress_add_rule(eg, NULL, 0,
                                    (const char *const[]){"x.*"}, 1,
                                    MIERU_EGRESS_REJECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_DOMAIN, "x.*");
    check_int("literal x.* exact", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_REJECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "x.com");
    check_int("literal x.* no wildcard", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    mieru_egress_free(eg);

    /* 规则顺序：首命中生效（对齐 Go TestMatchEgressRule 结构）。 */
    eg = mieru_egress_new();
    check_int("add proxy cloudflare",
              mieru_egress_add_proxy(eg, "cloudflare", "127.0.0.1", 6789,
                                     NULL, NULL),
              MIERU_EGRESS_OK);
    check_int("rule1 192.168/16 DIRECT",
              mieru_egress_add_rule(eg,
                                    (const char *const[]){"192.168.0.0/16"},
                                    1, NULL, 0, MIERU_EGRESS_DIRECT,
                                    NULL, 0),
              MIERU_EGRESS_OK);
    check_int("rule2 google.com DIRECT",
              mieru_egress_add_rule(eg, NULL, 0,
                                    (const char *const[]){"google.com"}, 1,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_OK);
    check_int("rule3 star PROXY",
              mieru_egress_add_rule(eg, (const char *const[]){"*"}, 1,
                                    (const char *const[]){"*"}, 1,
                                    MIERU_EGRESS_PROXY,
                                    (const char *const[]){"cloudflare"}, 1),
              MIERU_EGRESS_OK);

    req = mk_req(MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV4,
                 "192.168.0.1", 11, 443);
    check_int("order: explicit ip rule first", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "a.google.com");
    check_int("order: explicit domain rule first",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "google.com");
    check_int("order: exact domain rule", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_DOMAIN, "evilgoogle.com");
    check_int("order: partial suffix falls to star rule",
              decide(eg, &req, 0, NULL), MIERU_EGRESS_PROXY);
    req = mk_conn(MIERU_ADDR_IPV4, "8.8.8.8");
    check_int("order: ip star rule", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_PROXY);
    req = mk_conn(MIERU_ADDR_DOMAIN, "example.com");
    check_int("order: domain star rule", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_PROXY);
    mieru_egress_free(eg);
}

/* ------------------------------------------------------------------ */
/* PROXY 决策与代理选择                                                */
/* ------------------------------------------------------------------ */

static void test_proxy_decision(void) {
    mieru_egress_t *eg = mieru_egress_new();
    mieru_socks_request_t req;
    mieru_egress_decision_t d;
    static const char *const two[] = {"p1", "p2"};

    check_int("add p1",
              mieru_egress_add_proxy(eg, "p1", "192.0.2.1", 1080,
                                     NULL, NULL),
              MIERU_EGRESS_OK);
    check_int("add p2 (auth)",
              mieru_egress_add_proxy(eg, "p2", "198.51.100.2", 2080,
                                     "alice", "secret"),
              MIERU_EGRESS_OK);
    check_int("add proxy rule",
              mieru_egress_add_rule(eg, NULL, 0,
                                    (const char *const[]){"example.com"}, 1,
                                    MIERU_EGRESS_PROXY, two, 2),
              MIERU_EGRESS_OK);

    req = mk_conn(MIERU_ADDR_DOMAIN, "www.example.com");
    check_int("proxy action", decide(eg, &req, 0, &d), MIERU_EGRESS_PROXY);
    check_int("proxy selected", d.proxy != NULL, 1);
    check_str("proxy p1 name", d.proxy->name, "p1");
    check_str("proxy p1 host", d.proxy->host, "192.0.2.1");
    check_int("proxy p1 port", d.proxy->port, 1080);
    check_int("proxy p1 no auth", d.proxy->user == NULL, 1);
    check_int("proxy p1 no password", d.proxy->password == NULL, 1);
    check_int("proxy action reply 0", d.socks5_reply, 0);

    /* rand32 取模选择第二个（对齐 Go mrand.Intn 均匀选取）。 */
    check_int("proxy select idx1", decide(eg, &req, 1, &d),
              MIERU_EGRESS_PROXY);
    check_str("proxy p2 name", d.proxy->name, "p2");
    check_str("proxy p2 host", d.proxy->host, "198.51.100.2");
    check_int("proxy p2 port", d.proxy->port, 2080);
    check_str("proxy p2 user", d.proxy->user, "alice");
    check_str("proxy p2 password", d.proxy->password, "secret");
    /* 大随机数取模仍落在候选内（0xffffffff %% 2 == 1）。 */
    check_int("proxy select big rand", decide(eg, &req, 0xffffffffu, &d),
              MIERU_EGRESS_PROXY);
    check_str("proxy big rand name", d.proxy->name, "p2");

    /* 非 PROXY 动作 proxy 恒为 NULL。 */
    check_int("add direct rule",
              mieru_egress_add_rule(eg, NULL, 0,
                                    (const char *const[]){"direct.example"},
                                    1, MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_DOMAIN, "direct.example");
    check_int("direct action", decide(eg, &req, 7, &d),
              MIERU_EGRESS_DIRECT);
    check_int("direct proxy null", d.proxy == NULL, 1);

    mieru_egress_free(eg);
}

/* ------------------------------------------------------------------ */
/* 命令字与默认动作                                                    */
/* ------------------------------------------------------------------ */

static void test_command_and_default(void) {
    mieru_egress_t *eg;
    mieru_socks_request_t req;
    mieru_egress_decision_t d;

    /* 空配置 = 全 DIRECT（v2 前瞻能力的默认姿态）。 */
    req = mk_conn(MIERU_ADDR_DOMAIN, "anything.com");
    check_int("null policy DIRECT",
              decide(NULL, &req, 0, &d), MIERU_EGRESS_DIRECT);
    check_int("null policy proxy null", d.proxy == NULL, 1);
    eg = mieru_egress_new();
    check_int("empty policy DIRECT", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    /* 防御：NULL req / NULL out。 */
    check_int("null req DIRECT", decide(eg, NULL, 0, &d),
              MIERU_EGRESS_DIRECT);
    mieru_egress_decide(eg, &req, 0, NULL); /* 不得崩溃 */
    mieru_egress_free(eg);

    /* 命令字：v1 仅 CONNECT；UDP_ASSOCIATE/BIND/未知一律 REJECT 7，
     * 即使存在匹配的 DIRECT 规则（命令检查先于规则评估）。 */
    eg = mieru_egress_new();
    check_int("add star direct rule",
              mieru_egress_add_rule(eg, (const char *const[]){"*"}, 1,
                                    (const char *const[]){"*"}, 1,
                                    MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_req(MIERU_SOCKS_CMD_UDP_ASSOCIATE, MIERU_ADDR_IPV4,
                 "203.0.113.1", 11, 443);
    check_int("udp associate reject", decide(eg, &req, 0, &d),
              MIERU_EGRESS_REJECT);
    check_int("udp associate reply 7", d.socks5_reply,
              MIERU_SOCKS5_REPLY_COMMAND_NOT_SUPPORTED);
    req = mk_req(2, MIERU_ADDR_IPV4, "203.0.113.1", 11, 443); /* BIND */
    check_int("bind reject", decide(eg, &req, 0, &d), MIERU_EGRESS_REJECT);
    check_int("bind reply 7", d.socks5_reply,
              MIERU_SOCKS5_REPLY_COMMAND_NOT_SUPPORTED);
    req = mk_req(0x40, MIERU_ADDR_IPV4, "203.0.113.1", 11, 443); /* 未知 */
    check_int("unknown cmd reject", decide(eg, &req, 0, &d),
              MIERU_EGRESS_REJECT);
    check_int("unknown cmd reply 7", d.socks5_reply,
              MIERU_SOCKS5_REPLY_COMMAND_NOT_SUPPORTED);
    req = mk_conn(MIERU_ADDR_IPV4, "203.0.113.1");
    check_int("connect still direct", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    mieru_egress_free(eg);

    /* 可配默认动作兜底：无命中 → REJECT。 */
    eg = mieru_egress_new();
    check_int("set default reject",
              mieru_egress_set_default(eg, MIERU_EGRESS_REJECT),
              MIERU_EGRESS_OK);
    check_int("add narrow rule",
              mieru_egress_add_rule(eg,
                                    (const char *const[]){"10.0.0.0/8"}, 1,
                                    NULL, 0, MIERU_EGRESS_DIRECT, NULL, 0),
              MIERU_EGRESS_OK);
    req = mk_conn(MIERU_ADDR_IPV4, "10.2.3.4");
    check_int("rule hit overrides default", decide(eg, &req, 0, NULL),
              MIERU_EGRESS_DIRECT);
    req = mk_conn(MIERU_ADDR_IPV4, "192.0.2.1");
    check_int("default REJECT fallback", decide(eg, &req, 0, &d),
              MIERU_EGRESS_REJECT);
    check_int("default REJECT reply 2", d.socks5_reply,
              MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET);
    mieru_egress_free(eg);
}

static void test_ip_precheck_helpers(void) {
    static const struct { const char *ip; mieru_ip_class_t cls; } cases[] = {
        {"10.0.0.1", MIERU_IP_PRIVATE}, {"172.16.0.1", MIERU_IP_PRIVATE},
        {"172.31.255.255", MIERU_IP_PRIVATE}, {"172.32.0.1", MIERU_IP_PUBLIC},
        {"192.168.1.1", MIERU_IP_PRIVATE}, {"169.254.1.1", MIERU_IP_PUBLIC},
        {"127.0.0.1", MIERU_IP_LOOPBACK}, {"127.255.255.255", MIERU_IP_LOOPBACK},
        {"fc00::1", MIERU_IP_PRIVATE}, {"fd00::1", MIERU_IP_PRIVATE},
        {"fe80::1", MIERU_IP_PUBLIC}, {"::1", MIERU_IP_LOOPBACK},
        {"8.8.8.8", MIERU_IP_PUBLIC}, {"::ffff:127.0.0.1", MIERU_IP_LOOPBACK},
        {"::ffff:10.0.0.1", MIERU_IP_PRIVATE}, {"::ffff:169.254.1.1", MIERU_IP_PUBLIC},
        {"::", MIERU_IP_PUBLIC}, {"0.0.0.0", MIERU_IP_PUBLIC}
    };
    static const struct {
        const char *name;
        size_t len;
        int hit;
        int v4;
    } names[] = {
        {"localhost", 0, 1, 1},
        {"localhost4", 0, 1, 1},
        {"localhost.localdomain", 0, 1, 1},
        {"localhost4.localdomain4", 0, 1, 1},
        {"localhost6", 0, 1, 0},
        {"ip6-localhost", 0, 1, 0},
        {"ip6-loopback", 0, 1, 0},
        {"localhost6.localdomain6", 0, 1, 0},
        {"LocalHost", 0, 1, 1},
        {"localhost.", 0, 1, 1},
        {"LOCALHOST.", 0, 1, 1},
        {"IP6-LOCALHOST.", 0, 1, 0},
        {"localhost..", 0, 0, 0},
        {"mylocalhost", 0, 0, 0},
        {"localhost\0evil", 14, 0, 0}
    };
    static char long_host[MIERU_DNS_NAME_MAX + 1];
    uint8_t ip[16], want[16];
    size_t i, len;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        len = strchr(cases[i].ip, ':') ? 16 : 4;
        check_int("classification parse", inet_pton(len == 4 ? AF_INET : AF_INET6,
                                                   cases[i].ip, ip), 1);
        check_int(cases[i].ip, mieru_egress_ip_classify(ip, len), cases[i].cls);
    }
    check_int("classification bad length", mieru_egress_ip_classify(ip, 3), MIERU_IP_PUBLIC);
    check_int("classification NULL", mieru_egress_ip_classify(NULL, 16), MIERU_IP_PUBLIC);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        len = 99;
        memset(ip, 0xab, sizeof(ip));
        check_int(names[i].name, mieru_egress_wellknown_local(
                    (const uint8_t *) names[i].name,
                    names[i].len != 0 ? names[i].len : strlen(names[i].name),
                    ip, &len), names[i].hit);
        if (names[i].hit) {
            check_size("local mapped length", len, names[i].v4 ? 4 : 16);
            memset(want, 0, sizeof(want));
            if (names[i].v4) want[0] = 127;
            want[len - 1] = 1;
            check_bytes("local mapped bytes", ip, want, len);
        } else {
            check_size("local miss leaves length", len, 99);
            check_int("local miss leaves buffer", ip[0], 0xab);
        }
    }
    memset(long_host, 'a', sizeof(long_host));
    len = 99;
    check_int("local NULL host", mieru_egress_wellknown_local(
                NULL, 9, ip, &len), 0);
    check_int("local empty host", mieru_egress_wellknown_local(
                (const uint8_t *) "localhost", 0, ip, &len), 0);
    check_int("local overlong host", mieru_egress_wellknown_local(
                (const uint8_t *) long_host, sizeof(long_host), ip, &len), 0);
}

int main(void) {
    test_ip_precheck_helpers();
    test_dns_map();
    test_proxy_validation();
    test_rule_validation();
    test_cidr_decision();
    test_domain_decision();
    test_domain_rule_normalization();
    test_wildcard_and_order();
    test_proxy_decision();
    test_command_and_default();

    if (failures != 0) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all egress tests passed\n");
    return 0;
}
