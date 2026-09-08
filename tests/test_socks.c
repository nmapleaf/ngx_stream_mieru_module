/* Tests for src/mieru_socks.c against mieru v3.36 apis/model/socks.go
 * (Request.ReadFromSocks5, 约 57-76 行，含 "invalid version" 校验；
 * ReadSocks5Request 约 40-53 行本身不校验版本）and addr.go
 * (AddrSpec.ReadFromSocks5) semantics.
 * main() returns non-zero on failure. */
#include <stdio.h>
#include <string.h>
#include "../src/mieru_socks.h"

static int failures = 0;

static void check_int(const char *name, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld want %ld\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_str(const char *name, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        printf("FAIL %s: got \"%s\" want \"%s\"\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

/* 解析成功用例的完整断言。 */
static void check_ok(const char *name, const uint8_t *in, size_t inlen,
                     int want_ret, mieru_socks_cmd_t want_cmd,
                     mieru_addr_type_t want_atyp, const char *want_host,
                     uint16_t want_port) {
    mieru_socks_request_t req;
    int ret;
    char sub[160];

    memset(&req, 0xAA, sizeof(req)); /* 毒化：确认 out 被完整填充 */
    ret = mieru_socks_read_request(in, inlen, &req);
    snprintf(sub, sizeof(sub), "%s ret", name);
    check_int(sub, ret, want_ret);
    if (ret < 0) {
        return;
    }
    snprintf(sub, sizeof(sub), "%s cmd", name);
    check_int(sub, req.cmd, want_cmd);
    snprintf(sub, sizeof(sub), "%s atyp", name);
    check_int(sub, req.atyp, want_atyp);
    snprintf(sub, sizeof(sub), "%s host", name);
    check_str(sub, req.host, want_host);
    /* host_len：IPv4/IPv6 文本与无内嵌 NUL 的 FQDN 均 == strlen。 */
    snprintf(sub, sizeof(sub), "%s host_len", name);
    check_int(sub, (long)req.host_len, (long)strlen(want_host));
    snprintf(sub, sizeof(sub), "%s port", name);
    check_int(sub, req.port, want_port);
}

/* 截断前缀：所有严格前缀必须返回 NEED_MORE，不得误解析/崩溃。 */
static void check_prefixes(const char *name, const uint8_t *in,
                           size_t full_len) {
    size_t n;
    for (n = 0; n < full_len; n++) {
        mieru_socks_request_t req;
        int ret = mieru_socks_read_request(in, n, &req);
        if (ret != MIERU_SOCKS_ERR_NEED_MORE) {
            printf("FAIL %s prefix[%zu]: got %d want %d (NEED_MORE)\n",
                   name, n, ret, MIERU_SOCKS_ERR_NEED_MORE);
            failures++;
            return;
        }
    }
    printf("ok   %s prefixes[0..%zu) all NEED_MORE\n", name, full_len);
}

/* 格式错误：除返回码外，头文件承诺"失败时 out 不变"，用独立
 * snapshot（同模式填充，避免结构体赋值不复制填充字节的未指定
 * 行为）逐字节 memcmp 验证整个对象未被修改。 */
static void check_malformed(const char *name, const uint8_t *in,
                            size_t inlen) {
    mieru_socks_request_t req, snapshot;
    int ret;
    char sub[160];
    memset(&req, 0xAA, sizeof(req));
    memset(&snapshot, 0xAA, sizeof(snapshot));
    ret = mieru_socks_read_request(in, inlen, &req);
    snprintf(sub, sizeof(sub), "%s ret", name);
    check_int(sub, ret, MIERU_SOCKS_ERR_MALFORMED);
    snprintf(sub, sizeof(sub), "%s out-untouched", name);
    check_int(sub, memcmp(&req, &snapshot, sizeof(req)), 0);
}

/* ---------- socks5 响应序列化（mieru_socks_write_reply）----------
 * 对齐 Go Response.WriteToSocks5 + AddrSpec.WriteToSocks5：
 * [0x05, reply, 0x00] + 绑定地址（IPv4 10 字节 / IPv6 22 字节）。 */

static void check_reply(const char *name, uint8_t reply, int family,
                        const uint8_t *addr, uint16_t port,
                        const uint8_t *want, size_t want_len) {
    uint8_t out[MIERU_SOCKS5_REPLY_MAX_LEN];
    size_t outlen = 0xdead;
    char sub[160];
    int ret;

    memset(out, 0xAA, sizeof(out)); /* 毒化：确认恰好写 outlen 字节 */
    ret = mieru_socks_write_reply(reply, family, addr, port,
                                  out, sizeof(out), &outlen);
    snprintf(sub, sizeof(sub), "%s ret", name);
    check_int(sub, ret, 0);
    snprintf(sub, sizeof(sub), "%s len", name);
    check_int(sub, (long)outlen, (long)want_len);
    if (ret == 0 && outlen == want_len && memcmp(out, want, want_len) != 0) {
        size_t i;
        printf("FAIL %s bytes: got", name);
        for (i = 0; i < outlen; i++) printf(" %02x", out[i]);
        printf(" want");
        for (i = 0; i < want_len; i++) printf(" %02x", want[i]);
        printf("\n");
        failures++;
    } else if (ret == 0 && outlen == want_len) {
        printf("ok   %s bytes\n", name);
    }
    /* 越界写检查：out[want_len..sizeof(out)) 的毒化字节必须全部保持
     * 0xAA——仅查最后一字节无法发现发生在中间位置的越界写。 */
    if (ret == 0) {
        size_t i;
        int tail_ok = 1;
        for (i = want_len; i < sizeof(out); i++) {
            if (out[i] != 0xAA) {
                tail_ok = 0;
                break;
            }
        }
        snprintf(sub, sizeof(sub), "%s tail-poison[%zu..%zu)", name,
                 want_len, sizeof(out));
        check_int(sub, tail_ok, 1);
    }
}

static void test_write_reply(void) {
    /* 成功 + IPv4 绑定 127.0.0.1:18080（对齐 Go handleConnect 成功路径，
     * bind = upstream 连接本地地址）。 */
    static const uint8_t ip4_loopback[4] = {127, 0, 0, 1};
    static const uint8_t want_v4[10] = {
        5, 0, 0, 1, 127, 0, 0, 1, 0x46, 0xa0
    };
    /* 成功 + IPv6 绑定 ::1:8080。 */
    static const uint8_t ip6_loopback[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const uint8_t want_v6[22] = {
        5, 0, 0, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x1f, 0x90
    };
    /* v4-mapped IPv6 ::ffff:10.0.0.1:443 → Go To4() 折叠为 IPv4 形式。 */
    static const uint8_t ip6_v4mapped[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1
    };
    static const uint8_t want_v4mapped[10] = {
        5, 0, 0, 1, 10, 0, 0, 1, 0x01, 0xbb
    };
    /* 零绑定（family 0，对齐 Go zeroBindAddr）：失败码 2 + 0.0.0.0:0。 */
    static const uint8_t want_zero[10] = {
        5, 2, 0, 1, 0, 0, 0, 0, 0, 0
    };

    check_reply("reply-v4", 0, 4, ip4_loopback, 18080,
                want_v4, sizeof(want_v4));
    check_reply("reply-v6", 0, 6, ip6_loopback, 8080,
                want_v6, sizeof(want_v6));
    check_reply("reply-v4mapped", 0, 6, ip6_v4mapped, 443,
                want_v4mapped, sizeof(want_v4mapped));
    check_reply("reply-zero-bind", 2, 0, NULL, 0,
                want_zero, sizeof(want_zero));
    /* 零绑定忽略调用方传入的地址与端口（地址可能无意义）。 */
    check_reply("reply-zero-bind-ignores-addr", 2, 0, ip4_loopback, 1234,
                want_zero, sizeof(want_zero));

    /* 失败路径：缓冲不足、NULL、非法 family；均不写任何字节。
     * 每次调用前重新毒化，调用后整个输出缓冲与毒化快照逐字节 memcmp
     * （仅查 out[0] 无法发现发生在缓冲中部的越界写）。 */
    {
        uint8_t out[MIERU_SOCKS5_REPLY_MAX_LEN];
        uint8_t snap[MIERU_SOCKS5_REPLY_MAX_LEN];
        size_t outlen;

        memset(snap, 0xAA, sizeof(snap));

        memset(out, 0xAA, sizeof(out));
        outlen = 0;
        check_int("reply-small-buffer", mieru_socks_write_reply(
                      0, 4, ip4_loopback, 80, out, 9, &outlen),
                  MIERU_SOCKS_ERR_MALFORMED);
        check_int("reply-small-buffer untouched",
                  memcmp(out, snap, sizeof(out)), 0);

        memset(out, 0xAA, sizeof(out));
        check_int("reply-small-buffer v6", mieru_socks_write_reply(
                      0, 6, ip6_loopback, 80, out, 21, &outlen),
                  MIERU_SOCKS_ERR_MALFORMED);
        check_int("reply-small-buffer-v6 untouched",
                  memcmp(out, snap, sizeof(out)), 0);

        check_int("reply-null-out", mieru_socks_write_reply(
                      0, 4, ip4_loopback, 80, NULL, sizeof(out), &outlen),
                  MIERU_SOCKS_ERR_MALFORMED);
        /* out 为 NULL 的用例无缓冲可比对，其余用例全部做快照比对。 */

        memset(out, 0xAA, sizeof(out));
        check_int("reply-null-outlen", mieru_socks_write_reply(
                      0, 4, ip4_loopback, 80, out, sizeof(out), NULL),
                  MIERU_SOCKS_ERR_MALFORMED);
        check_int("reply-null-outlen untouched",
                  memcmp(out, snap, sizeof(out)), 0);

        memset(out, 0xAA, sizeof(out));
        check_int("reply-v4-null-addr", mieru_socks_write_reply(
                      0, 4, NULL, 80, out, sizeof(out), &outlen),
                  MIERU_SOCKS_ERR_MALFORMED);
        check_int("reply-v4-null-addr untouched",
                  memcmp(out, snap, sizeof(out)), 0);

        memset(out, 0xAA, sizeof(out));
        check_int("reply-v6-null-addr", mieru_socks_write_reply(
                      0, 6, NULL, 80, out, sizeof(out), &outlen),
                  MIERU_SOCKS_ERR_MALFORMED);
        check_int("reply-v6-null-addr untouched",
                  memcmp(out, snap, sizeof(out)), 0);

        memset(out, 0xAA, sizeof(out));
        check_int("reply-bad-family", mieru_socks_write_reply(
                      0, 5, ip4_loopback, 80, out, sizeof(out), &outlen),
                  MIERU_SOCKS_ERR_MALFORMED);
        check_int("reply-bad-family untouched",
                  memcmp(out, snap, sizeof(out)), 0);

        /* 恰好够大的缓冲必须成功（边界）；outcap=10 之外的毒化字节
         * [10..sizeof(out)) 必须全部保持 0xAA。 */
        memset(out, 0xAA, sizeof(out));
        check_int("reply-exact-buffer", mieru_socks_write_reply(
                      0, 4, ip4_loopback, 18080, out, 10, &outlen), 0);
        check_int("reply-exact-buffer len", (long)outlen, 10);
        {
            size_t i;
            int tail_ok = 1;
            for (i = 10; i < sizeof(out); i++) {
                if (out[i] != 0xAA) {
                    tail_ok = 0;
                    break;
                }
            }
            check_int("reply-exact-buffer tail-poison", tail_ok, 1);
        }
    }
}

static void test_error_consumption(void) {
    uint8_t in[] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
    mieru_socks_request_t req, original;
    size_t used, n;
    int bad_version;
    memset(&original, 0xAA, sizeof(original));
    for (bad_version = 0; bad_version < 2; ++bad_version) {
        size_t boundary = bad_version ? 3 : 4;
        in[0] = bad_version ? 4 : 5;
        in[3] = 99;
        for (n = 0; n <= sizeof(in); ++n) {
            req = original;
            used = 999;
            check_int("ex invalid prefix status",
                      mieru_socks_read_request_ex(in, n, &req, &used),
                      n < boundary ? MIERU_SOCKS_ERR_NEED_MORE : MIERU_SOCKS_ERR_MALFORMED);
            check_int("ex invalid prefix consumption", used, n < boundary ? 0 : boundary);
            check_int("ex error leaves output intact", memcmp(&req, &original, sizeof(req)), 0);
        }
    }
    used = 999;
    check_int("ex NULL input", mieru_socks_read_request_ex(NULL, 10, &req, &used), -1);
    check_int("ex NULL input consumed nothing", used, 0);
    used = 999;
    check_int("ex NULL output", mieru_socks_read_request_ex(in, 10, NULL, &used), -1);
    check_int("ex NULL output consumed nothing", used, 0);
    in[0] = 5;
    in[3] = 1;
    used = 999;
    check_int("ex success", mieru_socks_read_request_ex(in, sizeof(in), &req, &used), 10);
    check_int("ex success clears error consumption", used, 0);
    check_int("ex optional counter", mieru_socks_read_request_ex(in, sizeof(in), &req, NULL), 10);
}

int main(void) {
    test_error_consumption();
    /* ---------- 合法用例 ---------- */

    /* IPv4 CONNECT 127.0.0.1:443 */
    static const uint8_t v4_connect[] = {
        5, 1, 0, 1, 127, 0, 0, 1, 0x01, 0xBB
    };
    check_ok("ipv4-connect", v4_connect, sizeof(v4_connect), 10,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV4, "127.0.0.1", 443);

    /* IPv4 UDP_ASSOCIATE 0.0.0.0:0 */
    static const uint8_t v4_udp[] = {
        5, 3, 0, 1, 0, 0, 0, 0, 0, 0
    };
    check_ok("ipv4-udp-associate", v4_udp, sizeof(v4_udp), 10,
             MIERU_SOCKS_CMD_UDP_ASSOCIATE, MIERU_ADDR_IPV4, "0.0.0.0", 0);

    /* IPv6 CONNECT 2001:db8::1:8080 */
    static const uint8_t v6_connect[] = {
        5, 1, 0, 4,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x1F, 0x90
    };
    check_ok("ipv6-connect", v6_connect, sizeof(v6_connect), 22,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV6, "2001:db8::1", 8080);

    /* IPv6 ::1（全零段在头部压缩） */
    static const uint8_t v6_loopback[] = {
        5, 1, 0, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0, 0
    };
    check_ok("ipv6-loopback", v6_loopback, sizeof(v6_loopback), 22,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV6, "::1", 0);

    /* IPv6 全零 → "::" */
    static const uint8_t v6_any[] = {
        5, 1, 0, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0
    };
    check_ok("ipv6-any", v6_any, sizeof(v6_any), 22,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV6, "::", 0);

    /* IPv6 v4-mapped ::ffff:192.0.2.1 → Go net.IP.String() 经 To4()
     * 输出点分十进制（atyp 仍报 IPV6）。 */
    static const uint8_t v6_mapped[] = {
        5, 1, 0, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1,
        0, 80
    };
    check_ok("ipv6-v4-mapped", v6_mapped, sizeof(v6_mapped), 22,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV6, "192.0.2.1", 80);

    /* IPv6 最长零段压缩；仅 >= 2 个分组的零段才压缩：
     * 1:0:0:2:0:0:0:3 → 后段 len 3 > 前段 len 2 → "1:0:0:2::3"。 */
    static const uint8_t v6_zeros[] = {
        5, 1, 0, 4,
        0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3,
        0, 1
    };
    check_ok("ipv6-longest-run", v6_zeros, sizeof(v6_zeros), 22,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV6, "1:0:0:2::3", 1);

    /* IPv6 等长零段取首个：1:0:0:2:0:0:3:4 两个零段长度均为 2，
     * 压缩第一个 → "1::2:0:0:3:4"（已用 Go net.IP.String() 对拍）。 */
    static const uint8_t v6_tie_zeros[] = {
        5, 1, 0, 4,
        0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 3, 0, 4,
        0, 1
    };
    check_ok("ipv6-tie-first-run", v6_tie_zeros, sizeof(v6_tie_zeros), 22,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV6, "1::2:0:0:3:4", 1);

    /* IPv6 单分组零段不压缩：1:0:2:3:4:5:6:7 原样输出。 */
    static const uint8_t v6_single_zero[] = {
        5, 1, 0, 4,
        0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7,
        0xff, 0xff
    };
    check_ok("ipv6-single-zero-group", v6_single_zero,
             sizeof(v6_single_zero), 22, MIERU_SOCKS_CMD_CONNECT,
             MIERU_ADDR_IPV6, "1:0:2:3:4:5:6:7", 65535);

    /* 域名 CONNECT example.com:80 */
    static const uint8_t fqdn_connect[] = {
        5, 1, 0, 3, 11,
        'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
        0, 80
    };
    check_ok("fqdn-connect", fqdn_connect, sizeof(fqdn_connect), 18,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN, "example.com", 80);

    /* 255 字节域名边界（1 字节长度字段上限）。 */
    {
        uint8_t big[4 + 1 + 255 + 2];
        char want_host[256];
        size_t i;
        big[0] = 5; big[1] = 1; big[2] = 0; big[3] = 3; big[4] = 255;
        for (i = 0; i < 255; i++) {
            big[5 + i] = (uint8_t)('a' + (i % 26));
            want_host[i] = (char)('a' + (i % 26));
        }
        want_host[255] = '\0';
        big[260] = 0xff; big[261] = 0xfe; /* port 65534 */
        check_ok("fqdn-255-boundary", big, sizeof(big), 262,
                 MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN, want_host,
                 65534);
        check_prefixes("fqdn-255-boundary", big, sizeof(big));
    }

    /* 空域名（长度 0）：Go 不拒绝，保持对齐。 */
    static const uint8_t fqdn_empty[] = { 5, 1, 0, 3, 0, 0, 53 };
    check_ok("fqdn-empty", fqdn_empty, sizeof(fqdn_empty), 7,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_DOMAIN, "", 53);

    /* FQDN 内嵌 NUL：对齐 Go string(fqdn) 原样保留全部声明字节，
     * 不拒绝、不截断；host_len 为权威长度，逐字节 memcmp 验证。 */
    {
        static const uint8_t nul_fqdn[] = {
            5, 1, 0, 3, 3, 'a', 0, 'b', 0, 80
        };
        static const char want_nul_host[] = { 'a', 0, 'b' };
        mieru_socks_request_t req;
        int ret;
        memset(&req, 0xAA, sizeof(req));
        ret = mieru_socks_read_request(nul_fqdn, sizeof(nul_fqdn), &req);
        check_int("fqdn-embedded-nul ret", ret, 10);
        check_int("fqdn-embedded-nul host_len", (long)req.host_len, 3);
        check_int("fqdn-embedded-nul host bytes",
                  memcmp(req.host, want_nul_host, 3), 0);
        check_int("fqdn-embedded-nul port", req.port, 80);
        check_prefixes("fqdn-embedded-nul", nul_fqdn, sizeof(nul_fqdn));
    }

    /* 保留字节非零：Go 不校验 header[2]，照常解析。 */
    static const uint8_t rsv_nonzero[] = {
        5, 1, 0xff, 1, 10, 0, 0, 8, 0, 22
    };
    check_ok("reserved-byte-ignored", rsv_nonzero, sizeof(rsv_nonzero), 10,
             MIERU_SOCKS_CMD_CONNECT, MIERU_ADDR_IPV4, "10.0.0.8", 22);

    /* 消费字节数：尾部多余字节属于后续流数据，不影响解析。 */
    {
        uint8_t trailing[12];
        mieru_socks_request_t req;
        int ret;
        memcpy(trailing, v4_connect, sizeof(v4_connect));
        trailing[10] = 0xde; trailing[11] = 0xad;
        ret = mieru_socks_read_request(trailing, sizeof(trailing), &req);
        check_int("trailing-bytes ret", ret, 10);
        check_str("trailing-bytes host", req.host, "127.0.0.1");
    }

    /* ---------- 截断前缀（每个合法用例的所有严格前缀） ---------- */
    check_prefixes("ipv4-connect", v4_connect, sizeof(v4_connect));
    check_prefixes("ipv4-udp-associate", v4_udp, sizeof(v4_udp));
    check_prefixes("ipv6-connect", v6_connect, sizeof(v6_connect));
    check_prefixes("fqdn-connect", fqdn_connect, sizeof(fqdn_connect));
    check_prefixes("fqdn-empty", fqdn_empty, sizeof(fqdn_empty));

    /* ---------- 拒绝语义 ---------- */

    /* 坏版本号（对齐 Go Request.ReadFromSocks5 的 "invalid
     * version"，socks.go 约 57-76 行；ReadSocks5Request 不校验版本）。 */
    {
        uint8_t bad4[10], bad6[10];
        memcpy(bad4, v4_connect, 10); bad4[0] = 4;
        memcpy(bad6, v4_connect, 10); bad6[0] = 6;
        check_malformed("version-4", bad4, sizeof(bad4));
        check_malformed("version-6", bad6, sizeof(bad6));
    }

    /* 任意命令字均解析成功并原样保留（对齐 Go：ReadSocks5Request /
     * Request.ReadFromSocks5 解析期不校验命令，只有 ToNetAddrSpec 才
     * 拒绝；CONNECT-only 决策在会话/egress 层，任务 9）。 */
    {
        uint8_t bind_[10], zero[10], maxc[10];
        mieru_socks_request_t req;
        memcpy(bind_, v4_connect, 10); bind_[1] = 2;   /* BIND */
        memcpy(zero, v4_connect, 10); zero[1] = 0;
        memcpy(maxc, v4_connect, 10); maxc[1] = 0xff;
        check_int("cmd-bind ret", mieru_socks_read_request(
                      bind_, sizeof(bind_), &req), 10);
        check_int("cmd-bind preserved", req.cmd, 2);
        check_str("cmd-bind host", req.host, "127.0.0.1");
        check_int("cmd-zero ret", mieru_socks_read_request(
                      zero, sizeof(zero), &req), 10);
        check_int("cmd-zero preserved", req.cmd, 0);
        check_int("cmd-0xff ret", mieru_socks_read_request(
                      maxc, sizeof(maxc), &req), 10);
        check_int("cmd-0xff preserved", req.cmd, 255);
        /* 未知命令的截断输入仍是 NEED_MORE 而非 MALFORMED。 */
        check_prefixes("cmd-bind", bind_, sizeof(bind_));
    }

    /* 非法地址类型（对齐 Go ErrUnrecognizedAddrType）。 */
    {
        uint8_t t0[10], t2[10], t5[10];
        memcpy(t0, v4_connect, 10); t0[3] = 0;
        memcpy(t2, v4_connect, 10); t2[3] = 2;
        memcpy(t5, v4_connect, 10); t5[3] = 5;
        check_malformed("atyp-0", t0, sizeof(t0));
        check_malformed("atyp-2", t2, sizeof(t2));
        check_malformed("atyp-5", t5, sizeof(t5));
    }

    /* 域名声明长度超过剩余输入（截断的变体，属 NEED_MORE）。 */
    {
        static const uint8_t short_fqdn[] = { 5, 1, 0, 3, 200, 'a', 'b' };
        mieru_socks_request_t req;
        check_int("fqdn-len-overrun", mieru_socks_read_request(
                      short_fqdn, sizeof(short_fqdn), &req),
                  MIERU_SOCKS_ERR_NEED_MORE);
    }

    /* NULL 参数。 */
    check_int("null-in", mieru_socks_read_request(NULL, 10,
              &(mieru_socks_request_t){0}), MIERU_SOCKS_ERR_MALFORMED);
    check_int("null-out", mieru_socks_read_request(v4_connect,
              sizeof(v4_connect), NULL), MIERU_SOCKS_ERR_MALFORMED);

    test_write_reply();

    if (failures) {
        printf("FAILED: %d failure(s)\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
