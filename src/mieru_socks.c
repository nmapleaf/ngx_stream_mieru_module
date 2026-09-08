/* mieru socks5 请求解析实现。对齐语义与偏离说明见 mieru_socks.h 头注释。
 * 仅依赖 libc；不 include nginx 头，不链接 libsodium。 */
#include <string.h>
#include "mieru_socks.h"

#define MIERU_SOCKS_VERSION 5

/* 十进制写一个 uint8（无前导零），返回写入结束位置。 */
static char *fmt_u8_dec(char *p, uint8_t v) {
    char tmp[3];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    while (n > 0) {
        *p++ = tmp[--n];
    }
    return p;
}

/* 小写十六进制写一个 16 位分组（无前导零，0 写作 "0"），
 * 对齐 Go netip appendHex。返回写入结束位置。 */
static char *fmt_u16_hex(char *p, uint16_t v) {
    static const char hexdig[] = "0123456789abcdef";
    char tmp[4];
    int n = 0;
    do {
        tmp[n++] = hexdig[v & 0xf];
        v >>= 4;
    } while (v != 0);
    while (n > 0) {
        *p++ = tmp[--n];
    }
    return p;
}

/* 点分十进制，最多 15 字符 + NUL。 */
static void fmt_ipv4(char *out, const uint8_t ip[4]) {
    char *p = out;
    int i;
    for (i = 0; i < 4; i++) {
        if (i > 0) {
            *p++ = '.';
        }
        p = fmt_u8_dec(p, ip[i]);
    }
    *p = '\0';
}

/* IPv6 文本化，对齐 Go net.IP.String()（Go 1.21+ 经 netip.Addr.appendTo6）：
 *   - v4-mapped（前 10 字节为 0 且 [10]==0xff [11]==0xff）→ 点分十进制
 *     （net.IP.appendTo 先经 To4() 判定）；
 *   - 最长全零分组段 "::" 压缩：仅压缩长度 >= 2 个分组的零段
 *     （netip: l >= 2 && l > zeroEnd-zeroStart，等长取首个）；
 *   - 分组小写十六进制、无前导零；无 zone。
 * 输出最长 "ffff:...:ffff" 39 字符 + NUL。 */
static void fmt_ipv6(char *out, const uint8_t ip[16]) {
    static const uint8_t v4mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };
    int zero_start = -1, zero_end = -1;
    int i;
    char *p;

    if (memcmp(ip, v4mapped_prefix, 12) == 0) {
        fmt_ipv4(out, ip + 12);
        return;
    }

    for (i = 0; i < 8; i++) {
        int j = i;
        int l;
        while (j < 8 && ip[2 * j] == 0 && ip[2 * j + 1] == 0) {
            j++;
        }
        l = j - i;
        if (l >= 2 && l > zero_end - zero_start) {
            zero_start = i;
            zero_end = j;
        }
    }

    p = out;
    for (i = 0; i < 8; i++) {
        if (i == zero_start) {
            *p++ = ':';
            *p++ = ':';
            i = zero_end;
            if (i >= 8) {
                break;
            }
        } else if (i > 0) {
            *p++ = ':';
        }
        p = fmt_u16_hex(p, (uint16_t)((ip[2 * i] << 8) | ip[2 * i + 1]));
    }
    *p = '\0';
}

int mieru_socks_read_request(const uint8_t *in, size_t inlen,
                             mieru_socks_request_t *out) {
    return mieru_socks_read_request_ex(in, inlen, out, NULL);
}

int mieru_socks_read_request_ex(const uint8_t *in, size_t inlen,
                                mieru_socks_request_t *out,
                                size_t *consumed_on_error) {
    size_t need;

    if (consumed_on_error != NULL) {
        *consumed_on_error = 0;
    }
    if (in == NULL || out == NULL) {
        return MIERU_SOCKS_ERR_MALFORMED;
    }

    /* 长度检查先于一切读取（输入可信但可能恶意）。
     * Go 先 ReadFull 3 字节头再校验版本，故 < 3 字节一律 NEED_MORE。 */
    if (inlen < 3) {
        return MIERU_SOCKS_ERR_NEED_MORE;
    }
    if (in[0] != MIERU_SOCKS_VERSION) {
        /* Go Request.ReadFromSocks5（socks.go 约 57-76 行）：
         * "invalid version"。ReadSocks5Request（约 40-53 行）不校验
         * 版本，服务端路径 Accept 调用的是前者。 */
        if (consumed_on_error != NULL) *consumed_on_error = 3;
        return MIERU_SOCKS_ERR_MALFORMED;
    }
    /* 命令字不校验：任意值均原样保留进 out->cmd（对齐 Go：解析期保留
     * 任意命令，只有 ToNetAddrSpec 才拒绝）。CONNECT-only 拒绝决策在
     * 会话/egress 层（任务 9）。 */
    /* in[2] 保留字节不校验（对齐 Go）。 */
    if (inlen < 4) {
        return MIERU_SOCKS_ERR_NEED_MORE;
    }

    switch (in[3]) {
    case MIERU_ADDR_IPV4:
        need = 4 + 4 + 2;
        break;
    case MIERU_ADDR_IPV6:
        need = 4 + 16 + 2;
        break;
    case MIERU_ADDR_DOMAIN:
        if (inlen < 5) {
            return MIERU_SOCKS_ERR_NEED_MORE;
        }
        need = 4 + 1 + (size_t)in[4] + 2;
        break;
    default:
        if (consumed_on_error != NULL) *consumed_on_error = 4;
        return MIERU_SOCKS_ERR_MALFORMED; /* Go: ErrUnrecognizedAddrType */
    }

    if (inlen < need) {
        return MIERU_SOCKS_ERR_NEED_MORE;
    }

    out->cmd = (mieru_socks_cmd_t)in[1];
    out->atyp = (mieru_addr_type_t)in[3];
    switch (out->atyp) {
    case MIERU_ADDR_IPV4:
        fmt_ipv4(out->host, in + 4);
        out->host_len = strlen(out->host);
        break;
    case MIERU_ADDR_IPV6:
        fmt_ipv6(out->host, in + 4);
        out->host_len = strlen(out->host);
        break;
    default: /* MIERU_ADDR_DOMAIN：in[4] <= 255，host[256] 恒可容纳。
              * 按声明长度原样保存全部字节（对齐 Go string(fqdn)），
              * 内嵌 NUL 不拒绝、不截断；消费者必须使用 host_len。 */
        out->host_len = in[4];
        memcpy(out->host, in + 5, in[4]);
        out->host[in[4]] = '\0'; /* 仅调试便利，接口以 host_len 为准 */
        break;
    }
    out->port = (uint16_t)(((uint16_t)in[need - 2] << 8) | in[need - 1]);

    return (int)need;
}

int mieru_socks_write_reply(uint8_t reply, int family,
                            const uint8_t *addr, uint16_t port,
                            uint8_t *out, size_t outcap, size_t *outlen) {
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    const uint8_t *ip4 = NULL;
    uint8_t *p = out;
    size_t need;

    if (out == NULL || outlen == NULL) {
        return MIERU_SOCKS_ERR_MALFORMED;
    }
    if (family == 4) {
        if (addr == NULL) {
            return MIERU_SOCKS_ERR_MALFORMED;
        }
        ip4 = addr;
    } else if (family == 6) {
        static const uint8_t v4mapped_prefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
        };
        if (addr == NULL) {
            return MIERU_SOCKS_ERR_MALFORMED;
        }
        /* Go AddrSpec.WriteToSocks5 先判 a.IP.To4()：v4-mapped IPv6
         * 折叠为 IPv4 形式。 */
        if (memcmp(addr, v4mapped_prefix, sizeof(v4mapped_prefix)) == 0) {
            ip4 = addr + 12;
        }
    } else if (family == 0) {
        ip4 = zero4; /* 对齐 Go zeroBindAddr() = 0.0.0.0:0 */
        port = 0;
    } else {
        return MIERU_SOCKS_ERR_MALFORMED;
    }

    need = ip4 != NULL ? 10 : MIERU_SOCKS5_REPLY_MAX_LEN;
    if (outcap < need) {
        return MIERU_SOCKS_ERR_MALFORMED;
    }

    *p++ = MIERU_SOCKS5_VERSION;
    *p++ = reply;
    *p++ = 0;
    if (ip4 != NULL) {
        *p++ = MIERU_ADDR_IPV4;
        memcpy(p, ip4, 4);
        p += 4;
    } else {
        *p++ = MIERU_ADDR_IPV6;
        memcpy(p, addr, 16);
        p += 16;
    }
    *p++ = (uint8_t)(port >> 8);
    *p++ = (uint8_t)(port & 0xff);
    *outlen = (size_t)(p - out);
    return 0;
}
