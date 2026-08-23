/* mieru socks5 请求解析：openSessionRequest payload 的解码。
 * 对齐 mieru v3.36 上游 apis/model/socks.go（Request.ReadFromSocks5，
 * 服务端入口 apis/server/server.go Accept）与 apis/model/addr.go
 * （AddrSpec.ReadFromSocks5）。服务端只需解析，不需要 WriteToSocks5
 * （响应由后续任务处理）。
 *
 * 仅依赖 libc；不 include nginx 头，不链接 libsodium。
 *
 * 与 Go 的对齐/偏离：
 *   - 版本 != 5 → 拒绝（对齐 ReadFromSocks5 的 "invalid version"）。
 *   - 保留字节（第 3 字节）不校验（对齐 Go：header[2] 未被检查）。
 *   - 命令字：Go 在解析时不校验，延迟到 ToNetAddrSpec 才拒绝
 *     CONNECT/UDP_ASSOCIATE 以外的命令；本模块按简报要求在解析时
 *     直接拒绝其他命令（服务端只支持这两种，提前 fail-closed）。
 *   - 地址类型 1/3/4 以外 → 拒绝（对齐 Go ErrUnrecognizedAddrType）。
 *   - FQDN 长度 = 1 字节，故最大 255 字节（host[256] 恒可容纳 +
 *     NUL）；长度 0 合法（对齐 Go：fqdn 可为空串，不额外拒绝）。
 *   - IPv6 文本化对齐 net.IP.String()（Go 1.21+ 经 netip.Addr）：
 *     v4-mapped（::ffff:a.b.c.d，即前 10 字节为 0 且第 11/12 字节
 *     为 0xff 0xff）→ 输出点分十进制；否则小写十六进制分组 +
 *     最长全零段 "::" 压缩（仅压缩长度 >= 2 个分组的零段，等长取
 *     首个）。
 *
 * 输入是解密后的可信但可能恶意的数据（客户端可能被攻破）：
 * 所有长度检查严格，任何越界读取都不可能发生（先查长度再读）。 */
#ifndef MIERU_SOCKS_H
#define MIERU_SOCKS_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    MIERU_SOCKS_CMD_CONNECT = 1,
    MIERU_SOCKS_CMD_UDP_ASSOCIATE = 3
} mieru_socks_cmd_t;

typedef enum {
    MIERU_ADDR_IPV4 = 1,
    MIERU_ADDR_DOMAIN = 3,
    MIERU_ADDR_IPV6 = 4
} mieru_addr_type_t;

typedef struct {
    mieru_socks_cmd_t cmd;
    mieru_addr_type_t atyp;
    char host[256]; /* IPv4/IPv6 文本或域名，NUL 结尾 */
    uint16_t port;
} mieru_socks_request_t;

/* 返回码：< 0 为失败。 */
#define MIERU_SOCKS_ERR_MALFORMED (-1) /* 版本/命令/地址类型非法 */
#define MIERU_SOCKS_ERR_NEED_MORE (-2) /* in 是某个合法请求的严格前缀 */

/* 解析 socks5 请求（版本5、无认证协商，mieru 内嵌格式与标准 socks5
 * 请求一致）。in 为 openSessionRequest 的 payload。
 * 成功返回消费字节数（== 请求在线上的精确长度；inlen 中超出部分
 * 属于后续流数据，不属于本请求，调用方按返回值切分）。
 * 失败返回 MIERU_SOCKS_ERR_MALFORMED 或 MIERU_SOCKS_ERR_NEED_MORE，
 * 此时 *out 内容未被修改。
 * in/out 为 NULL 返回 MIERU_SOCKS_ERR_MALFORMED。 */
int mieru_socks_read_request(const uint8_t *in, size_t inlen,
                             mieru_socks_request_t *out);

#endif /* MIERU_SOCKS_H */
