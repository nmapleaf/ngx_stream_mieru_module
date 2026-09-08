/* mieru socks5 请求解析：openSessionRequest payload 的解码。
 * 对齐 mieru v3.36 上游 apis/model/socks.go（Request.ReadFromSocks5，
 * 服务端入口 apis/server/server.go Accept）与 apis/model/addr.go
 * （AddrSpec.ReadFromSocks5）。服务端只需解析，不需要 WriteToSocks5
 * （响应由后续任务处理）。
 *
 * 仅依赖 libc；不 include nginx 头，不链接 libsodium。
 *
 * 与 Go 的对齐/偏离：
 *   - 版本 != 5 → 拒绝（对齐 Request.ReadFromSocks5 的 "invalid
 *     version"，socks.go 约 57-76 行；同文件的 ReadSocks5Request
 *     约 40-53 行本身不校验版本，服务端路径 Accept 调用的是前者）。
 *   - 保留字节（第 3 字节）不校验（对齐 Go：header[2] 未被检查）。
 *   - 命令字不校验：任意命令字（CONNECT/UDP_ASSOCIATE/BIND/未知值）
 *     均解析成功并原样存入 out->cmd（对齐 Go：ReadSocks5Request 与
 *     Request.ReadFromSocks5 都完成地址解析并保留任意命令，只有
 *     ToNetAddrSpec 才拒绝 CONNECT/UDP_ASSOCIATE 以外的命令）。
 *     CONNECT-only 的拒绝决策由后续会话/egress 层（任务 9）负责，
 *     不在本模块。
 *   - 地址类型 1/3/4 以外 → 拒绝（对齐 Go ErrUnrecognizedAddrType）。
 *   - FQDN 长度 = 1 字节，故最大 255 字节（host[256] 恒可容纳 +
 *     NUL）；长度 0 合法（对齐 Go：fqdn 可为空串，不额外拒绝）。
 *   - FQDN 原样保存全部声明字节（对齐 Go string(fqdn)），内嵌 NUL
 *     不拒绝、不截断。**消费者必须使用 host_len 界定域名，不得依赖
 *     NUL 终止**：host 中内嵌 NUL 之后的字节仍是有效数据。
 *     host[host_len] 处写入 NUL 仅为调试便利，不构成接口承诺。
 *   - IPv4/IPv6 文本化结果保持 NUL 终止，且 host_len == strlen(host)。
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
    mieru_socks_cmd_t cmd;  /* 线上原始命令字：任意值均原样保留（含
                             * 两个枚举值以外的字节），是否支持由上层
                             * （会话/egress 层）判定 */
    mieru_addr_type_t atyp;
    size_t host_len;        /* host 的有效字节数。消费者必须以此为准，
                             * 不得依赖 NUL 终止（FQDN 可能内嵌 NUL）。
                             * IPv4/IPv6 文本化时 == strlen(host)。 */
    char host[256];         /* IPv4/IPv6 文本（NUL 结尾）或 FQDN 原始
                             * 字节（按声明长度原样保存） */
    uint16_t port;
} mieru_socks_request_t;

/* 返回码：< 0 为失败。 */
#define MIERU_SOCKS_ERR_MALFORMED (-1) /* 版本/地址类型非法等格式错误 */
#define MIERU_SOCKS_ERR_NEED_MORE (-2) /* 尚无足够字节完成当前判定。当前
                                        * 调用场景为一次性完整 payload
                                        * （TCP 层 readSessionSegment 已用
                                        * io.ReadFull 读齐），-2 仅作为
                                        * 错误细分，不要求调用方续读 */

/* 解析 socks5 请求（版本5、无认证协商，mieru 内嵌格式与标准 socks5
 * 请求一致）。in 为 openSessionRequest 的 payload。
 * 成功返回消费字节数（== 请求在线上的精确长度；inlen 中超出部分
 * 属于后续流数据，不属于本请求，调用方按返回值切分）。
 * 失败返回 MIERU_SOCKS_ERR_MALFORMED 或 MIERU_SOCKS_ERR_NEED_MORE，
 * 此时 *out 内容未被修改。
 * in/out 为 NULL 返回 MIERU_SOCKS_ERR_MALFORMED。 */
int mieru_socks_read_request(const uint8_t *in, size_t inlen,
                             mieru_socks_request_t *out);

/* Extended parser: same return/out semantics; optional consumed_on_error is
 * reset to zero, then reports the bytes read before MALFORMED (bad version:
 * 3; unknown ATYP: 4; invalid API arguments: 0). NEED_MORE/success leave it
 * zero. Domain lengths are one byte and always fit host[256]. */
int mieru_socks_read_request_ex(const uint8_t *in, size_t inlen,
                                mieru_socks_request_t *out,
                                size_t *consumed_on_error);

/* socks5 响应序列化（对齐 Go apis/model/socks.go
 * Response.WriteToSocks5 + addr.go AddrSpec.WriteToSocks5）。
 * 官方服务端在 CONNECT 拨号成功后总会把成功响应写回会话
 * （pkg/socks5/handler.go handleConnect：
 * WriteSocks5Response(Socks5ReplySuccess, bind=upstream 本地地址)）；
 * 官方客户端两种握手模式（HANDSHAKE_STANDARD / HANDSHAKE_NO_WAIT）
 * 都必须在转发载荷前先读到一个格式合法的响应，否则解析失败断开会话。 */

#define MIERU_SOCKS5_VERSION 5
#define MIERU_SOCKS5_REPLY_SUCCESS 0
/* 线上最大长度：3 字节头 + 1 ATYP + 16 IPv6 + 2 端口 = 22。 */
#define MIERU_SOCKS5_REPLY_MAX_LEN 22

/* 绑定地址族：family 4 = IPv4（addr 取前 4 字节），6 = IPv6（addr 取
 * 16 字节），0 = 零绑定 0.0.0.0:0（对齐 Go zeroBindAddr()；拨号失败
 * 响应与无法获得本地地址时的成功响应用）。family==6 且地址为
 * v4-mapped（前 10 字节 0、第 11/12 字节 0xff 0xff）时按 Go
 * net.IP.To4() 语义折叠为 IPv4 形式。
 *
 * 成功返回 0 并经 *outlen 返回写入长度（10 或 22）。
 * out/outlen 为 NULL、outcap 不足、family 非 0/4/6、family 非 0 而
 * addr 为 NULL 时返回 MIERU_SOCKS_ERR_MALFORMED，且不写任何字节。 */
int mieru_socks_write_reply(uint8_t reply, int family,
                            const uint8_t *addr, uint16_t port,
                            uint8_t *out, size_t outcap, size_t *outlen);

#endif /* MIERU_SOCKS_H */
