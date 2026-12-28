/* mieru 出口的 nginx 事件驱动部分：openSession → egress 决策 →
 * 直连（ngx_event_connect_peer）或域名解析（ngx_resolver）→ 双向转发。
 * 本文件允许 include nginx 头；协议决策本身在 libc-only 的
 * mieru_egress.c（mieru_egress_decide）。
 *
 * 裁定要点：
 *   - REJECT 与一切 dial 失败走同一可观察行为：error close 静默断开
 *     （mieru_mux_session_upstream_result 非零状态），不序列化 socks5
 *     失败 reply 字节（v1 黑洞语义，不做）；
 *   - dial 成功必须向会话写入 socks5 成功响应（任务 13 修复，对齐官方
 *     服务端 handleConnect 的 WriteSocks5Response(Socks5ReplySuccess,
 *     bind=upstream 本地地址)）：官方客户端两种握手模式在转发载荷前
 *     都必须先读到格式合法的 socks5 响应，缺失会把上游首字节当响应头
 *     解析失败而断开会话（e2e 实测 "unrecognized address type"）；
 *   - PROXY 动作 v1 留桩：配置层无法产生 PROXY 规则，此处防御性
 *     fail-closed；
 *   - upstream EOF → mieru_mux_close_session 优雅关闭（对齐 Go
 *     BidiCopy 一端结束即收尾）；upstream 错误 → error close；
 *   - 域名解析结果深拷贝后逐地址尝试（对齐 Go DialContext 的地址
 *     遍历，首个连通即停）。
 */
#include "ngx_stream_mieru_module.h"

#define NGX_STREAM_MIERU_UDP_DRAIN_TIMEOUT_US INT64_C(15000000)

static ngx_stream_mieru_usess_t *ngx_stream_mieru_find_usess(
    ngx_stream_mieru_conn_t *conn, uint32_t sid);
static void ngx_stream_mieru_close_usess(ngx_stream_mieru_usess_t *usess);
static void ngx_stream_mieru_usess_fail(ngx_stream_mieru_usess_t *usess);
static void ngx_stream_mieru_try_next_connect(ngx_stream_mieru_usess_t *usess);
static void ngx_stream_mieru_connect_complete(ngx_stream_mieru_usess_t *usess);
static void ngx_stream_mieru_resolve_handler(ngx_resolver_ctx_t *ctx);
static void ngx_stream_mieru_connect_handler(ngx_event_t *ev);
static void ngx_stream_mieru_upstream_read(ngx_event_t *rev);
static void ngx_stream_mieru_upstream_write(ngx_event_t *wev);
static ngx_int_t ngx_stream_mieru_test_connect(ngx_connection_t *c);
static ngx_int_t ngx_stream_mieru_up_flush(ngx_stream_mieru_usess_t *usess);
static ngx_int_t ngx_stream_mieru_send_socks_reply(
    ngx_stream_mieru_usess_t *usess);

static ngx_stream_mieru_usess_t *
ngx_stream_mieru_find_usess(ngx_stream_mieru_conn_t *conn, uint32_t sid)
{
    ngx_stream_mieru_usess_t *usess;

    for (usess = conn->usess_head; usess != NULL; usess = usess->next) {
        if (!usess->close_after_flush && usess->sid == sid) {
            return usess;
        }
    }
    return NULL;
}

/* 关闭并释放 usess（关 upstream 连接、取消解析、释放缓冲并从链表摘除）。
 * 可在 mux 回调栈内运行（不触碰 mux 会话对象）。 */
static void
ngx_stream_mieru_close_usess(ngx_stream_mieru_usess_t *usess)
{
    ngx_stream_mieru_conn_t *conn = usess->conn;
    ngx_stream_mieru_usess_t **link;

    if (usess->rctx != NULL) {
        ngx_resolve_name_done(usess->rctx);
        usess->rctx = NULL;
    }
    if (usess->pc.connection != NULL) {
        usess->pc.connection->data = NULL;
        ngx_close_connection(usess->pc.connection);
        usess->pc.connection = NULL;
    }

    for (link = &conn->usess_head; *link != NULL; link = &(*link)->next) {
        if (*link == usess) {
            *link = usess->next;
            break;
        }
    }

    free(usess->addrs);
    free(usess->up_buf);
    free(usess->name.data);
    free(usess);
}

/* error close：静默断开（无新增 wire 字节）。
 *
 * mieru_mux_session_upstream_result 会同步重入 notify_session：拨号期失败
 * （status!=0 首次调用）时 session_fail 置状态 CLOSED 并经 on_close_session
 * 重入执行 close_usess 释放本 usess——因此返回后不得再沿用原指针，统一按
 * 保存的 conn/sid 重新查找确认存活：
 *   - 查找为 NULL：on_close_session 已重入释放，无需再操作；
 *   - 查找非 NULL：连接已建立后的故障（upstream_result_received 已置位，
 *     mux 返回 DROPPED，on_close_session 不触发）或 mux 自身失败，直接
 *     close_usess 关闭上游连接并释放。mux 会话保留 ESTABLISHED 直到
 *     teardown 回收（后续 on_session_data/on_close_session 查 find_usess
 *     返回 NULL 即安全返回）。 */
static void
ngx_stream_mieru_usess_fail(ngx_stream_mieru_usess_t *usess)
{
    ngx_stream_mieru_conn_t *conn = usess->conn;
    uint32_t sid = usess->sid;

    if (usess->close_after_flush) {
        ngx_stream_mieru_close_usess(usess);
        ngx_stream_mieru_egress_resume_downstream(conn);
        return;
    }

    if (conn->c->type == SOCK_DGRAM) {
        ngx_stream_mieru_udp_close(conn, sid, 1);
    } else {
        (void) mieru_mux_session_upstream_result(conn->mux, sid, 1);
    }
    usess = ngx_stream_mieru_find_usess(conn, sid);
    if (usess != NULL) {
        ngx_stream_mieru_close_usess(usess);
    }
}

void
ngx_stream_mieru_egress_close_session(ngx_stream_mieru_conn_t *conn,
                                      uint32_t sid)
{
    ngx_stream_mieru_usess_t *usess;

    usess = ngx_stream_mieru_find_usess(conn, sid);
    if (usess != NULL) {
        ngx_stream_mieru_close_usess(usess);
    }
}

void
ngx_stream_mieru_egress_close_all(ngx_stream_mieru_conn_t *conn)
{
    while (conn->usess_head != NULL) {
        ngx_stream_mieru_close_usess(conn->usess_head);
    }
}

void
ngx_stream_mieru_egress_finish_udp(ngx_stream_mieru_conn_t *conn,
                                   uint32_t sid, int64_t now_us)
{
    ngx_stream_mieru_usess_t *usess;

    usess = ngx_stream_mieru_find_usess(conn, sid);
    if (usess == NULL) {
        return;
    }
    if (usess->up_sent < usess->up_len) {
        usess->close_after_flush = 1;
        usess->drain_deadline_us =
            now_us > INT64_MAX - NGX_STREAM_MIERU_UDP_DRAIN_TIMEOUT_US
                ? INT64_MAX
                : now_us + NGX_STREAM_MIERU_UDP_DRAIN_TIMEOUT_US;
        if (usess->pc.connection != NULL &&
            usess->pc.connection->read->active) {
            (void) ngx_del_event(usess->pc.connection->read,
                                 NGX_READ_EVENT, 0);
        }
        return;
    }
    ngx_stream_mieru_close_usess(usess);
}

void
ngx_stream_mieru_egress_sweep_udp(ngx_stream_mieru_conn_t *conn,
                                  int64_t now_us)
{
    ngx_stream_mieru_usess_t *usess, *next;
    int closed_any = 0;

    for (usess = conn->usess_head; usess != NULL; usess = next) {
        next = usess->next;
        if (usess->close_after_flush &&
            now_us >= usess->drain_deadline_us) {
            ngx_stream_mieru_close_usess(usess);
            closed_any = 1;
        }
    }
    if (closed_any) {
        ngx_stream_mieru_egress_resume_downstream(conn);
    }
}

int64_t
ngx_stream_mieru_egress_next_deadline_us(const ngx_stream_mieru_conn_t *conn)
{
    const ngx_stream_mieru_usess_t *usess;
    int64_t next = INT64_MAX;

    for (usess = conn->usess_head; usess != NULL; usess = usess->next) {
        if (usess->close_after_flush &&
            usess->drain_deadline_us < next) {
            next = usess->drain_deadline_us;
        }
    }
    return next;
}

/* 客户端 → upstream 待发队列追加。返回 0 / -1 (NOMEM) / -2 (超硬上限)。 */
static int
ngx_stream_mieru_usess_buf_append(ngx_stream_mieru_usess_t *usess,
                                  const uint8_t *data, size_t len)
{
    size_t pending;

    if (len == 0) {
        return 0;
    }
    pending = usess->up_len - usess->up_sent;
    if (pending + len > NGX_STREAM_MIERU_UP_BACKLOG_MAX) {
        return -2;
    }
    if (usess->up_sent != 0) {
        /* 压缩已发送前缀。 */
        memmove(usess->up_buf, usess->up_buf + usess->up_sent, pending);
        usess->up_len = pending;
        usess->up_sent = 0;
    }
    if (usess->up_len + len > usess->up_cap) {
        size_t cap = usess->up_cap == 0 ? 8192 : usess->up_cap;
        uint8_t *buf;

        while (cap < usess->up_len + len) {
            cap *= 2;
        }
        buf = realloc(usess->up_buf, cap);
        if (buf == NULL) {
            return -1;
        }
        usess->up_buf = buf;
        usess->up_cap = cap;
    }
    ngx_memcpy(usess->up_buf + usess->up_len, data, len);
    usess->up_len += len;
    return 0;
}

/* 冲刷待发队列。返回 NGX_OK（含 AGAIN 保留残余）/ NGX_ERROR。 */
static ngx_int_t
ngx_stream_mieru_up_flush(ngx_stream_mieru_usess_t *usess)
{
    ngx_connection_t *pc = usess->pc.connection;

    if (pc == NULL || !usess->connected) {
        return NGX_OK;
    }
    while (usess->up_sent < usess->up_len) {
        ssize_t n = pc->send(pc, usess->up_buf + usess->up_sent,
                             usess->up_len - usess->up_sent);
        if (n > 0) {
            usess->up_sent += (size_t) n;
            continue;
        }
        if (n == NGX_AGAIN) {
            /* 事件注册失败传播：若 ngx_handle_write_event 失败，upstream
             * 有待发 backlog 却没有后续 write event 驱动，连接永久停滞。
             * 返回 NGX_ERROR 使所有调用方执行 usess_fail 静默断开。 */
            if (ngx_handle_write_event(pc->write, 0) != NGX_OK) {
                return NGX_ERROR;
            }
            return NGX_OK;
        }
        return NGX_ERROR;
    }
    usess->up_len = usess->up_sent = 0;
    return NGX_OK;
}

void
ngx_stream_mieru_egress_session_data(ngx_stream_mieru_conn_t *conn,
                                     uint32_t sid, const uint8_t *data,
                                     size_t len)
{
    ngx_stream_mieru_usess_t *usess;
    ngx_connection_t *pc;
    ssize_t n;
    int rc;

    usess = ngx_stream_mieru_find_usess(conn, sid);
    if (usess == NULL) {
        return;   /* 会话已在关闭途中：丢弃（session 层同样丢弃） */
    }

    pc = usess->pc.connection;
    if (usess->connected && pc != NULL && usess->up_len == 0) {
        /* 快路径：直接发送。 */
        n = pc->send(pc, (u_char *) data, len);
        if (n > 0) {
            data += n;
            len -= (size_t) n;
        } else if (n == NGX_ERROR) {
            ngx_stream_mieru_usess_fail(usess);
            return;
        }
        /* NGX_AGAIN：整体排队 */
        if (len == 0) {
            return;
        }
    }

    rc = ngx_stream_mieru_usess_buf_append(usess, data, len);
    if (rc == 0) {
        if (usess->connected &&
            ngx_stream_mieru_up_flush(usess) == NGX_ERROR)
        {
            ngx_stream_mieru_usess_fail(usess);
        }
        return;
    }
    /* NOMEM 或积压超上限：协议流不允许丢字节，判 upstream 故障。 */
    ngx_stream_mieru_usess_fail(usess);
}

ngx_uint_t
ngx_stream_mieru_egress_backpressured(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_mieru_usess_t *usess;

    for (usess = conn->usess_head; usess != NULL; usess = usess->next) {
        if (usess->up_len - usess->up_sent > NGX_STREAM_MIERU_UP_BACKLOG_GATE) {
            return 1;
        }
    }
    return 0;
}

void
ngx_stream_mieru_egress_pump(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_mieru_usess_t *usess;

    /* 投递而非直接调用：避免 handler 内 teardown 造成嵌套释放；
     * posted 事件由事件循环顶层派发。 */
    for (usess = conn->usess_head; usess != NULL; usess = usess->next) {
        ngx_connection_t *pc = usess->pc.connection;

        if (usess->close_after_flush) {
            continue;
        }
        if (usess->connected && pc != NULL && usess->udp_paused &&
            !ngx_stream_mieru_udp_blocked(conn, usess->sid)) {
            if (ngx_handle_read_event(pc->read, 0) != NGX_OK) {
                ngx_stream_mieru_defer_teardown(conn);
                return;
            }
            usess->udp_paused = 0;
        }
        if (usess->connected && pc != NULL && pc->read->ready &&
            (conn->c->type != SOCK_DGRAM ||
             !ngx_stream_mieru_udp_blocked(conn, usess->sid))) {
            ngx_post_event(pc->read, &ngx_posted_events);
        }
    }
}

void
ngx_stream_mieru_egress_resume_downstream(ngx_stream_mieru_conn_t *conn)
{
    if (conn->c->type == SOCK_DGRAM) {
        ngx_stream_mieru_udp_resume(conn);
        return;
    }
    if (conn->down_stalled &&
        !ngx_stream_mieru_egress_backpressured(conn))
    {
        conn->down_stalled = 0;
        if (conn->c->read->ready) {
            ngx_post_event(conn->c->read, &ngx_posted_events);
        }
    }
}

/* ---------------- 拨号 ---------------- */

static ngx_int_t
ngx_stream_mieru_test_connect(ngx_connection_t *c)
{
    int        err;
    socklen_t  len;

#if (NGX_HAVE_KQUEUE)

    if (ngx_event_flags & NGX_USE_KQUEUE_EVENT)  {
        err = c->write->kq_errno ? c->write->kq_errno : c->read->kq_errno;

        if (err) {
            (void) ngx_connection_error(c, err,
                                    "kevent() reported that connect() failed");
            return NGX_ERROR;
        }

    } else
#endif
    {
        err = 0;
        len = sizeof(int);

        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, (void *) &err, &len)
            == -1)
        {
            err = ngx_socket_errno;
        }

        if (err) {
            (void) ngx_connection_error(c, err, "connect() failed");
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

/* 依次尝试候选地址；全部失败 → error close。 */
static void
ngx_stream_mieru_try_next_connect(ngx_stream_mieru_usess_t *usess)
{
    ngx_stream_mieru_conn_t *conn = usess->conn;
    ngx_peer_connection_t *pc;
    ngx_int_t rc;

    /* 先分离并关闭上一轮异步失败的连接：旧事件仍持有 c->data == usess，
     * 若不关闭就 ngx_memzero(&pc) 会丢失指针形成 socket/connection 泄漏，
     * 且旧事件再次投递时解引用已释放的 usess 形成 UAF。务必先断开
     * c->data 再关闭连接，避免 close 路径回调误触 usess。 */
    if (usess->pc.connection != NULL) {
        usess->pc.connection->data = NULL;
        ngx_close_connection(usess->pc.connection);
        usess->pc.connection = NULL;
    }

    while (usess->next_addr < usess->naddrs) {
        struct sockaddr *sa;
        socklen_t salen;

        sa = (struct sockaddr *) &usess->addrs[usess->next_addr++];
        salen = sa->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                          : sizeof(struct sockaddr_in);

        pc = &usess->pc;
        ngx_memzero(pc, sizeof(*pc));
        pc->sockaddr = sa;
        pc->socklen = salen;
        pc->name = &usess->name;
        pc->get = ngx_event_get_peer;
        pc->type = SOCK_STREAM;
        pc->log = conn->c->log;
        pc->log_error = NGX_ERROR_ERR;

        rc = ngx_event_connect_peer(pc);
        if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
            pc->connection = NULL;   /* 失败路径连接已被内部关闭 */
            continue;
        }

        pc->connection->data = usess;
        pc->connection->read->handler = ngx_stream_mieru_connect_handler;
        pc->connection->write->handler = ngx_stream_mieru_connect_handler;

        if (rc == NGX_AGAIN) {
            return;
        }

        /* NGX_OK：本地环回等立即连通。complete 内的失败路径会重入
         * 释放 usess，调用后不得再触碰。 */
        ngx_stream_mieru_connect_complete(usess);
        return;
    }

    ngx_stream_mieru_usess_fail(usess);
}

/* 拨号成功后向会话写入 socks5 成功响应（对齐官方服务端 handleConnect
 * 成功路径的 WriteSocks5Response(Socks5ReplySuccess, bind)，bind 取
 * upstream 连接的本地地址 getsockname；getsockname 失败或地址族不支持
 * 时退回零绑定 0.0.0.0:0，对齐 Go 失败路径的 zeroBindAddr）。
 * 响应必须是会话下行方向的首批载荷字节——官方客户端在转发载荷前必读。
 *
 * mieru_mux_session_write 内经 notify_session 可能重入释放 usess，
 * 调用方返回后必须按 conn/sid 重新查找，不得沿用原指针。
 * 返回 NGX_OK 已排队（含会话关闭中 DROPPED 跳过）；NGX_ERROR 为
 * 序列化/wire 级硬错误（conn->closing 已置位），调用方整体拆除连接。 */
static ngx_int_t
ngx_stream_mieru_send_socks_reply(ngx_stream_mieru_usess_t *usess)
{
    ngx_stream_mieru_conn_t *conn = usess->conn;
    struct sockaddr_storage ss;
    socklen_t sslen;
    uint8_t reply[MIERU_SOCKS5_REPLY_MAX_LEN];
    size_t reply_len = 0;
    size_t zero = 0;
    int family = 0;
    const uint8_t *addr = NULL;
    uint16_t port = 0;
    int rc;

    sslen = sizeof(ss);
    if (getsockname(usess->pc.connection->fd, (struct sockaddr *) &ss,
                    &sslen)
        == 0)
    {
        if (ss.ss_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *) &ss;

            family = 4;
            addr = (uint8_t *) &sin->sin_addr;
            port = ntohs(sin->sin_port);
        } else if (ss.ss_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &ss;

            family = 6;
            addr = sin6->sin6_addr.s6_addr;
            port = ntohs(sin6->sin6_port);
        }
    }

    if (mieru_socks_write_reply(MIERU_SOCKS5_REPLY_SUCCESS, family, addr,
                                port, reply, sizeof(reply), &reply_len)
        != 0)
    {
        /* 固定缓冲对 10/22 字节恒足够，不可达；防御性按硬错误处理。 */
        conn->closing = 1;
        return NGX_ERROR;
    }

    rc = conn->c->type == SOCK_DGRAM
         ? ngx_stream_mieru_udp_write(conn, usess->sid, reply, reply_len)
         : mieru_mux_session_write(conn->mux, usess->sid, reply, reply_len,
                                    NULL, &zero);
    if (rc == MIERU_MUX_DROPPED) {
        return NGX_OK;   /* 会话关闭中：跳过响应（黑洞语义不变） */
    }
    if (rc != MIERU_MUX_OK) {
        conn->closing = 1;
        return NGX_ERROR;
    }
    if (ngx_stream_mieru_down_flush(conn) == NGX_ERROR) {
        conn->closing = 1;
        return NGX_ERROR;
    }
    return NGX_OK;
}

/* 拨号完成（含立即连通路径）：标记就绪、完成 mux 拨号、冲刷积压。 */
static void
ngx_stream_mieru_connect_complete(ngx_stream_mieru_usess_t *usess)
{
    ngx_connection_t *c = usess->pc.connection;
    ngx_stream_mieru_conn_t *conn = usess->conn;
    uint32_t sid = usess->sid;

    usess->connected = 1;
    c->read->handler = ngx_stream_mieru_upstream_read;
    c->write->handler = ngx_stream_mieru_upstream_write;

    if (usess->close_after_flush) {
        if (c->read->active &&
            ngx_del_event(c->read, NGX_READ_EVENT, 0) != NGX_OK)
        {
            ngx_stream_mieru_usess_fail(usess);
            return;
        }
        if (ngx_stream_mieru_up_flush(usess) == NGX_ERROR) {
            ngx_stream_mieru_usess_fail(usess);
            return;
        }
        if (usess->up_sent == usess->up_len) {
            ngx_stream_mieru_close_usess(usess);
            ngx_stream_mieru_udp_resume(conn);
        }
        return;
    }

    /* mieru_mux_session_upstream_result 会同步重入 notify_session：若 open
     * payload 在 SOCKS 请求后还有剩余数据（mieru_session.c append_delivered），
     * notify 会在此调用栈内回调 on_session_data → egress_session_data →
     * up_flush；此时若 upstream send() 返回 AGAIN 且写事件注册失败，
     * usess_fail 已重入释放本 usess。返回后必须按保存的 conn/sid 重新查找
     * 确认存活，不得直接沿用原指针（UAF）。 */
    if (conn->c->type != SOCK_DGRAM &&
        mieru_mux_session_upstream_result(conn->mux, sid, 0)
            != MIERU_MUX_OK)
    {
        /* 会话已不在可完成拨号的状态（理论上不可达：会话关闭会先经
         * on_close_session 释放 usess，本处理器不会被调用）。防御性
         * 直接拆除 upstream——同样先重新查找，notify 重入可能已释放。 */
        usess = ngx_stream_mieru_find_usess(conn, sid);
        if (usess != NULL) {
            ngx_stream_mieru_close_usess(usess);
        }
        return;
    }

    usess = ngx_stream_mieru_find_usess(conn, sid);
    if (usess == NULL) {
        return;   /* 回调栈内已被 usess_fail 重入释放 */
    }

    /* socks5 成功响应必须先于任何上游数据到达客户端（上游读事件此刻
     * 尚未安装完成，不会有数据抢先）。session_write 经 notify_session
     * 可能重入释放 usess，返回后再次重查。
     * 本函数可能在 mux 回调栈内执行（同步拨号 NGX_OK 路径：on_open_session
     * → egress_open → try_connect → connect_complete）。send_socks_reply 失败
     * 时绝不能同步 teardown——那会 mieru_mux_free，回调返回后外层
     * notify_session 继续 access 已释放的 entry/m（UAF）。改走延迟拆除。 */
    if (ngx_stream_mieru_send_socks_reply(usess) == NGX_ERROR) {
        ngx_stream_mieru_defer_teardown(conn);
        return;
    }
    usess = ngx_stream_mieru_find_usess(conn, sid);
    if (usess == NULL) {
        return;
    }
    if (conn->c->type == SOCK_DGRAM && !usess->close_after_flush &&
        ngx_stream_mieru_udp_errored(conn, sid))
    {
        ngx_stream_mieru_close_usess(usess);
        ngx_stream_mieru_udp_resume(conn);
        return;
    }
    if (ngx_stream_mieru_up_flush(usess) == NGX_ERROR) {
        ngx_stream_mieru_usess_fail(usess);
        return;
    }
    if (usess->close_after_flush && usess->up_sent == usess->up_len) {
        ngx_stream_mieru_close_usess(usess);
        ngx_stream_mieru_udp_resume(conn);
        return;
    }
    ngx_stream_mieru_egress_resume_downstream(conn);
}

static void
ngx_stream_mieru_connect_handler(ngx_event_t *ev)
{
    ngx_connection_t *c;
    ngx_stream_mieru_usess_t *usess;
    ngx_stream_mieru_conn_t *conn;

    c = ev->data;
    usess = c->data;
    if (usess == NULL) {
        return;   /* 会话已关闭，连接随 close_usess 拆除 */
    }
    conn = usess->conn;

    if (conn->closing) {
        return;
    }
    if (ev->timedout ||
        ngx_stream_mieru_test_connect(c) != NGX_OK)
    {
        ngx_stream_mieru_try_next_connect(usess);
        return;
    }

    ngx_stream_mieru_connect_complete(usess);
}

static void
ngx_stream_mieru_resolve_handler(ngx_resolver_ctx_t *ctx)
{
    ngx_stream_mieru_usess_t *usess = ctx->data;
    ngx_stream_mieru_conn_t *conn = usess->conn;
    ngx_uint_t i;

    /* conn 仅出现在被 stub 的 ngx_log_debug2 丢弃的 log 形参中；
     * 显式引用以保持 -Werror 下可用（真实构建 log 形参会被求值）。 */
    (void) conn;

    usess->rctx = NULL;

    if (ctx->state != NGX_OK || ctx->naddrs == 0) {
        ngx_log_debug2(NGX_LOG_DEBUG_STREAM, conn->c->log, 0,
                       "mieru resolve \"%V\" failed: %i",
                       &ctx->name, ctx->state);
        ngx_resolve_name_done(ctx);
        ngx_stream_mieru_usess_fail(usess);
        return;
    }

    /* 深拷贝地址（resolver 内存在 resolve_name_done 后失效）并写端口。 */
    usess->addrs = malloc(ctx->naddrs * sizeof(struct sockaddr_storage));
    if (usess->addrs == NULL) {
        ngx_resolve_name_done(ctx);
        ngx_stream_mieru_usess_fail(usess);
        return;
    }
    usess->naddrs = 0;
    for (i = 0; i < ctx->naddrs; i++) {
        struct sockaddr_storage *ss;
        socklen_t salen = ctx->addrs[i].socklen;

        if (salen == 0 || salen > sizeof(struct sockaddr_storage)) {
            continue;
        }
        ss = &usess->addrs[usess->naddrs];
        ngx_memcpy(ss, ctx->addrs[i].sockaddr, salen);
        switch (ss->ss_family) {
        case AF_INET:
            ((struct sockaddr_in *) ss)->sin_port = htons(usess->port);
            break;
#if (NGX_HAVE_INET6)
        case AF_INET6:
            ((struct sockaddr_in6 *) ss)->sin6_port = htons(usess->port);
            break;
#endif
        default:
            continue;
        }
        usess->naddrs++;
    }
    ngx_resolve_name_done(ctx);

    if (usess->naddrs == 0) {
        ngx_stream_mieru_usess_fail(usess);
        return;
    }
    usess->next_addr = 0;
    ngx_stream_mieru_try_next_connect(usess);
}

/* Mirror Go rejectPrivateAndLoopbackIPAction, egress.go:102-176.
 * Do not resolve FQDNs here: that would leak the destination to DNS. */
static int
ngx_stream_mieru_egress_precheck(ngx_stream_mieru_conn_t *conn,
    const mieru_socks_request_t *req, const char *user_name)
{
    uint8_t ip[16];
    size_t ip_len = 0, name_len;
    char host_z[256];
    int parsed;
    mieru_ip_class_t cls;
    ngx_stream_mieru_user_pair_t *pairs;
    ngx_uint_t i;

    if (req->atyp == MIERU_ADDR_DOMAIN &&
        mieru_egress_wellknown_local((const uint8_t *) req->host,
                                    req->host_len, ip, &ip_len)) {
        /* The well-known table supplies a literal loopback address. */
    } else {
        /* SOCKS stores IP targets as text, just like the DIRECT parser. */
        if (req->host_len >= sizeof(host_z) ||
            memchr(req->host, '\0', req->host_len) != NULL) return 0;
        memcpy(host_z, req->host, req->host_len);
        host_z[req->host_len] = '\0';
        if (req->atyp == MIERU_ADDR_DOMAIN && req->host_len > 1 &&
            host_z[req->host_len - 1] == '.') {
            host_z[req->host_len - 1] = '\0';
        }
        parsed = 0;
        if ((req->atyp == MIERU_ADDR_IPV4 || req->atyp == MIERU_ADDR_DOMAIN) &&
            inet_pton(AF_INET, host_z, ip) == 1) {
            ip_len = 4;
            parsed = 1;
        }
        else if (req->atyp == MIERU_ADDR_IPV6 || req->atyp == MIERU_ADDR_DOMAIN) {
            char *parse = host_z;
            if (req->atyp == MIERU_ADDR_DOMAIN) {
                char *pct = strchr(host_z, '%');
                if (pct != NULL && pct != host_z && pct[1] != '\0' &&
                    strchr(pct + 1, '%') == NULL) {
                    *pct = '\0';
                }
            }
            if (inet_pton(AF_INET6, parse, ip) == 1) {
                ip_len = 16;
                parsed = 1;
            }
        }
        if (!parsed && req->atyp == MIERU_ADDR_DOMAIN) {
            in_addr_t addr = ngx_inet_addr((u_char *) req->host,
                                           req->host_len);
            if (addr != INADDR_NONE) {
                memcpy(ip, &addr, 4);
                ip_len = 4;
                parsed = 1;
            }
        }
        if (!parsed) return 0;
    }
    cls = mieru_egress_ip_classify(ip, ip_len);
    if (cls == MIERU_IP_PUBLIC) return 0;
    if (cls == MIERU_IP_LOOPBACK && conn->conf->allow_loopback_destination) return 0;
    if (!user_name || !*user_name || !conn->conf->users) return 1;
    name_len = strlen(user_name);
    pairs = conn->conf->users->elts;
    for (i = 0; i < conn->conf->users->nelts; ++i) {
        if (pairs[i].name.len != name_len ||
            memcmp(pairs[i].name.data, user_name, name_len) != 0) continue;
        return !((cls == MIERU_IP_PRIVATE && pairs[i].allow_private_ip) ||
                 (cls == MIERU_IP_LOOPBACK && pairs[i].allow_loopback_ip));
    }
    return 1;
}

/* ---------------- openSession 入口 ---------------- */

void
ngx_stream_mieru_egress_open(ngx_stream_mieru_conn_t *conn, uint32_t sid,
                             const mieru_socks_request_t *req, const char *user_name)
{
    ngx_stream_mieru_usess_t *usess;
    mieru_egress_decision_t dec;
    ngx_stream_core_srv_conf_t *cscf;
    size_t name_len;

    usess = calloc(1, sizeof(*usess));
    if (usess == NULL) {
        if (conn->c->type == SOCK_DGRAM) {
            ngx_stream_mieru_udp_close(conn, sid, 1);
        } else {
            (void) mieru_mux_session_upstream_result(conn->mux, sid, 1);
        }
        return;
    }
    usess->sid = sid;
    usess->conn = conn;
    usess->port = req->port;
    usess->next = conn->usess_head;
    conn->usess_head = usess;

    /* peer 名（日志）：host 字节 + ":port"，malloc 持有以覆盖异步解析
     * 全程（req 指向 mux 会话内部存储，解析期间会话可能关闭）。内嵌
     * NUL 原样保留，ngx_str_t 按长度界定。 */
    name_len = req->host_len;
    usess->name.data = malloc(name_len + 8);
    if (usess->name.data == NULL) {
        ngx_stream_mieru_usess_fail(usess);
        return;
    }
    ngx_memcpy(usess->name.data, req->host, name_len);
    /* 真实 nginx 的 ngx_snprintf 返回结束指针但不保证写 NUL；随后
     * ngx_strlen 会越过缓冲读未初始化内存。改用返回指针计算长度并显式
     * NUL 结尾（容量 name_len+8 足以容纳 ":65535" + NUL）。 */
    {
        u_char *last = ngx_snprintf(usess->name.data + name_len, 8,
                                     ":%d", req->port);
        usess->name.len = (size_t) (last - usess->name.data);
        *last = '\0';
    }

    if (ngx_stream_mieru_egress_precheck(conn, req, user_name)) {
        ngx_stream_mieru_usess_fail(usess);
        return;
    }
    mieru_egress_decide(conn->conf->egress, req, (uint32_t) ngx_random(),
                        &dec);
    if (dec.action != MIERU_EGRESS_DIRECT) {
        /* REJECT（策略拒绝）与 PROXY（v1 配置不可达，防御性
         * fail-closed）：静默 error close。 */
        ngx_stream_mieru_usess_fail(usess);
        return;
    }

    /* 直连：atyp 为 IP，或 DOMAIN 内容实为 IP 文本（客户端可能如此）。
     * host 内嵌 NUL 时跳过 IP 直解，避免前缀误配。 */
    if (req->atyp == MIERU_ADDR_IPV4 || req->atyp == MIERU_ADDR_IPV6 ||
        (req->atyp == MIERU_ADDR_DOMAIN &&
         memchr(req->host, '\0', req->host_len) == NULL))
    {
        struct sockaddr_storage ss;
        char host_z[256];
        int parsed;

        ngx_memzero(&ss, sizeof(ss));
        ngx_memcpy(host_z, req->host, req->host_len);
        host_z[req->host_len] = '\0';
        parsed = 0;

        if (req->atyp == MIERU_ADDR_IPV4 || req->atyp == MIERU_ADDR_DOMAIN) {
            struct sockaddr_in *sin = (struct sockaddr_in *) &ss;

            if (inet_pton(AF_INET, host_z, &sin->sin_addr) == 1) {
                sin->sin_family = AF_INET;
                sin->sin_port = htons(req->port);
                parsed = 1;
            }
        }
        if (!parsed &&
            (req->atyp == MIERU_ADDR_IPV6 || req->atyp == MIERU_ADDR_DOMAIN))
        {
#if (NGX_HAVE_INET6)
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &ss;

            if (inet_pton(AF_INET6, host_z, &sin6->sin6_addr) == 1) {
                sin6->sin6_family = AF_INET6;
                sin6->sin6_port = htons(req->port);
                parsed = 1;
            }
#endif
        }

        if (parsed) {
            usess->addrs = malloc(sizeof(struct sockaddr_storage));
            if (usess->addrs == NULL) {
                ngx_stream_mieru_usess_fail(usess);
                return;
            }
            ngx_memcpy(usess->addrs, &ss, sizeof(ss));
            usess->naddrs = 1;
            usess->next_addr = 0;
            ngx_stream_mieru_try_next_connect(usess);
            return;
        }

        if (req->atyp != MIERU_ADDR_DOMAIN) {
            /* atyp 声称 IP 但文本不可解析：静默失败（不应发生，
             * socks 层已保证 IP 文本形态）。 */
            ngx_stream_mieru_usess_fail(usess);
            return;
        }
    }

    /* 域名：经 stream server 块的 resolver 指令解析。 */
    cscf = ngx_stream_get_module_srv_conf(conn->s, ngx_stream_core_module);
    {
        ngx_resolver_ctx_t *ctx, temp;

        ngx_memzero(&temp, sizeof(temp));
        /* resolver 只读 name 数据；usess->name.data 的前 host_len 字节
         * 即主机名（malloc 持有，生命周期覆盖异步解析）。 */
        temp.name.data = usess->name.data;
        temp.name.len = req->host_len;

        ctx = ngx_resolve_start(cscf->resolver, &temp);
        if (ctx == NULL) {
            ngx_stream_mieru_usess_fail(usess);
            return;
        }
        if (ctx == NGX_NO_RESOLVER) {
            ngx_log_error(NGX_LOG_ERR, conn->c->log, 0,
                          "no resolver defined to resolve mieru target");
            ngx_stream_mieru_usess_fail(usess);
            return;
        }

        ctx->name = temp.name;
        ctx->handler = ngx_stream_mieru_resolve_handler;
        ctx->data = usess;
        ctx->timeout = cscf->resolver_timeout;
        usess->rctx = ctx;

        if (ngx_resolve_name(ctx) != NGX_OK) {
            usess->rctx = NULL;
            ngx_stream_mieru_usess_fail(usess);
            return;
        }
        /* quick（IP 字面量缓存）路径：handler 已同步执行完毕，
         * usess 可能已被释放，此处不得再触碰。 */
    }
}

/* ---------------- upstream 数据面 ---------------- */

static void
ngx_stream_mieru_upstream_read(ngx_event_t *rev)
{
    ngx_connection_t *pc;
    ngx_stream_mieru_usess_t *usess;
    ngx_stream_mieru_conn_t *conn;
    uint8_t buf[16384];

    pc = rev->data;
    usess = pc->data;
    if (usess == NULL) {
        return;
    }
    conn = usess->conn;

    if (conn->closing || rev->timedout) {
        return;
    }
    if (usess->close_after_flush) {
        if (rev->active) {
            (void) ngx_del_event(rev, NGX_READ_EVENT, 0);
        }
        return;
    }

    for (;;) {
        ssize_t n;
        size_t zero;
        int rc;

        /* wire 高水位：暂停读 upstream，把 TCP 背压回传给目标端；
         * 下行 flush 完成后由 egress_pump 重新泵送。这里 break 到
         * handler 末尾统一维护事件状态，避免 level-trigger/eventport
         * 后端空转或事件丢失重挂。 */
        if (conn->c->type == SOCK_DGRAM &&
            ngx_stream_mieru_udp_blocked(conn, usess->sid)) {
            if (rev->active && ngx_del_event(rev, NGX_READ_EVENT, 0) != NGX_OK) {
                ngx_stream_mieru_usess_fail(usess);
                return;
            }
            usess->udp_paused = 1;
            return;
        }
        if (conn->c->type != SOCK_DGRAM &&
            mieru_mux_pending_output_size(conn->mux) >=
            NGX_STREAM_MIERU_WIRE_HIGH_WATER)
        {
            break;
        }

        n = pc->recv(pc, buf, sizeof(buf));
        if (n == NGX_AGAIN) {
            break;
        }
        if (n == 0) {
            /* upstream EOF：优雅关闭会话（closeSessionRequest 进 wire）。
             * on_close_session 重入释放 usess 并关闭 pc —— 此后不得
             * 再触碰 usess/pc。 */
            if (conn->c->type == SOCK_DGRAM) {
                ngx_stream_mieru_udp_close(conn, usess->sid, 0);
                ngx_stream_mieru_close_usess(usess);
                return;
            }
            (void) mieru_mux_close_session(conn->mux, usess->sid);
            if (conn->closing) {
                return;
            }
            if (ngx_stream_mieru_down_flush(conn) == NGX_ERROR) {
                conn->closing = 1;
                ngx_stream_mieru_teardown(conn);
            }
            return;
        }
        if (n == NGX_ERROR) {
            ngx_stream_mieru_usess_fail(usess);
            return;
        }

        zero = 0;
        rc = conn->c->type == SOCK_DGRAM
             ? ngx_stream_mieru_udp_write(conn, usess->sid, buf, (size_t) n)
             : mieru_mux_session_write(conn->mux, usess->sid, buf,
                                         (size_t) n, NULL, &zero);
        if (rc == MIERU_MUX_DROPPED) {
            if (conn->c->type == SOCK_DGRAM && !usess->close_after_flush &&
                ngx_stream_mieru_udp_errored(conn, usess->sid))
            {
                ngx_stream_mieru_close_usess(usess);
                ngx_stream_mieru_udp_resume(conn);
                return;
            }
            continue;   /* 会话关闭中：丢弃 */
        }
        if (rc != MIERU_MUX_OK) {
            /* 输出序列化失败（含 wire 超限）：黑洞整个连接。 */
            conn->closing = 1;
            ngx_stream_mieru_teardown(conn);
            return;
        }
        if (ngx_stream_mieru_down_flush(conn) == NGX_ERROR) {
            ngx_stream_mieru_teardown(conn);
            return;
        }
        if (conn->closing) {
            return;
        }
        if (!rev->ready) {
            break;
        }
    }

    /* 正常出口（AGAIN/高水位/!ready）统一重挂读事件，与下游 handler 一致。
     * 注册失败按 upstream 故障 error close 会话。 */
    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_stream_mieru_usess_fail(usess);
    }
}

static void
ngx_stream_mieru_upstream_write(ngx_event_t *wev)
{
    ngx_connection_t *pc;
    ngx_stream_mieru_usess_t *usess;
    ngx_stream_mieru_conn_t *conn;

    pc = wev->data;
    usess = pc->data;
    if (usess == NULL) {
        return;
    }

    conn = usess->conn;
    if (conn->closing || wev->timedout) {
        return;
    }
    if (conn->c->type == SOCK_DGRAM && !usess->close_after_flush &&
        ngx_stream_mieru_udp_errored(conn, usess->sid))
    {
        ngx_stream_mieru_close_usess(usess);
        ngx_stream_mieru_udp_resume(conn);
        return;
    }
    if (ngx_stream_mieru_up_flush(usess) == NGX_ERROR) {
        ngx_stream_mieru_usess_fail(usess);
        return;
    }
    if (usess->close_after_flush && usess->up_sent == usess->up_len) {
        ngx_stream_mieru_close_usess(usess);
        ngx_stream_mieru_udp_resume(conn);
        return;
    }
    ngx_stream_mieru_egress_resume_downstream(usess->conn);

    /* 与下游 handler 一致：正常出口重挂写事件。up_flush 内 AGAIN 路径
     * 已重挂；这里覆盖 backlog 清空后的 level-trigger/eventport 语义，
     * 避免 select/poll 持续报告可写形成空转、connect 的写事件残留。 */
    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_stream_mieru_usess_fail(usess);
    }
}
