/* nginx UDP transport adapter. Packet callbacks never drive protocol APIs. */
#include "ngx_stream_mieru_module.h"

#ifdef NGX_STUB_CORE_H
/* Test-only fault injection hook; production build does not include it. */
int ngx_stream_mieru_udp_uapp_alloc_fail;
#endif

typedef struct {
    ngx_stream_mieru_udp_t *head;
    ngx_connection_t dummy;
    ngx_event_t deadline, sweep;
    int64_t now_us;
    unsigned driving : 1;
} ngx_stream_mieru_udp_worker_t;

struct ngx_stream_mieru_udp_s {
    ngx_stream_mieru_udp_t *next;
    ngx_stream_mieru_udp_worker_t *worker;
    ngx_stream_mieru_srv_conf_t *conf;
    mieru_packet_t *packet;
    uint32_t failed_ready_sid;
    ngx_stream_mieru_conn_t *conns, *input_conn;
};

struct ngx_stream_mieru_uapp_s {
    ngx_stream_mieru_uapp_t *next;
    mieru_usession_t *session;
    uint32_t sid;
    char user[MIERU_QUOTA_MAX_USERNAME_LEN + 1];
    int64_t socks_deadline;
    uint8_t socks[263];
    size_t socks_len;
    uint8_t pending[16384 + MIERU_SOCKS5_REPLY_MAX_LEN];
    size_t pending_len, pending_sent;
    unsigned opened : 1;
    unsigned proto_closed : 1;
    unsigned read_eof : 1;
    unsigned proto_error : 1;
    unsigned closed : 1;
};

static void ngx_stream_mieru_udp_arm(ngx_stream_mieru_udp_worker_t *w);
static void ngx_stream_mieru_udp_drive(ngx_stream_mieru_udp_worker_t *w);
static void ngx_stream_mieru_udp_read(ngx_event_t *ev);

static int64_t
ngx_stream_mieru_udp_clock(ngx_stream_mieru_udp_worker_t *w)
{
    struct timespec ts;
    int64_t absolute;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return w->now_us;
    }
    absolute = (int64_t) ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
    if (absolute > w->now_us) {
        w->now_us = absolute;
    }
    return w->now_us;
}

static ngx_stream_mieru_main_conf_t *
ngx_stream_mieru_udp_main(ngx_cycle_t *cycle)
{
    return ngx_stream_cycle_get_module_main_conf(cycle,
                                                 ngx_stream_mieru_module);
}

static int
ngx_stream_mieru_udp_mark(ngx_stream_core_srv_conf_t *cscf)
{
    ngx_stream_mieru_srv_conf_t *conf;
    if (cscf == NULL || cscf->ctx == NULL) {
        return 0;
    }
    conf = cscf->ctx->srv_conf[ngx_stream_mieru_module.ctx_index];
    if (conf == NULL || !conf->enable) {
        return 0;
    }
    conf->udp_listen = 1;
    return 1;
}

ngx_int_t
ngx_stream_mieru_udp_gate(ngx_conf_t *cf)
{
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_conf_port_t *ports;
    ngx_stream_conf_addr_t *addrs;
    ngx_stream_core_srv_conf_t **servers;
    ngx_stream_mieru_main_conf_t *main;
    ngx_stream_mieru_srv_conf_t *conf;
    ngx_uint_t i, j, k;
    int enabled = 0;

    main = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_mieru_module);
    main->udp_enabled = 0;
    main->udp_no_reuseport = 0;
    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    if (cmcf->ports == NULL) {
        return NGX_OK;
    }
    ports = cmcf->ports->elts;
    for (i = 0; i < cmcf->ports->nelts; i++) {
        addrs = ports[i].addrs.elts;
        for (j = 0; j < ports[i].addrs.nelts; j++) {
            int addr_enabled;

            if (addrs[j].opt.type != SOCK_DGRAM) {
                continue;
            }
            addr_enabled = ngx_stream_mieru_udp_mark(addrs[j].default_server);
            servers = addrs[j].servers.elts;
            for (k = 0; k < addrs[j].servers.nelts; k++) {
                addr_enabled |= ngx_stream_mieru_udp_mark(servers[k]);
            }
            enabled |= addr_enabled;
            if (addr_enabled && !addrs[j].opt.reuseport) {
                main->udp_no_reuseport++;
            }
        }
    }
    main->udp_enabled = enabled != 0;
    if (main->udp_enabled) {
        ngx_core_conf_t *ccf;

        ccf = (ngx_core_conf_t *) ngx_get_conf(cf->cycle->conf_ctx,
                                               ngx_core_module);
        if (ccf != NULL && ccf->worker_processes != NGX_CONF_UNSET
            && ccf->worker_processes > 1 && main->udp_no_reuseport > 0)
        {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "mieru UDP with multiple workers requires listen ... udp reuseport");
            return NGX_ERROR;
        }
    }

    /* 配置期拦截低熵模式无法装入 MTU 的组合，避免 -t 通过而 worker 启动失败。 */
    servers = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        if (servers[i] == NULL || servers[i]->ctx == NULL) {
            continue;
        }
        conf = servers[i]->ctx->srv_conf[ngx_stream_mieru_module.ctx_index];
        if (conf == NULL || !conf->enable || !conf->udp_listen) {
            continue;
        }
        if (conf->mtu <= MIERU_PACKET_HEADER_LEN + MIERU_TAG_LEN) {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "mieru UDP MTU must be greater than packet overhead (88)");
            return NGX_ERROR;
        }
        if (conf->traffic_pattern.enabled &&
            conf->traffic_pattern.low_entropy_enabled &&
            mieru_low_entropy_fragment_size((int) conf->mtu,
                conf->traffic_pattern.low_entropy_mode) < 0)
        {
            ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                          "mieru low entropy traffic pattern mode cannot fit in MTU");
            return NGX_ERROR;
        }
    }
    return NGX_OK;
}

ngx_int_t
ngx_stream_mieru_udp_init_module(ngx_cycle_t *cycle)
{
    ngx_stream_mieru_main_conf_t *main = ngx_stream_mieru_udp_main(cycle);
    ngx_core_conf_t *ccf;

    if (main == NULL || !main->udp_enabled || main->udp_no_reuseport == 0) {
        return NGX_OK;
    }
    /* Core init_conf has resolved defaults and all trailing directives. */
    ccf = (ngx_core_conf_t *) ngx_get_conf(cycle->conf_ctx, ngx_core_module);
    if (ccf == NULL || ccf->worker_processes == NGX_CONF_UNSET
        || ccf->worker_processes > 1)
    {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                      "mieru UDP with multiple workers requires listen ... udp reuseport");
        return NGX_ERROR;
    }
    return NGX_OK;
}

static int
ngx_stream_mieru_udp_addr(struct sockaddr *sa, mieru_packet_addr_t *addr)
{
    memset(addr, 0, sizeof(*addr));
    if (sa == NULL) {
        return -1;
    }
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *) sa;
        addr->family = 4;
        memcpy(addr->ip, &sin->sin_addr, 4);
        addr->port = ntohs(sin->sin_port);
        return 0;
    }
#if (NGX_HAVE_INET6)
    if (sa->sa_family == AF_INET6) {
        struct sockaddr_in6 *sin = (struct sockaddr_in6 *) sa;
        addr->port = ntohs(sin->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&sin->sin6_addr)) {
            addr->family = 4;
            memcpy(addr->ip, sin->sin6_addr.s6_addr + 12, 4);
        } else {
            addr->family = 6;
            memcpy(addr->ip, sin->sin6_addr.s6_addr, 16);
            addr->zone = sin->sin6_scope_id;
        }
        return 0;
    }
#endif
    return -1;
}

static int
ngx_stream_mieru_udp_equal(const mieru_packet_addr_t *a,
    const mieru_packet_addr_t *b)
{
    return a->family == b->family && a->port == b->port && a->zone == b->zone
           && memcmp(a->ip, b->ip, a->family == 4 ? 4 : 16) == 0;
}

static int
ngx_stream_mieru_udp_send(void *ctx, const mieru_packet_addr_t *addr,
    const uint8_t *data, size_t len)
{
    ngx_stream_mieru_udp_t *rt = ctx;
    ngx_stream_mieru_conn_t *conn;
    for (conn = rt->conns; conn != NULL; conn = conn->udp_next) {
        if (!conn->finalized && ngx_stream_mieru_udp_equal(addr, &conn->remote)) {
            return conn->c->send(conn->c, (u_char *) data, len)
                   == (ssize_t) len ? 0 : -1;
        }
    }
    return -1;
}

static void
ngx_stream_mieru_udp_ready(void *ctx, uint32_t sid, mieru_usession_t *session,
    const char *user)
{
    ngx_stream_mieru_udp_t *rt = ctx;
    ngx_stream_mieru_conn_t *conn = rt->input_conn;
    ngx_stream_mieru_uapp_t *app;
    if (conn == NULL) {
        return;
    }
    if (ngx_stream_mieru_quota_check(user, conn->c->log) == 1) {
        mieru_usession_close_with_status(session, 1,
            MIERU_SESSION_STATUS_QUOTA_EXHAUSTED, rt->worker->now_us);
        return;
    }
#ifdef NGX_STUB_CORE_H
    app = ngx_stream_mieru_udp_uapp_alloc_fail
          ? NULL : calloc(1, sizeof(*app));
#else
    app = calloc(1, sizeof(*app));
#endif
    if (app == NULL) {
        rt->failed_ready_sid = sid;
        conn->closing = 1;
        return;
    }
    app->session = session;
    app->sid = sid;
    memcpy(app->user, user, strlen(user) + 1);
    app->socks_deadline = rt->worker->now_us + 10000000;
    app->next = conn->uapps;
    conn->uapps = app;
}

static void
ngx_stream_mieru_udp_closed(void *ctx, mieru_usession_t *session, int reason)
{
    ngx_stream_mieru_udp_t *rt = ctx;
    ngx_stream_mieru_conn_t *conn;
    ngx_stream_mieru_uapp_t *app;
    for (conn = rt->conns; conn != NULL; conn = conn->udp_next) {
        for (app = conn->uapps; app != NULL; app = app->next) {
            if (app->session == session) {
                app->proto_closed = 1;
                app->pending_len = app->pending_sent = 0;
                if (reason != 0) {
                    app->read_eof = 1;
                    app->proto_error = 1;
                    mieru_usession_discard_unread(session);
                }
                return;
            }
        }
    }
}

static int
ngx_stream_mieru_udp_jitter(void *ctx)
{
    (void) ctx;
    return (int) ((unsigned long) ngx_random() % 2001) - 1000;
}

static ngx_stream_mieru_uapp_t *
ngx_stream_mieru_udp_app(ngx_stream_mieru_conn_t *conn, uint32_t sid)
{
    ngx_stream_mieru_uapp_t *app;
    for (app = conn->uapps; app != NULL; app = app->next) {
        if (app->sid == sid && !app->closed && !app->proto_closed) {
            return app;
        }
    }
    return NULL;
}

int
ngx_stream_mieru_udp_errored(ngx_stream_mieru_conn_t *conn, uint32_t sid)
{
    ngx_stream_mieru_uapp_t *app;
    if (conn == NULL) {
        return 0;
    }
    for (app = conn->uapps; app != NULL; app = app->next) {
        if (!app->closed && app->sid == sid) {
            return app->proto_error;
        }
    }
    return 0;
}

void
ngx_stream_mieru_udp_close(ngx_stream_mieru_conn_t *conn, uint32_t sid,
    int reason)
{
    ngx_stream_mieru_uapp_t *app = ngx_stream_mieru_udp_app(conn, sid);
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    int64_t now = ngx_stream_mieru_udp_clock(rt->worker);
    mieru_packet_set_time(rt->packet, now, (uint64_t) ngx_time());
    if (app != NULL) {
        mieru_usession_t *session = mieru_packet_session(rt->packet, sid);
        if (session != NULL) {
            mieru_usession_close(session, reason, now);
        }
    }
    ngx_stream_mieru_udp_arm(rt->worker);
    ngx_post_event(conn->c->read, &ngx_posted_events);
}

/* Accepted upstream bytes are retained here across short writes/EAGAIN. */
static int
ngx_stream_mieru_udp_pending(ngx_stream_mieru_conn_t *conn,
    ngx_stream_mieru_uapp_t *app)
{
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    mieru_usession_t *session = mieru_packet_session(rt->packet, app->sid);
    ptrdiff_t n;
    if (session == NULL) {
        return -1;
    }
    while (!app->closed && !app->proto_closed &&
           app->pending_sent < app->pending_len) {
        n = mieru_usession_write(session,
                app->pending + app->pending_sent,
                app->pending_len - app->pending_sent, rt->worker->now_us);
        if (n == MIERU_USESSION_EAGAIN) {
            return 0;
        }
        if (n <= 0) {
            return -1;
        }
        ngx_stream_mieru_quota_account(conn->c->log, app->user, 0, (uint64_t) n);
        app->pending_sent += (size_t) n;
    }
    if (app->closed || app->proto_closed) {
        return -1;
    }
    app->pending_sent = app->pending_len = 0;
    return 0;
}

int
ngx_stream_mieru_udp_write(ngx_stream_mieru_conn_t *conn, uint32_t sid,
    const uint8_t *data, size_t len)
{
    ngx_stream_mieru_uapp_t *app = ngx_stream_mieru_udp_app(conn, sid);
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    mieru_usession_t *session;
    size_t pending;
    if (app == NULL) {
        return MIERU_MUX_DROPPED;
    }
    pending = app->pending_len - app->pending_sent;
    if (len > sizeof(app->pending) - pending) {
        ngx_stream_mieru_udp_close(conn, sid, 1);
        session = mieru_packet_session(rt->packet, sid);
        if (session != NULL) {
            mieru_usession_discard_unread(session);
        }
        return MIERU_MUX_DROPPED;
    }
    memmove(app->pending, app->pending + app->pending_sent, pending);
    memcpy(app->pending + pending, data, len);
    app->pending_sent = 0;
    app->pending_len = pending + len;
    mieru_packet_set_time(rt->packet, ngx_stream_mieru_udp_clock(rt->worker),
                          (uint64_t) ngx_time());
    if (ngx_stream_mieru_udp_pending(conn, app) != 0) {
        ngx_stream_mieru_udp_close(conn, sid, 1);
        session = mieru_packet_session(rt->packet, sid);
        if (session != NULL) {
            mieru_usession_discard_unread(session);
        }
        return MIERU_MUX_DROPPED;
    }
    /* Application work is outside packet callbacks; nested egress writes are
     * folded into the outer drive instead of recursively scanning packet. */
    if (!rt->worker->driving) {
        mieru_packet_advance(rt->packet, rt->worker->now_us,
                              (uint64_t) ngx_time());
    }
    ngx_stream_mieru_udp_arm(rt->worker);
    if (app->proto_closed) {
        ngx_post_event(conn->c->read, &ngx_posted_events);
        return MIERU_MUX_DROPPED;
    }
    return MIERU_MUX_OK;
}

int
ngx_stream_mieru_udp_blocked(ngx_stream_mieru_conn_t *conn, uint32_t sid)
{
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    ngx_stream_mieru_uapp_t *app = ngx_stream_mieru_udp_app(conn, sid);
    mieru_usession_t *session;
    if (app == NULL) {
        return 1;
    }
    session = mieru_packet_session(rt->packet, sid);
    return app->pending_len != 0 || session == NULL
           || mieru_usession_send_window(session) == 0;
}

static void
ngx_stream_mieru_udp_application(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_mieru_uapp_t *app;
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    uint8_t buf[16384];
    ptrdiff_t n;
    for (app = conn->uapps; app != NULL; app = app->next) {
        mieru_usession_t *sess;
        if (app->closed) {
            continue;
        }
        sess = mieru_packet_session(rt->packet, app->sid);
        if (sess == NULL) {
            app->proto_closed = 1;
            app->read_eof = 1;
        } else if (!app->proto_closed &&
                   mieru_usession_state(sess) == MIERU_USESSION_CLOSED) {
            app->proto_closed = 1;
            app->pending_len = app->pending_sent = 0;
        }
        if (!app->proto_closed) {
            if (ngx_stream_mieru_udp_pending(conn, app) != 0) {
                ngx_stream_mieru_udp_close(conn, app->sid, 1);
                app->read_eof = 1;
                if (sess != NULL) {
                    mieru_usession_discard_unread(sess);
                }
            }
            else if (!app->opened &&
                rt->worker->now_us >= app->socks_deadline) {
                ngx_stream_mieru_udp_close(conn, app->sid, 1);
                app->read_eof = 1;
                if (sess != NULL) {
                    mieru_usession_discard_unread(sess);
                }
            }
        }
        while (!app->closed && !app->read_eof && sess != NULL &&
               !ngx_stream_mieru_egress_backpressured(conn)) {
            /* Read SOCKS one byte at a time so no trailing application byte
             * can be lost when the request completes in a split datagram. */
            n = mieru_usession_read(sess, buf, app->opened ? sizeof(buf) : 1);
            if (n == MIERU_USESSION_EAGAIN) {
                break;
            }
            if (n <= 0) {
                app->read_eof = 1;
                if (!app->proto_closed) {
                    ngx_stream_mieru_udp_close(conn, app->sid, n < 0);
                }
                break;
            }
            ngx_stream_mieru_quota_account(conn->c->log, app->user, (uint64_t) n, 0);
            if (!app->opened) {
                mieru_socks_request_t req;
                int rc;
                app->socks[app->socks_len++] = buf[0];
                rc = mieru_socks_read_request(app->socks, app->socks_len, &req);
                if (rc == MIERU_SOCKS_ERR_NEED_MORE && app->socks_len < sizeof(app->socks)) {
                    continue;
                }
                if (rc < 0 || req.cmd != MIERU_SOCKS_CMD_CONNECT) {
                    ngx_stream_mieru_udp_close(conn, app->sid, 1);
                    app->read_eof = 1;
                    mieru_usession_discard_unread(sess);
                    break;
                }
                app->opened = 1;
                int was_proto_closed = app->proto_closed;
                ngx_stream_mieru_egress_open(conn, app->sid, &req, app->user);
                if (!was_proto_closed && app->proto_closed) {
                    mieru_usession_discard_unread(sess);
                    app->read_eof = 1;
                    break;
                }
            } else {
                ngx_stream_mieru_egress_session_data(conn, app->sid, buf, (size_t) n);
            }
        }
        if (app->proto_closed && !app->read_eof &&
            (sess == NULL || !mieru_usession_has_unread(sess))) {
            app->read_eof = 1;
        }
        if (app->proto_closed && app->read_eof) {
            if (app->proto_error) {
                ngx_stream_mieru_egress_close_session(conn, app->sid);
            } else {
                ngx_stream_mieru_egress_finish_udp(conn, app->sid,
                                                   rt->worker->now_us);
            }
            app->closed = 1;
        }
    }
}

static void
ngx_stream_mieru_udp_collect(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_mieru_uapp_t **link = &conn->uapps, *app;
    while ((app = *link) != NULL) {
        if (!app->closed) {
            link = &app->next;
            continue;
        }
        ngx_stream_mieru_egress_close_session(conn, app->sid);
        *link = app->next;
        free(app);
    }
    if (conn->uapps == NULL && conn->usess_head == NULL) {
        /* Even an unauthenticated/short first datagram must not pin a pseudo
         * connection forever. The phase caller is still using c: post cleanup. */
        ngx_stream_mieru_defer_teardown(conn);
    }
}

static void
ngx_stream_mieru_udp_drive(ngx_stream_mieru_udp_worker_t *w)
{
    ngx_stream_mieru_udp_t *rt;
    ngx_stream_mieru_conn_t *conn;
    if (w->driving) {
        return;
    }
    w->driving = 1;
    ngx_stream_mieru_udp_clock(w);
    for (rt = w->head; rt != NULL; rt = rt->next) {
        mieru_packet_set_time(rt->packet, w->now_us, (uint64_t) ngx_time());
        mieru_packet_advance(rt->packet, w->now_us, (uint64_t) ngx_time());
        for (conn = rt->conns; conn != NULL; conn = conn->udp_next) {
            if (!conn->closing) {
                ngx_stream_mieru_udp_application(conn);
            }
        }
        mieru_packet_advance(rt->packet, w->now_us, (uint64_t) ngx_time());
        for (conn = rt->conns; conn != NULL; conn = conn->udp_next) {
            ngx_stream_mieru_egress_sweep_udp(conn, w->now_us);
            ngx_stream_mieru_udp_collect(conn);
            if (!conn->closing) {
                ngx_stream_mieru_egress_pump(conn);
            }
        }
    }
    w->driving = 0;
    ngx_stream_mieru_udp_arm(w);
}

static void
ngx_stream_mieru_udp_arm(ngx_stream_mieru_udp_worker_t *w)
{
    ngx_stream_mieru_udp_t *rt;
    ngx_stream_mieru_conn_t *conn;
    ngx_stream_mieru_uapp_t *app;
    int64_t next = INT64_MAX, d, delta;
    for (rt = w->head; rt != NULL; rt = rt->next) {
        d = mieru_packet_next_deadline_us(rt->packet);
        if (d >= 0 && d < next) {
            next = d;
        }
        for (conn = rt->conns; conn != NULL; conn = conn->udp_next) {
            if (conn->closing) {
                continue;
            }
            d = ngx_stream_mieru_egress_next_deadline_us(conn);
            if (d < next) {
                next = d;
            }
            for (app = conn->uapps; app != NULL; app = app->next) {
                if (!app->closed && !app->proto_closed && !app->opened &&
                    app->socks_deadline < next) {
                    next = app->socks_deadline;
                }
            }
        }
    }
    if (w->deadline.timer_set) {
        ngx_del_timer(&w->deadline);
    }
    if (next != INT64_MAX) {
        delta = next - w->now_us;
        ngx_add_timer(&w->deadline, (ngx_msec_t) (delta <= 0 ? 1 : (delta + 999) / 1000));
    }
}

static void
ngx_stream_mieru_udp_deadline(ngx_event_t *ev)
{
    ngx_connection_t *dummy = ev->data;
    ngx_stream_mieru_udp_drive(dummy->data);
}

static void
ngx_stream_mieru_udp_sweep(ngx_event_t *ev)
{
    ngx_connection_t *dummy = ev->data;
    ngx_stream_mieru_udp_worker_t *w = dummy->data;
    ngx_stream_mieru_udp_t *rt;
    ngx_stream_mieru_udp_clock(w);
    for (rt = w->head; rt != NULL; rt = rt->next) {
        mieru_packet_set_time(rt->packet, w->now_us, (uint64_t) ngx_time());
        mieru_packet_sweep(rt->packet, w->now_us);
    }
    ngx_stream_mieru_udp_drive(w);
    ngx_add_timer(&w->sweep, 5000);
}

ngx_int_t
ngx_stream_mieru_udp_init(ngx_cycle_t *cycle)
{
    ngx_stream_mieru_main_conf_t *main = ngx_stream_mieru_udp_main(cycle);
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_core_srv_conf_t **servers;
    ngx_stream_mieru_srv_conf_t *conf;
    ngx_stream_mieru_udp_worker_t *w = NULL;
    ngx_stream_mieru_udp_t *rt;
    mieru_packet_config_t cfg;
    struct timespec ts;
    ngx_uint_t i;
    if (main == NULL) {
        return NGX_OK;
    }
    cmcf = ngx_stream_cycle_get_module_main_conf(cycle, ngx_stream_core_module);
    if (cmcf == NULL) {
        return NGX_OK;
    }
    servers = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        if (servers[i] == NULL || servers[i]->ctx == NULL) {
            continue;
        }
        conf = servers[i]->ctx->srv_conf[ngx_stream_mieru_module.ctx_index];
        if (conf == NULL || !conf->enable || !conf->udp_listen) {
            continue;
        }
        if (w == NULL) {
            w = calloc(1, sizeof(*w));
            if (w == NULL) {
                return NGX_ERROR;
            }
            main->udp_worker = w;
            if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
                goto failed;
            }
            w->now_us = (int64_t) ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
            w->dummy.data = w;
            w->dummy.log = cycle->log;
            w->deadline.data = w->sweep.data = &w->dummy;
            w->deadline.log = w->sweep.log = cycle->log;
            w->deadline.handler = ngx_stream_mieru_udp_deadline;
            w->sweep.handler = ngx_stream_mieru_udp_sweep;
            w->sweep.cancelable = 1;
        }
        rt = calloc(1, sizeof(*rt));
        if (rt == NULL) {
            goto failed;
        }
        rt->worker = w;
        rt->conf = conf;
        rt->next = w->head;
        w->head = rt;
        conf->udp = rt;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mtu = (int) conf->mtu;
        cfg.hint_mandatory = conf->user_hint_mandatory;
        cfg.users = conf->user_table;
        cfg.send = ngx_stream_mieru_udp_send;
        cfg.ready = ngx_stream_mieru_udp_ready;
        cfg.ctx = rt;
        cfg.session.closed = ngx_stream_mieru_udp_closed;
        cfg.session.jitter_ms = ngx_stream_mieru_udp_jitter;
        cfg.session.ctx = rt;
        cfg.traffic_pattern = conf->traffic_pattern;
        if (conf->traffic_pattern.enabled &&
            conf->traffic_pattern.low_entropy_enabled)
        {
            cfg.session.low_entropy_enabled = 1;
            cfg.session.low_entropy_mode =
                conf->traffic_pattern.low_entropy_mode;
            cfg.session.low_entropy_mask_rotation =
                conf->traffic_pattern.low_entropy_mask_rotation;
        }
        rt->packet = mieru_packet_new(&cfg);
        if (rt->packet == NULL) {
            goto failed;
        }
    }
    if (w != NULL) {
        ngx_add_timer(&w->sweep, 5000);
    }
    return NGX_OK;
failed:
    ngx_stream_mieru_udp_exit(cycle);
    return NGX_ERROR;
}

void
ngx_stream_mieru_udp_detach(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    ngx_stream_mieru_conn_t **link;
    ngx_stream_mieru_uapp_t *app, *next;
    if (rt == NULL) {
        return;
    }
    /* Remove the output route before closing protocol state. */
    for (link = &rt->conns; *link != NULL; link = &(*link)->udp_next) {
        if (*link == conn) {
            *link = conn->udp_next;
            break;
        }
    }
    mieru_packet_set_time(rt->packet, ngx_stream_mieru_udp_clock(rt->worker),
                          (uint64_t) ngx_time());
    for (app = conn->uapps; app != NULL; app = next) {
        next = app->next;
        mieru_usession_t *session = mieru_packet_session(rt->packet,
                                                         app->sid);
        if (session != NULL) {
            if (!app->closed && !app->proto_closed) {
                mieru_usession_close(session, 1, rt->worker->now_us);
            }
            mieru_usession_discard_unread(session);
        }
        free(app);
    }
    conn->uapps = NULL;
    ngx_stream_mieru_udp_arm(rt->worker);
}

void
ngx_stream_mieru_udp_exit(ngx_cycle_t *cycle)
{
    ngx_stream_mieru_main_conf_t *main = ngx_stream_mieru_udp_main(cycle);
    ngx_stream_mieru_udp_worker_t *w;
    ngx_stream_mieru_udp_t *rt, *next;
    if (main == NULL || main->udp_worker == NULL) {
        return;
    }
    w = main->udp_worker;
    for (rt = w->head; rt != NULL; rt = next) {
        next = rt->next;
        while (rt->conns != NULL) {
            ngx_stream_mieru_teardown(rt->conns);
        }
        mieru_packet_free(rt->packet);
        rt->conf->udp = NULL;
        w->head = next;
        free(rt);
    }
    if (w->deadline.timer_set) {
        ngx_del_timer(&w->deadline);
    }
    if (w->sweep.timer_set) {
        ngx_del_timer(&w->sweep);
    }
    free(w);
    main->udp_worker = NULL;
}

static void
ngx_stream_mieru_udp_input(ngx_stream_mieru_conn_t *conn, ngx_buf_t *buf)
{
    ngx_stream_mieru_udp_t *rt = conn->conf->udp;
    if (buf != NULL && buf->last > buf->pos) {
        rt->input_conn = conn;
        (void) mieru_packet_input(rt->packet, buf->pos,
                    (size_t) (buf->last - buf->pos), &conn->remote,
                    ngx_stream_mieru_udp_clock(rt->worker), (uint64_t) ngx_time());
        rt->input_conn = NULL;
        if (rt->failed_ready_sid != 0) {
            mieru_usession_t *session = mieru_packet_session(rt->packet,
                                                            rt->failed_ready_sid);
            if (session != NULL) {
                mieru_usession_close(session, 1, rt->worker->now_us);
                mieru_usession_discard_unread(session);
            }
            rt->failed_ready_sid = 0;
            if (conn->closing) {
                ngx_stream_mieru_defer_teardown(conn);
            }
        }
        buf->pos = buf->last;
    }
    ngx_stream_mieru_udp_drive(rt->worker);
}

static void
ngx_stream_mieru_udp_read(ngx_event_t *ev)
{
    ngx_connection_t *c = ev->data;
    ngx_stream_session_t *s = c->data;
    ngx_stream_mieru_conn_t *conn = ngx_stream_get_module_ctx(s, ngx_stream_mieru_module);
    if (conn == NULL) {
        return;
    }
    if (conn->closing) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    ngx_stream_mieru_udp_input(conn, c->udp == NULL ? NULL : c->udp->buffer);
}

static void
ngx_stream_mieru_udp_write_event(ngx_event_t *ev)
{
    (void) ev;
}

static void
ngx_stream_mieru_udp_pool_cleanup(void *data)
{
    ngx_stream_mieru_conn_t *conn = data;
    conn->finalized = conn->closing = 1;
    ngx_stream_mieru_udp_detach(conn);
    ngx_stream_mieru_egress_close_all(conn);
    ngx_stream_set_ctx(conn->s, NULL, ngx_stream_mieru_module);
    free(conn);
}

ngx_int_t
ngx_stream_mieru_udp_content(ngx_stream_session_t *s)
{
    ngx_stream_mieru_srv_conf_t *conf = ngx_stream_get_module_srv_conf(s, ngx_stream_mieru_module);
    ngx_stream_mieru_conn_t *conn;
    if (ngx_stream_get_module_ctx(s, ngx_stream_mieru_module) != NULL) {
        return NGX_DONE;
    }
    if (conf->udp == NULL) {
        return NGX_ERROR;
    }
    conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        return NGX_ERROR;
    }
    if (ngx_stream_mieru_udp_addr(s->connection->sockaddr, &conn->remote) != 0) {
        free(conn);
        return NGX_ERROR;
    }
    conn->s = s;
    conn->c = s->connection;
    conn->conf = conf;
    if (conn->c->pool != NULL) {
        conn->udp_cleanup = ngx_pool_cleanup_add(conn->c->pool, 0);
        if (conn->udp_cleanup == NULL) {
            free(conn);
            return NGX_ERROR;
        }
        conn->udp_cleanup->handler = ngx_stream_mieru_udp_pool_cleanup;
        conn->udp_cleanup->data = conn;
    }
    conn->udp_next = conf->udp->conns;
    conf->udp->conns = conn;
    ngx_stream_set_ctx(s, conn, ngx_stream_mieru_module);
    conn->c->read->handler = ngx_stream_mieru_udp_read;
    conn->c->write->handler = ngx_stream_mieru_udp_write_event;
    ngx_stream_mieru_udp_input(conn, conn->c->buffer);
    return NGX_DONE;
}

ngx_int_t
ngx_stream_mieru_udp_flush(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_mieru_udp_worker_t *w = conn->conf->udp->worker;
    if (!w->driving) {
        mieru_packet_advance(conn->conf->udp->packet,
                            ngx_stream_mieru_udp_clock(w), (uint64_t) ngx_time());
        ngx_stream_mieru_udp_arm(w);
        ngx_post_event(conn->c->read, &ngx_posted_events);
    }
    return NGX_OK;
}

void
ngx_stream_mieru_udp_resume(ngx_stream_mieru_conn_t *conn)
{
    ngx_post_event(conn->c->read, &ngx_posted_events);
}
