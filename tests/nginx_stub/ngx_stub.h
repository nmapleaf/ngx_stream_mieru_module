/* nginx stub 的测试侧接口：连接/事件/解析器/时钟均由测试驱动。 */
#ifndef NGX_STUB_H
#define NGX_STUB_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

/* stub 连接：ngx_connection_t 为首成员，后接测试队列与旋钮。 */
typedef struct {
    ngx_connection_t c;
    ngx_event_t rev;
    ngx_event_t wev;
    ngx_log_t log;
    ngx_udp_connection_t udp;
    struct sockaddr_storage remote;
    struct sockaddr_storage sent_to;
    size_t datagram_offset[256], datagram_len[256];
    size_t datagram_count;

    uint8_t *recv_q; /* 下游/上游可供 recv 的字节 */
    size_t recv_len;
    size_t recv_off;
    size_t recv_cap;

    uint8_t *send_q; /* send 出去的字节（测试断言用） */
    size_t send_len;
    size_t send_cap;

    int recv_eof;    /* recv 队列空时返回 0 */
    int recv_err;    /* recv 返回 NGX_ERROR */
    int send_stall;  /* send 返回 NGX_AGAIN */
    int send_err;    /* send 返回 NGX_ERROR */
    size_t send_max; /* 单次 send 上限（0=不限），模拟部分写 */
    int closed;
} ngx_stub_conn_t;

void ngx_stub_udp_set_peer(ngx_stub_conn_t *sc, const char *ip, uint16_t port);
void ngx_stub_udp_first(ngx_stub_conn_t *sc, const uint8_t *data, size_t len);
void ngx_stub_udp_deliver(ngx_stub_conn_t *sc, const uint8_t *data, size_t len);
ssize_t ngx_udp_send(ngx_connection_t *c, u_char *data, size_t len);
ngx_event_t *ngx_stub_timer_at(int index);
void ngx_stub_fire_timer(ngx_event_t *ev);

ngx_stub_conn_t *ngx_stub_conn_new(void);
void ngx_stub_conn_free(ngx_stub_conn_t *sc);

void ngx_stub_conn_feed(ngx_stub_conn_t *sc, const uint8_t *data, size_t len);
void ngx_stub_conn_unstall_send(ngx_stub_conn_t *sc);

/* connect hook：记录尝试，按旋钮返回。 */
extern int ngx_stub_connect_mode; /* 0=AGAIN（默认） 1=OK 2=ERROR */
extern int ngx_stub_so_error;     /* __wrap_getsockopt 注入的 SO_ERROR */

#define NGX_STUB_MAX_ATTEMPTS 32
extern struct sockaddr_storage ngx_stub_connect_addrs[NGX_STUB_MAX_ATTEMPTS];
extern ngx_stub_conn_t *ngx_stub_connect_conns[NGX_STUB_MAX_ATTEMPTS];
extern int ngx_stub_connect_count;
void ngx_stub_connect_reset(void);
/* 最近一次尝试的 upstream 连接（无则 NULL）。 */
ngx_stub_conn_t *ngx_stub_last_upstream(void);

/* resolver */
ngx_resolver_t *ngx_stub_resolver_new(void); /* NULL 传给 cscf 表示无 resolver */
ngx_resolver_ctx_t *ngx_stub_resolve_pending(void); /* 第一个待决 ctx */
/* 以单个 IPv4/IPv6 文本地址完成解析并触发 handler。 */
void ngx_stub_resolve_ok(ngx_resolver_ctx_t *ctx, const char *ip_text);
/* 以多个地址完成解析（多 A 记录）；ip_texts 为 n 个文本地址。 */
void ngx_stub_resolve_ok_multi(ngx_resolver_ctx_t *ctx, const char **ip_texts,
                              int n);
void ngx_stub_resolve_fail(ngx_resolver_ctx_t *ctx, ngx_int_t state);

/* posted events 与定时器 */
void ngx_stub_drain_posted(void);
void ngx_stub_fire_timers(void); /* 每个活动定时器触发一次（不循环重武装） */
int ngx_stub_timer_active(ngx_event_t *ev);
/* 当前已注册定时器数量：不依赖任何事件对象指针，可在对象释放后安全断言。 */
int ngx_stub_timer_count(void);

/* finalize 记录 */
extern ngx_uint_t ngx_stub_finalize_rc;
extern int ngx_stub_finalize_count;
void ngx_stub_finalize_reset(void);

/* 事件注册计数：供测试断言下游/upstream 事件被挂到事件后端。 */
extern int ngx_stub_handle_read_count;
extern int ngx_stub_handle_write_count;
extern void *ngx_stub_last_handle_read;
extern void *ngx_stub_last_handle_write;
extern int ngx_stub_handle_read_fail;
extern int ngx_stub_handle_write_fail;
void ngx_stub_handle_reset(void);

/* posted 队列查询：指定事件是否仍在队列中。 */
int ngx_stub_posted_has(ngx_event_t *ev);
/* posted 队列中指定事件的实例数（post 去重后应为 0 或 1）。 */
int ngx_stub_posted_count(ngx_event_t *ev);

/* NGX_AGAIN 拨号语义旋钮：非零时 ngx_event_connect_peer 在异步连接上
 * 自动投递 read/write 事件到 posted 队列（默认 0：只注册不投递，
 * 连接完成时机仍由测试手工驱动，对齐既有测试的 dp_complete_connect）。 */
extern int ngx_stub_connect_auto_post;
/* 非零时新创建的 upstream stub 连接 send 立即停滞（返回 NGX_AGAIN），
 * 用于同步拨号（NGX_OK）路径下注入发送背压。 */
extern int ngx_stub_connect_send_stall;

/* ngx_snprintf 不自动补 NUL 模式：模拟真实 nginx 行为。 */
extern int ngx_stub_snprintf_no_nul;

/* 日志记录（断言配置错误消息用） */
extern char ngx_stub_last_log[1024];
extern int ngx_stub_last_log_level;
void ngx_stub_log_clear(void);

/* shared-memory zone：malloc 后备；fresh 块先模拟 core slab start，
 * old_cycle 非 NULL 且 name/tag/size 匹配时复用旧块并把旧 data 传给新
 * zone init，模拟 reload 继承。 */
ngx_int_t ngx_stub_shared_memory_init(ngx_cycle_t *cycle,
                                      ngx_cycle_t *old_cycle);

/* 共享锁槽原子操作计数（gcc __atomic 内建镜像）。 */
extern ngx_uint_t ngx_stub_atomic_cmp_set_calls;
extern ngx_uint_t ngx_stub_cpu_pause_calls;
extern ngx_uint_t ngx_stub_sched_yield_calls;
void ngx_stub_atomic_reset(void);

#endif /* NGX_STUB_H */
