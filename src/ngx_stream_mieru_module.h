/* ngx_stream_mieru_module 内部共享头：nginx 胶水层的连接/上游会话结构。
 * 仅被 src/ngx_stream_mieru_module.c 与 src/mieru_egress_ngx.c 使用；
 * 允许 include nginx 头。src/mieru_*.c 保持 libc-only，不得 include 本头。
 *
 * 内存所有权约定（对齐核心代码）：conn/usess 及其缓冲一律显式 malloc，
 * 不挂 ngx_pool；连接关闭（teardown）时统一释放。配置期构件
 * （user table / egress policy）由 merge_srv_conf 构建并向 cf->pool
 * 注册 cleanup，保证 reload 无泄漏。 */
#ifndef NGX_STREAM_MIERU_MODULE_H
#define NGX_STREAM_MIERU_MODULE_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

#include "mieru_egress.h"
#include "mieru_mux.h"
#include "mieru_packet.h"
#include "mieru_quota.h"

typedef struct ngx_stream_mieru_udp_s ngx_stream_mieru_udp_t;
typedef struct ngx_stream_mieru_uapp_s ngx_stream_mieru_uapp_t;

typedef struct {
    size_t replay_shm_size;
    size_t quota_shm_size;
    mieru_quota_table_t *quota_config;
    uint64_t quota_generation;
    void *udp_worker;
    ngx_uint_t udp_no_reuseport;
    unsigned udp_enabled : 1;
} ngx_stream_mieru_main_conf_t;

extern ngx_module_t ngx_stream_mieru_module;

/* 下行（mux → 客户端）发送缓冲。每次 drain 不超过该上限，配合
 * mieru_mux 4MB wire 上限与背压门控，内存有界。 */
#define NGX_STREAM_MIERU_DOWN_BUF_SIZE 65536

/* 上行（客户端 → upstream）按会话待发队列的背压门限：任一会话超过
 * 即暂停下游 recv（TCP 背压回传客户端）。超过硬上限则判 upstream
 * 故障，error close 该会话（不丢字节，协议流不产生空洞）。 */
#define NGX_STREAM_MIERU_UP_BACKLOG_GATE (1024 * 1024)
#define NGX_STREAM_MIERU_UP_BACKLOG_MAX (4 * 1024 * 1024)

/* mux 待发送 wire 字节高水位：超过即暂停 upstream recv（TCP 背压
 * 回传目标端），低于后由下行 flush 完成事件重新泵送。 */
#define NGX_STREAM_MIERU_WIRE_HIGH_WATER (3 * 1024 * 1024)

/* mux_tick 驱动周期：会话 SOCKS 10s 期限与 close 1s 冲刷的时钟源。 */
#define NGX_STREAM_MIERU_TICK_MS 1000

typedef struct ngx_stream_mieru_conn_s ngx_stream_mieru_conn_t;
typedef struct ngx_stream_mieru_usess_s ngx_stream_mieru_usess_t;

/* server 配置。users 为 pool 分配的原始指令值（name + 已哈希口令，
 * 明文在指令回调中即清除）；user_table/egress 为 merge 期构建的 malloc
 * 构件（cleanup 释放）。 */
typedef struct {
    ngx_flag_t enable;
    size_t mtu;
    ngx_flag_t allow_loopback_destination;
    ngx_flag_t user_hint_mandatory;
    ngx_msec_t tcp_idle_timeout;
    ngx_int_t egress_default; /* NGX_CONF_UNSET；0=allow(DIRECT) 1=deny(REJECT) */
    ngx_array_t *users;       /* ngx_stream_mieru_user_pair_t，NULL=未配置 */
    ngx_array_t *egress_deny; /* ngx_stream_mieru_deny_t */
    mieru_user_table_t *user_table;
    mieru_egress_t *egress;
    ngx_flag_t udp_listen;
    ngx_stream_mieru_udp_t *udp;

    /* mieru_traffic_pattern* 配置：raw 保存本级指令值（pool 分配、纯值无堆
     * 指针），traffic_pattern 在 merge_srv_conf 中 resolve 为纯值生效结构。 */
    ngx_flag_t traffic_pattern_enable; /* NGX_CONF_UNSET 默认；0=显式 off，1=显式 on */
    ngx_uint_t tp_has_encoded;         /* 本级配置了 mieru_traffic_pattern_encoded */
    ngx_uint_t tp_has_fine;            /* 本级配置了任一细粒度指令 */
    mieru_traffic_pattern_raw_t traffic_pattern_raw;
    mieru_traffic_pattern_t traffic_pattern;
} ngx_stream_mieru_srv_conf_t;

/* mieru_user 指令的一个用户：name 为用户名，password 为口令的
 * SHA256(password||0x00||name) 哈希（32 字节，明文在指令回调中清除）。 */
typedef struct {
    ngx_str_t name;
    ngx_str_t password;
    mieru_quota_rule_t quotas[MIERU_QUOTA_MAX_RULES];
    size_t n_quotas;
    ngx_flag_t allow_private_ip;
    ngx_flag_t allow_loopback_ip;
} ngx_stream_mieru_user_pair_t;

typedef struct {
    ngx_int_t kind; /* 1=cidr，2=domain */
    ngx_str_t value;
} ngx_stream_mieru_deny_t;

/* 一条 mieru 会话对应的 upstream 状态。pc 内嵌；连接未发起/已关闭时
 * pc.connection == NULL。up_buf 为客户端→upstream 的待发字节
 * （拨号中或写事件 AGAIN 的残余），up_sent 之前的内容已写出。 */
struct ngx_stream_mieru_usess_s {
    ngx_stream_mieru_usess_t *next;
    uint32_t sid;
    ngx_stream_mieru_conn_t *conn;
    ngx_peer_connection_t pc;
    ngx_resolver_ctx_t *rctx;
    uint16_t port;                      /* 目标端口 */
    ngx_str_t name;                     /* peer 名（日志），malloc 持有 */
    struct sockaddr_storage *addrs;     /* resolver 结果/直连地址深拷贝 */
    ngx_uint_t naddrs;
    ngx_uint_t next_addr;
    uint8_t *up_buf;
    size_t up_len;
    size_t up_sent;
    size_t up_cap;
    int64_t drain_deadline_us;
    unsigned connected : 1;
    unsigned udp_paused : 1;
    unsigned close_after_flush : 1;
};

struct ngx_stream_mieru_conn_s {
    ngx_stream_session_t *s;
    ngx_connection_t *c;
    mieru_mux_t *mux;
    ngx_stream_mieru_srv_conf_t *conf;
    ngx_event_t tick;
    ngx_event_t frag_timer;
    mieru_tcp_fragment_plan_t frag_plan;
    size_t frag_idx;
    size_t frag_rem;
    unsigned frag_active : 1;
    ngx_stream_mieru_usess_t *usess_head;
    uint8_t *down_buf;
    size_t down_len;
    size_t down_sent;
    ngx_pool_cleanup_t *udp_cleanup;
    ngx_stream_mieru_conn_t *udp_next;
    ngx_stream_mieru_uapp_t *uapps;
    mieru_packet_addr_t remote;
    uint64_t last_activity_ms;
    unsigned closing : 1;    /* 黑洞语义：静默拆除，不再产生任何输出 */
    unsigned finalized : 1;  /* teardown 幂等保护 */
    unsigned down_stalled : 1; /* 因 upstream 积压暂停下游 recv */
};

/* ---- module.c 提供，egress_ngx.c 调用 ---- */

/* 把 mux 待发送 wire 增量 drain 到下行缓冲并向客户端发送；
 * NGX_AGAIN 时保留残余，写事件负责续发。返回 NGX_OK / NGX_ERROR。 */
ngx_int_t ngx_stream_mieru_down_flush(ngx_stream_mieru_conn_t *conn);

/* 静默拆除整个下游连接：关闭全部 upstream、释放 mux 与 conn、
 * finalize(NGX_STREAM_OK)，不回任何字节（黑洞语义）。幂等。 */
void ngx_stream_mieru_teardown(ngx_stream_mieru_conn_t *conn);

/* 延迟拆除：置 closing 并把下游读事件投递到 posted 队列，由事件层顶层
 * 派发 downstream_read 时执行 teardown。用于 mux 回调栈内（on_open_session
 * 同步拨号 NGX_OK 路径等）检测到致命错误的场景——回调栈内绝不能同步
 * 调用 mieru_mux_free()/teardown（违反 mux 契约，回调返回后外层 notify
 * 继续访问已释放的 entry/m 形成 UAF）。幂等。 */
void ngx_stream_mieru_defer_teardown(ngx_stream_mieru_conn_t *conn);

/* 单调时钟毫秒（CLOCK_MONOTONIC），与 mux 生产模式的 replay/期限
 * 时钟域一致；失败时钳制为上一次取值，保证单调非递减。 */
uint64_t ngx_stream_mieru_monotonic_ms(void);

/* ---- egress_ngx.c 提供，module.c 调用 ---- */

/* openSession 回调入口：egress 决策 + 直连/解析 + 拨号发起。
 * REJECT/PROXY(不可达)/立即失败一律 error close 静默断开。 */
void ngx_stream_mieru_egress_open(ngx_stream_mieru_conn_t *conn,
                                  uint32_t sid, const mieru_socks_request_t *req, const char *user_name);

/* 客户端 → upstream 数据：已连接直接发，否则排队；发送失败按
 * upstream 故障 error close 会话。会话不存在（已关闭）时丢弃。 */
void ngx_stream_mieru_egress_session_data(ngx_stream_mieru_conn_t *conn,
                                          uint32_t sid, const uint8_t *data,
                                          size_t len);

/* on_close_session 回调：关 upstream、取消解析、释放 usess。 */
void ngx_stream_mieru_egress_close_session(ngx_stream_mieru_conn_t *conn,
                                           uint32_t sid);

/* teardown：关闭 conn 下全部 upstream 会话。 */
void ngx_stream_mieru_egress_close_all(ngx_stream_mieru_conn_t *conn);

/* UDP 协议关闭收尾：无待发 up_buf 时立即释放 usess，否则进入排空状态。 */
void ngx_stream_mieru_egress_finish_udp(ngx_stream_mieru_conn_t *conn,
                                        uint32_t sid, int64_t now_us);
void ngx_stream_mieru_egress_sweep_udp(ngx_stream_mieru_conn_t *conn,
                                       int64_t now_us);
int64_t ngx_stream_mieru_egress_next_deadline_us(
    const ngx_stream_mieru_conn_t *conn);

/* 任一会话上行积压超过门限 → 1（下游 recv 门控）。 */
ngx_uint_t ngx_stream_mieru_egress_backpressured(ngx_stream_mieru_conn_t *conn);

/* 下行 flush 有进展后调用：泵送因 wire 高水位暂停的 upstream 读。 */
void ngx_stream_mieru_egress_pump(ngx_stream_mieru_conn_t *conn);

/* 下游写恢复后调用：若此前因上行积压暂停，恢复下游 recv。 */
void ngx_stream_mieru_egress_resume_downstream(ngx_stream_mieru_conn_t *conn);

/* UDP adapter owns packet/application state; callbacks only mark changes. */
ngx_int_t ngx_stream_mieru_udp_gate(ngx_conf_t *cf);
ngx_int_t ngx_stream_mieru_udp_init_module(ngx_cycle_t *cycle);
ngx_int_t ngx_stream_mieru_udp_init(ngx_cycle_t *cycle);
void ngx_stream_mieru_udp_exit(ngx_cycle_t *cycle);
ngx_int_t ngx_stream_mieru_udp_content(ngx_stream_session_t *s);
void ngx_stream_mieru_udp_detach(ngx_stream_mieru_conn_t *conn);
ngx_int_t ngx_stream_mieru_udp_flush(ngx_stream_mieru_conn_t *conn);
int ngx_stream_mieru_udp_write(ngx_stream_mieru_conn_t *conn, uint32_t sid,
    const uint8_t *data, size_t len);
void ngx_stream_mieru_udp_close(ngx_stream_mieru_conn_t *conn, uint32_t sid,
    int reason);
int ngx_stream_mieru_udp_blocked(ngx_stream_mieru_conn_t *conn, uint32_t sid);
int ngx_stream_mieru_udp_errored(ngx_stream_mieru_conn_t *conn, uint32_t sid);
void ngx_stream_mieru_udp_resume(ngx_stream_mieru_conn_t *conn);

/* Quota glue: absent zones skip; internal errors log and fail open. */
ngx_int_t ngx_stream_mieru_quota_register(ngx_conf_t *cf);
ngx_int_t ngx_stream_mieru_quota_attach(ngx_cycle_t *cycle);
void ngx_stream_mieru_quota_detach(void);
int ngx_stream_mieru_quota_check(const char *user, ngx_log_t *log);
void ngx_stream_mieru_quota_account(void *ctx, const char *user,
    uint64_t up, uint64_t down);
void ngx_stream_mieru_replay_lock(void *ctx);
void ngx_stream_mieru_replay_unlock(void *ctx);

#endif /* NGX_STREAM_MIERU_MODULE_H */
