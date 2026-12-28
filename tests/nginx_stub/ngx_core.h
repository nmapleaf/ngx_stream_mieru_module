/* nginx 最小 stub：ngx_core.h。
 * 类型/宏布局照抄 nginx 1.28.0（ngx_core.h / ngx_string.h / ngx_array.h /
 * ngx_palloc.h / ngx_event.h / ngx_event_connect.h / ngx_connection.h /
 * ngx_cycle.h / ngx_module.h / ngx_conf_file.h / ngx_resolver.h /
 * ngx_times.h / ngx_log.h），仅保留胶水层用到的字段。 */
#ifndef NGX_STUB_CORE_H
#define NGX_STUB_CORE_H

#include <ngx_config.h>

typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef intptr_t ngx_flag_t;
typedef uintptr_t ngx_msec_t;
typedef volatile uintptr_t ngx_atomic_t;
typedef pid_t ngx_pid_t;
typedef int ngx_err_t;
typedef int ngx_socket_t;
typedef unsigned char u_char;

#define NGX_OK       0
#define NGX_ERROR    (-1)
#define NGX_AGAIN    (-2)
#define NGX_BUSY     (-3)
#define NGX_DONE     (-4)
#define NGX_DECLINED (-5)
#define NGX_ABORT    (-6)

#define NGX_ERROR_ERR 2

/* ---- ngx_string.h ---- */

typedef struct {
    size_t len;
    u_char *data;
} ngx_str_t;

#define ngx_string(str) { sizeof(str) - 1, (u_char *) str }
#define ngx_null_string { 0, NULL }
#define ngx_strncmp(s1, s2, n) strncmp((const char *) s1, (const char *) s2, n)
#define ngx_memcmp(s1, s2, n) memcmp(s1, s2, n)
#define ngx_memcpy(d, s, n) memcpy(d, s, n)
#define ngx_memmove(d, s, n) memmove(d, s, n)
#define ngx_memzero(s, n) memset(s, 0, n)
#define ngx_strlen(s) strlen((const char *) s)

void ngx_explicit_memzero(void *buf, size_t n);

/* 简化版：支持 %V (ngx_str_t*) %s %d %i %u %z %Z %c %p，其余原样透传。 */
u_char *ngx_snprintf(u_char *buf, size_t max, const char *fmt, ...);
u_char *ngx_vslprintf(u_char *buf, u_char *last, const char *fmt, va_list ap);

/* ---- ngx_array.h ---- */

typedef struct ngx_pool_s ngx_pool_t;

typedef struct {
    void *elts;
    ngx_uint_t nelts;
    size_t size;
    ngx_uint_t nalloc;
    ngx_pool_t *pool;
} ngx_array_t;

ngx_array_t *ngx_array_create(ngx_pool_t *p, ngx_uint_t n, size_t size);
void *ngx_array_push(ngx_array_t *a);

/* ---- ngx_palloc.h ---- */

typedef struct ngx_pool_cleanup_s ngx_pool_cleanup_t;
typedef void (*ngx_pool_cleanup_pt)(void *data);

struct ngx_pool_cleanup_s {
    ngx_pool_cleanup_pt handler;
    void *data;
    ngx_pool_cleanup_t *next;
};

ngx_pool_t *ngx_create_pool(size_t size);
void ngx_destroy_pool(ngx_pool_t *pool);
void *ngx_palloc(ngx_pool_t *pool, size_t size);
void *ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *ngx_pcalloc(ngx_pool_t *pool, size_t size);
ngx_pool_cleanup_t *ngx_pool_cleanup_add(ngx_pool_t *p, size_t size);

/* ---- ngx_list.h ---- */

typedef struct ngx_list_part_s ngx_list_part_t;

struct ngx_list_part_s {
    void *elts;
    ngx_uint_t nelts;
    ngx_list_part_t *next;
};

typedef struct {
    ngx_list_part_t *last;
    ngx_list_part_t part;
    size_t size;
    ngx_uint_t nalloc;
    ngx_pool_t *pool;
} ngx_list_t;

ngx_int_t ngx_list_init(ngx_list_t *list, ngx_pool_t *pool, ngx_uint_t n,
                        size_t size);
void *ngx_list_push(ngx_list_t *list);

/* ---- ngx_log.h ---- */

#define NGX_LOG_STDERR 0
#define NGX_LOG_EMERG  1
#define NGX_LOG_ALERT  2
#define NGX_LOG_CRIT   3
#define NGX_LOG_ERR    4
#define NGX_LOG_WARN   5
#define NGX_LOG_NOTICE 6
#define NGX_LOG_INFO   7
#define NGX_LOG_DEBUG  8

#define NGX_LOG_DEBUG_STREAM 0x010

typedef struct ngx_log_s ngx_log_t;
struct ngx_log_s {
    ngx_uint_t log_level;
    const char *action;
};

#define ngx_log_error(level, log, err, ...) ngx_stub_log(level, __VA_ARGS__)
#define ngx_log_debug2(level, log, err, ...) ngx_stub_log(level, __VA_ARGS__)
#define ngx_connection_error(c, err, ...) ngx_stub_log(NGX_LOG_ERR, __VA_ARGS__)
void ngx_stub_log(int level, const char *fmt, ...);

/* ---- ngx_buf_t（裁剪） ---- */

typedef struct {
    u_char *pos;
    u_char *last;
    u_char *start;
    u_char *end;
} ngx_buf_t;

/* ---- ngx_event.h ---- */

struct ngx_event_s;
typedef struct ngx_event_s ngx_event_t;
typedef void (*ngx_event_handler_pt)(ngx_event_t *ev);

struct ngx_event_s {
    void *data;
    unsigned write : 1;
    unsigned ready : 1;
    unsigned timedout : 1;
    unsigned timer_set : 1;
    unsigned cancelable : 1;
    ngx_event_handler_pt handler;
    ngx_log_t *log;
    /* stub 事件状态（对齐真实 nginx 语义）：active=已注册到事件后端
     * （ngx_handle_read/write_event 成功）；posted=在 posted 队列中
     * （post 去重）；closed=所属连接已关闭（drain 判 stale 跳过）。 */
    unsigned active : 1;
    unsigned posted : 1;
    unsigned closed : 1;
    /* stub 内部 */
    ngx_msec_t timer_key;
    ngx_int_t timer_active;
};

typedef struct {
    void *prev;
    void *next;
} ngx_queue_t;

extern ngx_queue_t ngx_posted_events;
extern ngx_uint_t ngx_event_flags;

#define NGX_USE_CLEAR_EVENT 0x00200000
#define NGX_USE_KQUEUE_EVENT 0x00000040
#define NGX_USE_EPOLL_EVENT 0x00000008

#define ngx_add_timer(ev, timer) ngx_event_add_timer(ev, timer)
#define ngx_del_timer(ev) ngx_event_del_timer(ev)
#define NGX_READ_EVENT 0
ngx_int_t ngx_del_event(ngx_event_t *ev, ngx_int_t event, ngx_uint_t flags);
void ngx_event_add_timer(ngx_event_t *ev, ngx_msec_t timer);
void ngx_event_del_timer(ngx_event_t *ev);
ngx_int_t ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags);
ngx_int_t ngx_handle_write_event(ngx_event_t *wev, ngx_uint_t flags);
#define ngx_post_event(ev, q) ngx_stub_post_event(ev)
void ngx_stub_post_event(ngx_event_t *ev);

/* ---- ngx_connection.h ---- */

typedef struct ngx_connection_s ngx_connection_t;
typedef ssize_t (*ngx_recv_pt)(ngx_connection_t *c, u_char *buf, size_t size);
typedef ssize_t (*ngx_send_pt)(ngx_connection_t *c, u_char *buf, size_t size);

typedef struct {
    ngx_buf_t *buffer;
} ngx_udp_connection_t;

struct ngx_connection_s {
    void *data;
    ngx_event_t *read;
    ngx_event_t *write;
    ngx_socket_t fd;
    ngx_recv_pt recv;
    ngx_send_pt send;
    ngx_buf_t *buffer;
    ngx_udp_connection_t *udp;
    struct sockaddr *sockaddr;
    socklen_t socklen;
    ngx_pool_t *pool;
    ngx_log_t *log;
    int type;
    unsigned destroyed : 1;
};

#define ngx_recv(c, buf, size) (c)->recv(c, buf, size)
#define ngx_send(c, buf, size) (c)->send(c, buf, size)

void ngx_close_connection(ngx_connection_t *c);

/* ---- ngx_atomic.h / ngx_process.h ---- */

extern ngx_pid_t ngx_pid;
ngx_uint_t ngx_stub_atomic_cmp_set(ngx_atomic_t *lock, ngx_atomic_t old,
                                   ngx_atomic_t set);
void ngx_stub_cpu_pause(void);
void ngx_stub_sched_yield(void);
#define ngx_atomic_cmp_set(lock, old, set) \
    ngx_stub_atomic_cmp_set(lock, old, set)
#define ngx_cpu_pause() ngx_stub_cpu_pause()
#define ngx_sched_yield() ngx_stub_sched_yield()
#define ngx_memory_barrier() __atomic_thread_fence(__ATOMIC_SEQ_CST)

/* ---- ngx_event_connect.h ---- */

typedef struct ngx_peer_connection_s ngx_peer_connection_t;
typedef ngx_int_t (*ngx_event_get_peer_pt)(ngx_peer_connection_t *pc,
    void *data);

typedef struct {
    struct sockaddr *sockaddr;
    socklen_t socklen;
    ngx_str_t name;
} ngx_addr_t;

struct ngx_peer_connection_s {
    ngx_connection_t *connection;
    struct sockaddr *sockaddr;
    socklen_t socklen;
    ngx_str_t *name;
    ngx_event_get_peer_pt get;
    void *data;
    ngx_addr_t *local;
    int type;
    int rcvbuf;
    ngx_log_t *log;
    unsigned log_error : 2;
};

typedef union {
    struct sockaddr sockaddr;
    struct sockaddr_in sockaddr_in;
    struct sockaddr_in6 sockaddr_in6;
    struct sockaddr_storage sockaddr_storage;
} ngx_sockaddr_t;

ngx_int_t ngx_event_connect_peer(ngx_peer_connection_t *pc);
ngx_int_t ngx_event_get_peer(ngx_peer_connection_t *pc, void *data);

#define ngx_socket_errno errno

/* ---- ngx_resolver.h ---- */

typedef struct ngx_resolver_s ngx_resolver_t;
typedef struct ngx_resolver_ctx_s ngx_resolver_ctx_t;
typedef void (*ngx_resolver_handler_pt)(ngx_resolver_ctx_t *ctx);

typedef struct {
    struct sockaddr *sockaddr;
    socklen_t socklen;
    ngx_str_t name;
    u_short priority;
    u_short weight;
} ngx_resolver_addr_t;

#define NGX_NO_RESOLVER (ngx_resolver_ctx_t *) (void *) -1

struct ngx_resolver_ctx_s {
    ngx_resolver_ctx_t *next;
    ngx_resolver_t *resolver;
    ngx_int_t ident;
    ngx_int_t state;
    ngx_str_t name;
    ngx_str_t service;
    time_t valid;
    ngx_uint_t naddrs;
    ngx_resolver_addr_t *addrs;
    ngx_resolver_addr_t addr;
    struct sockaddr_in sin;
    ngx_resolver_handler_pt handler;
    void *data;
    ngx_msec_t timeout;
    unsigned quick : 1;
    unsigned async : 1;
    unsigned cancelable : 1;
    ngx_uint_t recursion;
    ngx_event_t *event;
};

ngx_resolver_t *ngx_resolver_create_stub(void);
ngx_resolver_ctx_t *ngx_resolve_start(ngx_resolver_t *r,
    ngx_resolver_ctx_t *temp);
ngx_int_t ngx_resolve_name(ngx_resolver_ctx_t *ctx);
void ngx_resolve_name_done(ngx_resolver_ctx_t *ctx);
#define ngx_resolver_strerror(err) "resolver error"

/* ---- ngx_cycle.h / ngx_module.h ---- */

typedef struct ngx_cycle_s ngx_cycle_t;
typedef struct ngx_module_s ngx_module_t;
typedef struct ngx_shm_zone_s ngx_shm_zone_t;
typedef struct ngx_conf_s ngx_conf_t;

typedef struct {
    u_char *addr;
    size_t size;
    ngx_str_t name;
    ngx_log_t *log;
    ngx_uint_t exists;
} ngx_shm_t;

typedef ngx_int_t (*ngx_shm_zone_init_pt)(ngx_shm_zone_t *zone, void *data);

struct ngx_shm_zone_s {
    void *data;
    ngx_shm_t shm;
    ngx_shm_zone_init_pt init;
    void *tag;
    void *sync;
    ngx_uint_t noreuse;
};

/* Layout sizes used by the quota configuration-time slab estimate. */
#define ngx_pagesize ((size_t)4096)
#define ngx_pagesize_shift 12
typedef struct ngx_slab_page_s ngx_slab_page_t;
struct ngx_slab_page_s {
    uintptr_t slab;
    ngx_slab_page_t *next;
    uintptr_t prev;
};
typedef struct {
    ngx_uint_t total, used, reqs, fails;
} ngx_slab_stat_t;

/* 模块只读取 core 初始化后的 start；其余 slab 字段无需在 stub 建模。 */
typedef struct {
    u_char *start;
} ngx_slab_pool_t;

struct ngx_module_s {
    ngx_uint_t ctx_index;
    ngx_uint_t index;
    char *name;
    ngx_uint_t spare0;
    ngx_uint_t spare1;
    ngx_uint_t version;
    const char *signature;
    void *ctx;
    struct ngx_command_s *commands;
    ngx_uint_t type;
    ngx_int_t (*init_master)(ngx_log_t *log);
    ngx_int_t (*init_module)(ngx_cycle_t *cycle);
    ngx_int_t (*init_process)(ngx_cycle_t *cycle);
    ngx_int_t (*init_thread)(ngx_cycle_t *cycle);
    void (*exit_thread)(ngx_cycle_t *cycle);
    void (*exit_process)(ngx_cycle_t *cycle);
    void (*exit_master)(ngx_cycle_t *cycle);
    uintptr_t spare_hook0;
    uintptr_t spare_hook1;
    uintptr_t spare_hook2;
    uintptr_t spare_hook3;
    uintptr_t spare_hook4;
    uintptr_t spare_hook5;
    uintptr_t spare_hook6;
    uintptr_t spare_hook7;
};

#define NGX_MODULE_UNSET_INDEX (ngx_uint_t) -1
#define NGX_MODULE_V1                                                     \
    NGX_MODULE_UNSET_INDEX, NGX_MODULE_UNSET_INDEX, NULL, 0, 0,           \
    1028000, "stub"
#define NGX_MODULE_V1_PADDING 0, 0, 0, 0, 0, 0, 0, 0

struct ngx_cycle_s {
    void ****conf_ctx;
    void *stream_ctx;
    ngx_pool_t *pool;
    ngx_log_t *log;
    ngx_list_t shared_memory;
};

ngx_shm_zone_t *ngx_shared_memory_add(ngx_conf_t *cf, ngx_str_t *name,
                                      size_t size, void *tag);

extern ngx_cycle_t *ngx_cycle;
extern ngx_module_t ngx_core_module;

typedef struct {
    ngx_int_t worker_processes;
} ngx_core_conf_t;

#define ngx_get_conf(conf_ctx, module) conf_ctx[module.index]

/* ---- ngx_conf_file.h ---- */

typedef struct ngx_command_s ngx_command_t;

struct ngx_command_s {
    ngx_str_t name;
    ngx_uint_t type;
    char *(*set)(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
    ngx_uint_t conf;
    ngx_uint_t offset;
    void *post;
};

#define ngx_null_command { ngx_null_string, 0, NULL, 0, 0, NULL }

#define NGX_CONF_NOARGS 0x00000001
#define NGX_CONF_TAKE1  0x00000002
#define NGX_CONF_TAKE2  0x00000004
#define NGX_CONF_1MORE  0x00000800

static inline ngx_int_t ngx_atoi(u_char *line, size_t n) {
    ngx_int_t value = 0;
    if (!n) return NGX_ERROR;
    while (n--) {
        if (*line < '0' || *line > '9' ||
            value > (INTPTR_MAX - (*line - '0')) / 10) return NGX_ERROR;
        value = value * 10 + (*line++ - '0');
    }
    return value;
}
#define NGX_CONF_FLAG   0x00000200

#define NGX_CONF_UNSET       -1
#define NGX_CONF_UNSET_UINT  (ngx_uint_t) -1
#define NGX_CONF_UNSET_SIZE  (size_t) -1
#define NGX_CONF_UNSET_MSEC  (ngx_msec_t) -1
#define NGX_MAX_INT_T_VALUE  INTPTR_MAX

#define NGX_CONF_OK   NULL
#define NGX_CONF_ERROR (void *) -1

struct ngx_conf_s {
    char *name;
    ngx_array_t *args;
    ngx_cycle_t *cycle;
    ngx_pool_t *pool;
    ngx_log_t *log;
    void *ctx;
    ngx_uint_t module_type;
    ngx_uint_t cmd_type;
};

#define ngx_conf_log_error(level, cf, err, ...) ngx_stub_log(level, __VA_ARGS__)

char *ngx_conf_set_flag_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *ngx_conf_set_size_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *ngx_conf_set_msec_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
in_addr_t ngx_inet_addr(u_char *text, size_t len);

#define ngx_conf_merge_value(conf, prev, default)                           \
    if (conf == NGX_CONF_UNSET) {                                           \
        conf = (prev == NGX_CONF_UNSET) ? default : prev;                   \
    }

#define ngx_conf_merge_size_value(conf, prev, default)                      \
    if (conf == NGX_CONF_UNSET_SIZE) {                                      \
        conf = (prev == NGX_CONF_UNSET_SIZE) ? default : prev;              \
    }

#define ngx_conf_merge_msec_value(conf, prev, default)                      \
    if (conf == NGX_CONF_UNSET_MSEC) {                                      \
        conf = (prev == NGX_CONF_UNSET_MSEC) ? default : prev;              \
    }

/* ---- misc ---- */

#define ngx_time() time(NULL)
long ngx_stub_random(void);
#define ngx_random() ngx_stub_random()

#endif /* NGX_STUB_CORE_H */
