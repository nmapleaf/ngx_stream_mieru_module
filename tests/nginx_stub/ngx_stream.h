/* nginx 最小 stub：ngx_stream.h。布局照抄 nginx 1.28.0 src/stream/ngx_stream.h。 */
#ifndef NGX_STUB_STREAM_H
#define NGX_STUB_STREAM_H

#include <ngx_config.h>
#include <ngx_core.h>

#define NGX_STREAM_OK 200
#define NGX_STREAM_BAD_REQUEST 400
#define NGX_STREAM_FORBIDDEN 403
#define NGX_STREAM_INTERNAL_SERVER_ERROR 500
#define NGX_STREAM_BAD_GATEWAY 502

typedef struct ngx_stream_session_s ngx_stream_session_t;

typedef struct {
    void **main_conf;
    void **srv_conf;
} ngx_stream_conf_ctx_t;

typedef enum {
    NGX_STREAM_POST_ACCEPT_PHASE = 0,
    NGX_STREAM_PREACCESS_PHASE,
    NGX_STREAM_ACCESS_PHASE,
    NGX_STREAM_SSL_PHASE,
    NGX_STREAM_PREREAD_PHASE,
    NGX_STREAM_CONTENT_PHASE,
    NGX_STREAM_LOG_PHASE
} ngx_stream_phases;

typedef ngx_int_t (*ngx_stream_handler_pt)(ngx_stream_session_t *s);
typedef void (*ngx_stream_content_handler_pt)(ngx_stream_session_t *s);

typedef struct {
    ngx_array_t handlers;
} ngx_stream_phase_t;

struct ngx_stream_session_s {
    uint32_t signature;
    ngx_connection_t *connection;
    off_t received;
    void **ctx;
    void **main_conf;
    void **srv_conf;
    ngx_int_t phase_handler;
    ngx_uint_t status;
};

typedef struct {
    ngx_int_t (*preconfiguration)(ngx_conf_t *cf);
    ngx_int_t (*postconfiguration)(ngx_conf_t *cf);
    void *(*create_main_conf)(ngx_conf_t *cf);
    char *(*init_main_conf)(ngx_conf_t *cf, void *conf);
    void *(*create_srv_conf)(ngx_conf_t *cf);
    char *(*merge_srv_conf)(ngx_conf_t *cf, void *prev, void *conf);
} ngx_stream_module_t;

#define NGX_STREAM_MODULE 0x4d525453

#define NGX_STREAM_MAIN_CONF 0x02000000
#define NGX_STREAM_SRV_CONF  0x04000000
#define NGX_STREAM_UPS_CONF  0x08000000

#define NGX_STREAM_MAIN_CONF_OFFSET offsetof(ngx_stream_conf_ctx_t, main_conf)
#define NGX_STREAM_SRV_CONF_OFFSET  offsetof(ngx_stream_conf_ctx_t, srv_conf)

#define ngx_stream_get_module_ctx(s, module) (s)->ctx[module.ctx_index]
#define ngx_stream_set_ctx(s, c, module) s->ctx[module.ctx_index] = c;
#define ngx_stream_delete_ctx(s, module) s->ctx[module.ctx_index] = NULL;

#define ngx_stream_get_module_main_conf(s, module) \
    (s)->main_conf[module.ctx_index]
#define ngx_stream_get_module_srv_conf(s, module) \
    (s)->srv_conf[module.ctx_index]

#define ngx_stream_conf_get_module_main_conf(cf, module) \
    ((ngx_stream_conf_ctx_t *) cf->ctx)->main_conf[module.ctx_index]
#define ngx_stream_conf_get_module_srv_conf(cf, module) \
    ((ngx_stream_conf_ctx_t *) cf->ctx)->srv_conf[module.ctx_index]

/* 裁剪版：仅保留胶水层访问的字段。 */
typedef struct {
    ngx_array_t *ports;
    ngx_array_t servers; /* ngx_stream_core_srv_conf_t * */
    ngx_stream_phase_t phases[NGX_STREAM_LOG_PHASE + 1];
} ngx_stream_core_main_conf_t;

typedef struct {
    ngx_stream_content_handler_pt handler;
    ngx_stream_conf_ctx_t *ctx;
    ngx_msec_t resolver_timeout;
    ngx_resolver_t *resolver;
    ngx_flag_t tcp_nodelay;
} ngx_stream_core_srv_conf_t;

typedef struct {
    int type;
    unsigned reuseport : 1;
} ngx_stream_listen_opt_t;
typedef struct {
    ngx_stream_listen_opt_t opt;
    ngx_stream_core_srv_conf_t *default_server;
    ngx_array_t servers;
} ngx_stream_conf_addr_t;
typedef struct {
    ngx_array_t addrs;
} ngx_stream_conf_port_t;

#define ngx_stream_cycle_get_module_main_conf(cycle, module) \
    ((cycle)->stream_ctx == NULL ? NULL : \
     ((ngx_stream_conf_ctx_t *) (cycle)->stream_ctx)->main_conf[module.ctx_index])

extern ngx_module_t ngx_stream_core_module;

void ngx_stream_finalize_session(ngx_stream_session_t *s, ngx_uint_t rc);

#endif /* NGX_STUB_STREAM_H */
