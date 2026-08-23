#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

typedef struct {
    ngx_flag_t enable;
} ngx_stream_mieru_srv_conf_t;

static void *ngx_stream_mieru_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_mieru_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);
static ngx_int_t ngx_stream_mieru_postconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_stream_mieru_content_handler(ngx_stream_session_t *s);

static ngx_command_t ngx_stream_mieru_commands[] = {
    { ngx_string("mieru"),
      NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, enable),
      NULL },
    ngx_null_command
};

static ngx_stream_module_t ngx_stream_mieru_module_ctx = {
    NULL, ngx_stream_mieru_postconfiguration,
    NULL, NULL,
    ngx_stream_mieru_create_srv_conf, ngx_stream_mieru_merge_srv_conf
};

ngx_module_t ngx_stream_mieru_module = {
    NGX_MODULE_V1, &ngx_stream_mieru_module_ctx, ngx_stream_mieru_commands,
    NGX_STREAM_MODULE, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

static void *
ngx_stream_mieru_create_srv_conf(ngx_conf_t *cf)
{
    ngx_stream_mieru_srv_conf_t *conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    if (conf == NULL) return NULL;
    conf->enable = NGX_CONF_UNSET;
    return conf;
}

static char *
ngx_stream_mieru_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_stream_mieru_srv_conf_t *prev = parent, *conf = child;
    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    return NGX_CONF_OK;
}

static ngx_int_t
ngx_stream_mieru_postconfiguration(ngx_conf_t *cf)
{
    ngx_stream_core_main_conf_t *cmcf =
        ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    ngx_stream_handler_pt *h =
        ngx_array_push(&cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers);
    if (h == NULL) return NGX_ERROR;
    /* stream 的 CONTENT_PHASE 是单 handler（cscf->handler），非 handlers 数组；
       注册到 PREREAD 阶段，DECLINED 后流量继续落到 content 阶段（proxy_pass） */
    *h = ngx_stream_mieru_content_handler;
    return NGX_OK;
}

static ngx_int_t
ngx_stream_mieru_content_handler(ngx_stream_session_t *s)
{
    ngx_stream_mieru_srv_conf_t *conf =
        ngx_stream_get_module_srv_conf(s, ngx_stream_mieru_module);
    if (!conf->enable || s->connection->type == SOCK_DGRAM) {
        return NGX_DECLINED;   /* v1 仅 TCP */
    }
    /* 任务 12 接入真实数据面 */
    return NGX_DECLINED;
}
