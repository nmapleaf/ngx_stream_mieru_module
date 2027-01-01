/* ngx_stream_mieru_module：mieru v3.36 服务端协议栈接入 nginx stream 框架。
 *
 * 结构参照 ngx_stream_proxy_module.c，但上游连接不走 ngx_stream_upstream
 * 框架（该框架与 stream 会话 1:1 绑定并接管 finalize 语义），原因：一条
 * 下游连接上 mux 复用多条 mieru 会话，每条会话各需要一个独立的 upstream
 * TCP 连接，由本模块用裸 ngx_event_connect_peer 自行管理（见
 * mieru_egress_ngx.c）。
 *
 * 接管语义（控制器裁定："独占接管"）：server 块配置 `mieru on;` 后，该
 * 端口的所有 TCP 流量一律按 mieru 协议处理；协议/AEAD/认证失败一律黑洞
 * （静默断开，零响应字节），不回退 proxy_pass。preread 阶段首次调用即
 * 接管（返回 NGX_DONE），此刻核心尚未读取任何字节，规避了 preread 的
 * MSG_PEEK/消费双路径歧义；仅当其他 preread 模块（如 ssl_preread）先行
 * 返回 NGX_AGAIN 时才可能已有缓冲字节，此时按 ngx_stream_preread_can_peek
 * 的同款条件区分：peek 路径字节仍在 socket（丢弃缓冲），非 peek 路径
 * 字节已被消费（先喂给 mux）。
 *
 * 时钟域：replay 缓存与 mux_tick 的 now_ms 必须使用 CLOCK_MONOTONIC
 * （mux 生产模式内部即以 clock_gettime(CLOCK_MONOTONIC) 采样，见
 * mieru_mux.c mux_refresh_time/mux_replay_now）。ngx_current_msec 是墙钟
 * （gettimeofday），若混入会使防重放判重的过期比较跨时钟域，故本层一律
 * 使用 ngx_stream_mieru_monotonic_ms()（对派发补充上下文中"用
 * ngx_current_msec"建议的有意偏离，理由见任务报告）。
 *
 * v1 有意裁剪（对齐控制器裁定与 Go stream 事实）：
 *   - 无 idle 超时（Go readOneSegmentTimeout 超时不语义化断连，retry）；
 *   - 无 connect 超时定时器（Go net.Dialer{} 无超时，依赖 OS）；
 *   - socks5 reply 字节不序列化到会话（REJECT 与 dial 失败同为静默
 *     error close）；
 *   - TCP 多 worker 共享固定名 shm zone 的防重放表；UDP 限单 worker。
 */
#include "ngx_stream_mieru_module.h"

#include <netinet/tcp.h>

#include "mieru_key.h"
#include "mieru_replay_shm.h"

/* 下游读/upstream 读共用的每连接暂存缓冲（单线程事件循环内串行使用）。 */
#define NGX_STREAM_MIERU_RECV_BUF_SIZE 16384
#define NGX_STREAM_MIERU_REPLAY_SHM_DEFAULT_SIZE (64 * 1024 * 1024)
#define NGX_STREAM_MIERU_REPLAY_SHM_MIN_SIZE     (1 * 1024 * 1024)

_Static_assert(sizeof(ngx_atomic_t) <= MIERU_REPLAY_LOCK_SHM_BYTES,
               "ngx_atomic_t exceeds replay shm lock slot");

static void *ngx_stream_mieru_create_main_conf(ngx_conf_t *cf);
static char *ngx_stream_mieru_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_stream_mieru_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_mieru_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_stream_mieru_user(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_egress_deny(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_egress_default(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_stream_mieru_tp_seed(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_tp_unlock_all(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_tp_nonce(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_tp_padding(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_tp_low_entropy(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_tp_encoded(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_stream_mieru_tp_tcp_fragment(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static void ngx_stream_mieru_srv_conf_cleanup(void *data);
static ngx_int_t ngx_stream_mieru_postconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_stream_mieru_replay_zone_init(ngx_shm_zone_t *zone,
    void *data);
static size_t ngx_stream_mieru_replay_block_size(ngx_shm_zone_t *zone);
static ngx_int_t ngx_stream_mieru_init_process(ngx_cycle_t *cycle);
static void ngx_stream_mieru_exit_process(ngx_cycle_t *cycle);

static ngx_int_t ngx_stream_mieru_content_handler(ngx_stream_session_t *s);
static void ngx_stream_mieru_downstream_read(ngx_event_t *rev);
static void ngx_stream_mieru_downstream_write(ngx_event_t *wev);
static void ngx_stream_mieru_tick_handler(ngx_event_t *ev);
static void ngx_stream_mieru_frag_timer_handler(ngx_event_t *ev);
static int ngx_stream_mieru_on_admit_session(mieru_mux_t *m, uint32_t sid,
    void *ctx);
static void ngx_stream_mieru_on_account(void *ctx, const char *user,
    uint64_t up, uint64_t down);
static void ngx_stream_mieru_on_open_session(mieru_mux_t *m, uint32_t sid,
    const mieru_socks_request_t *req, void *ctx);
static void ngx_stream_mieru_on_session_data(mieru_mux_t *m, uint32_t sid,
    const uint8_t *data, size_t len, void *ctx);
static void ngx_stream_mieru_on_close_session(mieru_mux_t *m, uint32_t sid,
    uint8_t status, void *ctx);
static void ngx_stream_mieru_on_protocol_error(mieru_mux_t *m, void *ctx);

static ngx_command_t ngx_stream_mieru_commands[] = {

    /* nginx zone 总大小；core slab 元数据占用前缀，实际 replay block
     * 与容量会略小于该指令值。 */
    { ngx_string("mieru_replay_shm_size"),
      NGX_STREAM_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_STREAM_MAIN_CONF_OFFSET,
      offsetof(ngx_stream_mieru_main_conf_t, replay_shm_size),
      NULL },

    { ngx_string("mieru_quota_shm_size"),
      NGX_STREAM_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_STREAM_MAIN_CONF_OFFSET,
      offsetof(ngx_stream_mieru_main_conf_t, quota_shm_size),
      NULL },

    { ngx_string("mieru"),
      NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, enable),
      NULL },

    { ngx_string("mieru_user"),
      NGX_STREAM_SRV_CONF|NGX_CONF_1MORE,
      ngx_stream_mieru_user,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_mtu"),
      NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, mtu),
      NULL },

    { ngx_string("mieru_allow_loopback_destination"),
      NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, allow_loopback_destination),
      NULL },

    { ngx_string("mieru_user_hint_mandatory"),
      NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, user_hint_mandatory),
      NULL },

    { ngx_string("mieru_tcp_idle_timeout"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, tcp_idle_timeout),
      NULL },

    { ngx_string("mieru_egress_deny"),
      NGX_STREAM_SRV_CONF|NGX_CONF_TAKE2,
      ngx_stream_mieru_egress_deny,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_egress_default"),
      NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_stream_mieru_egress_default,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(ngx_stream_mieru_srv_conf_t, traffic_pattern_enable),
      NULL },

    { ngx_string("mieru_traffic_pattern_seed"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_stream_mieru_tp_seed,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern_unlock_all"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_stream_mieru_tp_unlock_all,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern_nonce"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_1MORE,
      ngx_stream_mieru_tp_nonce,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern_padding"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_1MORE,
      ngx_stream_mieru_tp_padding,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern_low_entropy"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_1MORE,
      ngx_stream_mieru_tp_low_entropy,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern_tcp_fragment"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_1MORE,
      ngx_stream_mieru_tp_tcp_fragment,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mieru_traffic_pattern_encoded"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_stream_mieru_tp_encoded,
      NGX_STREAM_SRV_CONF_OFFSET,
      0,
      NULL },

    ngx_null_command
};

static ngx_stream_module_t ngx_stream_mieru_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_stream_mieru_postconfiguration,    /* postconfiguration */
    ngx_stream_mieru_create_main_conf,
    ngx_stream_mieru_init_main_conf,
    ngx_stream_mieru_create_srv_conf,
    ngx_stream_mieru_merge_srv_conf
};

ngx_module_t ngx_stream_mieru_module = {
    NGX_MODULE_V1,
    &ngx_stream_mieru_module_ctx,
    ngx_stream_mieru_commands,
    NGX_STREAM_MODULE,
    NULL,                                  /* init_master */
    ngx_stream_mieru_udp_init_module,        /* init_module */
    ngx_stream_mieru_init_process,
    NULL,                                  /* init_thread */
    NULL,                                  /* exit_thread */
    ngx_stream_mieru_exit_process,
    NULL,                                  /* exit_master */
    NGX_MODULE_V1_PADDING
};

/* zone 名固定；worker 只按传入 cycle 的 shared_memory 链表判定是否启用。
 * 锁描述符由每个 worker 在 init_process 内指向共享槽上的 ngx_atomic_t。 */
static ngx_str_t ngx_stream_mieru_replay_zone_name =
    ngx_string("mieru_replay");
static mieru_replay_shm_t *ngx_stream_mieru_replay;
static mieru_replay_lock_t
    ngx_stream_mieru_replay_locks[MIERU_REPLAY_SHM_SHARDS];

/* ---------------- 指令解析 ---------------- */

static void *
ngx_stream_mieru_create_main_conf(ngx_conf_t *cf)
{
    ngx_stream_mieru_main_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    if (conf == NULL) {
        return NULL;
    }
    conf->replay_shm_size = NGX_CONF_UNSET_SIZE;
    conf->quota_shm_size = NGX_CONF_UNSET_SIZE;
    return conf;
}

static char *
ngx_stream_mieru_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_stream_mieru_main_conf_t *mmcf = conf;

    (void) cf; /* stub 日志宏不求值 cf；真实 nginx 宏会使用。 */
    if (mmcf->quota_shm_size == NGX_CONF_UNSET_SIZE) {
        mmcf->quota_shm_size = 16 * 1024 * 1024;
    }
    if (mmcf->quota_shm_size < 64 * 1024) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_quota_shm_size must be at least 64k");
        return NGX_CONF_ERROR;
    }
    if (mmcf->replay_shm_size == NGX_CONF_UNSET_SIZE) {
        mmcf->replay_shm_size = NGX_STREAM_MIERU_REPLAY_SHM_DEFAULT_SIZE;
    }
    if (mmcf->replay_shm_size < NGX_STREAM_MIERU_REPLAY_SHM_MIN_SIZE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_replay_shm_size must be at least 1m");
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}

static void *
ngx_stream_mieru_create_srv_conf(ngx_conf_t *cf)
{
    ngx_stream_mieru_srv_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    if (conf == NULL) {
        return NULL;
    }
    conf->enable = NGX_CONF_UNSET;
    conf->mtu = NGX_CONF_UNSET_SIZE;
    conf->allow_loopback_destination = NGX_CONF_UNSET;
    conf->user_hint_mandatory = NGX_CONF_UNSET;
    conf->tcp_idle_timeout = NGX_CONF_UNSET_MSEC;
    conf->egress_default = NGX_CONF_UNSET;
    conf->users = NULL;
    conf->egress_deny = NULL;
    conf->user_table = NULL;
    conf->egress = NULL;
    conf->traffic_pattern_enable = NGX_CONF_UNSET;
    mieru_traffic_pattern_init_default(&conf->traffic_pattern);
    return conf;
}

/* 统一清零 cf->args 中所有 password= 参数的口令字节（cf->pool 内存）。
 * 必须遍历全部参数而非只清最后解析到的那个：非法 key 可能出现在
 * password= 之前（解析早退时 password 指针尚未赋值），也可能出现多个
 * password= 参数（循环覆盖指针只会清到最后一个）。清零幂等。 */
static void
ngx_stream_mieru_wipe_password_args(ngx_conf_t *cf)
{
    ngx_str_t *value;
    ngx_uint_t i;

    if (cf->args == NULL) {
        return;
    }
    value = cf->args->elts;
    for (i = 1; i < cf->args->nelts; i++) {
        if (value[i].len > 9 &&
            ngx_strncmp(value[i].data, "password=", 9) == 0)
        {
            ngx_explicit_memzero(value[i].data + 9, value[i].len - 9);
        }
    }
}

/* mieru_user name=<user> password=<pass>（可多次；k=v 次序任意）。
 * 口令在指令回调中立即哈希为 SHA256(password||0x00||name)，只把哈希存进
 * 配置结构，并立即清除原参数 password 字节与本地哈希缓冲，避免明文常驻
 * cf->pool 整个配置周期（满足“哈希后避免明文常驻”）。
 *
 * 统一清理出口：所有返回 NGX_CONF_ERROR 的路径都经 goto fail，与成功
 * 路径一样调用 ngx_stream_mieru_wipe_password_args 清零 cf->args 中每个
 * password= 参数的口令字节，确保非法 key 位于 password= 之前、多个
 * password= 参数等场景下明文也不残留到 pool 销毁。 */
static char *
ngx_stream_mieru_user(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *value;
    ngx_str_t name = ngx_null_string;
    ngx_str_t password = ngx_null_string;
    ngx_stream_mieru_user_pair_t *pair;
    ngx_stream_mieru_user_pair_t *pairs;
    ngx_uint_t i;
    uint8_t hashed[MIERU_SHA256_LEN];
    mieru_quota_rule_t quotas[MIERU_QUOTA_MAX_RULES] = {{0, 0}};
    size_t ndays = 0, nmb = 0;
    ngx_flag_t allow_private = 0, allow_loopback = 0;

    (void) cmd;

    value = cf->args->elts;
    for (i = 1; i < cf->args->nelts; i++) {
        if (value[i].len > 5 &&
            ngx_strncmp(value[i].data, "name=", 5) == 0)
        {
            name.len = value[i].len - 5;
            name.data = value[i].data + 5;
        } else if (value[i].len > 9 &&
                   ngx_strncmp(value[i].data, "password=", 9) == 0)
        {
            password.len = value[i].len - 9;
            password.data = value[i].data + 9;
        } else if ((value[i].len > 11 &&
                    ngx_strncmp(value[i].data, "quota_days=", 11) == 0) ||
                   (value[i].len > 9 &&
                    ngx_strncmp(value[i].data, "quota_mb=", 9) == 0))
        {
            int days = value[i].data[6] == 'd';
            size_t prefix = days ? 11 : 9;
            ngx_int_t n = ngx_atoi(value[i].data + prefix, value[i].len - prefix);
            size_t *count = days ? &ndays : &nmb;
            if (n < 1 || n > (days ? 32 : INT32_MAX) ||
                *count == MIERU_QUOTA_MAX_RULES)
            {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid quota in mieru_user");
                goto fail;
            }
            if (days) quotas[(*count)++].days = (uint32_t) n;
            else quotas[(*count)++].megabytes = (uint32_t) n;
        } else if (value[i].len == 16 &&
                   ngx_strncmp(value[i].data, "allow_private_ip", 16) == 0)
        {
            allow_private = 1;
        } else if (value[i].len == 17 &&
                   ngx_strncmp(value[i].data, "allow_loopback_ip", 17) == 0)
        {
            allow_loopback = 1;
        } else {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid parameter \"%V\" in mieru_user",
                               &value[i]);
            goto fail;
        }
    }

    if (ndays != nmb) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "quota_days and quota_mb must be paired");
        goto fail;
    }
    if (name.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_user requires non-empty name=");
        goto fail;
    }
    if (password.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_user requires non-empty password=");
        goto fail;
    }
    if (name.len > MIERU_MAX_USERNAME_LEN) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_user name exceeds %d bytes",
                           MIERU_MAX_USERNAME_LEN);
        goto fail;
    }

    if (mscf->users == NULL) {
        mscf->users = ngx_array_create(cf->pool, 2,
                                       sizeof(ngx_stream_mieru_user_pair_t));
        if (mscf->users == NULL) {
            goto fail;
        }
    }

    pairs = mscf->users->elts;
    for (i = 0; i < mscf->users->nelts; i++) {
        if (pairs[i].name.len == name.len &&
            ngx_memcmp(pairs[i].name.data, name.data, name.len) == 0)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "duplicate mieru_user \"%V\"", &name);
            goto fail;
        }
    }

    /* 立即哈希，避免明文进入配置结构。name/password 均以 NUL 结尾：
     * 配置解析器保证每个参数 token 以 NUL 结尾，name=/password= 的后缀
     * 同样以 NUL 结尾，可直接作为 C 字符串传给 mieru_hash_password。 */
    mieru_hash_password((const char *) name.data,
                        (const char *) password.data, hashed);
    /* 哈希完成后立即清除 cf->args 中所有 password= 参数的口令字节
     * （cf->pool 内存），避免明文常驻整个配置周期。 */
    ngx_stream_mieru_wipe_password_args(cf);

    pair = ngx_array_push(mscf->users);
    if (pair == NULL) {
        goto fail;
    }
    ngx_memzero(pair, sizeof(*pair));
    ngx_memcpy(pair->quotas, quotas, sizeof(quotas));
    pair->n_quotas = ndays;
    pair->allow_private_ip = allow_private;
    pair->allow_loopback_ip = allow_loopback;
    pair->name.data = ngx_pnalloc(cf->pool, name.len + 1);
    pair->password.data = ngx_pnalloc(cf->pool, MIERU_SHA256_LEN);
    if (pair->name.data == NULL || pair->password.data == NULL) {
        goto fail;
    }
    pair->name.len = name.len;
    ngx_memcpy(pair->name.data, name.data, name.len);
    pair->name.data[name.len] = '\0';
    /* pair->password 存哈希（32 字节），非明文；不再需要清零。 */
    pair->password.len = MIERU_SHA256_LEN;
    ngx_memcpy(pair->password.data, hashed, MIERU_SHA256_LEN);
    ngx_explicit_memzero(hashed, sizeof(hashed));
    return NGX_CONF_OK;

fail:
    /* 统一清理出口：遍历 cf->args 清零每个 password= 参数的口令字节
     * （覆盖解析早退时 password 指针未赋值、多个 password= 参数等场景）。
     * 本地哈希缓冲无论是否已计算都清零（未计算时清的是未初始化栈，
     * 无害）。 */
    ngx_stream_mieru_wipe_password_args(cf);
    ngx_explicit_memzero(hashed, sizeof(hashed));
    return NGX_CONF_ERROR;
}

/* mieru_egress_deny cidr|domain <value>（多条；按配置顺序首命中生效）。 */
static char *
ngx_stream_mieru_egress_deny(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *value;
    ngx_stream_mieru_deny_t *deny;

    (void) cmd;

    value = cf->args->elts;

    /* 创建、NULL 检查、push 拆成三步：ngx_array_create 失败（pool OOM）时
     * 不得把 NULL 直接传给 ngx_array_push（解引用 NULL 崩 master/reload）。 */
    if (mscf->egress_deny == NULL) {
        mscf->egress_deny = ngx_array_create(cf->pool, 2,
                                        sizeof(ngx_stream_mieru_deny_t));
        if (mscf->egress_deny == NULL) {
            return NGX_CONF_ERROR;
        }
    }
    deny = ngx_array_push(mscf->egress_deny);
    if (deny == NULL) {
        return NGX_CONF_ERROR;
    }

    if (value[1].len == 4 && ngx_strncmp(value[1].data, "cidr", 4) == 0) {
        deny->kind = 1;
    } else if (value[1].len == 6 &&
               ngx_strncmp(value[1].data, "domain", 6) == 0)
    {
        deny->kind = 2;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_egress_deny: unknown kind \"%V\", "
                           "expect \"cidr\" or \"domain\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    if (value[2].len == 0 || value[2].len > MIERU_DNS_NAME_MAX) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_egress_deny: invalid value length");
        return NGX_CONF_ERROR;
    }

    deny->value.len = value[2].len;
    deny->value.data = ngx_pnalloc(cf->pool, value[2].len + 1);
    if (deny->value.data == NULL) {
        return NGX_CONF_ERROR;
    }
    ngx_memcpy(deny->value.data, value[2].data, value[2].len);
    deny->value.data[value[2].len] = '\0';
    return NGX_CONF_OK;
}

static char *
ngx_stream_mieru_egress_default(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *value;

    (void) cmd;

    if (mscf->egress_default != NGX_CONF_UNSET) {
        return "is duplicate";
    }
    value = cf->args->elts;
    if (value[1].len == 5 && ngx_strncmp(value[1].data, "allow", 5) == 0) {
        mscf->egress_default = 0;
    } else if (value[1].len == 4 &&
               ngx_strncmp(value[1].data, "deny", 4) == 0)
    {
        mscf->egress_default = 1;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_egress_default: invalid value \"%V\", "
                           "expect \"allow\" or \"deny\"", &value[1]);
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}

/* mieru_traffic_pattern* 参数解析辅助：严格按长度匹配，不依赖 NUL 结尾。 */
static int
ngx_stream_mieru_tp_str_eq(const ngx_str_t *s, const char *lit)
{
    size_t n = strlen(lit);
    return s != NULL && s->len == n && memcmp(s->data, lit, n) == 0;
}

/* arg 形如 "key=value" 时返回 1 并输出 value 切片（允许空 value，由调用方按
 * 键决定空值是否合法）；无 "=" 或不匹配 key 返回 0。 */
static int
ngx_stream_mieru_tp_kv(const ngx_str_t *arg, const char *key, ngx_str_t *val)
{
    size_t klen = strlen(key);

    if (arg == NULL || arg->data == NULL || arg->len <= klen ||
        memcmp(arg->data, key, klen) != 0 || arg->data[klen] != '=')
    {
        return 0;
    }
    val->data = arg->data + klen + 1;
    val->len = arg->len - klen - 1;
    return 1;
}

/* 严格十进制 int32（允许 '-' 负号，拒绝 '+'、空白、前导/尾随非数字及越界）。 */
static int
ngx_stream_mieru_tp_parse_i32(const ngx_str_t *s, int32_t *out)
{
    uint32_t acc = 0, limit;
    int neg = 0;
    size_t i = 0;

    if (s == NULL || s->data == NULL || s->len == 0) {
        return -1;
    }
    if (s->data[0] == '-') {
        neg = 1;
        i = 1;
        if (i == s->len) {
            return -1;
        }
    }
    limit = neg ? UINT32_C(2147483648) : UINT32_C(2147483647);
    for (; i < s->len; i++) {
        uint8_t c = s->data[i];
        if (c < '0' || c > '9') {
            return -1;
        }
        if (acc > (limit - (uint32_t)(c - '0')) / 10u) {
            return -1;
        }
        acc = acc * 10u + (uint32_t)(c - '0');
    }
    if (acc > limit) {
        return -1;
    }
    *out = neg ? (int32_t)(-(int64_t)acc) : (int32_t)acc;
    return 0;
}

/* 非负十进制整数，范围 [0, max_val]。 */
static int
ngx_stream_mieru_tp_parse_range(const ngx_str_t *s, int max_val, int *out)
{
    uint32_t acc = 0, limit = (uint32_t)max_val;
    size_t i;

    if (s == NULL || s->data == NULL || s->len == 0) {
        return -1;
    }
    for (i = 0; i < s->len; i++) {
        uint8_t c = s->data[i];
        if (c < '0' || c > '9') {
            return -1;
        }
        if (acc > (limit - (uint32_t)(c - '0')) / 10u) {
            return -1;
        }
        acc = acc * 10u + (uint32_t)(c - '0');
    }
    if (acc > limit) {
        return -1;
    }
    *out = (int)acc;
    return 0;
}

static int
ngx_stream_mieru_tp_fine_blocked(ngx_conf_t *cf,
    ngx_stream_mieru_srv_conf_t *mscf)
{
    (void) cf; /* stub 日志宏不求值 cf */
    if (mscf->tp_has_encoded) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "fine-grained mieru_traffic_pattern_* directives "
                           "cannot be combined with "
                           "mieru_traffic_pattern_encoded in the same context");
        return 1;
    }
    return 0;
}

static char *
ngx_stream_mieru_tp_seed(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *value = cf->args->elts;
    int32_t seed;

    (void) cmd;
    if (ngx_stream_mieru_tp_fine_blocked(cf, mscf)) {
        return NGX_CONF_ERROR;
    }
    if (mscf->traffic_pattern_raw.has_seed) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_seed is duplicate");
        return NGX_CONF_ERROR;
    }
    if (ngx_stream_mieru_tp_parse_i32(&value[1], &seed) != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_seed: invalid int32 seed "
                           "\"%V\"", &value[1]);
        return NGX_CONF_ERROR;
    }
    mscf->traffic_pattern_raw.has_seed = 1;
    mscf->traffic_pattern_raw.seed = seed;
    mscf->tp_has_fine = 1;
    return NGX_CONF_OK;
}

static char *
ngx_stream_mieru_tp_unlock_all(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *value = cf->args->elts;
    int unlock;

    (void) cmd;
    if (ngx_stream_mieru_tp_fine_blocked(cf, mscf)) {
        return NGX_CONF_ERROR;
    }
    if (mscf->traffic_pattern_raw.has_unlock_all) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_unlock_all is duplicate");
        return NGX_CONF_ERROR;
    }
    if (ngx_stream_mieru_tp_str_eq(&value[1], "on")) {
        unlock = 1;
    } else if (ngx_stream_mieru_tp_str_eq(&value[1], "off")) {
        unlock = 0;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_unlock_all: invalid value "
                           "\"%V\", expect \"on\" or \"off\"", &value[1]);
        return NGX_CONF_ERROR;
    }
    mscf->traffic_pattern_raw.has_unlock_all = 1;
    mscf->traffic_pattern_raw.unlock_all = unlock;
    mscf->tp_has_fine = 1;
    return NGX_CONF_OK;
}

static char *
ngx_stream_mieru_tp_nonce(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *args = cf->args->elts;
    ngx_uint_t i, nelts = cf->args->nelts;
    mieru_traffic_pattern_raw_t tmp = mscf->traffic_pattern_raw;

    (void) cmd;
    if (ngx_stream_mieru_tp_fine_blocked(cf, mscf)) {
        return NGX_CONF_ERROR;
    }
    for (i = 1; i < nelts; i++) {
        ngx_str_t val;
        int iv;

        if (ngx_stream_mieru_tp_kv(&args[i], "type", &val)) {
            if (tmp.nonce.has_type) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_str_eq(&val, "random")) {
                tmp.nonce.type = MIERU_NONCE_TYPE_RANDOM;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "printable")) {
                tmp.nonce.type = MIERU_NONCE_TYPE_PRINTABLE;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "printable_subset")) {
                tmp.nonce.type = MIERU_NONCE_TYPE_PRINTABLE_SUBSET;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "fixed")) {
                tmp.nonce.type = MIERU_NONCE_TYPE_FIXED;
            } else {
                goto bad_arg;
            }
            tmp.nonce.has_type = 1;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "apply_to_all_udp", &val)) {
            if (tmp.nonce.has_apply_to_all_udp) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_str_eq(&val, "on")) {
                tmp.nonce.apply_to_all_udp = 1;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "off")) {
                tmp.nonce.apply_to_all_udp = 0;
            } else {
                goto bad_arg;
            }
            tmp.nonce.has_apply_to_all_udp = 1;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "min_len", &val)) {
            if (tmp.nonce.has_min_len) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 12, &iv) != 0) {
                goto bad_arg;
            }
            tmp.nonce.has_min_len = 1;
            tmp.nonce.min_len = iv;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "max_len", &val)) {
            if (tmp.nonce.has_max_len) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 12, &iv) != 0) {
                goto bad_arg;
            }
            tmp.nonce.has_max_len = 1;
            tmp.nonce.max_len = iv;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "hex", &val)) {
            mieru_nonce_prefix_t prefix;

            if (tmp.nonce.n_custom_prefixes >=
                MIERU_TP_MAX_CUSTOM_HEX_ITEMS ||
                mieru_nonce_pattern_decode_hex((const char *)val.data,
                                               val.len, &prefix) != 0)
            {
                goto bad_arg;
            }
            tmp.nonce.custom_prefixes[tmp.nonce.n_custom_prefixes++] = prefix;
        } else {
            goto bad_arg;
        }
    }
    mscf->traffic_pattern_raw = tmp;
    mscf->tp_has_fine = 1;
    return NGX_CONF_OK;

duplicate:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_nonce: duplicate parameter "
                       "\"%V\"", &args[i]);
    return NGX_CONF_ERROR;

bad_arg:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_nonce: invalid parameter "
                       "\"%V\"", &args[i]);
    return NGX_CONF_ERROR;
}

static char *
ngx_stream_mieru_tp_padding(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *args = cf->args->elts;
    ngx_uint_t i, nelts = cf->args->nelts;
    mieru_traffic_pattern_raw_t tmp = mscf->traffic_pattern_raw;

    (void) cmd;
    if (ngx_stream_mieru_tp_fine_blocked(cf, mscf)) {
        return NGX_CONF_ERROR;
    }
    for (i = 1; i < nelts; i++) {
        ngx_str_t val;
        int iv;

        if (ngx_stream_mieru_tp_kv(&args[i], "max_middle", &val)) {
            if (tmp.padding.has_max_middle_len) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 255, &iv) != 0) {
                goto bad_arg;
            }
            tmp.padding.has_max_middle_len = 1;
            tmp.padding.max_middle_len = iv;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "max_end", &val)) {
            if (tmp.padding.has_max_end_len) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 255, &iv) != 0) {
                goto bad_arg;
            }
            tmp.padding.has_max_end_len = 1;
            tmp.padding.max_end_len = iv;
        } else {
            goto bad_arg;
        }
    }
    mscf->traffic_pattern_raw = tmp;
    mscf->tp_has_fine = 1;
    return NGX_CONF_OK;

duplicate:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_padding: duplicate parameter "
                       "\"%V\"", &args[i]);
    return NGX_CONF_ERROR;

bad_arg:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_padding: invalid parameter "
                       "\"%V\"", &args[i]);
    return NGX_CONF_ERROR;
}

static int
ngx_stream_mieru_tp_parse_rotation(const ngx_str_t *val, uint8_t *out)
{
    ngx_str_t sub;
    int n;

    if (ngx_stream_mieru_tp_str_eq(val, "none")) {
        *out = 0;
        return 0;
    }
    if (val->len > 6 && memcmp(val->data, "right_", 6) == 0 &&
        val->data[6] != '0')
    {
        sub.data = val->data + 6;
        sub.len = val->len - 6;
        if (ngx_stream_mieru_tp_parse_range(&sub, 15, &n) != 0 || n < 1) {
            return -1;
        }
        *out = (uint8_t)n;
        return 0;
    }
    if (val->len > 5 && memcmp(val->data, "left_", 5) == 0 &&
        val->data[5] != '0')
    {
        sub.data = val->data + 5;
        sub.len = val->len - 5;
        if (ngx_stream_mieru_tp_parse_range(&sub, 15, &n) != 0 || n < 1) {
            return -1;
        }
        *out = (uint8_t)(n * 16);
        return 0;
    }
    return -1;
}

static char *
ngx_stream_mieru_tp_low_entropy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *args = cf->args->elts;
    ngx_uint_t i, nelts = cf->args->nelts;
    mieru_traffic_pattern_raw_t tmp = mscf->traffic_pattern_raw;

    (void) cmd;
    if (ngx_stream_mieru_tp_fine_blocked(cf, mscf)) {
        return NGX_CONF_ERROR;
    }
    for (i = 1; i < nelts; i++) {
        ngx_str_t val;

        if (ngx_stream_mieru_tp_kv(&args[i], "mode", &val)) {
            if (tmp.low_entropy.has_mode) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_str_eq(&val, "off")) {
                tmp.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_OFF;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "32")) {
                tmp.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_32;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "40")) {
                tmp.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_40;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "48")) {
                tmp.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_48;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "56")) {
                ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                                   "mieru_traffic_pattern_low_entropy: mode=56 "
                                   "is deprecated and maps to mode=48");
                tmp.low_entropy.mode = MIERU_LOW_ENTROPY_MODE_56;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "ascii")) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "mieru_traffic_pattern_low_entropy: "
                                   "LOW_ENTROPY_MODE_ASCII is not supported "
                                   "in protocol v3");
                return NGX_CONF_ERROR;
            } else {
                goto bad_arg;
            }
            tmp.low_entropy.has_mode = 1;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "mask_rotation", &val)) {
            uint8_t rot;

            if (tmp.low_entropy.has_mask_rotation) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_rotation(&val, &rot) != 0) {
                goto bad_arg;
            }
            tmp.low_entropy.has_mask_rotation = 1;
            tmp.low_entropy.mask_rotation = rot;
        } else {
            goto bad_arg;
        }
    }
    mscf->traffic_pattern_raw = tmp;
    mscf->tp_has_fine = 1;
    return NGX_CONF_OK;

duplicate:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_low_entropy: duplicate parameter "
                       "\"%V\"", &args[i]);
    return NGX_CONF_ERROR;

bad_arg:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_low_entropy: invalid parameter "
                       "\"%V\"", &args[i]);
    return NGX_CONF_ERROR;
}

static char *
ngx_stream_mieru_tp_tcp_fragment(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *args = cf->args->elts;
    ngx_uint_t i, nelts = cf->args->nelts;
    mieru_traffic_pattern_raw_t tmp = mscf->traffic_pattern_raw;
    char errbuf[256];

    (void) cmd;
    if (ngx_stream_mieru_tp_fine_blocked(cf, mscf)) {
        return NGX_CONF_ERROR;
    }
    for (i = 1; i < nelts; i++) {
        ngx_str_t val;
        int iv;

        if (ngx_stream_mieru_tp_kv(&args[i], "enable", &val)) {
            if (tmp.tcp_fragment.has_enable) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_str_eq(&val, "on")) {
                tmp.tcp_fragment.enable = 1;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "off")) {
                tmp.tcp_fragment.enable = 0;
            } else {
                goto bad_arg;
            }
            tmp.tcp_fragment.has_enable = 1;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "max_sleep_ms", &val)) {
            if (tmp.tcp_fragment.has_max_sleep_ms) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 100, &iv) != 0) {
                goto bad_arg;
            }
            tmp.tcp_fragment.has_max_sleep_ms = 1;
            tmp.tcp_fragment.max_sleep_ms = iv;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "target", &val)) {
            if (tmp.tcp_fragment.has_target) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_str_eq(&val, "session")) {
                tmp.tcp_fragment.target =
                    MIERU_TCP_FRAGMENT_TARGET_SESSION;
            } else if (ngx_stream_mieru_tp_str_eq(&val, "first_write")) {
                tmp.tcp_fragment.target =
                    MIERU_TCP_FRAGMENT_TARGET_FIRST_WRITE;
            } else {
                goto bad_arg;
            }
            tmp.tcp_fragment.has_target = 1;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "min_len", &val)) {
            if (tmp.tcp_fragment.has_min_len) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 1024, &iv) != 0) {
                goto bad_arg;
            }
            tmp.tcp_fragment.has_min_len = 1;
            tmp.tcp_fragment.min_len = iv;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "max_len", &val)) {
            if (tmp.tcp_fragment.has_max_len) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 1024, &iv) != 0) {
                goto bad_arg;
            }
            tmp.tcp_fragment.has_max_len = 1;
            tmp.tcp_fragment.max_len = iv;
        } else if (ngx_stream_mieru_tp_kv(&args[i], "max_fragments", &val)) {
            if (tmp.tcp_fragment.has_max_fragments) {
                goto duplicate;
            }
            if (ngx_stream_mieru_tp_parse_range(&val, 16, &iv) != 0 ||
                iv == 1)
            {
                goto bad_arg;
            }
            tmp.tcp_fragment.has_max_fragments = 1;
            tmp.tcp_fragment.max_fragments = iv;
        } else {
            goto bad_arg;
        }
    }

    ngx_memzero(errbuf, sizeof(errbuf));
    if (mieru_traffic_pattern_validate(&tmp, errbuf, sizeof(errbuf)) != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_tcp_fragment: %s", errbuf);
        return NGX_CONF_ERROR;
    }
    mscf->traffic_pattern_raw = tmp;
    mscf->tp_has_fine = 1;
    return NGX_CONF_OK;

duplicate:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_tcp_fragment: duplicate "
                       "parameter \"%V\"", &args[i]);
    return NGX_CONF_ERROR;

bad_arg:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "mieru_traffic_pattern_tcp_fragment: invalid "
                       "parameter \"%V\"", &args[i]);
    return NGX_CONF_ERROR;
}

static char *
ngx_stream_mieru_tp_encoded(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_stream_mieru_srv_conf_t *mscf = conf;
    ngx_str_t *value = cf->args->elts;
    mieru_traffic_pattern_raw_t raw;
    char errbuf[256];

    (void) cmd;
    if (mscf->tp_has_encoded) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_encoded is duplicate");
        return NGX_CONF_ERROR;
    }
    if (mscf->tp_has_fine) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_encoded cannot be combined "
                           "with fine-grained mieru_traffic_pattern_* "
                           "directives in the same context");
        return NGX_CONF_ERROR;
    }
    ngx_memzero(errbuf, sizeof(errbuf));
    if (mieru_traffic_pattern_decode_base64((const char *)value[1].data,
                                            value[1].len, &raw,
                                            NULL, errbuf,
                                            sizeof(errbuf)) != 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_traffic_pattern_encoded: decode failed: %s",
                           errbuf);
        return NGX_CONF_ERROR;
    }
    mscf->traffic_pattern_raw = raw;
    mscf->tp_has_encoded = 1;
    return NGX_CONF_OK;
}

static void
ngx_stream_mieru_tp_overlay_raw(mieru_traffic_pattern_raw_t *dst,
    const mieru_traffic_pattern_raw_t *src)
{
    if (src->has_seed) {
        dst->has_seed = 1;
        dst->seed = src->seed;
    }
    if (src->has_unlock_all) {
        dst->has_unlock_all = 1;
        dst->unlock_all = src->unlock_all;
    }
    if (src->nonce.has_type) {
        dst->nonce.has_type = 1;
        dst->nonce.type = src->nonce.type;
    }
    if (src->nonce.has_apply_to_all_udp) {
        dst->nonce.has_apply_to_all_udp = 1;
        dst->nonce.apply_to_all_udp = src->nonce.apply_to_all_udp;
    }
    if (src->nonce.has_min_len) {
        dst->nonce.has_min_len = 1;
        dst->nonce.min_len = src->nonce.min_len;
    }
    if (src->nonce.has_max_len) {
        dst->nonce.has_max_len = 1;
        dst->nonce.max_len = src->nonce.max_len;
    }
    if (src->nonce.n_custom_prefixes > 0) {
        dst->nonce.n_custom_prefixes = src->nonce.n_custom_prefixes;
        ngx_memcpy(dst->nonce.custom_prefixes, src->nonce.custom_prefixes,
                   src->nonce.n_custom_prefixes *
                       sizeof(dst->nonce.custom_prefixes[0]));
    }
    if (src->padding.has_max_middle_len) {
        dst->padding.has_max_middle_len = 1;
        dst->padding.max_middle_len = src->padding.max_middle_len;
    }
    if (src->padding.has_max_end_len) {
        dst->padding.has_max_end_len = 1;
        dst->padding.max_end_len = src->padding.max_end_len;
    }
    if (src->low_entropy.has_mode) {
        dst->low_entropy.has_mode = 1;
        dst->low_entropy.mode = src->low_entropy.mode;
    }
    if (src->low_entropy.has_mask_rotation) {
        dst->low_entropy.has_mask_rotation = 1;
        dst->low_entropy.mask_rotation = src->low_entropy.mask_rotation;
    }
    if (src->tcp_fragment.has_enable) {
        dst->tcp_fragment.has_enable = 1;
        dst->tcp_fragment.enable = src->tcp_fragment.enable;
    }
    if (src->tcp_fragment.has_max_sleep_ms) {
        dst->tcp_fragment.has_max_sleep_ms = 1;
        dst->tcp_fragment.max_sleep_ms = src->tcp_fragment.max_sleep_ms;
    }
    if (src->tcp_fragment.has_target) {
        dst->tcp_fragment.has_target = 1;
        dst->tcp_fragment.target = src->tcp_fragment.target;
    }
    if (src->tcp_fragment.has_min_len) {
        dst->tcp_fragment.has_min_len = 1;
        dst->tcp_fragment.min_len = src->tcp_fragment.min_len;
    }
    if (src->tcp_fragment.has_max_len) {
        dst->tcp_fragment.has_max_len = 1;
        dst->tcp_fragment.max_len = src->tcp_fragment.max_len;
    }
    if (src->tcp_fragment.has_max_fragments) {
        dst->tcp_fragment.has_max_fragments = 1;
        dst->tcp_fragment.max_fragments = src->tcp_fragment.max_fragments;
    }
}

/* merge 期构建的用户表/出口策略随配置周期销毁（reload 无泄漏）。 */
static void
ngx_stream_mieru_srv_conf_cleanup(void *data)
{
    ngx_stream_mieru_srv_conf_t *mscf = data;

    if (mscf->user_table != NULL) {
        mieru_user_table_free(mscf->user_table);
        mscf->user_table = NULL;
    }
    if (mscf->egress != NULL) {
        mieru_egress_free(mscf->egress);
        mscf->egress = NULL;
    }
}

static char *
ngx_stream_mieru_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_stream_mieru_srv_conf_t *prev = parent;
    ngx_stream_mieru_srv_conf_t *conf = child;
    ngx_pool_cleanup_t *cln;
    ngx_stream_mieru_user_pair_t *pairs;
    ngx_stream_mieru_deny_t *denies;
    ngx_uint_t i;

    ngx_conf_merge_value(conf->allow_loopback_destination,
                         prev->allow_loopback_destination, 0);
    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    ngx_conf_merge_size_value(conf->mtu, prev->mtu, 1400);
    ngx_conf_merge_value(conf->user_hint_mandatory,
                         prev->user_hint_mandatory, 0);
    ngx_conf_merge_msec_value(conf->tcp_idle_timeout,
                              prev->tcp_idle_timeout, 0);
    if (conf->egress_default == NGX_CONF_UNSET) {
        conf->egress_default = prev->egress_default == NGX_CONF_UNSET
                                   ? 0
                                   : prev->egress_default;
    }
    if (conf->users == NULL) {
        conf->users = prev->users;
    }
    if (conf->egress_deny == NULL) {
        conf->egress_deny = prev->egress_deny;
    }

    if (conf->mtu == 0 || conf->mtu > 65535) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_mtu must be between 1 and 65535");
        return NGX_CONF_ERROR;
    }

    if (conf->tcp_idle_timeout > 0 && conf->tcp_idle_timeout < 60000) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru_tcp_idle_timeout must be 0 or at least 60s");
        return NGX_CONF_ERROR;
    }

    /* traffic pattern：真实 nginx 只对 server 子级调用 merge_srv_conf，
     * 不会预先 merge stream 级 prev，故必须直接按 prev 的原始指令标志判定
     * 父级状态（prev->traffic_pattern.enabled 此时恒为默认 0）。 */
    {
        int parent_has_cfg = (prev->tp_has_encoded || prev->tp_has_fine);
        int parent_enabled =
            (prev->traffic_pattern_enable == 1) ||
            (prev->traffic_pattern_enable == NGX_CONF_UNSET && parent_has_cfg);
        int child_has_cfg = (conf->tp_has_encoded || conf->tp_has_fine);
        int final_enabled;

        if (conf->traffic_pattern_enable == 0) {
            mieru_traffic_pattern_init_default(&conf->traffic_pattern);
        } else {
            final_enabled = (conf->traffic_pattern_enable == 1) ||
                            child_has_cfg || parent_enabled;
            if (!final_enabled) {
                mieru_traffic_pattern_init_default(&conf->traffic_pattern);
            } else {
                mieru_traffic_pattern_raw_t merged_raw;
                char tp_err[256];

                ngx_memzero(&merged_raw, sizeof(merged_raw));
                ngx_memzero(&tp_err, sizeof(tp_err));
                if (conf->tp_has_encoded) {
                    merged_raw = conf->traffic_pattern_raw;
                } else {
                    if (parent_enabled) {
                        ngx_stream_mieru_tp_overlay_raw(
                            &merged_raw, &prev->traffic_pattern_raw);
                    }
                    ngx_stream_mieru_tp_overlay_raw(
                        &merged_raw, &conf->traffic_pattern_raw);
                }
                if (mieru_traffic_pattern_resolve(&merged_raw,
                                                  &conf->traffic_pattern,
                                                  tp_err, sizeof(tp_err)) != 0)
                {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "mieru traffic pattern invalid: %s",
                                       tp_err);
                    return NGX_CONF_ERROR;
                }
            }
        }
    }

    if (conf->enable &&
        (conf->users == NULL || conf->users->nelts == 0))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "mieru is on but no mieru_user configured");
        return NGX_CONF_ERROR;
    }

    /* 先注册配置周期 cleanup：user_table/egress 是 malloc 构件（非 pool），
     * 必须在构建前注册，确保后续构建步骤中途失败时（如 egress 规则非法）
     * 仍由 pool 销毁回收，reload 反复 init/destroy 无泄漏。 */
    if (conf->enable) {
        cln = ngx_pool_cleanup_add(cf->pool, 0);
        if (cln == NULL) {
            return NGX_CONF_ERROR;
        }
        cln->handler = ngx_stream_mieru_srv_conf_cleanup;
        cln->data = conf;
    }

    /* 构建用户表：哈希已在指令回调中计算并清除明文，此处只把预哈希
     * 存入用户表。pair->password 即哈希（32 字节），非明文。 */
    if (conf->users != NULL) {
        pairs = conf->users->elts;
        if (conf->enable) {
            mieru_user_table_t *table;

            table = mieru_user_table_new(NULL, 0);
            if (table == NULL) {
                return NGX_CONF_ERROR;
            }
            for (i = 0; i < conf->users->nelts; i++) {
                if (pairs[i].password.data == NULL ||
                    pairs[i].password.len != MIERU_SHA256_LEN)
                {
                    mieru_user_table_free(table);
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "mieru_user \"%V\" missing hash",
                                       &pairs[i].name);
                    return NGX_CONF_ERROR;
                }
                if (mieru_user_table_add(table,
                                         (const char *) pairs[i].name.data,
                                         pairs[i].password.data) != 0)
                {
                    mieru_user_table_free(table);
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "mieru_user \"%V\" rejected by user "
                                       "table", &pairs[i].name);
                    return NGX_CONF_ERROR;
                }
            }
            conf->user_table = table;
        }
        /* 明文口令已在指令回调中清除，pair 中只剩哈希，无需再清零。 */
    }

    /* 构建出口策略。PROXY 规则 v1 不可表达（无相应指令），天然满足
     * "配置解析拒绝 PROXY" 的裁定。 */
    if (conf->enable) {
        conf->egress = mieru_egress_new();
        if (conf->egress == NULL) {
            return NGX_CONF_ERROR;
        }
        if (mieru_egress_set_default(conf->egress,
                                     conf->egress_default
                                         ? MIERU_EGRESS_REJECT
                                         : MIERU_EGRESS_DIRECT)
            != MIERU_EGRESS_OK)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "mieru_egress_default rejected");
            return NGX_CONF_ERROR;
        }
        if (conf->egress_deny != NULL) {
            denies = conf->egress_deny->elts;
            for (i = 0; i < conf->egress_deny->nelts; i++) {
                const char *v = (const char *) denies[i].value.data;
                int rc;

                if (denies[i].kind == 1) {
                    rc = mieru_egress_add_rule(conf->egress, &v, 1, NULL, 0,
                                               MIERU_EGRESS_REJECT, NULL, 0);
                } else {
                    rc = mieru_egress_add_rule(conf->egress, NULL, 0, &v, 1,
                                               MIERU_EGRESS_REJECT, NULL, 0);
                }
                if (rc != MIERU_EGRESS_OK) {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "mieru_egress_deny: invalid %s \"%V\"",
                                       denies[i].kind == 1 ? "cidr" : "domain",
                                       &denies[i].value);
                    return NGX_CONF_ERROR;
                }
            }
        }

    }

    return NGX_CONF_OK;
}

static ngx_int_t
ngx_stream_mieru_postconfiguration(ngx_conf_t *cf)
{
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_core_srv_conf_t **cscfp;
    ngx_stream_mieru_main_conf_t *mmcf;
    ngx_stream_mieru_srv_conf_t *mscf;
    ngx_stream_handler_pt *h;
    ngx_shm_zone_t *zone;
    ngx_uint_t i;

    if (ngx_stream_mieru_udp_gate(cf) != NGX_OK) {
        return NGX_ERROR;
    }
    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    h = ngx_array_push(&cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    /* stream 的 CONTENT_PHASE 是单 handler（cscf->handler），mieru 需要
     * 在 proxy_pass 之前按协议接管连接，故注册在 PREREAD 阶段；
     * `mieru off` 时 DECLINED，流量继续落到后续阶段。 */
    *h = ngx_stream_mieru_content_handler;

    cscfp = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; i++) {
        if (cscfp[i] == NULL || cscfp[i]->ctx == NULL) {
            continue;
        }
        mscf = cscfp[i]->ctx->srv_conf[ngx_stream_mieru_module.ctx_index];
        if (mscf != NULL && mscf->enable) {
            break;
        }
    }
    if (i == cmcf->servers.nelts) {
        return NGX_OK;
    }

    mmcf = ngx_stream_conf_get_module_main_conf(cf,
                                                 ngx_stream_mieru_module);
    if (mmcf == NULL || mmcf->replay_shm_size == NGX_CONF_UNSET_SIZE) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "mieru replay main configuration is not initialized");
        return NGX_ERROR;
    }
    zone = ngx_shared_memory_add(cf, &ngx_stream_mieru_replay_zone_name,
                                 mmcf->replay_shm_size,
                                 &ngx_stream_mieru_module);
    if (zone == NULL) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "mieru replay shared memory zone registration failed");
        return NGX_ERROR;
    }
    zone->init = ngx_stream_mieru_replay_zone_init;
    return ngx_stream_mieru_quota_register(cf);
}

static size_t
ngx_stream_mieru_replay_block_size(ngx_shm_zone_t *zone)
{
    u_char *end;
    u_char *block;

    if (zone == NULL || zone->shm.addr == NULL || zone->data == NULL) {
        return 0;
    }
    end = zone->shm.addr + zone->shm.size;
    block = zone->data;
    if (block < zone->shm.addr || block >= end) {
        return 0;
    }
    return (size_t) (end - block);
}

static ngx_int_t
ngx_stream_mieru_replay_zone_init(ngx_shm_zone_t *zone, void *data)
{
    ngx_slab_pool_t *sp;
    size_t block_size;

    if (data != NULL) {
        zone->data = data;
        if (ngx_stream_mieru_replay_block_size(zone) == 0) {
            ngx_log_error(NGX_LOG_EMERG, zone->shm.log, 0,
                          "mieru replay inherited block is invalid");
            return NGX_ERROR;
        }
        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "mieru replay zone inherited across reload");
        return NGX_OK;
    }

    /* nginx core 在回调前已初始化 slab pool。保留其 header、页描述符和
     * mutex，以 sp->start 后的可用区作为固定 replay block；本模块不调用
     * ngx_slab_alloc。故实际 block/容量略小于指令配置的 zone 总大小。 */
    if (zone->shm.addr == NULL) {
        goto failed;
    }
    sp = (ngx_slab_pool_t *) zone->shm.addr;
    zone->data = sp->start;
    block_size = ngx_stream_mieru_replay_block_size(zone);
    if (block_size == 0 ||
        mieru_replay_shm_format(zone->data, block_size,
                                MIERU_REPLAY_SHM_EXPIRE_SEC, 1) != 0)
    {
        goto failed;
    }
    return NGX_OK;

failed:
    zone->data = NULL;
    ngx_log_error(NGX_LOG_EMERG, zone->shm.log, 0,
                  "mieru replay shared memory zone initialization failed");
    return NGX_ERROR;
}

/* ---------------- 进程生命周期 ---------------- */

static ngx_shm_zone_t *
ngx_stream_mieru_replay_find_zone(ngx_cycle_t *cycle)
{
    ngx_list_part_t *part;
    ngx_shm_zone_t *zone;
    ngx_uint_t i;

    part = &cycle->shared_memory.part;
    zone = part->elts;
    for (i = 0; /* void */ ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            zone = part->elts;
            i = 0;
        }
        if (zone[i].tag == &ngx_stream_mieru_module &&
            zone[i].shm.name.len == ngx_stream_mieru_replay_zone_name.len &&
            ngx_strncmp(zone[i].shm.name.data,
                        ngx_stream_mieru_replay_zone_name.data,
                        ngx_stream_mieru_replay_zone_name.len) == 0)
        {
            return &zone[i];
        }
    }
    return NULL;
}

void
ngx_stream_mieru_replay_lock(void *ctx)
{
    ngx_atomic_t *lock = ctx;
    ngx_uint_t spins = 0;

    for ( ;; ) {
        if (*lock == 0 && ngx_atomic_cmp_set(lock, 0, ngx_pid)) {
            return;
        }
        ngx_cpu_pause();
        if (++spins == 2048) {
            spins = 0;
            ngx_sched_yield();
        }
    }
}

void
ngx_stream_mieru_replay_unlock(void *ctx)
{
    ngx_atomic_t *lock = ctx;

    ngx_memory_barrier();
    *lock = 0;
}

static void
ngx_stream_mieru_replay_detach(void)
{
    mieru_replay_shm_set_default(NULL);
    mieru_replay_shm_close(ngx_stream_mieru_replay);
    ngx_stream_mieru_replay = NULL;
}

static ngx_int_t
ngx_stream_mieru_init_process(ngx_cycle_t *cycle)
{
    ngx_shm_zone_t *zone;
    void *block;
    uint64_t buckets_per_shard;
    size_t block_size;
    size_t shard_stride;
    ngx_uint_t i;

    zone = ngx_stream_mieru_replay_find_zone(cycle);
    if (zone == NULL) {
        return ngx_stream_mieru_quota_attach(cycle);
    }
    block = zone->data;
    block_size = ngx_stream_mieru_replay_block_size(zone);
    if (block_size == 0 ||
        mieru_replay_shm_format(block, block_size,
                                MIERU_REPLAY_SHM_EXPIRE_SEC, 0) != 0)
    {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                      "mieru replay shared memory zone validation failed");
        return NGX_ERROR;
    }

    ngx_stream_mieru_replay_detach();
    ngx_memzero(ngx_stream_mieru_replay_locks,
                sizeof(ngx_stream_mieru_replay_locks));

    buckets_per_shard = mieru_replay_shm_buckets(block_size);
    shard_stride = MIERU_REPLAY_SHM_SHARD_HEADER_BYTES +
                   (size_t) buckets_per_shard * MIERU_REPLAY_ENTRY_SIZE;
    for (i = 0; i < MIERU_REPLAY_SHM_SHARDS; i++) {
        u_char *lock_slot = (u_char *) block +
                            MIERU_REPLAY_SHM_HEADER_BYTES +
                            (size_t) i * shard_stride;

        ngx_stream_mieru_replay_locks[i].ctx = (void *) lock_slot;
        ngx_stream_mieru_replay_locks[i].lock =
            ngx_stream_mieru_replay_lock;
        ngx_stream_mieru_replay_locks[i].unlock =
            ngx_stream_mieru_replay_unlock;
    }

    ngx_stream_mieru_replay =
        mieru_replay_shm_open(block, block_size,
                              ngx_stream_mieru_replay_locks);
    if (ngx_stream_mieru_replay == NULL) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                      "mieru replay shared memory attach failed");
        ngx_stream_mieru_replay_detach();
        return NGX_ERROR;
    }
    mieru_replay_shm_set_default(ngx_stream_mieru_replay);
    if (ngx_stream_mieru_quota_attach(cycle) != NGX_OK) {
        ngx_stream_mieru_replay_detach();
        return NGX_ERROR;
    }
    if (ngx_stream_mieru_udp_init(cycle) != NGX_OK) {
        ngx_stream_mieru_quota_detach();
        ngx_stream_mieru_replay_detach();
        return NGX_ERROR;
    }
    return NGX_OK;
}

static void
ngx_stream_mieru_exit_process(ngx_cycle_t *cycle)
{
    ngx_stream_mieru_udp_exit(cycle);
    ngx_stream_mieru_quota_detach();
    ngx_stream_mieru_replay_detach();
}

/* ---------------- 运行时 ---------------- */

uint64_t
ngx_stream_mieru_monotonic_ms(void)
{
    static uint64_t last_ms;
    struct timespec ts;
    uint64_t ms;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return last_ms;
    }
    ms = (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
    if (ms < last_ms) {
        ms = last_ms;
    } else {
        last_ms = ms;
    }
    return ms;
}

/* 与 ngx_stream_preread_can_peek 同款条件：判断 preread 阶段落入
 * c->buffer 的字节是 MSG_PEEK 来的（仍在 socket）还是被消费掉的。 */
static ngx_uint_t
ngx_stream_mieru_preread_can_peek(ngx_connection_t *c)
{
    /* c 仅在 NGX_STREAM_SSL 分支使用；stub 下该分支编译去除，显式引用
     * 保持两边 -Werror 通过。 */
    (void) c;

#if (NGX_STREAM_SSL)
    if (c->ssl) {
        return 0;
    }
#endif

    if ((ngx_event_flags & NGX_USE_CLEAR_EVENT) == 0) {
        return 0;
    }

#if (NGX_HAVE_KQUEUE)
    if (ngx_event_flags & NGX_USE_KQUEUE_EVENT) {
        return 1;
    }
#endif

#if (NGX_HAVE_EPOLLRDHUP)
    if ((ngx_event_flags & NGX_USE_EPOLL_EVENT) && ngx_use_epoll_rdhup) {
        return 1;
    }
#endif

    return 0;
}

static ngx_int_t
ngx_stream_mieru_content_handler(ngx_stream_session_t *s)
{
    ngx_stream_mieru_srv_conf_t *mscf;
    ngx_connection_t *c;
    ngx_stream_mieru_conn_t *conn;
    mieru_mux_handler_t handler;

    mscf = ngx_stream_get_module_srv_conf(s, ngx_stream_mieru_module);
    if (!mscf->enable) {
        return NGX_DECLINED;
    }
    if (s->connection->type == SOCK_DGRAM) {
        return ngx_stream_mieru_udp_content(s);
    }

    c = s->connection;

    if (ngx_stream_get_module_ctx(s, ngx_stream_mieru_module) != NULL) {
        return NGX_DONE;   /* 防御：正常流程不会二次进入 */
    }

    conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        return NGX_ERROR;
    }
    conn->down_buf = malloc(NGX_STREAM_MIERU_DOWN_BUF_SIZE);
    if (conn->down_buf == NULL) {
        free(conn);
        return NGX_ERROR;
    }
    conn->mux = mieru_mux_new(mscf->user_table,
                              mscf->user_hint_mandatory, (uint16_t) mscf->mtu);
    if (conn->mux == NULL) {
        free(conn->down_buf);
        free(conn);
        return NGX_ERROR;
    }
    if (mscf->traffic_pattern.enabled &&
        mieru_mux_set_traffic_pattern(conn->mux,
                                      &mscf->traffic_pattern) != MIERU_MUX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, c->log, 0,
                      "mieru: failed to apply traffic pattern to mux");
        mieru_mux_free(conn->mux);
        free(conn->down_buf);
        free(conn);
        return NGX_ERROR;
    }
    conn->s = s;
    conn->c = c;
    conn->conf = mscf;
    conn->last_activity_ms = ngx_stream_mieru_monotonic_ms();

    ngx_memzero(&handler, sizeof(handler));
    handler.on_admit_session = ngx_stream_mieru_on_admit_session;
    handler.on_account = ngx_stream_mieru_on_account;
    handler.on_open_session = ngx_stream_mieru_on_open_session;
    handler.on_session_data = ngx_stream_mieru_on_session_data;
    handler.on_close_session = ngx_stream_mieru_on_close_session;
    handler.on_protocol_error = ngx_stream_mieru_on_protocol_error;
    handler.ctx = conn;
    (void) mieru_mux_set_handler(conn->mux, &handler);

    ngx_stream_set_ctx(s, conn, ngx_stream_mieru_module);

    c->log->action = "mieru data plane";
    c->read->handler = ngx_stream_mieru_downstream_read;
    c->write->handler = ngx_stream_mieru_downstream_write;

    conn->tick.handler = ngx_stream_mieru_tick_handler;
    conn->tick.data = conn;
    conn->tick.log = c->log;

    conn->frag_timer.handler = ngx_stream_mieru_frag_timer_handler;
    conn->frag_timer.data = conn;
    conn->frag_timer.log = c->log;
    if (mscf->traffic_pattern.enabled &&
        mscf->traffic_pattern.tcp_fragment_enabled &&
        c->fd >= 0 && c->type != SOCK_DGRAM)
    {
        int nodelay = 1;
        (void) setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY,
                          &nodelay, sizeof(nodelay));
    }

    ngx_add_timer(&conn->tick, NGX_STREAM_MIERU_TICK_MS);

    /* 其他 preread 模块先行时可能已有缓冲字节（见文件头注释）。 */
    if (c->buffer != NULL && c->buffer->pos < c->buffer->last) {
        if (ngx_stream_mieru_preread_can_peek(c)) {
            c->buffer->last = c->buffer->pos;
        } else {
            int rc;

            conn->last_activity_ms = ngx_stream_mieru_monotonic_ms();
            rc = mieru_mux_input(conn->mux, c->buffer->pos,
                                 c->buffer->last - c->buffer->pos);
            c->buffer->last = c->buffer->pos;
            if (rc != MIERU_MUX_OK || mieru_mux_failed(conn->mux) ||
                conn->closing)
            {
                conn->closing = 1;
            } else if (ngx_stream_mieru_down_flush(conn) != NGX_OK) {
                conn->closing = 1;
            }
        }
    }

    /* 注册下游读事件到事件后端。普通 accepted socket 在 phase engine 首次
     * 执行时通常尚未 ready/active，仅设置 handler 不会让客户端数据到达时
     * 唤醒模块（非 deferred-accept 场景核心不会替本模块注册），必须显式
     * 调用 ngx_handle_read_event 把 fd 加入 epoll/select。 */
    if (conn->closing) {
        /* 不在 phase 检查器栈内 finalize（core 在 handler 返回后仍
         * 触碰 c），延迟到事件层拆除。 */
        ngx_post_event(c->read, &ngx_posted_events);
    } else {
        if (c->read->ready) {
            ngx_post_event(c->read, &ngx_posted_events);
        }
        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
            /* 事件注册失败：无法接收后续客户端数据，置 closing 延迟拆除。 */
            conn->closing = 1;
            ngx_post_event(c->read, &ngx_posted_events);
        }
    }

    return NGX_DONE;
}

/* mux 回调。注意：回调运行在 mieru_mux_input/tick 的调度栈内，
 * 禁止销毁 mux/会话；致命错误一律置 conn->closing，由回调返回后的
 * 事件层代码统一 teardown。 */

static int
ngx_stream_mieru_on_admit_session(mieru_mux_t *m, uint32_t sid, void *ctx)
{
    ngx_stream_mieru_conn_t *conn = ctx;
    return ngx_stream_mieru_quota_check(mieru_mux_session_user(m, sid), conn->c->log);
}

static void
ngx_stream_mieru_on_account(void *ctx, const char *user, uint64_t up, uint64_t down)
{
    ngx_stream_mieru_conn_t *conn = ctx;
    ngx_stream_mieru_quota_account(conn->c->log, user, up, down);
}

static void
ngx_stream_mieru_on_open_session(mieru_mux_t *m, uint32_t sid,
                                 const mieru_socks_request_t *req, void *ctx)
{
    ngx_stream_mieru_conn_t *conn = ctx;

    if (conn->closing) {
        return;
    }
    ngx_stream_mieru_egress_open(conn, sid, req,
                                mieru_mux_session_user(m, sid));
}

static void
ngx_stream_mieru_on_session_data(mieru_mux_t *m, uint32_t sid,
                                 const uint8_t *data, size_t len, void *ctx)
{
    ngx_stream_mieru_conn_t *conn = ctx;

    (void) m;
    if (conn->closing) {
        return;
    }
    ngx_stream_mieru_egress_session_data(conn, sid, data, len);
}

static void
ngx_stream_mieru_on_close_session(mieru_mux_t *m, uint32_t sid,
                                  uint8_t status, void *ctx)
{
    ngx_stream_mieru_conn_t *conn = ctx;

    (void) m;
    (void) status;
    ngx_stream_mieru_egress_close_session(conn, sid);
}

static void
ngx_stream_mieru_on_protocol_error(mieru_mux_t *m, void *ctx)
{
    ngx_stream_mieru_conn_t *conn = ctx;

    (void) m;
    /* 黑洞语义：静默拆除，不回任何字节。 */
    conn->closing = 1;
}

/* 把 mux 待发送 wire 增量 drain 到下行缓冲并发送；AGAIN 保留残余。
 * 仅在缓冲腾空后再 drain，天然限制驻留内存 <= 一个 down_buf。 */
ngx_int_t
ngx_stream_mieru_down_flush(ngx_stream_mieru_conn_t *conn)
{
    ngx_connection_t *c = conn->c;

    if (conn->conf->udp != NULL && c->type == SOCK_DGRAM) {
        return ngx_stream_mieru_udp_flush(conn);
    }
    if (conn->frag_timer.timer_set) {
        return NGX_OK;
    }

    for (;;) {
        if (conn->down_sent < conn->down_len) {
            ssize_t n = c->send(c, conn->down_buf + conn->down_sent,
                                conn->down_len - conn->down_sent);
            if (n > 0) {
                conn->last_activity_ms = ngx_stream_mieru_monotonic_ms();
                conn->down_sent += (size_t) n;
                continue;
            }
            if (n == NGX_AGAIN) {
                if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
                    return NGX_ERROR;
                }
                return NGX_OK;
            }
            return NGX_ERROR;
        }

        conn->down_len = conn->down_sent = 0;
        if (conn->frag_active) {
            if (conn->frag_rem > 0) {
                size_t take = conn->frag_rem;
                int sf = 0, seg_done = 0;
                int rc;

                if (take > NGX_STREAM_MIERU_DOWN_BUF_SIZE) {
                    take = NGX_STREAM_MIERU_DOWN_BUF_SIZE;
                }
                rc = mieru_mux_drain_output_segment(conn->mux, conn->down_buf,
                                                    &take, &sf, &seg_done);
                if (rc != MIERU_MUX_OK || take == 0 || !sf) {
                    return NGX_ERROR;
                }
                conn->frag_rem -= take;
                conn->down_len = take;
                conn->down_sent = 0;
                continue;
            }

            if (conn->frag_idx + 1 < conn->frag_plan.count) {
                uint16_t sleep_ms =
                    conn->frag_plan.sleep_ms[conn->frag_idx];
                conn->frag_idx++;
                conn->frag_rem = conn->frag_plan.lens[conn->frag_idx];
                if (sleep_ms > 0) {
                    ngx_add_timer(&conn->frag_timer, (ngx_msec_t) sleep_ms);
                    if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
                        return NGX_ERROR;
                    }
                    return NGX_OK;
                }
                continue;
            }

            conn->frag_active = 0;
            conn->frag_idx = 0;
            conn->frag_rem = 0;
            continue;
        }

        {
            size_t seg_len = 0;
            int should_frag = 0;

            if (mieru_mux_peek_output_segment(conn->mux, &seg_len,
                                              &should_frag) != MIERU_MUX_OK)
            {
                return NGX_OK;
            }
            if (should_frag) {
                if (mieru_tcp_fragment_build_plan(
                        &conn->conf->traffic_pattern, seg_len,
                        &conn->frag_plan) != 0)
                {
                    return NGX_ERROR;
                }
                conn->frag_active = 1;
                conn->frag_idx = 0;
                conn->frag_rem = conn->frag_plan.lens[0];
                continue;
            }
        }

        {
            size_t outlen = NGX_STREAM_MIERU_DOWN_BUF_SIZE;
            int sf = 0, seg_done = 0;
            int rc = mieru_mux_drain_output_segment(conn->mux, conn->down_buf,
                                                    &outlen, &sf, &seg_done);
            if (rc != MIERU_MUX_OK || outlen == 0) {
                return NGX_OK;
            }
            conn->down_len = outlen;
            conn->down_sent = 0;
        }
    }
}

static void
ngx_stream_mieru_downstream_read(ngx_event_t *rev)
{
    ngx_connection_t *c;
    ngx_stream_session_t *s;
    ngx_stream_mieru_conn_t *conn;
    uint8_t buf[NGX_STREAM_MIERU_RECV_BUF_SIZE];

    c = rev->data;
    s = c->data;
    conn = ngx_stream_get_module_ctx(s, ngx_stream_mieru_module);

    if (conn == NULL || conn->finalized) {
        return;
    }
    if (conn->closing || rev->timedout) {
        ngx_stream_mieru_teardown(conn);
        return;
    }

    for (;;) {
        ssize_t n;
        int rc;

        /* 上行积压门控：暂停 recv，由 upstream 写恢复后泵回
         * （TCP 背压回传客户端；代价是同连接会话队头阻塞，v1 接受）。 */
        if (ngx_stream_mieru_egress_backpressured(conn)) {
            conn->down_stalled = 1;
            break;
        }

        n = c->recv(c, buf, sizeof(buf));
        if (n == NGX_AGAIN) {
            break;
        }
        if (n == 0 || n == NGX_ERROR) {
            /* 下游 EOF/错误：关闭全部会话与 upstream，静默拆除。 */
            conn->closing = 1;
            break;
        }
        conn->last_activity_ms = ngx_stream_mieru_monotonic_ms();

        rc = mieru_mux_input(conn->mux, buf, (size_t) n);
        if (rc != MIERU_MUX_OK || mieru_mux_failed(conn->mux) ||
            conn->closing)
        {
            conn->closing = 1;
            break;
        }
        if (ngx_stream_mieru_down_flush(conn) != NGX_OK) {
            conn->closing = 1;
            break;
        }
        if (!rev->ready) {
            break;
        }
    }

    if (conn->closing) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    /* 读事件重挂失败：无法再被唤醒接收客户端数据，走安全延迟拆除。 */
    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_stream_mieru_defer_teardown(conn);
    }
}

static void
ngx_stream_mieru_downstream_write(ngx_event_t *wev)
{
    ngx_connection_t *c;
    ngx_stream_session_t *s;
    ngx_stream_mieru_conn_t *conn;

    c = wev->data;
    s = c->data;
    conn = ngx_stream_get_module_ctx(s, ngx_stream_mieru_module);

    if (conn == NULL || conn->finalized) {
        return;
    }
    if (conn->closing || wev->timedout) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    if (conn->frag_timer.timer_set) {
        if (ngx_handle_write_event(wev, 0) != NGX_OK) {
            ngx_stream_mieru_defer_teardown(conn);
        }
        return;
    }
    if (ngx_stream_mieru_down_flush(conn) != NGX_OK) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    ngx_stream_mieru_egress_pump(conn);
    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_stream_mieru_defer_teardown(conn);
    }
}

static void
ngx_stream_mieru_frag_timer_handler(ngx_event_t *ev)
{
    ngx_stream_mieru_conn_t *conn = ev->data;

    if (conn == NULL || conn->finalized) {
        return;
    }
    if (conn->closing) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    if (ngx_stream_mieru_down_flush(conn) != NGX_OK) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    ngx_stream_mieru_egress_pump(conn);
}

static void
ngx_stream_mieru_tick_handler(ngx_event_t *ev)
{
    ngx_stream_mieru_conn_t *conn = ev->data;
    uint64_t now_ms;

    if (conn->finalized) {
        return;
    }
    now_ms = ngx_stream_mieru_monotonic_ms();
    if (!conn->closing && conn->conf->tcp_idle_timeout > 0 &&
        now_ms - conn->last_activity_ms >=
            (uint64_t) conn->conf->tcp_idle_timeout)
    {
        ngx_log_error(NGX_LOG_INFO, conn->c->log, 0,
                      "mieru: TCP downstream idle timeout, closing connection");
        conn->closing = 1;
    }
    if (!conn->closing) {
        (void) mieru_mux_tick(conn->mux, now_ms);
        if (mieru_mux_failed(conn->mux)) {
            conn->closing = 1;
        }
    }
    if (conn->closing) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    if (ngx_stream_mieru_down_flush(conn) != NGX_OK) {
        ngx_stream_mieru_teardown(conn);
        return;
    }
    ngx_add_timer(&conn->tick, NGX_STREAM_MIERU_TICK_MS);
}

void
ngx_stream_mieru_teardown(ngx_stream_mieru_conn_t *conn)
{
    ngx_stream_session_t *s;

    if (conn->finalized) {
        return;
    }
    conn->finalized = 1;
    conn->closing = 1;
    s = conn->s;

    if (conn->c->type == SOCK_DGRAM) {
        if (conn->udp_cleanup != NULL) {
            conn->udp_cleanup->handler = NULL;
        }
        ngx_stream_mieru_udp_detach(conn);
    }
    if (conn->tick.timer_set) {
        ngx_del_timer(&conn->tick);
    }
    if (conn->frag_timer.timer_set) {
        ngx_del_timer(&conn->frag_timer);
    }
    ngx_stream_mieru_egress_close_all(conn);
    mieru_mux_free(conn->mux);
    conn->mux = NULL;
    free(conn->down_buf);
    conn->down_buf = NULL;
    ngx_stream_set_ctx(s, NULL, ngx_stream_mieru_module);
    free(conn);

    /* 黑洞语义：不回任何字节；NGX_STREAM_OK 仅影响访问日志状态。 */
    ngx_stream_finalize_session(s, NGX_STREAM_OK);
}

void
ngx_stream_mieru_defer_teardown(ngx_stream_mieru_conn_t *conn)
{
    /* mux 回调栈内（on_open_session 同步拨号 NGX_OK 路径等）检测到致命
     * 错误时调用：仅置 closing 并投递下游读事件，由事件层顶层派发
     * downstream_read 时执行 teardown。回调栈内绝不同步 mieru_mux_free()/
     * teardown——否则回调返回后外层 notify_session 继续访问已释放的
     * entry/m 形成 UAF（见 mieru_mux.h 回调契约）。
     * ngx_post_event 对已投递事件去重，幂等。 */
    conn->closing = 1;
    ngx_post_event(conn->c->read, &ngx_posted_events);
}
