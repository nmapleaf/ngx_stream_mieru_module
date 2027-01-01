/* nginx 胶水层（src/ngx_stream_mieru_module.c + src/mieru_egress_ngx.c）
 * 的 stub 单测：以最小 nginx stub 驱动模块全生命周期——指令解析、
 * merge 构件、reload 周期、init_process 校验、preread 接管、黄金线序
 * 数据面（直连/解析/拒绝/关闭/背压/黑洞）。
 * 时钟经 --wrap 固定到黄金向量的 unix_sec，使 AEAD 密钥窗可复现。
 * main() 返回非零即失败。 */
/* 特性宏必须在任何系统头之前定义：CLOCK_MONOTONIC、in6addr_loopback、
 * getsockopt 等需要 _GNU_SOURCE/_POSIX_C_SOURCE，而本文件先于 ngx_stub.h
 * 拉入了 <stdio.h>/<string.h>，glibc 会在首次包含时锁定特性集。 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <string.h>

#include "nginx_stub/ngx_stub.h"

#include "../src/mieru_key.h"
#include "../src/mieru_user.h"
#include "../src/ngx_stream_mieru_module.h"

#include "vectors/stream_vectors.c"

#define MOD_IDX 0
#define CORE_IDX 1

static int failures = 0;

static void check_int(const char *name, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld want %ld\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_true(const char *name, int cond) {
    check_int(name, cond != 0, 1);
}

static void check_mem(const char *name, const uint8_t *got,
                      const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        printf("FAIL %s: memcmp mismatch (%zu bytes)\n", name, len);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_log_contains(const char *name, const char *needle) {
    if (strstr(ngx_stub_last_log, needle) == NULL) {
        printf("FAIL %s: log \"%s\" lacks \"%s\"\n", name,
               ngx_stub_last_log, needle);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

/* ---------------- 时钟/系统调用 wrap ---------------- */

static int fake_clocks_enabled;
static time_t fake_wall_sec;
static uint64_t fake_mono_ms;

time_t __real_time(time_t *timer);
int __real_timespec_get(struct timespec *ts, int base);
int __real_clock_gettime(clockid_t clock_id, struct timespec *ts);
int __real_getsockopt(int fd, int level, int optname, void *optval,
                      socklen_t *optlen);

time_t __wrap_time(time_t *timer) {
    if (!fake_clocks_enabled) {
        return __real_time(timer);
    }
    if (timer != NULL) {
        *timer = fake_wall_sec;
    }
    return fake_wall_sec;
}

int __wrap_timespec_get(struct timespec *ts, int base) {
    if (!fake_clocks_enabled) {
        return __real_timespec_get(ts, base);
    }
    if (ts == NULL || base != TIME_UTC) {
        return 0;
    }
    ts->tv_sec = fake_wall_sec;
    ts->tv_nsec = 0;
    return TIME_UTC;
}

int __wrap_clock_gettime(clockid_t clock_id, struct timespec *ts) {
    if (!fake_clocks_enabled) {
        return __real_clock_gettime(clock_id, ts);
    }
    if (ts == NULL) {
        return -1;
    }
    if (clock_id == CLOCK_MONOTONIC) {
        ts->tv_sec = (time_t) (fake_mono_ms / 1000);
        ts->tv_nsec = (long) (fake_mono_ms % 1000) * 1000000L;
        return 0;
    }
    ts->tv_sec = fake_wall_sec;
    ts->tv_nsec = 0;
    return 0;
}

int __wrap_getsockopt(int fd, int level, int optname, void *optval,
                      socklen_t *optlen) {
    if (level == SOL_SOCKET && optname == SO_ERROR &&
        optval != NULL && optlen != NULL && *optlen >= (socklen_t) sizeof(int))
    {
        *(int *) optval = ngx_stub_so_error;
        *optlen = sizeof(int);
        return 0;
    }
    return __real_getsockopt(fd, level, optname, optval, optlen);
}

static void set_fake_clocks(uint64_t wall_sec, uint64_t mono_ms) {
    fake_wall_sec = (time_t) wall_sec;
    fake_mono_ms = mono_ms;
    fake_clocks_enabled = 1;
}

static void clear_fake_clocks(void) { fake_clocks_enabled = 0; }

static int udp_write_stall;
static size_t udp_write_short;
ptrdiff_t __real_mieru_usession_write(mieru_usession_t *, const uint8_t *, size_t, int64_t);
ptrdiff_t __wrap_mieru_usession_write(mieru_usession_t *s, const uint8_t *data,
    size_t len, int64_t now)
{
    if (udp_write_stall) {
        return MIERU_USESSION_EAGAIN;
    }
    if (udp_write_short != 0 && len > udp_write_short) {
        len = udp_write_short;
        udp_write_short = 0;
        udp_write_stall = 1;
    }
    return __real_mieru_usession_write(s, data, len, now);
}

static size_t udp_input_calls;
static int64_t udp_input_now;
static uint64_t udp_input_wall;
static mieru_packet_t *udp_input_packet;
static mieru_packet_addr_t udp_input_addr;
extern int ngx_stream_mieru_udp_uapp_alloc_fail;
int __real_mieru_packet_input(mieru_packet_t *, const uint8_t *, size_t,
    const mieru_packet_addr_t *, int64_t, uint64_t);
int __wrap_mieru_packet_input(mieru_packet_t *pk, const uint8_t *data, size_t len,
    const mieru_packet_addr_t *addr, int64_t now, uint64_t wall)
{
    udp_input_calls++;
    udp_input_now = now;
    udp_input_wall = wall;
    udp_input_packet = pk;
    udp_input_addr = *addr;
    return __real_mieru_packet_input(pk, data, len, addr, now, wall);
}

/* ---------------- 配置夹具 ---------------- */

typedef struct {
    ngx_pool_t *pool;
    ngx_log_t log;
    ngx_cycle_t cycle;
    ngx_conf_t cf;
    ngx_core_conf_t ccf;
    void *core_conf_ctx[1];
    ngx_stream_conf_ctx_t stream_ctx;
    void *main_confs[2];
    void *srv_confs[2];
    void *main_conf;
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_core_srv_conf_t config_cscf;
    ngx_stream_mieru_srv_conf_t *prev;
    ngx_stream_mieru_srv_conf_t *conf;
} conf_fxt_t;

static ngx_stream_module_t *module_ctx(void) {
    return (ngx_stream_module_t *) ngx_stream_mieru_module.ctx;
}

static void conf_fxt_init(conf_fxt_t *f) {
    ngx_stream_core_srv_conf_t **cscfp;
    ngx_uint_t i;

    memset(f, 0, sizeof(*f));
    f->pool = ngx_create_pool(0);
    f->log.log_level = NGX_LOG_DEBUG;
    f->log.action = "test";
    f->cycle.pool = f->pool;
    f->cycle.log = &f->log;
    f->ccf.worker_processes = 1;
    f->core_conf_ctx[0] = &f->ccf;
    f->cycle.conf_ctx = (void ****) f->core_conf_ctx;
    if (ngx_list_init(&f->cycle.shared_memory, f->pool, 1,
                      sizeof(ngx_shm_zone_t)) != NGX_OK)
    {
        fprintf(stderr, "conf_fxt_init: shared memory list init failed\n");
    }
    ngx_cycle = &f->cycle;

    ngx_stream_mieru_module.ctx_index = MOD_IDX;
    ngx_stream_core_module.ctx_index = CORE_IDX;

    f->cf.pool = f->pool;
    f->cf.cycle = &f->cycle;
    f->cf.log = &f->log;
    f->cf.ctx = &f->stream_ctx;
    f->cycle.stream_ctx = &f->stream_ctx;
    f->cf.args = NULL;

    f->cmcf = ngx_pcalloc(f->pool, sizeof(*f->cmcf));
    f->cmcf->servers = *ngx_array_create(
        f->pool, 1, sizeof(ngx_stream_core_srv_conf_t *));
    for (i = 0; i <= (ngx_uint_t) NGX_STREAM_LOG_PHASE; i++) {
        ngx_array_t *a = ngx_array_create(f->pool, 1,
                                          sizeof(ngx_stream_handler_pt));
        f->cmcf->phases[i].handlers = *a;
    }

    f->main_conf = module_ctx()->create_main_conf(&f->cf);
    f->prev = module_ctx()->create_srv_conf(&f->cf);
    f->conf = module_ctx()->create_srv_conf(&f->cf);

    f->main_confs[CORE_IDX] = f->cmcf;
    f->main_confs[MOD_IDX] = f->main_conf;
    f->srv_confs[CORE_IDX] = &f->config_cscf;
    f->srv_confs[MOD_IDX] = f->conf;
    f->stream_ctx.main_conf = f->main_confs;
    f->stream_ctx.srv_conf = f->srv_confs;
    f->config_cscf.ctx = &f->stream_ctx;
    cscfp = ngx_array_push(&f->cmcf->servers);
    *cscfp = &f->config_cscf;
}

static void conf_fxt_destroy(conf_fxt_t *f) {
    ngx_destroy_pool(f->pool);
    ngx_cycle = NULL;
}

/* 以指令名查找并执行 handler。arg2 可为 NULL（单参数指令）。 */
static char *conf_directive(conf_fxt_t *f, void *conf, const char *name,
                            const char *arg1, const char *arg2) {
    ngx_command_t *cmds = ngx_stream_mieru_module.commands;
    ngx_command_t *cmd;

    for (cmd = cmds; cmd->name.len != 0; cmd++) {
        if (cmd->name.len == strlen(name) &&
            memcmp(cmd->name.data, name, cmd->name.len) == 0)
        {
            break;
        }
    }
    if (cmd->name.len == 0) {
        return (char *) "test bug: unknown directive";
    }

    {
        ngx_str_t args[3];
        ngx_uint_t nargs = arg2 != NULL ? 3 : 2;
        ngx_array_t arr;
        const char *srcs[3];
        ngx_uint_t k;

        srcs[0] = name;
        srcs[1] = arg1;
        srcs[2] = arg2;
        /* 真实 nginx 的 cf->args 在 cycle pool 分配（可写）；指令回调会覆写
         * 口令字节（明文清除）。这里把参数复制到可写 pool 内存，避免向
         * 只读字符串字面量写入触发段错误。 */
        args[0].data = (u_char *) name;
        args[0].len = strlen(name);
        for (k = 0; k < nargs; k++) {
            size_t l = strlen(srcs[k]);
            args[k].data = ngx_pnalloc(f->pool, l + 1);
            if (args[k].data == NULL) {
                return (char *) "test bug: pool alloc";
            }
            ngx_memcpy(args[k].data, srcs[k], l);
            args[k].data[l] = '\0';
            args[k].len = l;
        }
        memset(&arr, 0, sizeof(arr));
        arr.elts = args;
        arr.nelts = nargs;
        arr.size = sizeof(ngx_str_t);
        arr.nalloc = nargs;
        arr.pool = f->pool;
        f->cf.args = &arr;
        return cmd->set(&f->cf, cmd, conf);
    }
}

/* Arbitrary-arity mieru_user callback, with the real password wipe invariant. */
static char *conf_userv(conf_fxt_t *f, const char **tokens, size_t n) {
    ngx_command_t *cmd = ngx_stream_mieru_module.commands;
    ngx_array_t *args = ngx_array_create(f->pool, (ngx_uint_t)n + 1, sizeof(ngx_str_t));
    ngx_str_t *v;
    size_t i;
    char *rc;
    while (strcmp((const char *) cmd->name.data, "mieru_user")) ++cmd;
    check_true("quota config: arbitrary arity flag", (cmd->type & NGX_CONF_1MORE) != 0);
    for (i = 0; i <= n; ++i) {
        const char *s = i ? tokens[i - 1] : "mieru_user";
        v = ngx_array_push(args);
        v->len = strlen(s);
        v->data = ngx_pnalloc(f->pool, v->len + 1);
        memcpy(v->data, s, v->len + 1);
    }
    f->cf.args = args;
    rc = cmd->set(&f->cf, cmd, f->conf);
    v = args->elts;
    for (i = 1; i <= n; ++i) {
        if (v[i].len > 9 && !memcmp(v[i].data, "password=", 9)) {
            size_t j;
            int wiped = 1;
            for (j = 9; j < v[i].len; ++j) wiped &= v[i].data[j] == 0;
            check_true("quota config: password wiped", wiped);
        }
    }
    return rc;
}

static void conf_fixture_user(conf_fxt_t *f, const char *user, const char *pass,
                              int quota) {
    /* Data-plane fixtures intentionally dial loopback upstreams. */
    const char *tokens[] = {user, pass, "allow_loopback_ip", "quota_days=1", "quota_mb=1"};
    check_true("quota fixture: parse user", conf_userv(f, tokens, quota ? 5 : 3) == NGX_CONF_OK);
}

static char *conf_merge(conf_fxt_t *f) {
    return module_ctx()->merge_srv_conf(&f->cf, f->prev, f->conf);
}

static char *conf_init_main(conf_fxt_t *f) {
    return module_ctx()->init_main_conf(&f->cf, f->main_conf);
}

static ngx_int_t conf_postconfiguration(conf_fxt_t *f,
                                        ngx_cycle_t *old_cycle) {
    ngx_int_t rc;

    if (conf_init_main(f) != NGX_CONF_OK) {
        return NGX_ERROR;
    }
    rc = module_ctx()->postconfiguration(&f->cf);
    if (rc != NGX_OK) {
        return rc;
    }
    if (f->ccf.worker_processes == NGX_CONF_UNSET) {
        f->ccf.worker_processes = 1;
    }
    rc = ngx_stub_shared_memory_init(&f->cycle, old_cycle);
    if (rc != NGX_OK) {
        return rc;
    }
    return ngx_stream_mieru_module.init_module == NULL ? NGX_OK
           : ngx_stream_mieru_module.init_module(&f->cycle);
}

static size_t conf_replay_shm_size(conf_fxt_t *f) {
    ngx_command_t *cmd;

    for (cmd = ngx_stream_mieru_module.commands; cmd->name.len != 0; cmd++) {
        if (cmd->name.len == sizeof("mieru_replay_shm_size") - 1 &&
            ngx_memcmp(cmd->name.data, "mieru_replay_shm_size",
                       sizeof("mieru_replay_shm_size") - 1) == 0)
        {
            return *(size_t *) ((u_char *) f->main_conf + cmd->offset);
        }
    }
    return 0;
}

/* ---------------- 测试：指令与 merge ---------------- */

static void test_conf_defaults(void) {
    conf_fxt_t f;
    char *rc;

    conf_fxt_init(&f);
    rc = conf_merge(&f);
    check_true("defaults: merge ok", rc == NGX_CONF_OK);
    check_true("defaults: main init ok", conf_init_main(&f) == NGX_CONF_OK);
    check_int("defaults: replay shm 64m", (long) conf_replay_shm_size(&f),
              64L * 1024L * 1024L);
    check_int("defaults: enable off", f.conf->enable, 0);
    check_int("defaults: mtu 1400", (long) f.conf->mtu, 1400);
    check_int("defaults: hint off", f.conf->user_hint_mandatory, 0);
    check_int("defaults: egress allow", f.conf->egress_default, 0);
    check_true("defaults: no user table", f.conf->user_table == NULL);
    check_true("defaults: no egress", f.conf->egress == NULL);
    conf_fxt_destroy(&f);
}

static void test_conf_replay_shm_size(void) {
    conf_fxt_t f;

    conf_fxt_init(&f);
    check_true("replay shm: 1m directive accepted",
               conf_directive(&f, f.main_conf, "mieru_replay_shm_size",
                              "1m", NULL) == NGX_CONF_OK);
    check_true("replay shm: 1m init accepted",
               conf_init_main(&f) == NGX_CONF_OK);
    check_int("replay shm: explicit 1m stored",
              (long) conf_replay_shm_size(&f), 1024L * 1024L);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("replay shm: sub-min directive parsed",
               conf_directive(&f, f.main_conf, "mieru_replay_shm_size",
                              "512k", NULL) == NGX_CONF_OK);
    ngx_stub_log_clear();
    check_true("replay shm: sub-min rejected",
               conf_init_main(&f) == NGX_CONF_ERROR);
    check_log_contains("replay shm: sub-min message", "at least 1m");
    conf_fxt_destroy(&f);
}

static void test_conf_users(void) {
    conf_fxt_t f;
    char *rc;
    ngx_stream_mieru_user_pair_t *pairs;
    uint8_t expect_hash[MIERU_SHA256_LEN];
    size_t i;
    int hashed_ok;

    conf_fxt_init(&f);
    check_true("users: mieru on ok",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("users: alice ok",
               conf_directive(&f, f.conf, "mieru_user", "name=alice",
                              "password=s3cret") == NGX_CONF_OK);
    check_true("users: bob reversed kv ok",
               conf_directive(&f, f.conf, "mieru_user", "password=hunter2",
                              "name=bob") == NGX_CONF_OK);

    pairs = f.conf->users->elts;
    /* 指令回调立即哈希：pair->password 存 32 字节哈希，非明文。 */
    check_int("users: password is hash len",
              (long) pairs[0].password.len, MIERU_SHA256_LEN);
    mieru_hash_password("alice", "s3cret", expect_hash);
    hashed_ok = pairs[0].password.data != NULL &&
        ngx_memcmp(pairs[0].password.data, expect_hash, MIERU_SHA256_LEN) == 0;
    check_true("users: password hash matches", hashed_ok);
    mieru_hash_password("bob", "hunter2", expect_hash);
    hashed_ok = pairs[1].password.data != NULL &&
        ngx_memcmp(pairs[1].password.data, expect_hash, MIERU_SHA256_LEN) == 0;
    check_true("users: bob hash matches", hashed_ok);
    (void) i;

    ngx_stub_log_clear();
    rc = conf_merge(&f);
    check_true("users: merge ok", rc == NGX_CONF_OK);
    check_true("users: table built", f.conf->user_table != NULL);
    check_int("users: table size", (long) f.conf->user_table->n, 2);
    check_true("users: egress built", f.conf->egress != NULL);
    /* merge 不再清零 pair（其中只有哈希，非明文）。 */
    check_int("users: password hash survives merge",
              (long) pairs[0].password.len, MIERU_SHA256_LEN);
    conf_fxt_destroy(&f);
}

static void test_conf_user_errors(void) {
    conf_fxt_t f;

    conf_fxt_init(&f);
    ngx_stub_log_clear();
    check_true("user err: on ok",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("user err: merge w/o user fails",
               conf_merge(&f) == NGX_CONF_ERROR);
    check_log_contains("user err: no user msg", "no mieru_user");
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("user err: missing password",
               conf_directive(&f, f.conf, "mieru_user", "name=alice",
                              "password=") == NGX_CONF_ERROR);
    check_log_contains("user err: password msg", "password=");
    check_true("user err: bad key",
               conf_directive(&f, f.conf, "mieru_user", "user=alice",
                              "password=x") == NGX_CONF_ERROR);
    check_log_contains("user err: bad key msg", "invalid parameter");
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("user err: alice1 ok",
               conf_directive(&f, f.conf, "mieru_user", "name=alice",
                              "password=x") == NGX_CONF_OK);
    check_true("user err: dup alice",
               conf_directive(&f, f.conf, "mieru_user", "name=alice",
                              "password=y") == NGX_CONF_ERROR);
    check_log_contains("user err: dup msg", "duplicate mieru_user");
    conf_fxt_destroy(&f);
}

static void test_conf_mtu(void) {
    conf_fxt_t f;

    conf_fxt_init(&f);
    check_true("mtu: on",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("mtu: user",
               conf_directive(&f, f.conf, "mieru_user", "name=a",
                              "password=b") == NGX_CONF_OK);
    check_true("mtu: 1500 set",
               conf_directive(&f, f.conf, "mieru_mtu", "1500", NULL) ==
                   NGX_CONF_OK);
    check_true("mtu: merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_int("mtu: value 1500", (long) f.conf->mtu, 1500);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("mtu: 2k set",
               conf_directive(&f, f.conf, "mieru_mtu", "2k", NULL) ==
                   NGX_CONF_OK);
    check_true("mtu: 2k merge (disabled)", conf_merge(&f) == NGX_CONF_OK);
    check_int("mtu: 2k value", (long) f.conf->mtu, 2048);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("mtu: on2",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("mtu: user2",
               conf_directive(&f, f.conf, "mieru_user", "name=a",
                              "password=b") == NGX_CONF_OK);
    check_true("mtu: 0 set",
               conf_directive(&f, f.conf, "mieru_mtu", "0", NULL) ==
                   NGX_CONF_OK);
    ngx_stub_log_clear();
    check_true("mtu: 0 rejected at merge", conf_merge(&f) == NGX_CONF_ERROR);
    check_log_contains("mtu: 0 msg", "mieru_mtu");
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("mtu: on3",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("mtu: user3",
               conf_directive(&f, f.conf, "mieru_user", "name=a",
                              "password=b") == NGX_CONF_OK);
    check_true("mtu: 70000 set",
               conf_directive(&f, f.conf, "mieru_mtu", "70000", NULL) ==
                   NGX_CONF_OK);
    check_true("mtu: 70000 rejected at merge",
               conf_merge(&f) == NGX_CONF_ERROR);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("mtu: bogus rejected",
               conf_directive(&f, f.conf, "mieru_mtu", "abc", NULL) ==
                   NGX_CONF_ERROR);
    conf_fxt_destroy(&f);
}

static void test_conf_tcp_idle_timeout(void) {
    static const char *const below[] = {
        "1s", "59s", "59999ms", "59"
    };
    static const char *const invalid[] = {
        "off", "-1", "abc", "1x", "1m1h", "1s2m", "", "m", "ms"
    };
    static const struct {
        const char *text;
        ngx_msec_t expected;
    } valid[] = {
        {"0", 0},
        {"60s", 60000},
        {"5m", 300000},
        {"60", 60000},
        {"59999", 59999000},
        {"60000ms", 60000},
        {"1m30s", 90000},
        {"1m 30s", 90000},
        {"1h", 3600000},
        {"1d", 86400000}
    };
    conf_fxt_t f;
    size_t i;

    conf_fxt_init(&f);
    check_true("idle cfg: default merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("idle cfg: default 0", (long) f.conf->tcp_idle_timeout, 0);
    conf_fxt_destroy(&f);

    for (i = 0; i < sizeof(below) / sizeof(below[0]); ++i) {
        conf_fxt_init(&f);
        check_true("idle cfg: below parse",
                   conf_directive(&f, f.conf, "mieru_tcp_idle_timeout",
                                  below[i], NULL) == NGX_CONF_OK);
        ngx_stub_log_clear();
        check_true("idle cfg: below rejected",
                   conf_merge(&f) == NGX_CONF_ERROR);
        check_log_contains("idle cfg: below msg", "mieru_tcp_idle_timeout");
        conf_fxt_destroy(&f);
    }

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        char *rc;
        conf_fxt_init(&f);
        rc = conf_directive(&f, f.conf, "mieru_tcp_idle_timeout",
                            invalid[i], NULL);
        check_true("idle cfg: invalid rejected",
                   rc != NULL && rc != NGX_CONF_ERROR &&
                   strcmp(rc, "invalid value") == 0);
        conf_fxt_destroy(&f);
    }

    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
        conf_fxt_init(&f);
        check_true("idle cfg: valid parse",
                   conf_directive(&f, f.conf, "mieru_tcp_idle_timeout",
                                  valid[i].text, NULL) == NGX_CONF_OK);
        check_true("idle cfg: valid merge", conf_merge(&f) == NGX_CONF_OK);
        check_int("idle cfg: valid value",
                  (long) f.conf->tcp_idle_timeout,
                  (long) valid[i].expected);
        conf_fxt_destroy(&f);
    }

    conf_fxt_init(&f);
    check_true("idle cfg: duplicate setup",
               conf_directive(&f, f.conf, "mieru_tcp_idle_timeout",
                              "60s", NULL) == NGX_CONF_OK);
    check_true("idle cfg: duplicate rejected",
               strcmp(conf_directive(&f, f.conf, "mieru_tcp_idle_timeout",
                                     "5m", NULL), "is duplicate") == 0);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("idle cfg: stream set",
               conf_directive(&f, f.prev, "mieru_tcp_idle_timeout",
                              "60s", NULL) == NGX_CONF_OK);
    check_true("idle cfg: stream inherit merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("idle cfg: stream inherited",
              (long) f.conf->tcp_idle_timeout, 60000);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("idle cfg: override stream set",
               conf_directive(&f, f.prev, "mieru_tcp_idle_timeout",
                              "60s", NULL) == NGX_CONF_OK);
    check_true("idle cfg: override server set",
               conf_directive(&f, f.conf, "mieru_tcp_idle_timeout",
                              "5m", NULL) == NGX_CONF_OK);
    check_true("idle cfg: override merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("idle cfg: override value",
              (long) f.conf->tcp_idle_timeout, 300000);
    conf_fxt_destroy(&f);
}

static void test_conf_egress(void) {
    conf_fxt_t f;
    mieru_socks_request_t req;
    mieru_egress_decision_t dec;

    conf_fxt_init(&f);
    check_true("egress: on",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("egress: user",
               conf_directive(&f, f.conf, "mieru_user", "name=a",
                              "password=b") == NGX_CONF_OK);
    check_true("egress: deny cidr ok",
               conf_directive(&f, f.conf, "mieru_egress_deny", "cidr",
                              "10.0.0.0/8") == NGX_CONF_OK);
    check_true("egress: deny domain ok",
               conf_directive(&f, f.conf, "mieru_egress_deny", "domain",
                              "example.com") == NGX_CONF_OK);
    check_true("egress: default deny ok",
               conf_directive(&f, f.conf, "mieru_egress_default", "deny",
                              NULL) == NGX_CONF_OK);
    check_true("egress: merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_true("egress: policy built", f.conf->egress != NULL);

    memset(&req, 0, sizeof(req));
    req.cmd = MIERU_SOCKS_CMD_CONNECT;
    req.atyp = MIERU_ADDR_IPV4;
    memcpy(req.host, "10.1.2.3", 9);
    req.host_len = 9;
    req.port = 80;
    mieru_egress_decide(f.conf->egress, &req, 1, &dec);
    check_int("egress: cidr denied", dec.action, MIERU_EGRESS_REJECT);

    memcpy(req.host, "192.168.1.1", 12);
    req.host_len = 12;
    mieru_egress_decide(f.conf->egress, &req, 1, &dec);
    check_int("egress: default deny hits", dec.action, MIERU_EGRESS_REJECT);

    req.atyp = MIERU_ADDR_DOMAIN;
    memcpy(req.host, "a.example.com", 13);
    req.host_len = 13;
    mieru_egress_decide(f.conf->egress, &req, 1, &dec);
    check_int("egress: domain suffix denied", dec.action,
              MIERU_EGRESS_REJECT);
    conf_fxt_destroy(&f);

    /* 解析错误面 */
    conf_fxt_init(&f);
    check_true("egress: bad kind",
               conf_directive(&f, f.conf, "mieru_egress_deny", "addr",
                              "10.0.0.0/8") == NGX_CONF_ERROR);
    check_log_contains("egress: bad kind msg", "cidr");
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("egress: on2",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("egress: user2",
               conf_directive(&f, f.conf, "mieru_user", "name=a",
                              "password=b") == NGX_CONF_OK);
    check_true("egress: bad cidr accepted at directive",
               conf_directive(&f, f.conf, "mieru_egress_deny", "cidr",
                              "999.0.0.0/8") == NGX_CONF_OK);
    ngx_stub_log_clear();
    check_true("egress: bad cidr rejected at merge",
               conf_merge(&f) == NGX_CONF_ERROR);
    check_log_contains("egress: bad cidr msg", "mieru_egress_deny");
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("egress: on3",
               conf_directive(&f, f.conf, "mieru", "on", NULL) ==
                   NGX_CONF_OK);
    check_true("egress: user3",
               conf_directive(&f, f.conf, "mieru_user", "name=a",
                              "password=b") == NGX_CONF_OK);
    check_true("egress: bad domain accepted at directive",
               conf_directive(&f, f.conf, "mieru_egress_deny", "domain",
                              ".example.com") == NGX_CONF_OK);
    check_true("egress: bad domain rejected at merge",
               conf_merge(&f) == NGX_CONF_ERROR);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_true("egress: bad default",
               conf_directive(&f, f.conf, "mieru_egress_default", "maybe",
                              NULL) == NGX_CONF_ERROR);
    check_true("egress: default allow ok",
               conf_directive(&f, f.conf, "mieru_egress_default", "allow",
                              NULL) == NGX_CONF_OK);
    check_true("egress: dup default",
               conf_directive(&f, f.conf, "mieru_egress_default", "deny",
                              NULL) != NGX_CONF_OK);
    conf_fxt_destroy(&f);
}

static void test_conf_disabled_wipes_password(void) {
    conf_fxt_t f;
    ngx_stream_mieru_user_pair_t *pairs;
    uint8_t expect_hash[MIERU_SHA256_LEN];
    int hashed_ok;

    conf_fxt_init(&f);
    check_true("disabled: user ok",
               conf_directive(&f, f.conf, "mieru_user", "name=alice",
                              "password=s3cret") == NGX_CONF_OK);
    pairs = f.conf->users->elts;
    /* 即便 mieru off，指令回调仍立即哈希并存哈希、清除明文。 */
    check_int("disabled: password is hash len",
              (long) pairs[0].password.len, MIERU_SHA256_LEN);
    mieru_hash_password("alice", "s3cret", expect_hash);
    hashed_ok = pairs[0].password.data != NULL &&
        ngx_memcmp(pairs[0].password.data, expect_hash, MIERU_SHA256_LEN) == 0;
    check_true("disabled: password hash matches", hashed_ok);
    check_true("disabled: merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_true("disabled: no table", f.conf->user_table == NULL);
    conf_fxt_destroy(&f);
}

/* 明文在指令回调中即清除：用可写缓冲构造 password= 参数，验证回调返回后
 * 口令字节已全部清零（cf->pool 内的原始参数不再常驻明文）。 */
static void test_conf_password_plaintext_wiped(void) {
    conf_fxt_t f;
    ngx_command_t *cmds, *cmd;
    ngx_str_t args[3];
    ngx_array_t arr;
    char name_buf[32];
    char *pw_buf;
    size_t i;
    int wiped;
    ngx_stream_mieru_user_pair_t *pairs;

    conf_fxt_init(&f);

    cmds = ngx_stream_mieru_module.commands;
    for (cmd = cmds; cmd->name.len != 0; cmd++) {
        if (cmd->name.len == 10 &&
            ngx_memcmp(cmd->name.data, "mieru_user", 10) == 0)
        {
            break;
        }
    }
    check_true("wipe: directive found", cmd->name.len != 0);

    /* 可写缓冲：复制 “name=alice” 与 “password=s3cret” 到堆/pool。 */
    snprintf(name_buf, sizeof(name_buf), "name=alice");
    pw_buf = malloc(32);
    check_true("wipe: pw buf alloc", pw_buf != NULL);
    snprintf(pw_buf, 32, "password=s3cret");

    args[0].data = (u_char *) "mieru_user";
    args[0].len = 10;
    args[1].data = (u_char *) name_buf;
    args[1].len = strlen(name_buf);
    args[2].data = (u_char *) pw_buf;
    args[2].len = strlen(pw_buf);
    memset(&arr, 0, sizeof(arr));
    arr.elts = args;
    arr.nelts = 3;
    arr.size = sizeof(ngx_str_t);
    arr.nalloc = 3;
    arr.pool = f.pool;
    f.cf.args = &arr;
    check_true("wipe: directive ok",
               cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_OK);

    /* 原参数 “password=s3cret” 的口令部分（0x73 0x33 ...）应已清零。 */
    wiped = 1;
    for (i = 9; i < strlen("password=s3cret"); i++) {
        if (pw_buf[i] != 0) {
            wiped = 0;
            break;
        }
    }
    check_true("wipe: original plaintext zeroed", wiped);
    /* “password=” 前缀仍保留（只清除口令字节）。 */
    check_true("wipe: prefix intact",
               ngx_memcmp(pw_buf, "password=", 9) == 0);

    pairs = f.conf->users->elts;
    check_int("wipe: pair hash len", (long) pairs[0].password.len,
              MIERU_SHA256_LEN);
    free(pw_buf);
    conf_fxt_destroy(&f);
}

/* 修复轮 2 Major 1：所有失败路径都清除口令明文字节。
 * 验证 password= 后跟非法 key、空 name、超长 name、重复用户等场景下，
 * 口令字节在指令回调返回前已被清零（旧代码在这些路径直接 return
 * NGX_CONF_ERROR，明文残留 cf->pool 直到 pool 销毁）。 */
static void test_conf_password_wiped_on_failure(void)
{
    ngx_command_t *cmds, *cmd;
    ngx_str_t args[3];
    ngx_array_t arr;
    char *pw_buf;
    int wiped, i;
    static const char pw_plain[] = "password=s3cret";
    size_t pw_total = sizeof(pw_plain) - 1;

    /* Find mieru_user command */
    cmds = ngx_stream_mieru_module.commands;
    for (cmd = cmds; cmd->name.len != 0; cmd++) {
        if (cmd->name.len == 10 &&
            ngx_memcmp(cmd->name.data, "mieru_user", 10) == 0)
            break;
    }

    /* Case 1: password= followed by invalid key (foo=bar) */
    {
        conf_fxt_t f;
        conf_fxt_init(&f);
        pw_buf = malloc(32);
        snprintf(pw_buf, 32, "password=s3cret");
        args[0].data = (u_char *) "mieru_user"; args[0].len = 10;
        args[1].data = (u_char *) pw_buf; args[1].len = strlen(pw_buf);
        args[2].data = (u_char *) "foo=bar"; args[2].len = 7;
        memset(&arr, 0, sizeof(arr));
        arr.elts = args; arr.nelts = 3; arr.size = sizeof(ngx_str_t);
        arr.nalloc = 3; arr.pool = f.pool;
        f.cf.args = &arr;
        check_true("wipe-fail: invalid key returns error",
                   cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_ERROR);
        wiped = 1;
        for (i = 9; i < (int) pw_total; i++) {
            if (pw_buf[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: password zeroed on invalid key", wiped);
        free(pw_buf);
        conf_fxt_destroy(&f);
    }

    /* Case 2: empty name (no name= provided, only password=) */
    {
        conf_fxt_t f;
        conf_fxt_init(&f);
        pw_buf = malloc(32);
        snprintf(pw_buf, 32, "password=s3cret");
        args[0].data = (u_char *) "mieru_user"; args[0].len = 10;
        args[1].data = (u_char *) pw_buf; args[1].len = strlen(pw_buf);
        memset(&arr, 0, sizeof(arr));
        arr.elts = args; arr.nelts = 2; arr.size = sizeof(ngx_str_t);
        arr.nalloc = 2; arr.pool = f.pool;
        f.cf.args = &arr;
        check_true("wipe-fail: empty name returns error",
                   cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_ERROR);
        wiped = 1;
        for (i = 9; i < (int) pw_total; i++) {
            if (pw_buf[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: password zeroed on empty name", wiped);
        free(pw_buf);
        conf_fxt_destroy(&f);
    }

    /* Case 3: too-long name (65 chars > MIERU_MAX_USERNAME_LEN=64) + password */
    {
        conf_fxt_t f;
        char name_arg[80];
        conf_fxt_init(&f);
        memcpy(name_arg, "name=", 5);
        memset(name_arg + 5, 'a', 65);
        name_arg[70] = '\0';
        pw_buf = malloc(32);
        snprintf(pw_buf, 32, "password=s3cret");
        args[0].data = (u_char *) "mieru_user"; args[0].len = 10;
        args[1].data = (u_char *) name_arg; args[1].len = strlen(name_arg);
        args[2].data = (u_char *) pw_buf; args[2].len = strlen(pw_buf);
        memset(&arr, 0, sizeof(arr));
        arr.elts = args; arr.nelts = 3; arr.size = sizeof(ngx_str_t);
        arr.nalloc = 3; arr.pool = f.pool;
        f.cf.args = &arr;
        check_true("wipe-fail: long name returns error",
                   cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_ERROR);
        wiped = 1;
        for (i = 9; i < (int) pw_total; i++) {
            if (pw_buf[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: password zeroed on long name", wiped);
        free(pw_buf);
        conf_fxt_destroy(&f);
    }

    /* Case 4: duplicate user (first succeeds, second fails) */
    {
        conf_fxt_t f;
        conf_fxt_init(&f);
        /* First: successfully add alice with password=first */
        check_true("wipe-fail: first alice ok",
                   conf_directive(&f, f.conf, "mieru_user", "name=alice",
                                  "password=first") == NGX_CONF_OK);
        /* Second: duplicate alice with different password (writable buf) */
        pw_buf = malloc(32);
        snprintf(pw_buf, 32, "password=duppw");
        args[0].data = (u_char *) "mieru_user"; args[0].len = 10;
        args[1].data = (u_char *) "name=alice"; args[1].len = 10;
        args[2].data = (u_char *) pw_buf; args[2].len = strlen(pw_buf);
        memset(&arr, 0, sizeof(arr));
        arr.elts = args; arr.nelts = 3; arr.size = sizeof(ngx_str_t);
        arr.nalloc = 3; arr.pool = f.pool;
        f.cf.args = &arr;
        check_true("wipe-fail: dup alice returns error",
                   cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_ERROR);
        /* "password=duppw" 的口令部分 (offset 9..15) 应已清零 */
        wiped = 1;
        for (i = 9; i < (int) strlen("password=duppw"); i++) {
            if (pw_buf[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: password zeroed on duplicate", wiped);
        free(pw_buf);
        conf_fxt_destroy(&f);
    }

    /* 修复轮 3 Major 1 Case 5：非法 key 在 password= 之前——解析在
     * foo=bar 处早退时 password 指针尚未赋值，失败出口仍须遍历 cf->args
     * 清零 password= 参数的口令字节。 */
    {
        conf_fxt_t f;
        conf_fxt_init(&f);
        pw_buf = malloc(32);
        snprintf(pw_buf, 32, "password=s3cret");
        args[0].data = (u_char *) "mieru_user"; args[0].len = 10;
        args[1].data = (u_char *) "foo=bar"; args[1].len = 7;
        args[2].data = (u_char *) pw_buf; args[2].len = strlen(pw_buf);
        memset(&arr, 0, sizeof(arr));
        arr.elts = args; arr.nelts = 3; arr.size = sizeof(ngx_str_t);
        arr.nalloc = 3; arr.pool = f.pool;
        f.cf.args = &arr;
        check_true("wipe-fail: key-before-password returns error",
                   cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_ERROR);
        wiped = 1;
        for (i = 9; i < (int) pw_total; i++) {
            if (pw_buf[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: password zeroed when invalid key first",
                   wiped);
        free(pw_buf);
        conf_fxt_destroy(&f);
    }

    /* 修复轮 3 Major 1 Case 6：多个 password= 参数——循环覆盖指针时
     * 两个口令都必须清零（成功路径同样遍历清理）；哈希取最后一个。 */
    {
        conf_fxt_t f;
        char *pw_buf2;
        ngx_str_t args4[4];
        ngx_stream_mieru_user_pair_t *pairs;
        uint8_t expect_hash[MIERU_SHA256_LEN];

        conf_fxt_init(&f);
        pw_buf = malloc(32);
        snprintf(pw_buf, 32, "password=one");
        pw_buf2 = malloc(32);
        snprintf(pw_buf2, 32, "password=two");
        args4[0].data = (u_char *) "mieru_user"; args4[0].len = 10;
        args4[1].data = (u_char *) "name=multi"; args4[1].len = 10;
        args4[2].data = (u_char *) pw_buf; args4[2].len = strlen(pw_buf);
        args4[3].data = (u_char *) pw_buf2; args4[3].len = strlen(pw_buf2);
        memset(&arr, 0, sizeof(arr));
        arr.elts = args4; arr.nelts = 4; arr.size = sizeof(ngx_str_t);
        arr.nalloc = 4; arr.pool = f.pool;
        f.cf.args = &arr;
        check_true("wipe-fail: multi password directive ok",
                   cmd->set(&f.cf, cmd, f.conf) == NGX_CONF_OK);
        wiped = 1;
        for (i = 9; i < (int) strlen("password=one"); i++) {
            if (pw_buf[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: first password zeroed on success", wiped);
        wiped = 1;
        for (i = 9; i < (int) strlen("password=two"); i++) {
            if (pw_buf2[i] != 0) { wiped = 0; break; }
        }
        check_true("wipe-fail: second password zeroed on success", wiped);
        /* 最后一个 password= 生效。 */
        pairs = f.conf->users->elts;
        mieru_hash_password("multi", "two", expect_hash);
        check_true("wipe-fail: last password wins",
                   pairs[0].password.len == MIERU_SHA256_LEN &&
                   ngx_memcmp(pairs[0].password.data, expect_hash,
                              MIERU_SHA256_LEN) == 0);
        free(pw_buf);
        free(pw_buf2);
        conf_fxt_destroy(&f);
    }
}

/* reload 循环：反复 init/destroy，LSan 验证无泄漏。 */
static void test_conf_reload_cycles(void) {
    int i;
    int ok = 1;

    for (i = 0; i < 50; i++) {
        conf_fxt_t f;

        conf_fxt_init(&f);
        if (conf_directive(&f, f.conf, "mieru", "on", NULL) != NGX_CONF_OK ||
            conf_directive(&f, f.conf, "mieru_user", "name=alice",
                           "password=pw1") != NGX_CONF_OK ||
            conf_directive(&f, f.conf, "mieru_user", "name=bob",
                           "password=pw2") != NGX_CONF_OK ||
            conf_directive(&f, f.conf, "mieru_egress_deny", "cidr",
                           "10.0.0.0/8") != NGX_CONF_OK ||
            conf_directive(&f, f.conf, "mieru_egress_deny", "domain",
                           "example.com") != NGX_CONF_OK ||
            conf_merge(&f) != NGX_CONF_OK)
        {
            ok = 0;
        }
        if (f.conf->user_table == NULL || f.conf->user_table->n != 2 ||
            f.conf->egress == NULL)
        {
            ok = 0;
        }
        conf_fxt_destroy(&f);
    }
    check_true("reload: 50 cycles built ok", ok);
}

/* ---------------- init_process ---------------- */

static void test_init_process(void) {
    conf_fxt_t f;
    ngx_shm_zone_t *zone;
    uint8_t key[16] = {0x42};

    /* R1：模块已加载但没有任何 mieru on server，不注册 zone，worker
     * init 必须直接成功（worker 数量无关）。 */
    conf_fxt_init(&f);
    f.ccf.worker_processes = 4;
    check_true("init_process: disabled merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_int("init_process: disabled postconfiguration ok",
              conf_postconfiguration(&f, NULL), NGX_OK);
    check_int("init_process: disabled multi worker ok",
              ngx_stream_mieru_module.init_process(&f.cycle), NGX_OK);
    check_int("init_process: disabled has no zone",
              (long) f.cycle.shared_memory.part.nelts, 0);
    conf_fxt_destroy(&f);

    /* 启用时走 malloc 后备 zone + 64 个共享槽自旋锁；多 worker不再拒绝，
     * facade 判重实际经过 gcc 原子 cmpxchg 镜像。 */
    conf_fxt_init(&f);
    f.ccf.worker_processes = 4;
    conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    check_true("init_process: enabled merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_int("init_process: enabled postconfiguration ok",
              conf_postconfiguration(&f, NULL), NGX_OK);
    zone = f.cycle.shared_memory.part.elts;
    check_true("init_process: replay block follows slab prefix",
               (u_char *) zone->data > zone->shm.addr);
    check_true("init_process: slab prefix reduces usable block",
               (size_t) ((u_char *) zone->data - zone->shm.addr) > 0 &&
               (size_t) (zone->shm.addr + zone->shm.size -
                         (u_char *) zone->data) < zone->shm.size);
    ngx_stub_atomic_reset();
    check_int("init_process: multi worker succeeds",
              ngx_stream_mieru_module.init_process(&f.cycle), NGX_OK);
    check_int("init_process: shm facade fresh key",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 1), 0);
    check_int("init_process: shm facade duplicate key",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 1), 1);
    check_int("init_process: lock uses atomic cmpxchg",
              (long) ngx_stub_atomic_cmp_set_calls, 2);
    check_int("init_process: uncontended lock does not yield",
              (long) ngx_stub_sched_yield_calls, 0);
    ngx_stream_mieru_module.exit_process(&f.cycle);
    conf_fxt_destroy(&f);

    /* cycle 链表中存在模块 zone，但 replay block 已损坏时必须
     * fail-fast；无 zone 则天然表示该 cycle 未启用 mieru。 */
    conf_fxt_init(&f);
    conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    check_true("init_process: corrupt-zone merge ok",
               conf_merge(&f) == NGX_CONF_OK);
    check_int("init_process: corrupt-zone initialized",
              conf_postconfiguration(&f, NULL), NGX_OK);
    zone = f.cycle.shared_memory.part.elts;
    ((uint8_t *) zone->data)[0] ^= 0xffu;
    ngx_stub_log_clear();
    check_int("init_process: corrupt zone rejected",
              ngx_stream_mieru_module.init_process(&f.cycle), NGX_ERROR);
    check_log_contains("init_process: corrupt zone emerg",
                       "zone validation failed");
    conf_fxt_destroy(&f);
}

static void test_replay_zone_reload_inheritance(void) {
    conf_fxt_t oldf;
    conf_fxt_t newf;
    ngx_shm_zone_t *old_zone;
    ngx_shm_zone_t *new_zone;
    uint8_t key[16] = {0};

    conf_fxt_init(&oldf);
    conf_directive(&oldf, oldf.main_conf, "mieru_replay_shm_size", "1m",
                   NULL);
    conf_directive(&oldf, oldf.conf, "mieru", "on", NULL);
    conf_directive(&oldf, oldf.conf, "mieru_user", "name=a", "password=b");
    check_true("replay reload: old merge ok", conf_merge(&oldf) == NGX_CONF_OK);
    check_int("replay reload: old zone initialized",
              conf_postconfiguration(&oldf, NULL), NGX_OK);
    old_zone = oldf.cycle.shared_memory.part.elts;
    check_int("replay reload: old worker attached",
              ngx_stream_mieru_module.init_process(&oldf.cycle), NGX_OK);
    check_int("replay reload: first key accepted",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 100), 0);
    ngx_stream_mieru_module.exit_process(&oldf.cycle);

    conf_fxt_init(&newf);
    conf_directive(&newf, newf.main_conf, "mieru_replay_shm_size", "1m",
                   NULL);
    conf_directive(&newf, newf.conf, "mieru", "on", NULL);
    conf_directive(&newf, newf.conf, "mieru_user", "name=a", "password=b");
    check_true("replay reload: new merge ok", conf_merge(&newf) == NGX_CONF_OK);
    ngx_stub_log_clear();
    check_int("replay reload: matching zone inherited",
              conf_postconfiguration(&newf, &oldf.cycle), NGX_OK);
    new_zone = newf.cycle.shared_memory.part.elts;
    check_true("replay reload: shm mapping reused",
               new_zone->shm.addr == old_zone->shm.addr);
    check_true("replay reload: replay block base reused",
               new_zone->data == old_zone->data);
    check_log_contains("replay reload: inherit notice", "inherited across reload");
    check_int("replay reload: new worker attached",
              ngx_stream_mieru_module.init_process(&newf.cycle), NGX_OK);
    check_int("replay reload: inherited key rejected",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 101), 1);
    ngx_stream_mieru_module.exit_process(&newf.cycle);

    conf_fxt_destroy(&newf);
    conf_fxt_destroy(&oldf);
}

static void test_replay_old_cycle_respawn_after_discarded_reload(void) {
    conf_fxt_t oldf;
    conf_fxt_t candidate;
    uint8_t key[16] = {0x7a};

    /* 候选 cycle 已走完 postconfiguration/shared-memory inherit，但在
     * 后续阶段被丢弃。它不得改写旧 cycle 后续 respawn 的 attach 判定。 */
    conf_fxt_init(&oldf);
    conf_directive(&oldf, oldf.main_conf, "mieru_replay_shm_size", "1m",
                   NULL);
    conf_directive(&oldf, oldf.conf, "mieru", "on", NULL);
    conf_directive(&oldf, oldf.conf, "mieru_user", "name=a", "password=b");
    check_true("discarded reload: old merge ok",
               conf_merge(&oldf) == NGX_CONF_OK);
    check_int("discarded reload: old zone initialized",
              conf_postconfiguration(&oldf, NULL), NGX_OK);

    conf_fxt_init(&candidate);
    conf_directive(&candidate, candidate.main_conf,
                   "mieru_replay_shm_size", "1m", NULL);
    conf_directive(&candidate, candidate.conf, "mieru", "on", NULL);
    conf_directive(&candidate, candidate.conf, "mieru_user", "name=a",
                   "password=b");
    check_true("discarded reload: candidate merge ok",
               conf_merge(&candidate) == NGX_CONF_OK);
    check_int("discarded reload: candidate reached postconfiguration",
              conf_postconfiguration(&candidate, &oldf.cycle), NGX_OK);
    conf_fxt_destroy(&candidate);

    /* 模拟旧 cycle 后续 respawn：进程起始 facade 为 NULL，init_process
     * 必须仅凭传入 old cycle 的 zone 链表重新 attach。修复前的跨-cycle
     * 静态指针会在这里把旧 cycle 误判成未注册，第二次查询仍返回 0。 */
    ngx_cycle = &oldf.cycle;
    mieru_replay_shm_set_default(NULL);
    ngx_stub_atomic_reset();
    check_int("discarded reload: old respawn attaches",
              ngx_stream_mieru_module.init_process(&oldf.cycle), NGX_OK);
    check_int("discarded reload: respawn fresh key accepted",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 200), 0);
    check_int("discarded reload: respawn duplicate rejected",
              mieru_replay_shm_is_dup(key, MIERU_REPLAY_EMPTY_TAG, 200), 1);
    check_int("discarded reload: respawn uses shared lock",
              (long) ngx_stub_atomic_cmp_set_calls, 2);
    ngx_stream_mieru_module.exit_process(&oldf.cycle);
    conf_fxt_destroy(&oldf);
}

/* ---------------- 数据面夹具 ---------------- */

typedef struct {
    conf_fxt_t cf;
    ngx_stream_core_srv_conf_t cscf;
    ngx_resolver_t *resolver;
    ngx_stub_conn_t *down;
    ngx_stream_session_t s;
    void *sess_ctx[2];
    void *sess_srv_conf[2];
    ngx_stream_handler_pt content;
    ngx_int_t takeover_rc;
} dp_fxt_t;

static ngx_stream_mieru_conn_t *dp_conn(dp_fxt_t *f) {
    return ngx_stream_get_module_ctx((&f->s), ngx_stream_mieru_module);
}

/* 建立夹具并完成接管。with_resolver != 0 时配置 resolver。 */
static void dp_fxt_init_quota(dp_fxt_t *f, int with_resolver, int quota) {
    ngx_stream_handler_pt *handlers;
    char user_arg[128];
    char pass_arg[160];

    memset(f, 0, sizeof(*f));
    conf_fxt_init(&f->cf);

    snprintf(user_arg, sizeof(user_arg), "name=%s",
             goldvec_stream_vector.username);
    snprintf(pass_arg, sizeof(pass_arg), "password=%s",
             goldvec_stream_vector.password);

    conf_directive(&f->cf, f->cf.main_conf, "mieru_replay_shm_size",
                   "1m", NULL);
    conf_directive(&f->cf, f->cf.conf, "mieru", "on", NULL);
    conf_fixture_user(&f->cf, user_arg, pass_arg, quota);
    if (conf_merge(&f->cf) != NGX_CONF_OK) {
        fprintf(stderr, "dp_fxt_init: merge failed: %s\n",
                ngx_stub_last_log);
    }

    if (conf_postconfiguration(&f->cf, NULL) != NGX_OK) {
        fprintf(stderr, "dp_fxt_init: postconfiguration failed\n");
    }
    handlers = f->cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
    f->content = handlers[0];

    set_fake_clocks(goldvec_stream_vector.unix_sec, 123456789000ULL);
    if (ngx_stream_mieru_module.init_process(&f->cf.cycle) != NGX_OK) {
        fprintf(stderr, "dp_fxt_init: init_process failed\n");
    }

    f->resolver = with_resolver ? ngx_stub_resolver_new() : NULL;
    f->cscf.resolver = f->resolver;
    f->cscf.resolver_timeout = 30000;

    f->down = ngx_stub_conn_new();
    f->down->c.data = &f->s;
    f->s.connection = &f->down->c;
    f->s.ctx = f->sess_ctx;
    f->s.srv_conf = f->sess_srv_conf;
    f->sess_srv_conf[MOD_IDX] = f->cf.conf;
    f->sess_srv_conf[CORE_IDX] = &f->cscf;

    ngx_stub_finalize_reset();
    ngx_stub_connect_reset();

    f->takeover_rc = f->content(&f->s);
}

static void dp_fxt_init(dp_fxt_t *f, int with_resolver) {
    dp_fxt_init_quota(f, with_resolver, 0);
}

static void dp_fxt_destroy(dp_fxt_t *f) {
    ngx_stream_mieru_conn_t *conn;

    /* 安全网：测试主体已触发拆除时此处为空操作。 */
    conn = ngx_stream_get_module_ctx((&f->s), ngx_stream_mieru_module);
    if (conn != NULL && !conn->finalized) {
        ngx_stream_mieru_teardown(conn);
    }
    ngx_stream_mieru_module.exit_process(&f->cf.cycle);
    free(f->resolver);
    ngx_stub_conn_free(f->down);
    conf_fxt_destroy(&f->cf);
    clear_fake_clocks();
}

/* 向下游连接喂食字节并驱动事件层。 */
static void dp_feed(dp_fxt_t *f, const uint8_t *data, size_t len) {
    ngx_stub_conn_feed(f->down, data, len);
    f->down->c.read->handler(f->down->c.read);
    ngx_stub_drain_posted();
}

/* 完成最近一次 upstream 连接（写事件 + 可选 SO_ERROR 注入）。 */
static void dp_complete_connect(dp_fxt_t *f) {
    ngx_stub_conn_t *up = ngx_stub_last_upstream();

    (void) f;
    if (up == NULL || up->c.write->handler == NULL) {
        return;
    }
    up->c.write->ready = 1;
    up->c.write->handler(up->c.write);
    ngx_stub_drain_posted();
}

/* ---------------- 客户端 wire 构造（与 test_mux.c 同款助手） ---------------- */

/* 以黄金向量凭据构造客户端 cipher（用于手工构造 open/data 段）。 */
static int glue_init_client_cipher(uint64_t unix_sec, mieru_cipher_t *cipher) {
    uint8_t hashed[MIERU_SHA256_LEN];
    uint8_t salts[3][MIERU_SHA256_LEN];
    uint8_t key[MIERU_KEY_LEN];
    int rc;

    mieru_hash_password(goldvec_stream_vector.username,
                        goldvec_stream_vector.password, hashed);
    mieru_time_salts(unix_sec, salts);
    mieru_derive_key(hashed, salts[1], key);
    memset(cipher, 0, sizeof(*cipher));
    rc = mieru_cipher_init(cipher, key, goldvec_stream_vector.username);
    memset(hashed, 0, sizeof(hashed));
    memset(salts, 0, sizeof(salts));
    memset(key, 0, sizeof(key));
    return rc;
}

static int glue_append_encrypted(mieru_cipher_t *cipher,
                                 const uint8_t *plain, size_t plain_len,
                                 uint8_t *wire, size_t capacity,
                                 size_t *wire_len) {
    size_t encrypted_len = 0;

    if (*wire_len > capacity ||
        capacity - *wire_len < plain_len + MIERU_NONCE_LEN + MIERU_TAG_LEN) {
        return -1;
    }
    if (mieru_cipher_encrypt(cipher, plain, plain_len,
                             wire + *wire_len, &encrypted_len) != 0) {
        return -1;
    }
    *wire_len += encrypted_len;
    return 0;
}

static int glue_append_session_segment(mieru_cipher_t *cipher,
                                       uint64_t unix_sec, uint8_t protocol,
                                       uint32_t session_id, uint32_t seq,
                                       uint8_t status, const uint8_t *payload,
                                       size_t payload_len, uint8_t *wire,
                                       size_t capacity, size_t *wire_len) {
    mieru_session_meta_t meta;
    uint8_t plain_meta[MIERU_METADATA_LEN];

    if (payload_len > MIERU_MAX_SESSION_OPEN_PAYLOAD ||
        (payload_len != 0 && payload == NULL)) {
        return -1;
    }
    memset(&meta, 0, sizeof(meta));
    meta.protocol = protocol;
    meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    meta.session_id = session_id;
    meta.seq = seq;
    meta.status_code = status;
    meta.payload_len = (uint16_t)payload_len;
    mieru_session_meta_marshal(&meta, plain_meta);
    if (glue_append_encrypted(cipher, plain_meta, sizeof(plain_meta),
                              wire, capacity, wire_len) != 0) {
        return -1;
    }
    if (payload_len != 0 &&
        glue_append_encrypted(cipher, payload, payload_len,
                              wire, capacity, wire_len) != 0) {
        return -1;
    }
    return 0;
}

/* ---------------- 服务端 wire 解密（校验下行内容） ---------------- */

/* 解密并跳过 open 响应段（首段，72 字节元数据 + suffix）。
 * cipher 为新建的连接级解密状态（与加密同钥，nonce 状态随调用推进）。 */
static int glue_decrypt_open_resp(mieru_cipher_t *cipher,
                                  const uint8_t *wire, size_t wire_len,
                                  size_t *offset) {
    uint8_t plain[MIERU_METADATA_LEN];
    size_t plain_len = 0;
    mieru_session_meta_t meta;

    if (wire_len < MIERU_MUX_FIRST_METADATA_WIRE_LEN) {
        return -1;
    }
    if (mieru_cipher_decrypt(cipher, wire, MIERU_MUX_FIRST_METADATA_WIRE_LEN,
                             plain, &plain_len) != 0 ||
        plain_len != MIERU_METADATA_LEN ||
        mieru_session_meta_unmarshal(
            plain, (uint32_t)(goldvec_stream_vector.unix_sec / 60U),
            &meta) != 0) {
        return -1;
    }
    if (meta.protocol != MIERU_PROTOCOL_OPEN_SESSION_RESPONSE ||
        meta.payload_len != 0) {
        return -1;
    }
    if (MIERU_MUX_FIRST_METADATA_WIRE_LEN + meta.suffix_len > wire_len) {
        return -1;
    }
    *offset = MIERU_MUX_FIRST_METADATA_WIRE_LEN + meta.suffix_len;
    return 0;
}

/* 解密一个数据段：元数据 48 字节 → prefix 填充（明文）→ 加密 payload →
 * suffix 填充（明文）。payload 可为空（纯 ACK）。返回 0 成功，
 * *offset 推进到段尾；payload 缓冲由调用方提供，容量至少
 * MIERU_MAX_PAYLOAD。 */
static int glue_decrypt_data_seg(mieru_cipher_t *cipher,
                                 const uint8_t *wire, size_t wire_len,
                                 size_t *offset, mieru_data_meta_t *meta,
                                 uint8_t *payload, size_t *payload_len) {
    uint8_t plain[MIERU_METADATA_LEN];
    size_t plain_len = 0;
    size_t off = *offset;

    if (wire_len - off < MIERU_MUX_METADATA_WIRE_LEN) {
        return -1;
    }
    if (mieru_cipher_decrypt(cipher, wire + off, MIERU_MUX_METADATA_WIRE_LEN,
                             plain, &plain_len) != 0 ||
        plain_len != MIERU_METADATA_LEN ||
        mieru_data_meta_unmarshal(
            plain, (uint32_t)(goldvec_stream_vector.unix_sec / 60U),
            meta) != 0) {
        return -1;
    }
    off += MIERU_MUX_METADATA_WIRE_LEN;
    if (meta->prefix_len > wire_len - off) {
        return -1;
    }
    off += meta->prefix_len;
    if (meta->payload_len != 0) {
        if ((size_t) meta->payload_len + MIERU_TAG_LEN > wire_len - off) {
            return -1;
        }
        if (mieru_cipher_decrypt(cipher, wire + off,
                                 meta->payload_len + MIERU_TAG_LEN,
                                 payload, payload_len) != 0 ||
            *payload_len != meta->payload_len) {
            return -1;
        }
        off += meta->payload_len + MIERU_TAG_LEN;
    } else {
        *payload_len = 0;
    }
    if (meta->suffix_len > wire_len - off) {
        return -1;
    }
    *offset = off + meta->suffix_len;
    return 0;
}

/* ---------------- 接管语义 ---------------- */

static void test_takeover_declined_when_off(void) {
    dp_fxt_t f;

    conf_fxt_init(&f.cf);
    conf_directive(&f.cf, f.cf.conf, "mieru_user", "name=a", "password=b");
    /* 不开 mieru */
    if (conf_merge(&f.cf) != NGX_CONF_OK) {
        fprintf(stderr, "takeover off: merge failed\n");
    }
    conf_postconfiguration(&f.cf, NULL);
    {
        ngx_stream_handler_pt *handlers =
            f.cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
        ngx_stub_conn_t *down = ngx_stub_conn_new();
        ngx_stream_session_t s;
        void *sess_ctx[2] = {NULL, NULL};
        void *sess_srv_conf[2];
        ngx_stream_core_srv_conf_t cscf;

        memset(&s, 0, sizeof(s));
        memset(&cscf, 0, sizeof(cscf));
        sess_srv_conf[MOD_IDX] = f.cf.conf;
        sess_srv_conf[CORE_IDX] = &cscf;
        s.ctx = sess_ctx;
        s.srv_conf = sess_srv_conf;
        s.connection = &down->c;
        down->c.data = &s;
        check_int("takeover: off -> DECLINED", handlers[0](&s),
                  NGX_DECLINED);
        ngx_stub_conn_free(down);
    }
    conf_fxt_destroy(&f.cf);
}

static void test_takeover_done_when_on(void) {
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;

    dp_fxt_init(&f, 1);
    check_int("takeover: on -> NGX_DONE", f.takeover_rc, NGX_DONE);
    conn = dp_conn(&f);
    check_true("takeover: ctx installed", conn != NULL);
    check_true("takeover: mux created", conn != NULL && conn->mux != NULL);
    check_true("takeover: read handler replaced",
               f.down->c.read->handler != NULL);
    check_true("takeover: tick armed",
               conn != NULL && ngx_stub_timer_active(&conn->tick));
    check_int("takeover: not finalized", ngx_stub_finalize_count, 0);

    /* 下游 EOF → 静默拆除 */
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("takeover: eof finalize", ngx_stub_finalize_count, 1);
    check_int("takeover: eof rc OK", (long) ngx_stub_finalize_rc,
              NGX_STREAM_OK);
    check_true("takeover: downstream closed", f.down->closed);
    dp_fxt_destroy(&f);
}

/* 接管时必须把下游读事件注册到事件后端：模拟普通 accepted socket
 * ready=0、active=0（尚未收到客户端数据）的场景，验证接管后
 * ngx_handle_read_event 被调用，连接不会只能被 tick 无限保活。 */
static void test_takeover_event_registration(void) {
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;

    ngx_stub_handle_reset();
    dp_fxt_init(&f, 1);
    check_int("evt-reg: on -> NGX_DONE", f.takeover_rc, NGX_DONE);
    conn = dp_conn(&f);
    check_true("evt-reg: ctx installed", conn != NULL);
    /* 下游 socket 尚未 ready（无客户端数据到达）。 */
    check_true("evt-reg: downstream not ready", !f.down->c.read->ready);
    /* 接管路径应已调用 ngx_handle_read_event 注册读事件。 */
    check_true("evt-reg: handle_read_event called",
              ngx_stub_handle_read_count > 0);
    check_true("evt-reg: registered downstream read",
              ngx_stub_last_handle_read == f.down->c.read);
    check_int("evt-reg: conn alive", ngx_stub_finalize_count, 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("evt-reg: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);

    /* 事件注册失败：置 closing 并延迟 teardown（不崩溃、不泄漏）。 */
    ngx_stub_handle_reset();
    ngx_stub_handle_read_fail = 1;
    dp_fxt_init(&f, 1);
    check_int("evt-reg-fail: takeover NGX_DONE", f.takeover_rc, NGX_DONE);
    conn = dp_conn(&f);
    check_true("evt-reg-fail: closing set", conn != NULL && conn->closing);
    /* posted 事件驱动延迟 teardown。 */
    ngx_stub_drain_posted();
    check_int("evt-reg-fail: finalize on drain", ngx_stub_finalize_count, 1);
    ngx_stub_handle_read_fail = 0;
    dp_fxt_destroy(&f);
}

/* 其他 preread 模块先行时的缓冲消费路径（非 peek：字节已被消费）。 */
static void test_takeover_preread_buffer(void) {
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    ngx_buf_t *buf;

    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);

    /* 此刻已接管。模拟 preread 缓冲中已有有效线序前缀：
     * 直接向 mux 检查行为——重新构造一个接管场景成本高，这里改为
     * 验证 can_peek=0（stub）下缓冲字节被消费：先 teardown 当前
     * 连接，重新建一个带缓冲的会话。 */
    (void) conn;
    buf = calloc(1, sizeof(*buf));
    buf->start = malloc(4096);
    buf->end = buf->start + 4096;
    buf->pos = buf->start;
    buf->last = buf->start;
    memcpy(buf->last, goldvec_stream_vector.client_wire, 229);
    buf->last += 229;

    {
        dp_fxt_t f2;
        ngx_stream_mieru_conn_t *conn2;

        /* 新会话：content handler 首次调用即接管，缓冲非空。 */
        memset(&f2, 0, sizeof(f2));
        f2.cf = f.cf; /* 复用配置夹具（所有权仍归 f） */
        f2.resolver = f.resolver;
        f2.cscf = f.cscf;
        f2.down = ngx_stub_conn_new();
        f2.down->c.data = &f2.s;
        f2.s.connection = &f2.down->c;
        f2.s.ctx = f2.sess_ctx;
        f2.s.srv_conf = f2.sess_srv_conf;
        f2.sess_srv_conf[MOD_IDX] = f.cf.conf;
        f2.sess_srv_conf[CORE_IDX] = &f.cscf;
        f2.down->c.buffer = buf;
        f2.content = f.content;

        ngx_stub_finalize_reset();
        ngx_stub_connect_reset();
        f2.takeover_rc = f2.content(&f2.s);
        check_int("preread buf: NGX_DONE", f2.takeover_rc, NGX_DONE);
        conn2 = ngx_stream_get_module_ctx((&f2.s), ngx_stream_mieru_module);
        check_true("preread buf: ctx", conn2 != NULL);
        /* 缓冲的 open 段已被消费：解析挂起说明 socks 请求已解析 */
        check_true("preread buf: resolve pending",
                   ngx_stub_resolve_pending() != NULL);
        check_true("preread buf: buffer consumed",
                   f2.down->c.buffer->pos == f2.down->c.buffer->last);

        /* 收尾：EOF */
        f2.down->recv_eof = 1;
        f2.down->c.read->ready = 1;
        f2.down->c.read->handler(f2.down->c.read);
        check_int("preread buf: finalized", ngx_stub_finalize_count, 1);
        /* buf 由 ngx_stub_conn_free 释放，但其 start 缓冲由测试拥有，
         * 需手动释放以避免泄漏。 */
        free(buf->start);
        ngx_stub_conn_free(f2.down);
    }
    dp_fxt_destroy(&f);
}

/* ---------------- 数据面（黄金线序） ---------------- */

static const size_t *seg_lens(void) { return goldvec_stream_vector.segment_lengths; }

/* 完整握手 + 双向数据 + 客户端关闭 */
static void test_dp_happy_path(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    const uint8_t *wire = goldvec_stream_vector.client_wire;
    size_t s0 = seg_lens()[0];
    size_t s1 = s0 + seg_lens()[1];
    size_t s2 = s1 + seg_lens()[2];
    size_t down_after_open;
    struct sockaddr_in *sin;
    static const char server_msg[] = "hello from upstream";
    uint8_t expect_up[512];
    size_t expect_up_len = 0;
    size_t i;

    dp_fxt_init(&f, 1);
    check_int("happy: takeover done", f.takeover_rc, NGX_DONE);

    /* 段 0：openSessionRequest（含 socks 请求） */
    dp_feed(&f, wire, s0);
    rctx = ngx_stub_resolve_pending();
    check_true("happy: resolve pending after open", rctx != NULL);
    check_int("happy: no connect before resolve", ngx_stub_connect_count, 0);
    check_true("happy: open response out before dial",
               f.down->send_len > 0);
    check_int("happy: not finalized", ngx_stub_finalize_count, 0);

    /* 解析成功 → 拨号发起 */
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    check_int("happy: one connect attempt", ngx_stub_connect_count, 1);
    sin = (struct sockaddr_in *) &ngx_stub_connect_addrs[0];
    check_int("happy: connect AF_INET", sin->sin_family, AF_INET);
    check_int("happy: connect port",
              ntohs(sin->sin_port),
              goldvec_stream_vector.target_port);
    check_true("happy: connect addr 127.0.0.1",
               sin->sin_addr.s_addr == htonl(0x7f000001u));

    /* 段 1/2：拨号进行中到达的客户端数据（应排队） */
    up = ngx_stub_last_upstream();
    dp_feed(&f, wire + s0, seg_lens()[1]);
    dp_feed(&f, wire + s1, seg_lens()[2]);
    check_int("happy: nothing sent while dialing", (long) up->send_len, 0);

    /* 完成拨号 → 积压冲刷 */
    dp_complete_connect(&f);
    check_true("happy: upstream not closed", !up->closed);

    for (i = 0; i < goldvec_stream_vector.client_chunk_count; i++) {
        memcpy(expect_up + expect_up_len,
               goldvec_stream_vector.client_chunks[i].data,
               goldvec_stream_vector.client_chunks[i].len);
        expect_up_len += goldvec_stream_vector.client_chunks[i].len;
    }
    check_int("happy: upstream got all plaintext",
              (long) up->send_len, (long) expect_up_len);
    check_mem("happy: upstream plaintext verbatim", up->send_q, expect_up,
              expect_up_len);

    /* upstream → 客户端 */
    down_after_open = f.down->send_len;
    ngx_stub_conn_feed(up, (const uint8_t *) server_msg,
                       sizeof(server_msg) - 1);
    up->c.read->handler(up->c.read);
    ngx_stub_drain_posted();
    check_true("happy: upstream data reached downstream",
               f.down->send_len > down_after_open);
    check_int("happy: still not finalized", ngx_stub_finalize_count, 0);

    /* 剩余线序（含客户端 closeSessionRequest） */
    dp_feed(&f, wire + s2, goldvec_stream_vector.client_wire_len - s2);
    check_true("happy: upstream closed after client close", up->closed);
    check_int("happy: conn survives session close",
              ngx_stub_finalize_count, 0);

    /* 下游 EOF → 整体拆除 */
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("happy: eof finalize", ngx_stub_finalize_count, 1);
    check_int("happy: eof rc OK", (long) ngx_stub_finalize_rc,
              NGX_STREAM_OK);
    dp_fxt_destroy(&f);
}

/* 任务 13 修复（端到端暴露的协议缺陷）：拨号成功后必须向会话写入 socks5
 * 成功响应，对齐官方服务端 handleConnect 的
 * WriteSocks5Response(Socks5ReplySuccess, bind=upstream 本地地址)。
 * 官方客户端两种握手模式（STANDARD / NO_WAIT）在转发载荷前都必须先读到
 * 格式合法的 socks5 响应；缺失时客户端把上游首字节（如 "HTTP/1.1"）当
 * 响应头解析 → "unrecognized address type" → 断开会话（e2e 实测复现）。
 * 失败路径（dial 失败 / REJECT）维持 v1 黑洞语义，不发响应字节。
 *
 * real_fd < 0：stub 假 fd，getsockname 失败 → 零绑定（Go zeroBindAddr）；
 * real_fd >= 0：真实已连通 socket 顶替 stub fd → 绑定 == 其本地地址。 */
static void dp_check_socks5_reply(const char *tag, int real_fd) {
    dp_fxt_t f;
    ngx_stub_conn_t *up;
    mieru_cipher_t cipher;
    mieru_cipher_t recv;
    mieru_data_meta_t dmeta;
    uint8_t wire[256];
    size_t wire_len = 0;
    size_t down_before;
    size_t offset;
    size_t payload_len;
    uint8_t payload[64];
    uint8_t want[10];
    char name[96];
    /* SOCKS5 CONNECT 127.0.0.1:80（静态 IPv4，直连拨号，不经 resolver）。 */
    static const uint8_t socks_req[10] = {
        0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50
    };

    /* 期望的响应：VER=5 REP=0 RSV=0 ATYP=1 + 绑定地址 + 端口大端。 */
    want[0] = 5; want[1] = 0; want[2] = 0; want[3] = 1;
    if (real_fd >= 0) {
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        struct sockaddr_in *sin = (struct sockaddr_in *) &ss;

        snprintf(name, sizeof(name), "%s: getsockname real fd", tag);
        check_int(name,
                  getsockname(real_fd, (struct sockaddr *) &ss, &slen), 0);
        snprintf(name, sizeof(name), "%s: real fd is AF_INET", tag);
        check_int(name, sin->sin_family, AF_INET);
        memcpy(want + 4, &sin->sin_addr.s_addr, 4);
        want[8] = (uint8_t)(ntohs(sin->sin_port) >> 8);
        want[9] = (uint8_t)(ntohs(sin->sin_port) & 0xff);
    } else {
        memset(want + 4, 0, 6);   /* 零绑定 0.0.0.0:0 */
    }

    dp_fxt_init(&f, 1);
    snprintf(name, sizeof(name), "%s: cipher init", tag);
    check_int(name,
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &cipher), 0);
    snprintf(name, sizeof(name), "%s: build open segment", tag);
    check_int(name,
              glue_append_session_segment(
                  &cipher, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                  UINT32_C(0x1234abcd), 0, 0, socks_req, sizeof(socks_req),
                  wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    dp_feed(&f, wire, wire_len);
    up = ngx_stub_last_upstream();
    snprintf(name, sizeof(name), "%s: dial started (AGAIN)", tag);
    check_true(name, up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    down_before = f.down->send_len;
    snprintf(name, sizeof(name), "%s: open response out", tag);
    check_true(name, down_before > 0);

    /* 拨号完成前：下行只有 open 响应，不得有会话数据段（响应顺序断言）。 */
    check_int("reply: cipher init pre-dial",
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &recv), 0);
    offset = 0;
    snprintf(name, sizeof(name), "%s: pre-dial decrypt open resp", tag);
    check_int(name,
              glue_decrypt_open_resp(&recv, f.down->send_q, down_before,
                                     &offset), 0);
    snprintf(name, sizeof(name), "%s: pre-dial wire ends at open resp", tag);
    check_int(name, (long) offset, (long) down_before);
    mieru_cipher_clean(&recv);

    if (real_fd >= 0) {
        up->c.fd = real_fd;   /* 顶替假 fd，走 getsockname 成功路径 */
    }
    dp_complete_connect(&f);
    snprintf(name, sizeof(name), "%s: upstream alive after dial", tag);
    check_true(name, !up->closed);
    snprintf(name, sizeof(name), "%s: downstream grew after dial", tag);
    check_true(name, f.down->send_len > down_before);
    if (f.down->send_len <= down_before) {
        /* 未修复代码（无响应段）：后续解密必失败，提前结束避免噪声。 */
        f.down->recv_eof = 1;
        f.down->c.read->ready = 1;
        f.down->c.read->handler(f.down->c.read);
        ngx_stub_drain_posted();
        dp_fxt_destroy(&f);
        return;
    }

    /* 解密完整下行：open 响应后必须紧跟一个 DATA_SERVER_TO_CLIENT 段，
     * payload 是 socks5 成功响应。 */
    snprintf(name, sizeof(name), "%s: cipher init post-dial", tag);
    check_int(name,
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &recv), 0);
    offset = 0;
    snprintf(name, sizeof(name), "%s: decrypt open resp", tag);
    check_int(name,
              glue_decrypt_open_resp(&recv, f.down->send_q, f.down->send_len,
                                     &offset), 0);
    payload_len = 0;
    snprintf(name, sizeof(name), "%s: decrypt data seg", tag);
    check_int(name,
              glue_decrypt_data_seg(&recv, f.down->send_q, f.down->send_len,
                                    &offset, &dmeta, payload, &payload_len),
              0);
    snprintf(name, sizeof(name), "%s: data seg protocol", tag);
    check_int(name, dmeta.protocol, MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
    snprintf(name, sizeof(name), "%s: data seg session id", tag);
    check_int(name, (long) dmeta.session_id, (long) 0x1234abcd);
    snprintf(name, sizeof(name), "%s: reply payload len", tag);
    check_int(name, (long) payload_len, 10);
    snprintf(name, sizeof(name), "%s: reply payload bytes", tag);
    check_mem(name, payload, want, sizeof(want));
    snprintf(name, sizeof(name), "%s: downstream wire fully consumed", tag);
    check_int(name, (long) offset, (long) f.down->send_len);
    mieru_cipher_clean(&recv);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    ngx_stub_drain_posted();
    snprintf(name, sizeof(name), "%s: eof finalize", tag);
    check_int(name, ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 创建一对真实连通的 loopback TCP socket，返回客户端端 fd（*srv_fd 为
 * 服务端端），失败返回 -1。用于顶替 stub upstream 的假 fd，使生产代码的
 * getsockname 走真实成功路径（stub 从不对 fd 做真实 IO，安全）。 */
static int dp_real_loopback_conn(int *srv_fd) {
    int lfd;
    int cfd;
    int afd;
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
        listen(lfd, 1) != 0 ||
        getsockname(lfd, (struct sockaddr *) &addr, &alen) != 0) {
        close(lfd);
        return -1;
    }
    cfd = socket(AF_INET, SOCK_STREAM, 0);
    if (cfd < 0) {
        close(lfd);
        return -1;
    }
    if (connect(cfd, (struct sockaddr *) &addr, sizeof(addr)) != 0) {
        close(cfd);
        close(lfd);
        return -1;
    }
    afd = accept(lfd, NULL, NULL);
    close(lfd);
    if (afd < 0) {
        close(cfd);
        return -1;
    }
    *srv_fd = afd;
    return cfd;
}

static void test_dp_connect_sends_socks5_reply(void) {
    int srv_fd = -1;
    int cfd;

    /* 场景 A：stub 假 fd → getsockname EBADF → 零绑定响应。 */
    dp_check_socks5_reply("reply-zero-bind", -1);

    /* 场景 B：真实 loopback 连接 → 响应绑定 == 连接本地地址。 */
    cfd = dp_real_loopback_conn(&srv_fd);
    check_true("reply-real: loopback pair created", cfd >= 0);
    if (cfd >= 0) {
        dp_check_socks5_reply("reply-real-bind", cfd);
        close(cfd);
        close(srv_fd);
    }
}

/* 一次性喂入完整线序：关闭先于拨号完成 */
static void test_dp_close_before_dial(void) {
    dp_fxt_t f;

    dp_fxt_init(&f, 1);
    dp_feed(&f, goldvec_stream_vector.client_wire,
            goldvec_stream_vector.client_wire_len);
    /* close 先于解析完成：解析应已被取消 */
    check_true("close-first: resolve canceled",
               ngx_stub_resolve_pending() == NULL);
    check_int("close-first: no connect", ngx_stub_connect_count, 0);
    check_true("close-first: open response out", f.down->send_len > 0);
    check_int("close-first: conn alive", ngx_stub_finalize_count, 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("close-first: finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 逐字节喂入：流式重组 */
static void test_dp_byte_slicing(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    size_t i;

    dp_fxt_init(&f, 1);
    for (i = 0; i < seg_lens()[0]; i++) {
        dp_feed(&f, goldvec_stream_vector.client_wire + i, 1);
    }
    rctx = ngx_stub_resolve_pending();
    check_true("slice: resolve pending", rctx != NULL);
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("slice: upstream connected", up != NULL && !up->closed);

    for (i = seg_lens()[0];
         i < seg_lens()[0] + seg_lens()[1] + seg_lens()[2]; i++)
    {
        dp_feed(&f, goldvec_stream_vector.client_wire + i, 1);
    }
    check_int("slice: upstream plaintext len", (long) up->send_len, 282);
    check_int("slice: no failure", ngx_stub_finalize_count, 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    dp_fxt_destroy(&f);
}

/* egress REJECT：静默 error close，无拨号、无 socks5 reply 字节 */
static void test_dp_egress_reject(void) {
    dp_fxt_t f;

    memset(&f, 0, sizeof(f));
    conf_fxt_init(&f.cf);
    conf_directive(&f.cf, f.cf.main_conf, "mieru_replay_shm_size",
                   "1m", NULL);
    conf_directive(&f.cf, f.cf.conf, "mieru", "on", NULL);
    {
        char user_arg[128];
        char pass_arg[160];

        snprintf(user_arg, sizeof(user_arg), "name=%s",
                 goldvec_stream_vector.username);
        snprintf(pass_arg, sizeof(pass_arg), "password=%s",
                 goldvec_stream_vector.password);
        conf_directive(&f.cf, f.cf.conf, "mieru_user", user_arg, pass_arg);
    }
    conf_directive(&f.cf, f.cf.conf, "mieru_egress_deny", "domain",
                   "mux.goldvec.example");
    if (conf_merge(&f.cf) != NGX_CONF_OK) {
        fprintf(stderr, "reject: merge failed\n");
    }
    conf_postconfiguration(&f.cf, NULL);
    {
        ngx_stream_handler_pt *handlers =
            f.cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
        f.content = handlers[0];
    }

    set_fake_clocks(goldvec_stream_vector.unix_sec, 123456789000ULL);
    ngx_stream_mieru_module.init_process(&f.cf.cycle);

    f.resolver = ngx_stub_resolver_new();
    f.cscf.resolver = f.resolver;
    f.cscf.resolver_timeout = 30000;
    f.down = ngx_stub_conn_new();
    f.down->c.data = &f.s;
    f.s.connection = &f.down->c;
    f.s.ctx = f.sess_ctx;
    f.s.srv_conf = f.sess_srv_conf;
    f.sess_srv_conf[MOD_IDX] = f.cf.conf;
    f.sess_srv_conf[CORE_IDX] = &f.cscf;
    ngx_stub_finalize_reset();
    ngx_stub_connect_reset();
    f.takeover_rc = f.content(&f.s);

    dp_feed(&f, goldvec_stream_vector.client_wire, seg_lens()[0]);
    check_true("reject: takeover done", f.takeover_rc == NGX_DONE);
    check_int("reject: no connect", ngx_stub_connect_count, 0);
    check_true("reject: no resolve", ngx_stub_resolve_pending() == NULL);
    check_int("reject: conn alive", ngx_stub_finalize_count, 0);
    /* open 响应（mux 级 ack）已冲刷到下游，非 socks5 reply。 */
    check_true("reject: open response out", f.down->send_len > 0);

    /* 剩余线序：会话已死，数据段被丢弃，连接不受影响 */
    dp_feed(&f, goldvec_stream_vector.client_wire + seg_lens()[0],
            goldvec_stream_vector.client_wire_len - seg_lens()[0]);
    check_int("reject: still alive after rest", ngx_stub_finalize_count, 0);

    /* 下游线内容检查（点 ①）：本模块下游输出仅来自 mieru_mux_drain_output
     * （加密的 mux 帧），不序列化任何 socks5 reply 字节。按 ATYP 解析可变
     * 长度候选帧：VER=5、REP 非零（failure）、RSV=0、ATYP∈{IPv4,DOMAIN,
     * IPv6} 且按 ATYP 计算的帧长不越出缓冲，即判为 socks5 failure frame
     * （不再假定绑定字段全零的固定 10 字节形态）。加密 mux 帧与该结构
     * 碰撞的概率可忽略；错误实现即便额外发送 socks5 reply（无论 ATYP 与
     * 绑定字段为何）也会被本断言拒绝。 */
    {
        size_t total = f.down->send_len;
        size_t i;
        int found_socks5 = 0;

        for (i = 0; i + 4 <= total && !found_socks5; i++) {
            size_t frame_len;
            uint8_t atyp;

            if (f.down->send_q[i] != 0x05 ||      /* VER */
                f.down->send_q[i + 1] == 0x00 ||  /* REP 非零 = failure */
                f.down->send_q[i + 2] != 0x00)    /* RSV */
            {
                continue;
            }
            atyp = f.down->send_q[i + 3];
            switch (atyp) {
            case 0x01:   /* IPv4 */
                frame_len = 4 + 4 + 2;
                break;
            case 0x04:   /* IPv6 */
                frame_len = 4 + 16 + 2;
                break;
            case 0x03:   /* DOMAIN：长度字节可变 */
                if (i + 5 > total) {
                    continue;
                }
                frame_len = 4 + 1 + (size_t) f.down->send_q[i + 4] + 2;
                break;
            default:
                continue;
            }
            if (i + frame_len <= total) {
                found_socks5 = 1;
            }
        }
        check_true("reject: no socks5 reply in downstream", !found_socks5);
        check_true("reject: downstream is mux frames", total > 0);
    }

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("reject: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 无 resolver 配置：域名目标静默失败 */
static void test_dp_no_resolver(void) {
    dp_fxt_t f;

    dp_fxt_init(&f, 0);
    dp_feed(&f, goldvec_stream_vector.client_wire, seg_lens()[0]);
    check_int("no-resolver: no connect", ngx_stub_connect_count, 0);
    check_int("no-resolver: conn alive", ngx_stub_finalize_count, 0);
    check_true("no-resolver: open response out", f.down->send_len > 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("no-resolver: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 解析失败 */
static void test_dp_resolve_fail(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;

    dp_fxt_init(&f, 1);
    dp_feed(&f, goldvec_stream_vector.client_wire, seg_lens()[0]);
    rctx = ngx_stub_resolve_pending();
    check_true("resolve-fail: pending", rctx != NULL);
    ngx_stub_resolve_fail(rctx, NGX_ERROR);
    check_int("resolve-fail: no connect", ngx_stub_connect_count, 0);
    check_int("resolve-fail: conn alive", ngx_stub_finalize_count, 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("resolve-fail: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 拨号立即失败 / 异步失败 */
static void test_dp_connect_fail(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;

    /* 立即失败 */
    dp_fxt_init(&f, 1);
    ngx_stub_connect_mode = 2;
    dp_feed(&f, goldvec_stream_vector.client_wire, seg_lens()[0]);
    rctx = ngx_stub_resolve_pending();
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    check_int("conn-fail: attempt recorded", ngx_stub_connect_count, 1);
    check_int("conn-fail: conn alive", ngx_stub_finalize_count, 0);
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    dp_fxt_destroy(&f);

    /* 异步失败（SO_ERROR） */
    dp_fxt_init(&f, 1);
    dp_feed(&f, goldvec_stream_vector.client_wire, seg_lens()[0]);
    rctx = ngx_stub_resolve_pending();
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    up = ngx_stub_last_upstream();
    check_true("async-fail: upstream created", up != NULL);
    ngx_stub_so_error = ECONNREFUSED;
    dp_complete_connect(&f);
    ngx_stub_so_error = 0;
    check_true("async-fail: upstream closed", up->closed);
    check_int("async-fail: conn alive", ngx_stub_finalize_count, 0);
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("async-fail: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 两个候选地址：第一条异步失败（SO_ERROR）后切换第二条并成功。
 * 验证旧连接已关闭、无残留 posted event（UAF/泄漏防护）。 */
static void test_dp_connect_fail_multi_addr(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up0, *up1;
    const char *ips[2] = { "127.0.0.1", "127.0.0.2" };
    size_t s0 = seg_lens()[0];

    dp_fxt_init(&f, 1);
    dp_feed(&f, goldvec_stream_vector.client_wire, s0);
    rctx = ngx_stub_resolve_pending();
    check_true("multi: resolve pending", rctx != NULL);
    ngx_stub_resolve_ok_multi(rctx, ips, 2);
    check_int("multi: first connect attempt", ngx_stub_connect_count, 1);
    up0 = ngx_stub_connect_conns[0];
    check_true("multi: first upstream created", up0 != NULL);
    /* 修复轮 3 Minor 2：NGX_AGAIN connect 自动把 read/write 注册到事件
     * 后端（active），对齐真实 ngx_event_connect_peer。 */
    check_true("multi: old events auto-registered",
              up0->c.read->active && up0->c.write->active);

    /* 第一条异步失败。模拟 connect 期间事件被投递进 posted 队列（真实
     * nginx 中由事件后端触发），使后续断言非空——验证
     * ngx_close_connection 确实从 posted 队列移除了旧连接的事件
     * （UAF/泄漏防护）。 */
    ngx_post_event(up0->c.read, &ngx_posted_events);
    ngx_post_event(up0->c.write, &ngx_posted_events);
    check_true("multi: old events posted",
              ngx_stub_posted_has(up0->c.read) &&
              ngx_stub_posted_has(up0->c.write));

    ngx_stub_so_error = ECONNREFUSED;
    dp_complete_connect(&f);
    ngx_stub_so_error = 0;
    check_true("multi: first upstream closed", up0->closed);
    check_int("multi: second connect attempt", ngx_stub_connect_count, 2);
    /* 旧连接的事件不得残留在 posted 队列（避免 UAF）。
     * ngx_close_connection 从 posted 队列移除本连接的 read/write 事件，
     * 并清除 active/posted、标记 closed。 */
    check_true("multi: no posted old read",
              !ngx_stub_posted_has(up0->c.read));
    check_true("multi: no posted old write",
              !ngx_stub_posted_has(up0->c.write));
    check_true("multi: old events closed-flagged",
              up0->c.read->closed && up0->c.write->closed);
    check_true("multi: old events deactivated",
              !up0->c.read->active && !up0->c.write->active);

    /* 第二条成功 */
    up1 = ngx_stub_last_upstream();
    check_true("multi: second upstream created", up1 != NULL && !up1->closed);
    dp_complete_connect(&f);
    check_true("multi: second upstream still open", !up1->closed);
    check_int("multi: conn alive", ngx_stub_finalize_count, 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("multi: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 修复轮 3 Minor 2：stub 事件状态机自测——active/posted 标志、post 去重、
 * close 清除状态与摘除队列、drain 对已关闭事件 stale 判定、NGX_AGAIN
 * connect 自动注册/投递 read/write。 */
static int stub_evt_calls;
static void stub_evt_handler(ngx_event_t *ev) {
    (void) ev;
    stub_evt_calls++;
}

static void test_stub_event_state(void) {
    /* 1) 手工连接：注册置 active、post 去重、close 清除状态并摘除队列。 */
    {
        ngx_stub_conn_t *sc = ngx_stub_conn_new();

        check_true("stub-evt: new conn not active",
                   !sc->rev.active && !sc->wev.active);
        check_int("stub-evt: handle_read ok",
                  ngx_handle_read_event(&sc->rev, 0), NGX_OK);
        check_true("stub-evt: read active", sc->rev.active);

        sc->rev.handler = stub_evt_handler;
        stub_evt_calls = 0;
        ngx_post_event(&sc->rev, &ngx_posted_events);
        ngx_post_event(&sc->rev, &ngx_posted_events);  /* 重复 post */
        check_int("stub-evt: post dedup",
                  ngx_stub_posted_count(&sc->rev), 1);
        check_true("stub-evt: posted flag", sc->rev.posted);

        /* close 前队列中有 1 个事件；close 后应被摘除、状态清除，
         * drain 不再派发。 */
        ngx_close_connection(&sc->c);
        check_true("stub-evt: close clears posted flag", !sc->rev.posted);
        check_true("stub-evt: close clears active", !sc->rev.active);
        check_true("stub-evt: close marks closed", sc->rev.closed);
        check_int("stub-evt: close dequeues event",
                  ngx_stub_posted_count(&sc->rev), 0);
        ngx_stub_drain_posted();
        check_int("stub-evt: handler not fired after close",
                  stub_evt_calls, 0);
        ngx_stub_conn_free(sc);
    }

    /* 2) stale 判定：已关闭连接残留在队列中的事件不被派发（防御路径）。 */
    {
        ngx_stub_conn_t *sc = ngx_stub_conn_new();

        sc->rev.handler = stub_evt_handler;
        stub_evt_calls = 0;
        ngx_post_event(&sc->rev, &ngx_posted_events);
        sc->rev.closed = 1;   /* 模拟 close 未能摘除的悬挂投递 */
        ngx_stub_drain_posted();
        check_int("stub-evt: stale event skipped", stub_evt_calls, 0);
        check_true("stub-evt: stale dequeued",
                   !ngx_stub_posted_has(&sc->rev));
        check_true("stub-evt: stale posted flag cleared", !sc->rev.posted);
        ngx_stub_conn_free(sc);
    }

    /* 3) NGX_AGAIN connect：自动注册 read/write 到事件后端（active），
     * 默认不投递；auto_post=1 时自动投递，drain 恰好派发一次。 */
    {
        ngx_peer_connection_t pc;
        struct sockaddr_in sin;
        ngx_stub_conn_t *up;

        ngx_memzero(&sin, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(80);
        inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

        ngx_stub_connect_reset();
        ngx_stub_connect_mode = 0;   /* AGAIN */
        ngx_stub_handle_reset();

        ngx_memzero(&pc, sizeof(pc));
        pc.sockaddr = (struct sockaddr *) &sin;
        pc.socklen = sizeof(sin);
        pc.get = ngx_event_get_peer;
        check_int("stub-evt: connect AGAIN",
                  ngx_event_connect_peer(&pc), NGX_AGAIN);
        up = ngx_stub_last_upstream();
        check_true("stub-evt: upstream created", up != NULL);
        check_true("stub-evt: connect auto-registered read",
                   up->c.read->active &&
                   ngx_stub_last_handle_read == up->c.read);
        check_true("stub-evt: connect auto-registered write",
                   up->c.write->active &&
                   ngx_stub_last_handle_write == up->c.write);
        /* 默认不自动投递：完成时机仍由测试驱动。 */
        check_true("stub-evt: not posted by default",
                   !ngx_stub_posted_has(up->c.read) &&
                   !ngx_stub_posted_has(up->c.write));
        ngx_stub_connect_reset();

        /* auto_post=1：自动投递 read/write；drain 后各派发一次并清标志。 */
        ngx_stub_connect_mode = 0;
        ngx_stub_connect_auto_post = 1;
        ngx_memzero(&pc, sizeof(pc));
        pc.sockaddr = (struct sockaddr *) &sin;
        pc.socklen = sizeof(sin);
        pc.get = ngx_event_get_peer;
        check_int("stub-evt: connect AGAIN auto-post",
                  ngx_event_connect_peer(&pc), NGX_AGAIN);
        up = ngx_stub_last_upstream();
        check_true("stub-evt: auto-posted read",
                   ngx_stub_posted_has(up->c.read));
        check_true("stub-evt: auto-posted write",
                   ngx_stub_posted_has(up->c.write));
        up->c.read->handler = stub_evt_handler;
        up->c.write->handler = stub_evt_handler;
        stub_evt_calls = 0;
        ngx_stub_drain_posted();
        check_int("stub-evt: auto-posted events fired once",
                  stub_evt_calls, 2);
        check_true("stub-evt: posted flags cleared after drain",
                   !up->c.read->posted && !up->c.write->posted);
        ngx_stub_connect_reset();

        /* close 先于 drain：自动投递的事件被摘除，drain 不派发。 */
        ngx_stub_connect_mode = 0;
        ngx_stub_connect_auto_post = 1;
        ngx_memzero(&pc, sizeof(pc));
        pc.sockaddr = (struct sockaddr *) &sin;
        pc.socklen = sizeof(sin);
        pc.get = ngx_event_get_peer;
        check_int("stub-evt: connect AGAIN auto-post 2",
                  ngx_event_connect_peer(&pc), NGX_AGAIN);
        up = ngx_stub_last_upstream();
        check_true("stub-evt: queued before close",
                   ngx_stub_posted_has(up->c.read) &&
                   ngx_stub_posted_has(up->c.write));
        up->c.read->handler = stub_evt_handler;
        up->c.write->handler = stub_evt_handler;
        stub_evt_calls = 0;
        ngx_close_connection(&up->c);
        check_true("stub-evt: close dequeues auto-posted",
                   !ngx_stub_posted_has(up->c.read) &&
                   !ngx_stub_posted_has(up->c.write));
        check_true("stub-evt: close marks auto-posted closed",
                   up->c.read->closed && up->c.write->closed);
        ngx_stub_drain_posted();
        check_int("stub-evt: no fire after close", stub_evt_calls, 0);
        ngx_stub_connect_reset();
    }
}

/* 黑洞：协议垃圾零响应字节 */
static void test_dp_blackhole(void) {
    dp_fxt_t f;
    uint8_t garbage[200];
    size_t i;

    dp_fxt_init(&f, 1);
    for (i = 0; i < sizeof(garbage); i++) {
        garbage[i] = (uint8_t) (i * 31 + 7);
    }
    dp_feed(&f, garbage, sizeof(garbage));
    check_int("blackhole: finalized", ngx_stub_finalize_count, 1);
    check_int("blackhole: rc OK", (long) ngx_stub_finalize_rc,
              NGX_STREAM_OK);
    check_int("blackhole: zero bytes to client", (long) f.down->send_len,
              0);
    check_true("blackhole: downstream closed", f.down->closed);
    dp_fxt_destroy(&f);
}

/* upstream 发送 AGAIN：积压排队与恢复 */
static void test_dp_upstream_stall(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    size_t s0 = seg_lens()[0];
    size_t s1 = s0 + seg_lens()[1];
    size_t s2 = s1 + seg_lens()[2];

    dp_fxt_init(&f, 1);
    dp_feed(&f, goldvec_stream_vector.client_wire, s0);
    rctx = ngx_stub_resolve_pending();
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();

    ngx_stub_handle_reset();
    up->send_stall = 1;
    dp_feed(&f, goldvec_stream_vector.client_wire + s0, s2 - s0);
    check_int("stall: nothing sent", (long) up->send_len, 0);
    check_int("stall: conn alive", ngx_stub_finalize_count, 0);
    /* up_flush 在 send 返回 NGX_AGAIN 时调用了 ngx_handle_write_event 注册
     * upstream 写事件（修复轮 2 Minor 3：断言调用与目标事件）。 */
    check_true("stall: handle_write_event called",
              ngx_stub_handle_write_count > 0);
    check_true("stall: registered upstream write",
              ngx_stub_last_handle_write == up->c.write);

    /* 恢复：写事件冲刷 */
    ngx_stub_conn_unstall_send(up);
    up->c.write->handler(up->c.write);
    ngx_stub_drain_posted();
    check_int("stall: flushed after unstall", (long) up->send_len, 282);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("stall: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 修复轮 2 Major 2：up_flush() 的 NGX_AGAIN 分支传播事件注册失败。
 * 当 ngx_handle_write_event 失败时，up_flush 返回 NGX_ERROR，
 * 调用方执行 usess_fail 静默断开会话。 */
static void test_dp_upstream_write_event_fail(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    size_t s0 = seg_lens()[0];

    dp_fxt_init(&f, 1);
    dp_feed(&f, goldvec_stream_vector.client_wire, s0);
    rctx = ngx_stub_resolve_pending();
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();

    /* Stall upstream send + fail write event registration：
     * egress_session_data → up_flush → send NGX_AGAIN →
     * ngx_handle_write_event 失败 → up_flush 返回 NGX_ERROR →
     * usess_fail → session error close → upstream 连接关闭。 */
    up->send_stall = 1;
    ngx_stub_handle_reset();
    ngx_stub_handle_write_fail = 1;

    dp_feed(&f, goldvec_stream_vector.client_wire + s0, seg_lens()[1]);
    ngx_stub_drain_posted();

    /* usess_fail 已执行：upstream 连接被 close_usess 关闭。 */
    check_true("wevt-fail: upstream closed", up->closed);
    check_int("wevt-fail: conn alive", ngx_stub_finalize_count, 0);

    ngx_stub_handle_write_fail = 0;
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("wevt-fail: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 修复轮 2 Minor 3 / 修复轮 3 Minor 3：高水位 / 低水位恢复测试。
 * 构造 mux_pending_output_size >= HIGH_WATER 的 upstream-read 场景，
 * 直接断言 pending 字节数与队列状态：高水位命中时 handler break、
 * 重挂读事件、期间不重复投递 posted event；下游 flush 降到高水位以下后
 * egress_pump 恰好重新投递一次 upstream read event。 */
static void test_dp_upstream_high_water(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    ngx_stream_mieru_conn_t *conn;
    size_t s0 = seg_lens()[0];
    size_t big_len = 4 * 1024 * 1024;  /* 4MB：足够填满 3MB 高水位 */
    uint8_t *big;

    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);
    dp_feed(&f, goldvec_stream_vector.client_wire, s0);
    rctx = ngx_stub_resolve_pending();
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();

    /* 停滞下游发送，使 wire 缓冲无法排空，积累至高水位。 */
    f.down->send_stall = 1;

    big = malloc(big_len);
    check_true("hwm: big alloc", big != NULL);
    if (big == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    memset(big, 'X', big_len);
    ngx_stub_conn_feed(up, big, big_len);
    free(big);

    ngx_stub_handle_reset();
    up->c.read->ready = 1;
    up->c.read->handler(up->c.read);
    ngx_stub_drain_posted();

    /* 直接断言 pending 字节数达到高水位（不再仅凭 recv_len>0 推断）。 */
    check_true("hwm: pending >= high water",
               mieru_mux_pending_output_size(conn->mux) >=
                   NGX_STREAM_MIERU_WIRE_HIGH_WATER);
    /* 高水位命中：handler break 并重挂读事件。 */
    check_true("hwm: handle_read_event called",
              ngx_stub_handle_read_count > 0);
    check_true("hwm: registered upstream read",
              ngx_stub_last_handle_read == up->c.read);
    check_int("hwm: conn alive", ngx_stub_finalize_count, 0);
    /* 未消费全部上游数据：高水位中断了读循环。 */
    check_true("hwm: upstream data remaining", up->recv_len > 0);
    /* 高水位期间不得向 posted 队列投递 upstream read（egress_pump 只在
     * 下行 flush 有进展后投递，避免无意义空转/重复投递）。 */
    check_true("hwm: no posted upstream read during high water",
              !ngx_stub_posted_has(up->c.read));

    /* 恢复：解除下游停滞，写事件冲刷 wire 缓冲降到高水位以下，
     * egress_pump 恰好重新投递一次 upstream read event。 */
    ngx_stub_conn_unstall_send(f.down);
    f.down->c.write->handler(f.down->c.write);
    /* 不立即 drain：先断言阈值下降与恰好一次重投递。 */
    check_true("hwm: pending dropped below high water",
               mieru_mux_pending_output_size(conn->mux) <
                   NGX_STREAM_MIERU_WIRE_HIGH_WATER);
    check_int("hwm: upstream read re-posted exactly once",
              ngx_stub_posted_count(up->c.read), 1);
    ngx_stub_drain_posted();
    check_int("hwm: conn alive after resume", ngx_stub_finalize_count, 0);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("hwm: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 修复轮 3 Minor 3：upstream read 高水位出口的 ngx_handle_read_event
 * 失败注入——注册失败按 upstream 故障 error close 会话（usess_fail），
 * 上游连接关闭而连接整体存活。 */
static void test_dp_upstream_read_event_fail(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    ngx_stream_mieru_conn_t *conn;
    size_t s0 = seg_lens()[0];
    size_t big_len = 4 * 1024 * 1024;
    uint8_t *big;

    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);
    dp_feed(&f, goldvec_stream_vector.client_wire, s0);
    rctx = ngx_stub_resolve_pending();
    ngx_stub_resolve_ok(rctx, "127.0.0.1");
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();

    f.down->send_stall = 1;

    big = malloc(big_len);
    check_true("revt-fail: big alloc", big != NULL);
    if (big == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    memset(big, 'X', big_len);
    ngx_stub_conn_feed(up, big, big_len);
    free(big);

    /* 高水位 break 出口重挂读事件失败 → usess_fail 静默断开会话。 */
    ngx_stub_handle_read_fail = 1;
    up->c.read->ready = 1;
    up->c.read->handler(up->c.read);
    ngx_stub_drain_posted();

    check_true("revt-fail: high water reached",
               mieru_mux_pending_output_size(conn->mux) >=
                   NGX_STREAM_MIERU_WIRE_HIGH_WATER);
    check_true("revt-fail: upstream closed", up->closed);
    check_int("revt-fail: conn alive", ngx_stub_finalize_count, 0);

    ngx_stub_handle_read_fail = 0;
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("revt-fail: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 下游发送 AGAIN：mux wire 滞留下行缓冲，写事件恢复 */
static void test_dp_downstream_stall(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stream_mieru_conn_t *conn;

    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);
    f.down->send_stall = 1;
    dp_feed(&f, goldvec_stream_vector.client_wire, seg_lens()[0]);
    check_int("down-stall: nothing sent", (long) f.down->send_len, 0);
    check_true("down-stall: buffered downstream",
               conn->down_len > conn->down_sent);
    check_int("down-stall: conn alive", ngx_stub_finalize_count, 0);

    ngx_stub_conn_unstall_send(f.down);
    f.down->c.write->handler(f.down->c.write);
    ngx_stub_drain_posted();
    check_true("down-stall: flushed", f.down->send_len > 0);

    rctx = ngx_stub_resolve_pending();
    if (rctx != NULL) {
        ngx_stub_resolve_ok(rctx, "127.0.0.1");
        dp_complete_connect(&f);
    }
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("down-stall: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 静态 IP / IPv6 目标的地址构造（不经过线序，直接驱动 egress_open） */
static void test_dp_static_ip_targets(void) {
    dp_fxt_t f;
    mieru_socks_request_t req;
    struct sockaddr_in *sin;
    struct sockaddr_in6 *sin6;
    ngx_stub_conn_t *up;

    dp_fxt_init(&f, 1);

    memset(&req, 0, sizeof(req));
    req.cmd = MIERU_SOCKS_CMD_CONNECT;
    req.atyp = MIERU_ADDR_IPV4;
    memcpy(req.host, "127.0.0.1", 9);
    req.host_len = 9;
    req.port = 8080;
    dp_conn(&f)->conf->allow_loopback_destination = 1;
    ngx_stream_mieru_egress_open(dp_conn(&f), 77, &req, NULL);
    check_int("static: v4 attempt", ngx_stub_connect_count, 1);
    sin = (struct sockaddr_in *) &ngx_stub_connect_addrs[0];
    check_int("static: v4 family", sin->sin_family, AF_INET);
    check_int("static: v4 port", ntohs(sin->sin_port), 8080);
    check_true("static: v4 addr",
               sin->sin_addr.s_addr == htonl(0x7f000001u));

    /* mux 中无此会话：拨号完成后静默拆除 upstream */
    up = ngx_stub_last_upstream();
    dp_complete_connect(&f);
    check_true("static: orphan session upstream closed", up->closed);

    memset(&req, 0, sizeof(req));
    req.cmd = MIERU_SOCKS_CMD_CONNECT;
    req.atyp = MIERU_ADDR_IPV6;
    memcpy(req.host, "::1", 3);
    req.host_len = 3;
    req.port = 9090;
    ngx_stream_mieru_egress_open(dp_conn(&f), 78, &req, NULL);
    check_int("static: v6 attempt", ngx_stub_connect_count, 2);
    sin6 = (struct sockaddr_in6 *) &ngx_stub_connect_addrs[1];
    check_int("static: v6 family", sin6->sin6_family, AF_INET6);
    check_int("static: v6 port", ntohs(sin6->sin6_port), 9090);
    check_true("static: v6 addr ::1",
               memcmp(&sin6->sin6_addr, &in6addr_loopback, 16) == 0);
    up = ngx_stub_last_upstream();
    dp_complete_connect(&f);
    check_true("static: v6 orphan closed", up->closed);

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("static: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* DOMAIN 内容为 IP 文本：绕过 resolver 直连 */
static void test_dp_domain_ip_literal(void) {
    dp_fxt_t f;
    mieru_socks_request_t req;
    struct sockaddr_in *sin;

    dp_fxt_init(&f, 1);

    memset(&req, 0, sizeof(req));
    req.cmd = MIERU_SOCKS_CMD_CONNECT;
    req.atyp = MIERU_ADDR_DOMAIN;
    memcpy(req.host, "192.0.2.7", 9);
    req.host_len = 9;
    req.port = 443;
    ngx_stream_mieru_egress_open(dp_conn(&f), 90, &req, NULL);
    check_true("domain-ip: no resolver used",
               ngx_stub_resolve_pending() == NULL);
    check_int("domain-ip: direct connect", ngx_stub_connect_count, 1);
    sin = (struct sockaddr_in *) &ngx_stub_connect_addrs[0];
    check_int("domain-ip: family", sin->sin_family, AF_INET);
    check_int("domain-ip: port", ntohs(sin->sin_port), 443);
    check_true("domain-ip: addr",
               sin->sin_addr.s_addr == htonl(0xc0000207u));

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    dp_fxt_destroy(&f);
}

/* 修复轮 2 Minor 4：ngx_snprintf 不自动补 NUL 场景下的 name.len / NUL 验证。
 * 启用 stub 的 no-NUL 模式（模拟真实 nginx ngx_snprintf 不写 NUL），
 * 验证生产代码用 last-name.data 计算 name.len 并显式写 NUL，
 * 哨兵字节 0xFD 未被读取/改写。旧代码用 ngx_strlen 会读越界。 */
static void test_dp_egress_name_formatter(void) {
    dp_fxt_t f;
    mieru_socks_request_t req;
    ngx_stream_mieru_usess_t *usess;
    size_t expect_len;

    ngx_stub_snprintf_no_nul = 1;
    dp_fxt_init(&f, 1);

    memset(&req, 0, sizeof(req));
    req.cmd = MIERU_SOCKS_CMD_CONNECT;
    req.atyp = MIERU_ADDR_IPV4;
    memcpy(req.host, "10.20.30.40", 11);
    req.host_len = 11;
    req.port = 65535;
    ((ngx_stream_mieru_user_pair_t *) dp_conn(&f)->conf->users->elts)[0].allow_private_ip = 1;
    ngx_stream_mieru_egress_open(dp_conn(&f), 42, &req, goldvec_stream_vector.username);

    /* egress_open 创建了 usess 并尝试直连。usess 的 name 由 ngx_snprintf 格式化。 */
    usess = dp_conn(&f)->usess_head;
    check_true("fmt: usess created", usess != NULL);
    if (usess == NULL) {
        ngx_stub_snprintf_no_nul = 0;
        dp_fxt_destroy(&f);
        return;
    }

    /* name.len = host_len + ":65535" = 11 + 6 = 17（指针算术，非 ngx_strlen） */
    expect_len = 11 + 6;
    check_int("fmt: name.len correct", (long) usess->name.len,
              (long) expect_len);
    /* 生产代码显式写了 NUL：name.data[name.len] == '\0' */
    check_true("fmt: NUL terminator written",
              usess->name.data[usess->name.len] == '\0');
    /* 哨兵字节（0xFD）在 NUL 之后未被改写：证明无缓冲越界写。 */
    check_true("fmt: sentinel intact after NUL",
              (unsigned char) usess->name.data[usess->name.len + 1] == 0xFD);

    ngx_stub_snprintf_no_nul = 0;
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    dp_fxt_destroy(&f);
}

/* 修复轮 3 Critical 1：mux 回调重入释放 usess 后的 UAF 防护。
 * 场景：open payload 在 SOCKS 请求后携带尾随数据；NGX_OK 立即连通拨号
 * 发生在 notify_session() 的 on_open_session 回调栈内；connect_complete
 * 调用 mieru_mux_session_upstream_result(...,0) 时 notify_session 再次
 * 同步回调 on_session_data（尾随数据）→ egress_session_data → upstream
 * send() 返回 NGX_AGAIN 且写事件注册失败 → usess_fail 重入释放 usess。
 * connect_complete 必须在 mux API 返回后按 conn/sid 重新查找确认存活，
 * 不得再触碰原 usess 指针（旧代码在此 up_flush 已释放内存，ASan 报
 * heap-use-after-free）。 */
static void test_dp_open_trailing_data_reentrant_free(void) {
    dp_fxt_t f;
    ngx_stub_conn_t *up;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cipher;
    uint8_t wire[256];
    size_t wire_len = 0;
    /* SOCKS5 CONNECT 127.0.0.1:80（atyp=IPv4，走直连立即拨号路径）。 */
    static const uint8_t socks_req[10] = {
        0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50
    };
    static const uint8_t tail[] = "PAYLOAD-TAIL!";
    uint8_t payload[10 + sizeof(tail)];
    size_t payload_len;

    memcpy(payload, socks_req, sizeof(socks_req));
    memcpy(payload + sizeof(socks_req), tail, sizeof(tail) - 1);
    payload_len = sizeof(socks_req) + sizeof(tail) - 1;

    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);
    check_true("reenter: ctx installed", conn != NULL);

    check_int("reenter: cipher init",
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &cipher), 0);
    check_int("reenter: build open with trailing payload",
              glue_append_session_segment(
                  &cipher, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                  UINT32_C(0x1234abcd), 0, 0,
                  payload, payload_len, wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    /* NGX_OK 立即连通 + 新 upstream 连接 send 立即停滞 + 写事件注册失败。 */
    ngx_stub_connect_mode = 1;
    ngx_stub_connect_send_stall = 1;
    ngx_stub_handle_write_fail = 1;

    dp_feed(&f, wire, wire_len);

    up = ngx_stub_last_upstream();
    check_true("reenter: upstream created", up != NULL);
    /* 重入的 usess_fail 已关闭 upstream 并释放 usess；connect_complete
     * 返回后不再触碰（ASan 下旧代码在此报 UAF）。 */
    check_true("reenter: upstream closed by reentrant fail",
               up != NULL && up->closed);
    check_true("reenter: nothing sent upstream", up != NULL && up->send_len == 0);
    check_true("reenter: usess released", conn->usess_head == NULL);
    check_int("reenter: conn alive", ngx_stub_finalize_count, 0);

    ngx_stub_handle_write_fail = 0;
    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("reenter: eof finalize", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 修复 Critical 1：同步拨号 NGX_OK 路径下 send_socks_reply 失败的延迟拆除。
 * on_open_session 回调栈内 connect_complete 同步执行；send_socks_reply 经
 * down_flush 命中下游 send 错误返回 NGX_ERROR。旧代码在此同步
 * ngx_stream_mieru_teardown（mieru_mux_free），回调返回后外层 notify_session
 * 继续访问已释放的 entry/m —— UAF（ASan 下旧代码必报 heap-use-after-free）。
 * 修复后改走 ngx_stream_mieru_defer_teardown：仅置 closing + 投递 posted 事件，
 * 回调返回后由事件层顶层 downstream_read 执行 teardown。 */
static void test_dp_sync_connect_downstream_send_err(void) {
    dp_fxt_t f;
    ngx_stub_conn_t *up;
    mieru_cipher_t cipher;
    uint8_t wire[256];
    size_t wire_len = 0;
    /* SOCKS5 CONNECT 127.0.0.1:80（atyp=IPv4，直连立即拨号）。 */
    static const uint8_t socks_req[10] = {
        0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50
    };

    dp_fxt_init(&f, 1);
    check_int("sync-senderr: cipher init",
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &cipher), 0);
    check_int("sync-senderr: build open",
              glue_append_session_segment(
                  &cipher, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                  UINT32_C(0x1234abcd), 0, 0, socks_req, sizeof(socks_req),
                  wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    /* 同步拨号 NGX_OK：connect_complete 在 on_open_session 回调栈内执行。
     * 下游 send 立即错误 → down_flush NGX_ERROR → send_socks_reply NGX_ERROR。 */
    ngx_stub_connect_mode = 1;
    f.down->send_err = 1;

    dp_feed(&f, wire, wire_len);

    up = ngx_stub_last_upstream();
    check_true("sync-senderr: upstream created", up != NULL);
    /* 延迟拆除经 dp_feed 内 drain_posted 完成：teardown → close_all →
     * upstream 关闭。stub 仅标记 destroyed 不释放对象，指针仍可断言。 */
    check_true("sync-senderr: upstream closed by deferred teardown",
               up != NULL && up->closed);
    check_int("sync-senderr: deferred finalize exactly once",
              ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

/* 修复 Important 1 #1：down_flush 在写事件注册失败时返回 NGX_ERROR。
 * 旧代码用 (void) 丢弃 ngx_handle_write_event 错误并返回 NGX_OK，留下
 * 无法冲刷且不会主动关闭的连接。修复后返回 NGX_ERROR，调用方据此拆除。 */
static void test_dp_down_flush_write_reg_fail(void) {
    dp_fxt_t f;
    mieru_cipher_t cipher;
    uint8_t wire[256];
    size_t wire_len = 0;
    static const uint8_t socks_req[10] = {
        0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50
    };

    dp_fxt_init(&f, 1);
    check_int("downflush-regfail: cipher init",
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &cipher), 0);
    check_int("downflush-regfail: build open",
              glue_append_session_segment(
                  &cipher, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                  UINT32_C(0x1234abcd), 0, 0, socks_req, sizeof(socks_req),
                  wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    /* 同步拨号 NGX_OK + 下游 send 停滞（AGAIN）+ 写事件注册失败：
     * down_flush 必须返回 NGX_ERROR（旧代码返回 NGX_OK 留下悬挂连接）。
     * send_socks_reply 据此走延迟拆除。 */
    ngx_stub_connect_mode = 1;
    ngx_stub_handle_reset();
    f.down->send_stall = 1;
    ngx_stub_handle_write_fail = 1;

    dp_feed(&f, wire, wire_len);

    check_int("downflush-regfail: deferred finalize",
              ngx_stub_finalize_count, 1);
    ngx_stub_handle_write_fail = 0;
    dp_fxt_destroy(&f);
}

/* 修复 Important 1 #2：downstream_read 重挂读事件失败时走安全延迟拆除。 */
static void test_dp_downstream_read_reg_fail(void) {
    dp_fxt_t f;
    mieru_cipher_t cipher;
    uint8_t wire[256];
    size_t wire_len = 0;
    static const uint8_t socks_req[10] = {
        0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50
    };

    dp_fxt_init(&f, 1);
    check_int("dsread-regfail: cipher init",
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &cipher), 0);
    check_int("dsread-regfail: build open",
              glue_append_session_segment(
                  &cipher, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                  UINT32_C(0x1234abcd), 0, 0, socks_req, sizeof(socks_req),
                  wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    /* 建立已连通会话：同步拨号 NGX_OK + 健康 upstream/downstream。 */
    ngx_stub_connect_mode = 1;
    dp_feed(&f, wire, wire_len);
    check_int("dsread-regfail: conn alive after dial",
              ngx_stub_finalize_count, 0);

    /* 下游读事件重挂失败（recv 无数据返回 AGAIN 后走到末尾注册）：
     * 旧代码 (void) 丢弃错误，连接永远无法再被唤醒；修复后走延迟拆除。 */
    ngx_stub_handle_reset();
    ngx_stub_handle_read_fail = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    ngx_stub_drain_posted();
    check_int("dsread-regfail: deferred finalize",
              ngx_stub_finalize_count, 1);
    ngx_stub_handle_read_fail = 0;
    dp_fxt_destroy(&f);
}

/* 修复 Important 1 #3：downstream_write 重挂写事件失败时走安全延迟拆除。 */
static void test_dp_downstream_write_reg_fail(void) {
    dp_fxt_t f;
    mieru_cipher_t cipher;
    uint8_t wire[256];
    size_t wire_len = 0;
    static const uint8_t socks_req[10] = {
        0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50
    };

    dp_fxt_init(&f, 1);
    check_int("dswrite-regfail: cipher init",
              glue_init_client_cipher(goldvec_stream_vector.unix_sec,
                                      &cipher), 0);
    check_int("dswrite-regfail: build open",
              glue_append_session_segment(
                  &cipher, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                  UINT32_C(0x1234abcd), 0, 0, socks_req, sizeof(socks_req),
                  wire, sizeof(wire), &wire_len), 0);
    mieru_cipher_clean(&cipher);

    /* 建立已连通会话：同步拨号 NGX_OK + 健康 upstream/downstream。 */
    ngx_stub_connect_mode = 1;
    dp_feed(&f, wire, wire_len);
    check_int("dswrite-regfail: conn alive after dial",
              ngx_stub_finalize_count, 0);

    /* 下游写事件重挂失败（down_flush 无残余返回 OK 后走到末尾注册）：
     * 旧代码 (void) 丢弃错误，连接无法再被唤醒冲刷；修复后走延迟拆除。 */
    ngx_stub_handle_reset();
    ngx_stub_handle_write_fail = 1;
    f.down->c.write->ready = 1;
    f.down->c.write->handler(f.down->c.write);
    ngx_stub_drain_posted();
    check_int("dswrite-regfail: deferred finalize",
              ngx_stub_finalize_count, 1);
    ngx_stub_handle_write_fail = 0;
    dp_fxt_destroy(&f);
}

/* tick：定时器运行 mux_tick 并重武器 */
static void test_dp_tick(void) {
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;

    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);
    check_true("tick: armed", ngx_stub_timer_active(&conn->tick));

    fake_mono_ms += 2000;   /* 推进单调时钟 */
    ngx_stub_fire_timers();
    check_int("tick: conn alive", ngx_stub_finalize_count, 0);
    check_true("tick: re-armed", ngx_stub_timer_active(&conn->tick));

    fake_mono_ms += 2000;
    ngx_stub_fire_timers();
    check_int("tick: still alive", ngx_stub_finalize_count, 0);
    check_true("tick: still armed", ngx_stub_timer_active(&conn->tick));

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("tick: eof finalize", ngx_stub_finalize_count, 1);
    /* teardown 已释放 conn：不再寻址 conn->tick 成员，改用 stub 暴露的
     * 定时器注册数量断言（teardown 内 ngx_del_timer 已摘除 tick）。 */
    check_int("tick: timer removed", ngx_stub_timer_count(), 0);
    dp_fxt_destroy(&f);
}

static void tcp_idle_open_active(dp_fxt_t *f) {
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    const uint8_t *wire = goldvec_stream_vector.client_wire;
    size_t s0 = seg_lens()[0];

    dp_fxt_init(f, 1);
    dp_conn(f)->conf->tcp_idle_timeout = 60000;
    dp_feed(f, wire, s0);
    rctx = ngx_stub_resolve_pending();
    check_true("idle setup: resolve pending", rctx != NULL);
    if (rctx != NULL) {
        ngx_stub_resolve_ok(rctx, "127.0.0.1");
    }
    dp_complete_connect(f);
    up = ngx_stub_last_upstream();
    check_true("idle setup: upstream connected", up != NULL && !up->closed);
    check_true("idle setup: active upstream session",
               dp_conn(f)->usess_head != NULL);
    /* Keep the fake clock aligned with the module's clamped monotonic clock. */
    fake_mono_ms = dp_conn(f)->last_activity_ms;
}

static void test_tcp_idle_timeout_runtime(void) {
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    ngx_stub_conn_t *up;
    const uint8_t *wire = goldvec_stream_vector.client_wire;
    size_t s0 = seg_lens()[0];
    size_t send_before;

    /* 0 disables idle timeout. */
    dp_fxt_init(&f, 1);
    conn = dp_conn(&f);
    check_int("idle run: default disabled",
              (long) conn->conf->tcp_idle_timeout, 0);
    fake_mono_ms = conn->last_activity_ms + 3600000;
    ngx_stub_fire_timers();
    check_int("idle run: disabled stays alive",
              ngx_stub_finalize_count, 0);
    check_true("idle run: disabled timer rearmed",
               ngx_stub_timer_active(&conn->tick));
    dp_fxt_destroy(&f);

    /* 60s of inactivity tears down even with an active upstream session. */
    tcp_idle_open_active(&f);
    conn = dp_conn(&f);
    up = ngx_stub_last_upstream();
    check_int("idle run: timeout enabled",
              (long) conn->conf->tcp_idle_timeout, 60000);
    fake_mono_ms += 59999;
    ngx_stub_fire_timers();
    check_int("idle run: alive before deadline",
              ngx_stub_finalize_count, 0);
    check_true("idle run: rearmed before deadline",
               ngx_stub_timer_active(&conn->tick));
    fake_mono_ms += 1;
    ngx_stub_log_clear();
    ngx_stub_fire_timers();
    check_int("idle run: finalized at 60s",
              ngx_stub_finalize_count, 1);
    check_int("idle run: silent ok finalize",
              (long) ngx_stub_finalize_rc, NGX_STREAM_OK);
    check_true("idle run: downstream closed", f.down->closed);
    check_true("idle run: active upstream closed", up->closed);
    check_int("idle run: mux tick removed", ngx_stub_timer_count(), 0);
    check_int("idle run: info log level",
              ngx_stub_last_log_level, NGX_LOG_INFO);
    check_log_contains("idle run: timeout logged", "idle timeout");
    dp_fxt_destroy(&f);

    /* Downstream read activity refreshes the deadline. */
    tcp_idle_open_active(&f);
    conn = dp_conn(&f);
    fake_mono_ms += 40000;
    ngx_stub_fire_timers();
    dp_feed(&f, wire + s0, seg_lens()[1]);
    check_int("idle read: alive after read",
              ngx_stub_finalize_count, 0);
    fake_mono_ms += 20000;
    ngx_stub_fire_timers();
    check_int("idle read: extended past original deadline",
              ngx_stub_finalize_count, 0);
    fake_mono_ms += 40000;
    ngx_stub_fire_timers();
    check_int("idle read: torn down 60s after read",
              ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);

    /* Upstream write activity refreshes the deadline through down_flush. */
    tcp_idle_open_active(&f);
    conn = dp_conn(&f);
    up = ngx_stub_last_upstream();
    fake_mono_ms += 40000;
    ngx_stub_fire_timers();
    send_before = f.down->send_len;
    ngx_stub_conn_feed(up, (const uint8_t *) "x", 1);
    up->c.read->handler(up->c.read);
    ngx_stub_drain_posted();
    check_true("idle write: downstream send progressed",
               f.down->send_len > send_before);
    check_int("idle write: alive after write",
              ngx_stub_finalize_count, 0);
    fake_mono_ms += 20000;
    ngx_stub_fire_timers();
    check_int("idle write: extended past original deadline",
              ngx_stub_finalize_count, 0);
    fake_mono_ms += 40000;
    ngx_stub_fire_timers();
    check_int("idle write: torn down 60s after write",
              ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

static void udp_config_listen(conf_fxt_t *f, int type)
{
    ngx_stream_conf_port_t *port;
    ngx_stream_conf_addr_t *addr;
    f->cmcf->ports = ngx_array_create(f->pool, 1, sizeof(*port));
    port = ngx_array_push(f->cmcf->ports);
    memset(port, 0, sizeof(*port));
    port->addrs = *ngx_array_create(f->pool, 1, sizeof(*addr));
    addr = ngx_array_push(&port->addrs);
    memset(addr, 0, sizeof(*addr));
    addr->opt.type = type;
    addr->default_server = &f->config_cscf;
}

static void test_udp_gate_order(void) {
    static const struct {
        const char *name;
        ngx_int_t before, after, expected, parse_expected;
        int type;
        unsigned reuseport_mask;
        int disabled, unresolved;
    } cases[] = {
        {"udp gate order: leading two all", 2, 2, NGX_OK, NGX_OK, SOCK_DGRAM, 3, 0, 0},
        {"udp gate order: leading two partial", 2, 2, NGX_ERROR, NGX_ERROR, SOCK_DGRAM, 1, 0, 0},
        {"udp gate order: leading two none", 2, 2, NGX_ERROR, NGX_ERROR, SOCK_DGRAM, 0, 0, 0},
        {"udp gate order: trailing two all", NGX_CONF_UNSET, 2, NGX_OK, NGX_OK, SOCK_DGRAM, 3, 0, 0},
        {"udp gate order: trailing two partial", NGX_CONF_UNSET, 2, NGX_ERROR, NGX_OK, SOCK_DGRAM, 1, 0, 0},
        {"udp gate order: trailing two none", NGX_CONF_UNSET, 2, NGX_ERROR, NGX_OK, SOCK_DGRAM, 0, 0, 0},
        /* Omitted worker_processes resolves to one in core init_conf. */
        {"udp gate order: omitted all", NGX_CONF_UNSET, NGX_CONF_UNSET, NGX_OK, NGX_OK, SOCK_DGRAM, 3, 0, 0},
        {"udp gate order: omitted partial", NGX_CONF_UNSET, NGX_CONF_UNSET, NGX_OK, NGX_OK, SOCK_DGRAM, 1, 0, 0},
        {"udp gate order: omitted none", NGX_CONF_UNSET, NGX_CONF_UNSET, NGX_OK, NGX_OK, SOCK_DGRAM, 0, 0, 0},
        {"udp gate order: trailing one", NGX_CONF_UNSET, 1, NGX_OK, NGX_OK, SOCK_DGRAM, 0, 0, 0},
        {"udp gate order: leading one", 1, 1, NGX_OK, NGX_OK, SOCK_DGRAM, 0, 0, 0},
        /* nginx's auto setter expands to ngx_ncpu before postconfiguration. */
        {"udp gate order: leading auto four none", 4, 4, NGX_ERROR, NGX_ERROR, SOCK_DGRAM, 0, 0, 0},
        {"udp gate order: leading auto four all", 4, 4, NGX_OK, NGX_OK, SOCK_DGRAM, 3, 0, 0},
        {"udp gate order: leading auto one", 1, 1, NGX_OK, NGX_OK, SOCK_DGRAM, 0, 0, 0},
        {"udp gate order: trailing auto four none", NGX_CONF_UNSET, 4, NGX_ERROR, NGX_OK, SOCK_DGRAM, 0, 0, 0},
        {"udp gate order: trailing auto four all", NGX_CONF_UNSET, 4, NGX_OK, NGX_OK, SOCK_DGRAM, 3, 0, 0},
        {"udp gate order: TCP two", 2, 2, NGX_OK, NGX_OK, SOCK_STREAM, 0, 0, 0},
        {"udp gate order: non-mieru UDP two", 2, 2, NGX_OK, NGX_OK, SOCK_DGRAM, 0, 1, 0},
        {"udp gate order: unresolved none", NGX_CONF_UNSET, NGX_CONF_UNSET, NGX_ERROR, NGX_OK, SOCK_DGRAM, 0, 0, 1},
        {"udp gate order: unresolved all", NGX_CONF_UNSET, NGX_CONF_UNSET, NGX_OK, NGX_OK, SOCK_DGRAM, 3, 0, 1}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        conf_fxt_t f;
        conf_fxt_init(&f);
        conf_directive(&f, f.conf, "mieru", "on", NULL);
        conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
        conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
        check_true("udp gate order: merge", conf_merge(&f) == NGX_CONF_OK);
        check_true("udp gate order: main conf", conf_init_main(&f) == NGX_CONF_OK);
        udp_config_listen(&f, cases[i].type);
        {
            ngx_stream_conf_port_t *port = f.cmcf->ports->elts;
            ngx_stream_conf_addr_t *addr = port->addrs.elts;
            addr->opt.reuseport = (cases[i].reuseport_mask & 1) != 0;
            addr = ngx_array_push(&port->addrs);
            memset(addr, 0, sizeof(*addr));
            addr->opt.type = cases[i].type;
            addr->opt.reuseport = (cases[i].reuseport_mask & 2) != 0;
            addr->default_server = &f.config_cscf;
        }
        if (cases[i].disabled) {
            f.conf->enable = 0;
        }
        f.ccf.worker_processes = cases[i].before;
        ngx_stub_log_clear();
        {
            char label[128];
            snprintf(label, sizeof(label), "%s: postconfiguration", cases[i].name);
            check_int(label, module_ctx()->postconfiguration(&f.cf),
                      cases[i].parse_expected);
        }
        if (cases[i].parse_expected == NGX_ERROR) {
            check_log_contains("udp gate order: early diagnostic", "mieru UDP with multiple workers requires listen ... udp reuseport");
            check_int("udp gate order: early emerg", ngx_stub_last_log_level, NGX_LOG_EMERG);
        }
        /* Independently verify the final guard, even after an early rejection. */
        /* Finish parsing trailing directives, then core init_conf defaults. */
        f.ccf.worker_processes = cases[i].after;
        if (!cases[i].unresolved && f.ccf.worker_processes == NGX_CONF_UNSET) {
            f.ccf.worker_processes = 1;
        }
        check_int("udp gate order: shared memory", ngx_stub_shared_memory_init(&f.cycle, NULL), NGX_OK);
        check_true("udp gate order: init_module installed", ngx_stream_mieru_module.init_module != NULL);
        ngx_stub_log_clear();
        if (ngx_stream_mieru_module.init_module != NULL) {
            check_int(cases[i].name, ngx_stream_mieru_module.init_module(&f.cycle), cases[i].expected);
            if (cases[i].expected == NGX_ERROR) {
                check_log_contains("udp gate order: diagnostic", "mieru UDP with multiple workers requires listen ... udp reuseport");
                check_int("udp gate order: emerg", ngx_stub_last_log_level, NGX_LOG_EMERG);
            }
        }
        conf_fxt_destroy(&f);
    }
}

static void test_udp_gate(void) {
    conf_fxt_t f;
    ngx_stream_mieru_main_conf_t *main;
    ngx_stream_conf_port_t *port;
    ngx_stream_conf_addr_t *addr;
    conf_fxt_init(&f);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
    check_true("udp gate: merge", conf_merge(&f) == NGX_CONF_OK);
    f.cmcf->ports = ngx_array_create(f.pool, 1, sizeof(*port));
    port = ngx_array_push(f.cmcf->ports);
    memset(port, 0, sizeof(*port));
    port->addrs = *ngx_array_create(f.pool, 1, sizeof(*addr));
    addr = ngx_array_push(&port->addrs);
    memset(addr, 0, sizeof(*addr));
    addr->opt.type = SOCK_DGRAM;
    addr->default_server = &f.config_cscf;
    f.ccf.worker_processes = 2;
    ngx_stub_log_clear();
    check_int("udp gate: two workers rejected", conf_postconfiguration(&f, NULL), NGX_ERROR);
    check_log_contains("udp gate: diagnostic", "mieru UDP with multiple workers requires listen ... udp reuseport");
    check_int("udp gate: emerg", ngx_stub_last_log_level, NGX_LOG_EMERG);
    f.ccf.worker_processes = 1;
    check_int("udp gate: one worker accepted", conf_postconfiguration(&f, NULL), NGX_OK);
    addr->opt.type = SOCK_STREAM;
    f.ccf.worker_processes = 2;
    check_int("udp gate: TCP two workers accepted", conf_postconfiguration(&f, NULL), NGX_OK);
    addr->opt.type = SOCK_DGRAM;
    f.conf->enable = 0;
    check_int("udp gate: disabled two workers accepted", conf_postconfiguration(&f, NULL), NGX_OK);
    f.conf->enable = 1;
    addr->default_server = NULL;
    addr->servers = *ngx_array_create(f.pool, 1, sizeof(ngx_stream_core_srv_conf_t *));
    *(ngx_stream_core_srv_conf_t **) ngx_array_push(&addr->servers) = &f.config_cscf;
    check_int("udp gate: non-default enabled server rejected", conf_postconfiguration(&f, NULL), NGX_ERROR);
    main = f.main_conf;
    check_int("udp gate: missing reuseport counted", main->udp_no_reuseport, 1);
    addr->opt.reuseport = 1;
    check_int("udp gate: non-default reuseport accepted", conf_postconfiguration(&f, NULL), NGX_OK);
    check_int("udp gate: missing reuseport reset", main->udp_no_reuseport, 0);
    check_true("udp gate: reuseport keeps UDP enabled", main->udp_enabled);
    /* An unrelated UDP address without reuseport must not inherit enablement. */
    addr = ngx_array_push(&port->addrs);
    memset(addr, 0, sizeof(*addr));
    addr->opt.type = SOCK_DGRAM;
    check_int("udp gate: unrelated UDP ignored", conf_postconfiguration(&f, NULL), NGX_OK);
    check_int("udp gate: unrelated UDP not counted", main->udp_no_reuseport, 0);
    f.cmcf->ports = NULL;
    check_int("udp gate: no ports accepted", conf_postconfiguration(&f, NULL), NGX_OK);
    check_int("udp gate: no ports clears enablement", main->udp_enabled, 0);
    check_int("udp gate: no ports clears count", main->udp_no_reuseport, 0);
    conf_fxt_destroy(&f);
}

/* Encode actual authenticated UDP packets, not a fake packet dispatcher. */
static size_t udp_wire(dp_fxt_t *f, uint32_t sid, uint8_t protocol,
    uint32_t seq, uint32_t ack, uint16_t window, const uint8_t *data,
    size_t len, uint8_t *out)
{
    mieru_packet_config_t cfg;
    mieru_packet_t *pk;
    mieru_cipher_t cipher;
    mieru_useg_node_t seg;
    ptrdiff_t n;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mtu = 1400;
    cfg.users = f->cf.conf->user_table;
    pk = mieru_packet_new(&cfg);
    check_true("udp wire: encoder", pk != NULL);
    check_int("udp wire: cipher", glue_init_client_cipher((uint64_t) fake_wall_sec, &cipher), 0);
    memset(&seg, 0, sizeof(seg));
    seg.protocol = protocol;
    seg.session_id = sid;
    seg.seq = seq;
    seg.unack_seq = ack;
    seg.window_size = window;
    seg.payload = (uint8_t *) data;
    seg.payload_len = (uint32_t) len;
    seg.wire_payload_len = (uint16_t) len;
    seg.block = &cipher;
    mieru_packet_set_time(pk, 0, (uint64_t) fake_wall_sec);
    n = mieru_packet_encode_seg(pk, &seg, out, 1400);
    mieru_packet_free(pk);
    check_true("udp wire: encoded", n > 0);
    return n > 0 ? (size_t) n : 0;
}

static void udp_fxt_init_quota(dp_fxt_t *f, const char *peer, int quota)
{
    ngx_stream_handler_pt *handlers;
    memset(f, 0, sizeof(*f));
    conf_fxt_init(&f->cf);
    conf_directive(&f->cf, f->cf.conf, "mieru", "on", NULL);
    conf_directive(&f->cf, f->cf.conf, "mieru_user", "name=alice", "password=password123");
    /* Use the existing fixture credentials so the shared cipher helper agrees. */
    {
        char user[100], pass[180];
        f->cf.conf->users = NULL;
        snprintf(user, sizeof(user), "name=%s", goldvec_stream_vector.username);
        snprintf(pass, sizeof(pass), "password=%s", goldvec_stream_vector.password);
        conf_fixture_user(&f->cf, user, pass, quota);
    }
    conf_directive(&f->cf, f->cf.main_conf, "mieru_replay_shm_size", "1m", NULL);
    check_true("udp setup: merge", conf_merge(&f->cf) == NGX_CONF_OK);
    udp_config_listen(&f->cf, SOCK_DGRAM);
    check_int("udp setup: postconfiguration", conf_postconfiguration(&f->cf, NULL), NGX_OK);
    set_fake_clocks(goldvec_stream_vector.unix_sec, 123456789000ULL);
    check_int("udp setup: init worker", ngx_stream_mieru_module.init_process(&f->cf.cycle), NGX_OK);
    handlers = f->cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
    f->content = handlers[0];
    f->down = ngx_stub_conn_new();
    ngx_stub_udp_set_peer(f->down, peer, 40123);
    f->s.connection = &f->down->c;
    f->s.ctx = f->sess_ctx;
    f->s.srv_conf = f->sess_srv_conf;
    f->down->c.data = &f->s;
    f->sess_srv_conf[MOD_IDX] = f->cf.conf;
    f->sess_srv_conf[CORE_IDX] = &f->cscf;
    ngx_stub_connect_reset();
    ngx_stub_finalize_reset();
    udp_input_calls = 0;
}

static void udp_fxt_init(dp_fxt_t *f, const char *peer) {
    udp_fxt_init_quota(f, peer, 0);
}

static int udp_decode(ngx_stub_conn_t *down, size_t index, mieru_useg_node_t *seg)
{
    mieru_cipher_t cipher;
    if (index >= down->datagram_count) {
        return -1;
    }
    glue_init_client_cipher((uint64_t) fake_wall_sec, &cipher);
    return mieru_packet_decode_seg(&cipher, down->send_q + down->datagram_offset[index],
        down->datagram_len[index], (uint32_t) (fake_wall_sec / 60), seg);
}

static void test_udp_data_and_timers(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    size_t len, before;
    ngx_event_t *sweep, *deadline;
    ngx_stub_conn_t *up;
    mieru_useg_node_t seg;
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t body[] = "upstream bytes";
    udp_fxt_init(&f, "127.0.0.2");
    check_int("udp timers: worker sweep only", ngx_stub_timer_count(), 1);
    sweep = ngx_stub_timer_at(0);
    check_int("udp timers: sweep interval", (long) sweep->timer_key, 5000);
    len = udp_wire(&f, 71, 2, 0, 0, 16, NULL, 0, wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("udp on: NGX_DONE", f.content(&f.s), NGX_DONE);
    check_true("udp on: packet application attached", dp_conn(&f) != NULL && dp_conn(&f)->uapps != NULL);
    check_true("udp on: TCP mux absent", dp_conn(&f)->mux == NULL);
    check_int("udp first: input once", (long) udp_input_calls, 1);
    check_int("udp first: shared absolute monotonic microseconds", udp_input_now, (int64_t) fake_mono_ms * 1000);
    check_int("udp first: wall clock independent", (long) udp_input_wall, (long) fake_wall_sec);
    check_true("udp first: consumed in phase", f.down->c.buffer->pos == f.down->c.buffer->last);
    check_true("udp output: datagram captured", f.down->datagram_count >= 1);
    memset(&seg, 0, sizeof(seg));
    check_int("udp output: response decodes", udp_decode(f.down, 0, &seg), 0);
    check_int("udp output: open response protocol", seg.protocol, 3);
    check_int("udp output: response session", seg.session_id, 71);
    free(seg.payload);
    check_int("udp output: sendto port", ntohs(((struct sockaddr_in *) &f.down->sent_to)->sin_port), 40123);
    check_mem("udp output: sendto IP", (uint8_t *) &((struct sockaddr_in *) &f.down->sent_to)->sin_addr,
              (const uint8_t[]) {127,0,0,2}, 4);
    check_int("udp timers: deadline added", ngx_stub_timer_count(), 2);
    deadline = ngx_stub_timer_at(0) == sweep ? ngx_stub_timer_at(1) : ngx_stub_timer_at(0);
    check_true("udp timers: deadline bounded", deadline->timer_key > 0 && deadline->timer_key <= 6000);
    len = udp_wire(&f, 71, 6, 1, 1, 16, socks, 3, wire);
    fake_mono_ms += 17;
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp subsequent: second input", (long) udp_input_calls, 2);
    check_int("udp subsequent: monotonic microseconds", udp_input_now, (int64_t) fake_mono_ms * 1000);
    check_int("udp socks: partial does not dial", ngx_stub_connect_count, 0);
    check_true("udp subsequent: borrowed buffer released", f.down->udp.buffer == NULL);
    len = udp_wire(&f, 71, 6, 2, 1, 16, socks + 3, sizeof(socks) - 3, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp socks: completed request dials", ngx_stub_connect_count, 1);
    up = ngx_stub_last_upstream();
    check_true("udp socks: upstream allocated", up != NULL);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    before = f.down->datagram_count;
    dp_complete_connect(&f);
    check_true("udp socks: success response emitted", f.down->datagram_count > before);
    memset(&seg, 0, sizeof(seg));
    check_int("udp socks: success response decodes", udp_decode(f.down, before, &seg), 0);
    check_int("udp socks: success response length", seg.payload_len, 10);
    if (seg.payload_len == 10) {
        check_mem("udp socks: success response bytes", seg.payload,
                  (const uint8_t[]) {5,0,0,1,0,0,0,0,0,0}, 10);
    }
    free(seg.payload);
    before = f.down->datagram_count;
    ngx_stub_conn_feed(up, body, sizeof(body));
    up->rev.handler(&up->rev);
    ngx_stub_drain_posted();
    check_true("udp egress: downstream data emitted", f.down->datagram_count > before);
    memset(&seg, 0, sizeof(seg));
    check_int("udp egress: payload decodes", udp_decode(f.down, f.down->datagram_count - 1, &seg), 0);
    check_int("udp egress: response data length", seg.payload_len, sizeof(body));
    if (seg.payload_len == sizeof(body)) {
        check_mem("udp egress: response data preserved", seg.payload, body, sizeof(body));
    }
    free(seg.payload);
    len = udp_wire(&f, 71, 6, 3, 1, 16, body, sizeof(body), wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp egress: client data forwarded", (long) up->send_len, sizeof(body));
    check_mem("udp egress: client data preserved", up->send_q, body, sizeof(body));
    before = f.down->datagram_count;
    fake_mono_ms += 7000;
    ngx_stub_fire_timer(deadline);
    check_true("udp timers: expiry sends retransmission or heartbeat", f.down->datagram_count > before);
    check_true("udp timers: deadline rearmed", ngx_stub_timer_active(deadline));
    check_true("udp timers: past deadline queued asynchronously", deadline->timer_key >= 1);
    fake_mono_ms += 61000;
    ngx_stub_fire_timer(sweep);
    check_int("udp sweep: session removed", mieru_packet_session_count(udp_input_packet), 0);
    ngx_stub_drain_posted();
    check_int("udp sweep: pseudo connection finalized", ngx_stub_finalize_count, 1);
    check_true("udp sweep: upstream closed", up->closed);
    check_true("udp sweep: periodic rearm", ngx_stub_timer_active(sweep));
    check_int("udp sweep: period unchanged", (long) sweep->timer_key, 5000);
    dp_fxt_destroy(&f);
    check_int("udp exit: all timers removed", ngx_stub_timer_count(), 0);
}

static void test_udp_off_and_errors(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    size_t len, i;
    mieru_useg_node_t seg;
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    udp_fxt_init(&f, "::ffff:127.0.0.3");
    f.cf.conf->enable = 0;
    check_int("udp off: remains DECLINED", f.content(&f.s), NGX_DECLINED);
    check_int("udp off: no packet input", (long) udp_input_calls, 0);
    f.cf.conf->enable = 1;
    ngx_stub_connect_mode = 2;
    len = udp_wire(&f, 72, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("udp failure: phase takeover", f.content(&f.s), NGX_DONE);
    check_int("udp address: mapped IPv4 normalized", udp_input_addr.family, 4);
    check_int("udp address: mapped zone zero", udp_input_addr.zone, 0);
    check_int("udp failure: no synchronous phase finalize", ngx_stub_finalize_count, 0);
    check_true("udp failure: close output exists", f.down->datagram_count >= 2);
    for (i = 0; i < f.down->datagram_count; i++) {
        memset(&seg, 0, sizeof(seg));
        check_int("udp failure: output decodes", udp_decode(f.down, i, &seg), 0);
        check_int("udp failure: no SOCKS error payload", seg.payload_len, 0);
        free(seg.payload);
    }
    memset(&seg, 0, sizeof(seg));
    check_int("udp failure: last close decodes", udp_decode(f.down, f.down->datagram_count - 1, &seg), 0);
    check_int("udp failure: non-graceful close request", seg.protocol, 4);
    free(seg.payload);
    ngx_stub_drain_posted();
    check_int("udp failure: deferred finalize once", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);

    udp_fxt_init(&f, "fe80::1");
    ((struct sockaddr_in6 *) &f.down->remote)->sin6_scope_id = 7;
    len = udp_wire(&f, 73, 2, 0, 0, 16, NULL, 0, wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    check_int("udp address: native IPv6", udp_input_addr.family, 6);
    check_int("udp address: scope preserved", udp_input_addr.zone, 7);
    check_int("udp output: sendto scope", ((struct sockaddr_in6 *) &f.down->sent_to)->sin6_scope_id, 7);
    dp_fxt_destroy(&f);

    udp_fxt_init(&f, "127.0.0.8");
    ngx_stub_udp_first(f.down, (const uint8_t[]) {1,2,3}, 3);
    check_int("udp malformed: phase taken", f.content(&f.s), NGX_DONE);
    check_int("udp malformed: no synchronous finalize", ngx_stub_finalize_count, 0);
    ngx_stub_drain_posted();
    check_int("udp malformed: unused pseudo connection removed", ngx_stub_finalize_count, 1);
    check_int("udp malformed: no response", (long) f.down->send_len, 0);
    dp_fxt_destroy(&f);

    udp_fxt_init(&f, "127.0.0.8");
    f.down->send_err = 1;
    len = udp_wire(&f, 74, 2, 0, 0, 16, NULL, 0, wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("udp send failure: phase taken", f.content(&f.s), NGX_DONE);
    ngx_stub_drain_posted();
    check_int("udp send failure: deferred finalize", ngx_stub_finalize_count, 1);
    check_true("udp send failure: packet session is closed",
               mieru_packet_session(udp_input_packet, 74) == NULL ||
               mieru_usession_state(mieru_packet_session(udp_input_packet, 74)) == MIERU_USESSION_CLOSED);
    fake_mono_ms += 5000;
    ngx_stub_fire_timers();
    check_int("udp send failure: sweep removes closed session", mieru_packet_session_count(udp_input_packet), 0);
    dp_fxt_destroy(&f);
}

static void test_udp_backpressure_and_cleanup(void)
{
    dp_fxt_t f;
    uint8_t wire[1400], received[100];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t data[] = "short write must preserve every byte";
    size_t len, before, i, total = 0;
    ngx_stub_conn_t *up;
    mieru_useg_node_t seg;
    udp_fxt_init(&f, "127.0.0.4");
    len = udp_wire(&f, 81, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("udp backpressure: connected", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    before = f.down->datagram_count;
    udp_write_short = 3;
    ngx_stub_conn_feed(up, data, sizeof(data));
    up->rev.handler(&up->rev);
    ngx_stub_drain_posted();
    check_true("udp backpressure: remainder retained", ngx_stream_mieru_udp_blocked(dp_conn(&f), 81));
    check_true("udp backpressure: read disabled", !up->rev.active && dp_conn(&f)->usess_head->udp_paused);
    check_true("udp backpressure: no posted read spin", !ngx_stub_posted_has(&up->rev));
    udp_write_stall = 0;
    len = udp_wire(&f, 81, 8, 0, 2, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    ngx_stub_drain_posted();
    check_true("udp backpressure: remainder drained", !ngx_stream_mieru_udp_blocked(dp_conn(&f), 81));
    check_true("udp backpressure: upstream read resumed", up->rev.active && !dp_conn(&f)->usess_head->udp_paused);
    for (i = before; i < f.down->datagram_count; i++) {
        memset(&seg, 0, sizeof(seg));
        check_int("udp backpressure: datagram decodes", udp_decode(f.down, i, &seg), 0);
        if (seg.payload_len != 0 && total + seg.payload_len <= sizeof(received)) {
            memcpy(received + total, seg.payload, seg.payload_len);
            total += seg.payload_len;
        }
        free(seg.payload);
    }
    check_int("udp backpressure: complete byte count", (long) total, sizeof(data));
    if (total == sizeof(data)) {
        check_mem("udp backpressure: bytes in order", received, data, sizeof(data));
    }
    /* Core can finalize a pseudo connection independently of the adapter. */
    ngx_destroy_pool(f.down->c.pool);
    f.down->c.pool = NULL;
    check_true("udp cleanup: external pool close removes ctx", dp_conn(&f) == NULL);
    check_true("udp cleanup: external pool close stops egress", up->closed);
    before = f.down->datagram_count;
    fake_mono_ms += 7000;
    ngx_stub_fire_timers();
    ngx_stub_drain_posted();
    check_int("udp cleanup: removed route never sends", (long) f.down->datagram_count, (long) before);
    dp_fxt_destroy(&f);
    check_int("udp cleanup: no timers", ngx_stub_timer_count(), 0);
}

static void test_udp_binding_and_multiple_sessions(void)
{
    dp_fxt_t f;
    ngx_stub_conn_t *other;
    ngx_stream_session_t os;
    void *ctx[2] = {NULL, NULL};
    uint8_t wire[1400];
    size_t len, before;
    udp_fxt_init(&f, "127.0.0.5");
    len = udp_wire(&f, 91, 2, 0, 0, 16, NULL, 0, wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    len = udp_wire(&f, 92, 2, 0, 0, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp multiplex: two packet sessions", mieru_packet_session_count(udp_input_packet), 2);
    len = udp_wire(&f, 91, 4, 1, 0, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    ngx_stub_drain_posted();
    check_true("udp multiplex: peer lives while second session exists", dp_conn(&f) != NULL && !f.down->closed);
    other = ngx_stub_conn_new();
    ngx_stub_udp_set_peer(other, "127.0.0.5", 40124);
    memset(&os, 0, sizeof(os));
    os.connection = &other->c;
    os.ctx = ctx;
    os.srv_conf = f.sess_srv_conf;
    other->c.data = &os;
    before = f.down->datagram_count;
    len = udp_wire(&f, 92, 6, 1, 0, 16, (const uint8_t[]) {5}, 1, wire);
    ngx_stub_udp_first(other, wire, len);
    check_int("udp migration: new pseudo connection taken", f.content(&os), NGX_DONE);
    check_true("udp migration: response stays original remote", f.down->datagram_count > before);
    check_int("udp migration: no response to changed port", (long) other->datagram_count, 0);
    ngx_stub_drain_posted();
    check_true("udp migration: unbound pseudo connection removed", other->closed);
    check_true("udp migration: original route survives", !f.down->closed);
    ngx_stub_conn_free(other);
    len = udp_wire(&f, 92, 4, 2, 0, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    ngx_stub_drain_posted();
    check_true("udp multiplex: last close finalizes peer", f.down->closed);
    dp_fxt_destroy(&f);
}

static void test_udp_close_after_disorder(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t one[] = "ONE", two[] = "TWO";
    size_t len, i;
    ngx_stub_conn_t *up;
    mieru_useg_node_t seg;
    int saw_close_response = 0;

    udp_fxt_init(&f, "127.0.0.6");
    len = udp_wire(&f, 101, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("udp disorder: takeover", f.content(&f.s), NGX_DONE);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("udp disorder: connected", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    len = udp_wire(&f, 101, 4, 3, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp disorder: close pending", ngx_stub_finalize_count, 0);
    check_true("udp disorder: conn alive", dp_conn(&f) != NULL);
    len = udp_wire(&f, 101, 6, 2, 1, 16, two, sizeof(two) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp disorder: no upstream before gap fill", (long) up->send_len, 0);
    len = udp_wire(&f, 101, 6, 1, 1, 16, one, sizeof(one) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp disorder: upstream complete", (long) up->send_len, 6);
    if (up->send_len == 6) {
        check_mem("udp disorder: upstream ordered data", up->send_q,
                  (const uint8_t *)"ONETWO", 6);
    }
    for (i = 0; i < f.down->datagram_count; i++) {
        memset(&seg, 0, sizeof(seg));
        if (udp_decode(f.down, i, &seg) == 0) {
            if (seg.protocol == 5 && seg.session_id == 101 &&
                seg.status_code == 0) {
                saw_close_response = 1;
            }
            free(seg.payload);
        }
    }
    check_true("udp disorder: close response sent", saw_close_response);
    ngx_stub_drain_posted();
    check_int("udp disorder: finalized", ngx_stub_finalize_count, 1);
    check_true("udp disorder: conn recycled", dp_conn(&f) == NULL);
    check_true("udp disorder: downstream closed", f.down->closed);
    check_true("udp disorder: upstream closed", up->closed);
    dp_fxt_destroy(&f);
}

static void test_udp_close_waits_upbuf_flush(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t one[] = "ONE", two[] = "TWO";
    size_t len;
    long inputs;
    ngx_stub_conn_t *up;

    udp_fxt_init(&f, "127.0.0.7");
    len = udp_wire(&f, 102, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("udp flush: connected", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    check_true("udp flush: upstream read starts active", up->rev.active);
    up->send_stall = 1;
    len = udp_wire(&f, 102, 4, 3, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    len = udp_wire(&f, 102, 6, 2, 1, 16, two, sizeof(two) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    len = udp_wire(&f, 102, 6, 1, 1, 16, one, sizeof(one) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("udp flush: not finalized while stalled",
              ngx_stub_finalize_count, 0);
    check_true("udp flush: conn alive", dp_conn(&f) != NULL);
    check_true("udp flush: app released",
               dp_conn(&f) != NULL && dp_conn(&f)->uapps == NULL);
    check_true("udp flush: usess retained",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL);
    check_true("udp flush: close_after_flush set",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL &&
               dp_conn(&f)->usess_head->close_after_flush);
    check_true("udp flush: drain read event removed", !up->rev.active);
    check_true("udp flush: drain deadline set",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL &&
               dp_conn(&f)->usess_head->drain_deadline_us > 0);
    check_int("udp flush: nothing sent yet", (long) up->send_len, 0);
    ngx_stub_drain_posted();
    check_int("udp flush: still alive after drain",
              ngx_stub_finalize_count, 0);
    inputs = udp_input_calls;
    ngx_stub_conn_unstall_send(up);
    up->c.write->handler(up->c.write);
    check_int("udp flush: buffered bytes flushed", (long) up->send_len, 6);
    if (up->send_len == 6) {
        check_mem("udp flush: buffered bytes order", up->send_q,
                  (const uint8_t *)"ONETWO", 6);
    }
    check_true("udp flush: upstream closed after flush", up->closed);
    check_true("udp flush: usess closed after flush",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head == NULL);
    ngx_stub_drain_posted();
    check_int("udp flush: empty resume skips packet input",
              (long) udp_input_calls, inputs);
    check_int("udp flush: finalized after flush",
              ngx_stub_finalize_count, 1);
    check_true("udp flush: conn recycled", dp_conn(&f) == NULL);
    check_true("udp flush: downstream closed", f.down->closed);
    dp_fxt_destroy(&f);
}

static void test_udp_error_close_drops_upbuf(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t body[] = "ABC";
    size_t len;
    ngx_stub_conn_t *up;

    udp_fxt_init(&f, "127.0.0.17");
    len = udp_wire(&f, 132, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("error close: connected", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    up->send_stall = 1;
    len = udp_wire(&f, 132, 6, 1, 1, 16, body, sizeof(body) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_int("error close: nothing sent while stalled",
              (long) up->send_len, 0);
    check_true("error close: up_buf populated",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL &&
               dp_conn(&f)->usess_head->up_len == 3 &&
               dp_conn(&f)->usess_head->up_sent == 0);
    f.down->send_err = 1;
    len = udp_wire(&f, 132, 6, 2, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_true("error close: usess closed immediately",
               dp_conn(&f) == NULL || dp_conn(&f)->usess_head == NULL);
    check_true("error close: upstream closed", up->closed);
    check_true("error close: app released",
               dp_conn(&f) == NULL || dp_conn(&f)->uapps == NULL);
    f.down->send_err = 0;
    ngx_stub_conn_unstall_send(up);
    if (up->c.write->handler != NULL) {
        up->c.write->handler(up->c.write);
    }
    check_int("error close: residual up_buf not flushed",
              (long) up->send_len, 0);
    ngx_stub_drain_posted();
    check_int("error close: conn finalized", ngx_stub_finalize_count, 1);
    check_true("error close: conn recycled", dp_conn(&f) == NULL);
    dp_fxt_destroy(&f);
}

static void test_udp_async_connect_error_drops_upbuf(void)
{
    dp_fxt_t f;
    uint8_t wire[1400], payload[14];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t tail[] = "TAIL";
    size_t len;
    ngx_stub_conn_t *up;

    udp_fxt_init(&f, "127.0.0.18");
    memcpy(payload, socks, sizeof(socks));
    memcpy(payload + sizeof(socks), tail, sizeof(tail) - 1);
    len = udp_wire(&f, 133, 2, 0, 0, 16, payload, sizeof(payload), wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("async close: takeover", f.content(&f.s), NGX_DONE);
    up = ngx_stub_last_upstream();
    check_true("async close: connecting", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    check_true("async close: tail queued in up_buf",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL &&
               !dp_conn(&f)->usess_head->connected &&
               dp_conn(&f)->usess_head->up_len == sizeof(tail) - 1 &&
               dp_conn(&f)->usess_head->up_sent == 0);
    check_int("async close: upstream empty before connect",
              (long) up->send_len, 0);
    f.down->send_err = 1;
    up->c.write->ready = 1;
    up->c.write->handler(up->c.write);
    check_true("async close: usess closed immediately",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head == NULL);
    check_true("async close: upstream closed", up->closed);
    check_int("async close: tail not flushed", (long) up->send_len, 0);
    check_true("async close: posted read queued",
               ngx_stub_posted_has(&f.down->rev));
    check_true("async close: app awaiting posted read",
               dp_conn(&f) != NULL && dp_conn(&f)->uapps != NULL);
    f.down->send_err = 0;
    ngx_stub_conn_unstall_send(up);
    if (up->c.write->handler != NULL) {
        up->c.write->handler(up->c.write);
    }
    check_int("async close: writable upstream still empty",
              (long) up->send_len, 0);
    ngx_stub_drain_posted();
    check_int("async close: finalized", ngx_stub_finalize_count, 1);
    check_true("async close: conn recycled", dp_conn(&f) == NULL);
    check_true("async close: downstream closed", f.down->closed);
    dp_fxt_destroy(&f);
}

static void test_udp_backpressure_close_zero_payload_drain(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    size_t len;
    ngx_stub_conn_t *up;
    ngx_event_t *sweep, *deadline_timer = NULL;
    ngx_uint_t i, timers;
    int64_t now_us;
    mieru_usession_t *sess;

    udp_fxt_init(&f, "127.0.0.16");
    sweep = ngx_stub_timer_at(0);
    len = udp_wire(&f, 131, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("bp zero close: connected", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    check_true("bp zero close: usess present",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL);
    if (dp_conn(&f) == NULL || dp_conn(&f)->usess_head == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    dp_conn(&f)->usess_head->up_len =
        NGX_STREAM_MIERU_UP_BACKLOG_GATE + 1;
    dp_conn(&f)->usess_head->up_sent = 0;
    len = udp_wire(&f, 131, 6, 1, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    len = udp_wire(&f, 131, 6, 2, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    sess = mieru_packet_session(udp_input_packet, 131);
    check_true("bp zero close: session active and no payload unread",
               sess != NULL &&
               mieru_usession_state(sess) != MIERU_USESSION_CLOSED &&
               !mieru_usession_has_unread(sess));
    len = udp_wire(&f, 131, 4, 3, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    sess = mieru_packet_session(udp_input_packet, 131);
    check_true("bp zero close: normal close accepted",
               sess != NULL &&
               mieru_usession_state(sess) == MIERU_USESSION_CLOSED &&
               !mieru_usession_has_unread(sess));
    now_us = (int64_t) fake_mono_ms * 1000;
    check_true("bp zero close: usess draining",
               dp_conn(&f) != NULL && dp_conn(&f)->uapps == NULL &&
               dp_conn(&f)->usess_head != NULL &&
               dp_conn(&f)->usess_head->close_after_flush);
    check_int("bp zero close: 15s drain deadline",
              (long) (dp_conn(&f)->usess_head->drain_deadline_us - now_us),
              (long) INT64_C(15000000));
    timers = ngx_stub_timer_count();
    for (i = 0; i < timers; ++i) {
        ngx_event_t *ev = ngx_stub_timer_at(i);
        if (ev != sweep && ev->timer_active) {
            deadline_timer = ev;
            break;
        }
    }
    check_true("bp zero close: deadline timer present",
               deadline_timer != NULL && deadline_timer->timer_set);
    check_int("bp zero close: deadline timer is 15s",
              (long) (deadline_timer == NULL ? 0 : deadline_timer->timer_key),
              15000);
    dp_fxt_destroy(&f);
}

static void test_udp_same_sid_drain_isolation(void)
{
    int mode;
    for (mode = 0; mode < 2; ++mode) {
        dp_fxt_t f;
        uint8_t wire[1400];
        const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
        const uint8_t one[] = "ONE", two[] = "TWO";
        const uint8_t fresh[] = "NEW", fresh2[] = "MORE";
        size_t len;
        ngx_stream_mieru_usess_t *old_usess;
        ngx_stub_conn_t *old_up, *new_up;

        udp_fxt_init(&f, "127.0.0.10");
        len = udp_wire(&f, 103, 2, 0, 0, 16, socks, sizeof(socks), wire);
        ngx_stub_udp_first(f.down, wire, len);
        check_int("same sid: takeover", f.content(&f.s), NGX_DONE);
        dp_complete_connect(&f);
        old_up = ngx_stub_last_upstream();
        check_true("same sid: old connected", old_up != NULL && !old_up->closed);
        if (old_up == NULL) {
            dp_fxt_destroy(&f);
            continue;
        }
        old_up->send_stall = 1;
        len = udp_wire(&f, 103, 4, 3, 1, 16, NULL, 0, wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        len = udp_wire(&f, 103, 6, 2, 1, 16, two, sizeof(two) - 1, wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        len = udp_wire(&f, 103, 6, 1, 1, 16, one, sizeof(one) - 1, wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        check_true("same sid: old usess draining",
                   dp_conn(&f) != NULL && dp_conn(&f)->uapps == NULL &&
                   dp_conn(&f)->usess_head != NULL &&
                   dp_conn(&f)->usess_head->close_after_flush);
        old_usess = dp_conn(&f) == NULL ? NULL : dp_conn(&f)->usess_head;
        mieru_packet_sweep(udp_input_packet, (int64_t) fake_mono_ms * 1000);
        check_true("same sid: old packet session swept",
                   mieru_packet_session(udp_input_packet, 103) == NULL);

        len = udp_wire(&f, 103, 2, 0, 0, 16, socks, sizeof(socks), wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        check_int("same sid: new session dials", ngx_stub_connect_count, 2);
        dp_complete_connect(&f);
        new_up = ngx_stub_last_upstream();
        check_true("same sid: new connected",
                   new_up != NULL && new_up != old_up && !new_up->closed);
        if (new_up == NULL) {
            dp_fxt_destroy(&f);
            continue;
        }
        check_true("same sid: old usess still draining",
                   dp_conn(&f) != NULL && old_usess != NULL &&
                   old_usess->close_after_flush &&
                   dp_conn(&f)->usess_head != old_usess);
        len = udp_wire(&f, 103, 6, 1, 2, 16, fresh, sizeof(fresh) - 1, wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        check_int("same sid: new data reaches new upstream",
                  (long) new_up->send_len, 3);
        if (new_up->send_len == 3) {
            check_mem("same sid: new data bytes", new_up->send_q,
                      fresh, 3);
        }

        if (mode == 0) {
            ngx_stub_conn_unstall_send(old_up);
            old_up->c.write->handler(old_up->c.write);
            check_int("same sid: old drain flushed",
                      (long) old_up->send_len, 6);
        } else {
            old_up->send_err = 1;
            old_up->c.write->handler(old_up->c.write);
        }
        check_true("same sid: old upstream closed", old_up->closed);
        check_true("same sid: new upstream alive", !new_up->closed);
        ngx_stub_drain_posted();
        check_true("same sid: new survives old drain completion",
                   dp_conn(&f) != NULL && new_up != NULL && !new_up->closed &&
                   dp_conn(&f)->uapps != NULL &&
                   dp_conn(&f)->usess_head != NULL &&
                   dp_conn(&f)->usess_head->sid == 103 &&
                   !dp_conn(&f)->usess_head->close_after_flush);
        len = udp_wire(&f, 103, 6, 2, 2, 16, fresh2,
                       sizeof(fresh2) - 1, wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        check_int("same sid: new data continues",
                  (long) new_up->send_len, 7);
        if (new_up->send_len == 7) {
            check_mem("same sid: combined new data", new_up->send_q,
                      (const uint8_t *)"NEWMORE", 7);
        }
        len = udp_wire(&f, 103, 4, 3, 2, 16, NULL, 0, wire);
        ngx_stub_udp_deliver(f.down, wire, len);
        ngx_stub_drain_posted();
        check_int("same sid: new session finalizes once",
                  ngx_stub_finalize_count, 1);
        check_true("same sid: new conn recycled", dp_conn(&f) == NULL);
        check_true("same sid: new upstream closed", new_up->closed);
        dp_fxt_destroy(&f);
    }
}

static void test_udp_drain_timeout(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t one[] = "ONE", two[] = "TWO";
    size_t len;
    int64_t now_us;
    ngx_stub_conn_t *up;
    ngx_event_t *sweep, *deadline_timer = NULL;
    ngx_uint_t i, timers;

    udp_fxt_init(&f, "127.0.0.11");
    sweep = ngx_stub_timer_at(0);
    len = udp_wire(&f, 104, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("udp drain timeout: connected", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    up->send_stall = 1;
    len = udp_wire(&f, 104, 4, 3, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    len = udp_wire(&f, 104, 6, 2, 1, 16, two, sizeof(two) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    len = udp_wire(&f, 104, 6, 1, 1, 16, one, sizeof(one) - 1, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    now_us = (int64_t) fake_mono_ms * 1000;
    check_true("udp drain timeout: draining",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL &&
               dp_conn(&f)->usess_head->close_after_flush);
    check_int("udp drain timeout: 15s deadline",
              (long) (dp_conn(&f)->usess_head->drain_deadline_us - now_us),
              (long) INT64_C(15000000));
    timers = ngx_stub_timer_count();
    for (i = 0; i < timers; ++i) {
        ngx_event_t *ev = ngx_stub_timer_at(i);
        if (ev != sweep && ev->timer_active) {
            deadline_timer = ev;
            break;
        }
    }
    check_true("udp drain timeout: deadline timer present",
               deadline_timer != NULL);
    check_true("udp drain timeout: deadline timer_set",
               deadline_timer != NULL && deadline_timer->timer_set);
    check_int("udp drain timeout: exact 15s timer",
              (long) (deadline_timer == NULL ? 0 : deadline_timer->timer_key),
              15000);
    fake_mono_ms += 15000;
    if (deadline_timer != NULL) {
        deadline_timer->handler(deadline_timer);
    }
    ngx_stub_drain_posted();
    check_int("udp drain timeout: finalized at deadline",
              ngx_stub_finalize_count, 1);
    check_true("udp drain timeout: conn recycled", dp_conn(&f) == NULL);
    check_true("udp drain timeout: upstream closed", up->closed);
    check_true("udp drain timeout: downstream closed", f.down->closed);
    dp_fxt_destroy(&f);
}

static void test_udp_open_emit_error_discards_tail(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t request[] = {
        5,1,0,1,127,0,0,1,0,80,'a','b','c','d','e','f'
    };
    size_t len;
    mieru_usession_t *sess;

    udp_fxt_init_quota(&f, "127.0.0.14", 1);
    ngx_stream_mieru_quota_account(&f.cf.log,
        goldvec_stream_vector.username, 2097152 - 1, 0);
    check_int("emit error: baseline quota available",
              ngx_stream_mieru_quota_check(goldvec_stream_vector.username,
                                           &f.cf.log), 0);
    f.down->send_err = 1;
    len = udp_wire(&f, 106, 2, 0, 0, 16, request, sizeof(request), wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("emit error: takeover", f.content(&f.s), NGX_DONE);
    check_int("emit error: no egress dial", ngx_stub_connect_count, 0);
    check_true("emit error: no upstream session",
               dp_conn(&f) == NULL || dp_conn(&f)->usess_head == NULL);
    check_int("emit error: quota not accounted",
              ngx_stream_mieru_quota_check(goldvec_stream_vector.username,
                                           &f.cf.log), 0);
    sess = mieru_packet_session(udp_input_packet, 106);
    check_true("emit error: session closed",
               sess != NULL &&
               mieru_usession_state(sess) == MIERU_USESSION_CLOSED);
    check_true("emit error: unread tail discarded",
               sess != NULL && !mieru_usession_has_unread(sess));
    mieru_packet_sweep(udp_input_packet, (int64_t) fake_mono_ms * 1000);
    check_true("emit error: sweep reclaims immediately",
               mieru_packet_session(udp_input_packet, 106) == NULL);
    ngx_stub_drain_posted();
    check_int("emit error: conn finalized", ngx_stub_finalize_count, 1);
    dp_fxt_destroy(&f);
}

static void test_udp_uapp_alloc_failure_cleanup(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t partial[] = {5,1,0};
    size_t len;
    ngx_event_t *sweep, *deadline_timer = NULL;
    ngx_uint_t i, timers;
    mieru_usession_t *failed;

    udp_fxt_init(&f, "127.0.0.15");
    sweep = ngx_stub_timer_at(0);
    len = udp_wire(&f, 120, 2, 0, 0, 16, partial, sizeof(partial), wire);
    ngx_stub_udp_first(f.down, wire, len);
    check_int("uapp fail: takeover", f.content(&f.s), NGX_DONE);
    check_true("uapp fail: existing session alive",
               dp_conn(&f) != NULL && dp_conn(&f)->uapps != NULL);
    fake_mono_ms += 11000;
    ngx_stream_mieru_udp_uapp_alloc_fail = 1;
    len = udp_wire(&f, 121, 2, 0, 0, 16, partial, sizeof(partial), wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    ngx_stream_mieru_udp_uapp_alloc_fail = 0;
    check_true("uapp fail: conn closing",
               dp_conn(&f) != NULL && dp_conn(&f)->closing);
    check_true("uapp fail: defer teardown posted",
               ngx_stub_posted_has(&f.down->rev));
    failed = mieru_packet_session(udp_input_packet, 121);
    check_true("uapp fail: failed session closed",
               failed != NULL &&
               mieru_usession_state(failed) == MIERU_USESSION_CLOSED);
    check_true("uapp fail: failed session unread cleared",
               failed != NULL && !mieru_usession_has_unread(failed));
    mieru_packet_sweep(udp_input_packet, (int64_t) fake_mono_ms * 1000);
    check_true("uapp fail: failed session swept immediately",
               mieru_packet_session(udp_input_packet, 121) == NULL);
    timers = ngx_stub_timer_count();
    for (i = 0; i < timers; ++i) {
        ngx_event_t *ev = ngx_stub_timer_at(i);
        if (ev != sweep && ev->timer_active) {
            deadline_timer = ev;
            break;
        }
    }
    check_true("uapp fail: closing conn deadline skipped",
               deadline_timer != NULL && deadline_timer->timer_key > 1);
    ngx_stub_drain_posted();
    check_int("uapp fail: conn finalized", ngx_stub_finalize_count, 1);
    check_true("uapp fail: conn recycled", dp_conn(&f) == NULL);
    dp_fxt_destroy(&f);
}

static void test_udp_discard_unread_sweep(void)
{
    static const uint8_t bad_socks[] = {
        5,2,0,1,127,0,0,1,0,80,'a','b','c','d','e','f'
    };
    static const uint8_t good_tail[] = {
        5,1,0,1,127,0,0,1,0,80,'a','b','c','d','e','f'
    };
    int kind;
    for (kind = 0; kind < 2; ++kind) {
        dp_fxt_t f;
        uint8_t wire[1400];
        size_t len;
        mieru_usession_t *sess;

        udp_fxt_init(&f, "127.0.0.12");
        if (kind == 1) {
            ((ngx_stream_mieru_user_pair_t *) f.cf.conf->users->elts)
                ->allow_loopback_ip = 0;
        }
        len = udp_wire(&f, 105, 2, 0, 0, 16,
                       kind == 0 ? bad_socks : good_tail, 16, wire);
        ngx_stub_udp_first(f.down, wire, len);
        check_int("discard unread: takeover", f.content(&f.s), NGX_DONE);
        sess = mieru_packet_session(udp_input_packet, 105);
        check_true("discard unread: session closed",
                   sess != NULL &&
                   mieru_usession_state(sess) == MIERU_USESSION_CLOSED);
        check_true("discard unread: no unread retained",
                   sess != NULL && !mieru_usession_has_unread(sess));
        mieru_packet_sweep(udp_input_packet,
                           (int64_t) fake_mono_ms * 1000);
        check_true("discard unread: sweep immediate",
                   mieru_packet_session(udp_input_packet, 105) == NULL);
        ngx_stub_drain_posted();
        check_int("discard unread: conn finalized",
                  ngx_stub_finalize_count, 1);
        dp_fxt_destroy(&f);
    }
}

static void test_udp_arm_skips_proto_closed_socks_deadline(void)
{
    dp_fxt_t f;
    uint8_t wire[1400];
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    const uint8_t partial[] = {5,1,0};
    size_t len;
    ngx_event_t *sweep, *deadline_timer = NULL;
    ngx_uint_t i, timers;
    ngx_stub_conn_t *up;

    udp_fxt_init(&f, "127.0.0.13");
    sweep = ngx_stub_timer_at(0);
    len = udp_wire(&f, 110, 2, 0, 0, 16, socks, sizeof(socks), wire);
    ngx_stub_udp_first(f.down, wire, len);
    f.content(&f.s);
    dp_complete_connect(&f);
    up = ngx_stub_last_upstream();
    check_true("udp arm: active upstream", up != NULL && !up->closed);
    if (up == NULL) {
        dp_fxt_destroy(&f);
        return;
    }
    len = udp_wire(&f, 110, 8, 0, 100, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_true("udp arm: upstream usess present",
               dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL);
    if (dp_conn(&f) != NULL && dp_conn(&f)->usess_head != NULL) {
        dp_conn(&f)->usess_head->up_len =
            NGX_STREAM_MIERU_UP_BACKLOG_GATE + 1;
        dp_conn(&f)->usess_head->up_sent = 0;
    }
    len = udp_wire(&f, 111, 2, 0, 0, 16, partial, sizeof(partial), wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    len = udp_wire(&f, 111, 4, 1, 1, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    check_true("udp arm: second app proto_closed under backpressure",
               dp_conn(&f) != NULL &&
               ngx_stream_mieru_egress_backpressured(dp_conn(&f)));
    fake_mono_ms += 11000;
    len = udp_wire(&f, 110, 8, 0, 100, 16, NULL, 0, wire);
    ngx_stub_udp_deliver(f.down, wire, len);
    timers = ngx_stub_timer_count();
    for (i = 0; i < timers; ++i) {
        ngx_event_t *ev = ngx_stub_timer_at(i);
        if (ev != sweep && ev->timer_active) {
            deadline_timer = ev;
            break;
        }
    }
    check_true("udp arm: deadline timer present", deadline_timer != NULL);
    check_true("udp arm: expired proto_closed socks deadline ignored",
               deadline_timer != NULL && deadline_timer->timer_key > 1);
    dp_fxt_destroy(&f);
}

static void test_udp_worker_ownership(void)
{
    conf_fxt_t f, candidate;
    ngx_stream_mieru_srv_conf_t *second;
    ngx_stream_core_srv_conf_t *cscf;
    ngx_stream_conf_ctx_t *ctx;
    ngx_stream_conf_port_t *ports;
    ngx_stream_conf_addr_t *addrs;
    conf_fxt_init(&f);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
    check_true("udp worker: first merge", conf_merge(&f) == NGX_CONF_OK);
    second = module_ctx()->create_srv_conf(&f.cf);
    second->enable = 1;
    second->users = f.conf->users;
    check_true("udp worker: second merge", module_ctx()->merge_srv_conf(&f.cf, f.prev, second) == NGX_CONF_OK);
    cscf = ngx_pcalloc(f.pool, sizeof(*cscf));
    ctx = ngx_pcalloc(f.pool, sizeof(*ctx));
    ctx->srv_conf = ngx_pcalloc(f.pool, 2 * sizeof(void *));
    ctx->srv_conf[MOD_IDX] = second;
    ctx->srv_conf[CORE_IDX] = cscf;
    cscf->ctx = ctx;
    *(ngx_stream_core_srv_conf_t **) ngx_array_push(&f.cmcf->servers) = cscf;
    udp_config_listen(&f, SOCK_DGRAM);
    ports = f.cmcf->ports->elts;
    addrs = ports[0].addrs.elts;
    addrs[0].servers = *ngx_array_create(f.pool, 1, sizeof(cscf));
    *(ngx_stream_core_srv_conf_t **) ngx_array_push(&addrs[0].servers) = cscf;
    check_int("udp worker: configure two servers", conf_postconfiguration(&f, NULL), NGX_OK);
    check_int("udp worker: init", ngx_stream_mieru_module.init_process(&f.cycle), NGX_OK);
    check_true("udp worker: distinct server runtimes", f.conf->udp != NULL && second->udp != NULL && f.conf->udp != second->udp);
    check_true("udp worker: immutable distinct user tables", f.conf->user_table != second->user_table);
    check_int("udp worker: one sweep for two servers", ngx_stub_timer_count(), 1);
    check_true("udp worker: sweep does not pin graceful exit", ngx_stub_timer_at(0)->cancelable);
    ngx_stream_mieru_module.exit_process(&f.cycle);
    check_true("udp worker: exit clears server pointers", f.conf->udp == NULL && second->udp == NULL);
    check_int("udp worker: exit removes timers", ngx_stub_timer_count(), 0);
    conf_fxt_init(&candidate);
    conf_directive(&candidate, candidate.conf, "mieru", "on", NULL);
    conf_directive(&candidate, candidate.conf, "mieru_user", "name=new", "password=new");
    conf_directive(&candidate, candidate.main_conf, "mieru_replay_shm_size", "1m", NULL);
    check_true("udp worker: candidate merge", conf_merge(&candidate) == NGX_CONF_OK);
    udp_config_listen(&candidate, SOCK_DGRAM);
    check_int("udp worker: candidate postconfiguration", conf_postconfiguration(&candidate, &f.cycle), NGX_OK);
    conf_fxt_destroy(&candidate);
    check_int("udp worker: old cycle respawns after rejected candidate", ngx_stream_mieru_module.init_process(&f.cycle), NGX_OK);
    check_true("udp worker: respawn uses old server runtimes", f.conf->udp != NULL && second->udp != NULL);
    check_int("udp worker: respawn still one sweep", ngx_stub_timer_count(), 1);
    ngx_stream_mieru_module.exit_process(&f.cycle);
    conf_fxt_destroy(&f);
}

static ngx_shm_zone_t *quota_zone(conf_fxt_t *f) {
    ngx_list_part_t *part;
    ngx_uint_t i;
    for (part = &f->cycle.shared_memory.part; part; part = part->next) {
        ngx_shm_zone_t *z = part->elts;
        for (i = 0; i < part->nelts; ++i)
            if (!strcmp((const char *)z[i].shm.name.data, "mieru_quota")) return &z[i];
    }
    return NULL;
}

static void test_quota_config(void) {
    conf_fxt_t f;
    const char *valid[] = {"quota_mb=7", "allow_private_ip", "quota_days=2",
        "name=a", "quota_days=32", "password=b", "allow_loopback_ip", "quota_mb=2147483647"};
    const char *bad[][5] = {
        {"name=a", "password=b", "quota_days=0", "quota_mb=1", NULL},
        {"name=a", "password=b", "quota_days=1", "quota_mb=0", NULL},
        {"name=a", "password=b", "quota_days=33", "quota_mb=1", NULL},
        {"name=a", "password=b", "quota_days=1", NULL, NULL},
        {"quota_mb=2147483648", "password=b", "name=a", "quota_days=1", NULL},
        {"unknown=yes", "password=b", "name=a", NULL, NULL},
        {"quota_days=-1", "password=b", "name=a", "quota_mb=1", NULL},
        {"quota_days=", "password=b", "name=a", NULL, NULL},
        {"quota_mb=9999999999999999999999999", "password=b", "name=a", NULL, NULL},
        {"quota_days=1x", "password=b", "name=a", NULL, NULL},
        {"name=a", "password=b", "quota_mb=1", NULL, NULL}
    };
    size_t i, n;
    conf_fxt_init(&f);
    check_true("quota config: multiple out-of-order pairs", conf_userv(&f, valid, 8) == NGX_CONF_OK);
    {
        ngx_stream_mieru_user_pair_t *p = f.conf->users->elts;
        check_int("quota config: two rules", p->n_quotas, 2);
        check_int("quota config: first days", p->quotas[0].days, 2);
        check_int("quota config: first mb", p->quotas[0].megabytes, 7);
        check_int("quota config: second mb", p->quotas[1].megabytes, INT32_MAX);
        check_true("quota config: permissions parsed", p->allow_private_ip && p->allow_loopback_ip);
    }
    check_true("quota config: disabled merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("quota config: disabled post", conf_postconfiguration(&f, NULL), NGX_OK);
    check_true("quota zone: disabled server has no zone", quota_zone(&f) == NULL);
    conf_fxt_destroy(&f);
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        conf_fxt_init(&f);
        for (n = 0; n < 5 && bad[i][n]; ++n) {}
        check_true("quota config: invalid rejected", conf_userv(&f, bad[i], n) == NGX_CONF_ERROR);
        conf_fxt_destroy(&f);
    }
    {
        const char *tokens[20] = {"name=a", "password=b"};
        for (i = 2; i < 20; i += 2) {
            tokens[i] = "quota_days=1"; tokens[i + 1] = "quota_mb=1";
        }
        conf_fxt_init(&f);
        check_true("quota config: eight accepted", conf_userv(&f, tokens, 18) == NGX_CONF_OK);
        conf_fxt_destroy(&f);
        conf_fxt_init(&f);
        check_true("quota config: nine rejected", conf_userv(&f, tokens, 20) == NGX_CONF_ERROR);
        conf_fxt_destroy(&f);
    }
    conf_fxt_init(&f);
    conf_directive(&f, f.main_conf, "mieru_quota_shm_size", "63k", NULL);
    check_true("quota zone: minimum enforced", conf_init_main(&f) == NGX_CONF_ERROR);
    conf_fxt_destroy(&f);
    conf_fxt_init(&f);
    conf_directive(&f, f.main_conf, "mieru_quota_shm_size", "64k", NULL);
    check_true("quota zone: minimum accepted", conf_init_main(&f) == NGX_CONF_OK);
    conf_fxt_destroy(&f);
    conf_fxt_init(&f);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
    check_true("quota zone: unlimited merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("quota zone: unlimited post", conf_postconfiguration(&f, NULL), NGX_OK);
    check_true("quota zone: unlimited has no quota zone", quota_zone(&f) == NULL);
    check_int("quota zone: default 16m", ((ngx_stream_mieru_main_conf_t *)f.main_conf)->quota_shm_size,
              16 * 1024 * 1024);
    conf_fxt_destroy(&f);
}

static void quota_conf(conf_fxt_t *f, const char *mb) {
    const char *tokens[] = {"name=a", "password=b", "quota_days=1", mb};
    conf_fxt_init(f);
    conf_directive(f, f->main_conf, "mieru_replay_shm_size", "1m", NULL);
    conf_directive(f, f->main_conf, "mieru_quota_shm_size", "64k", NULL);
    conf_directive(f, f->conf, "mieru", "on", NULL);
    check_true("quota reload: user", conf_userv(f, tokens, 4) == NGX_CONF_OK);
    check_true("quota reload: merge", conf_merge(f) == NGX_CONF_OK);
}

static void test_quota_lifecycle(void) {
    conf_fxt_t oldf, same, changed, absent;
    void *block;
    quota_conf(&oldf, "quota_mb=1");
    check_int("quota lifecycle: old zone", conf_postconfiguration(&oldf, NULL), NGX_OK);
    check_int("quota lifecycle: old worker", ngx_stream_mieru_module.init_process(&oldf.cycle), NGX_OK);
    block = quota_zone(&oldf)->data;
    ngx_stream_mieru_quota_account(&oldf.log, "a", 2097152, 0);
    check_int("quota lifecycle: used", ngx_stream_mieru_quota_check("a", &oldf.log), 1);
    ngx_stream_mieru_module.exit_process(&oldf.cycle);
    quota_conf(&same, "quota_mb=1");
    check_int("quota lifecycle: inherited zone", conf_postconfiguration(&same, &oldf.cycle), NGX_OK);
    check_true("quota lifecycle: same block", quota_zone(&same)->data == block);
    check_int("quota lifecycle: unnamed skips", ngx_stream_mieru_quota_check("", &same.log), 0);
    check_log_contains("quota lifecycle: notice", "quota zone inherited");
    check_int("quota lifecycle: new worker", ngx_stream_mieru_module.init_process(&same.cycle), NGX_OK);
    check_int("quota lifecycle: counters preserved", ngx_stream_mieru_quota_check("a", &same.log), 1);
    {
        ngx_shm_zone_t candidate = *quota_zone(&same);
        mieru_quota_table_t oversized = {0};
        size_t size = candidate.shm.size -
            ((uintptr_t)block - (uintptr_t)candidate.shm.addr);
        void *snapshot = malloc(size);
        oversized.n_users = size / sizeof(mieru_quota_user_t) + 1;
        candidate.data = &oversized;
        memcpy(snapshot, block, size);
        check_int("quota inherited capacity: candidate rejected",
                  candidate.init(&candidate, block), NGX_ERROR);
        check_log_contains("quota inherited capacity: emerg", "capacity insufficient");
        check_int("quota inherited capacity: log level", ngx_stub_last_log_level, NGX_LOG_EMERG);
        check_true("quota inherited capacity: old block untouched", !memcmp(snapshot, block, size));
        check_int("quota inherited capacity: old quota alive",
                  ngx_stream_mieru_quota_check("a", &same.log), 1);
        free(snapshot);
    }
    check_int("quota lifecycle: unknown fail-open", ngx_stream_mieru_quota_check("missing", &same.log), -1);
    check_log_contains("quota lifecycle: error logged", "allowing session");
    ngx_stream_mieru_module.exit_process(&same.cycle);
    quota_conf(&changed, "quota_mb=2");
    check_int("quota lifecycle: changed inherit", conf_postconfiguration(&changed, &same.cycle), NGX_OK);
    check_int("quota lifecycle: changed attach", ngx_stream_mieru_module.init_process(&changed.cycle), NGX_OK);
    check_log_contains("quota lifecycle: reset notice", "rebuilt");
    check_int("quota lifecycle: changed row cleared", ngx_stream_mieru_quota_check("a", &changed.log), 0);
    ngx_stream_mieru_quota_account(&changed.log, "a", 3145728, 0);
    check_int("quota lifecycle: respawn attach", ngx_stream_mieru_module.init_process(&changed.cycle), NGX_OK);
    check_int("quota lifecycle: respawn retains", ngx_stream_mieru_quota_check("a", &changed.log), 1);
    ngx_stream_mieru_module.exit_process(&changed.cycle);
    ((uint8_t *)block)[0] ^= 1;
    check_int("quota lifecycle: corrupt attach fails", ngx_stream_mieru_module.init_process(&changed.cycle), NGX_ERROR);
    check_int("quota lifecycle: attach emerg", ngx_stub_last_log_level, NGX_LOG_EMERG);
    ngx_stub_log_clear();
    fake_clocks_enabled = 1;
    fake_wall_sec = 1700000000;
    check_int("quota missing attach: fail open", ngx_stream_mieru_quota_check("a", &changed.log), 0);
    check_log_contains("quota missing attach: warning", "not attached; allowing session");
    check_int("quota missing attach: WARN", ngx_stub_last_log_level, NGX_LOG_WARN);
    ngx_stub_log_clear();
    ngx_stream_mieru_quota_check("a", &changed.log);
    check_true("quota missing attach: rate limited", !ngx_stub_last_log[0]);
    fake_wall_sec += 60;
    ngx_stream_mieru_quota_check("a", &changed.log);
    check_log_contains("quota missing attach: next minute", "not attached; allowing session");
    fake_clocks_enabled = 0;
    ngx_stream_mieru_module.exit_process(&changed.cycle);
    conf_fxt_init(&absent);
    check_true("quota lifecycle: absent merge", conf_merge(&absent) == NGX_CONF_OK);
    check_int("quota lifecycle: absent init", conf_postconfiguration(&absent, NULL), NGX_OK);
    check_int("quota lifecycle: absent cycle skipped", ngx_stream_mieru_module.init_process(&absent.cycle), NGX_OK);
    ngx_stub_log_clear();
    check_int("quota lifecycle: detached fail-open", ngx_stream_mieru_quota_check("a", &absent.log), 0);
    check_true("quota no zone: silent", !ngx_stub_last_log[0]);
    conf_fxt_destroy(&absent);
    conf_fxt_destroy(&changed);
    conf_fxt_destroy(&same);
    conf_fxt_destroy(&oldf);
}

static void test_quota_tcp(void) {
    int mode;
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    for (mode = 0; mode < 4; ++mode) {
        dp_fxt_t f;
        mieru_cipher_t cipher;
        uint8_t wire[512], plain[MIERU_METADATA_LEN];
        size_t len = 0, got = 0;
        mieru_session_meta_t meta;
        dp_fxt_init_quota(&f, 0, 1);
        check_true("quota TCP: zone registered", quota_zone(&f.cf) != NULL);
        ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username, 2097152, 0);
        check_int("quota TCP: exhausted", ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 1);
        if (mode == 1) ngx_stream_mieru_quota_detach();
        if (mode == 2) ((uint8_t *)quota_zone(&f.cf)->data)[0] ^= 1;
        glue_init_client_cipher((uint64_t)fake_wall_sec, &cipher);
        check_int("quota TCP: encode", glue_append_session_segment(&cipher, fake_wall_sec,
            2, 901, 0, 0, mode == 3 ? NULL : socks, mode == 3 ? 0 : sizeof(socks),
            wire, sizeof(wire), &len), 0);
        dp_feed(&f, wire, len);
        check_int("quota TCP: dial policy", ngx_stub_connect_count, mode == 1 || mode == 2 ? 1 : 0);
        glue_init_client_cipher((uint64_t)fake_wall_sec, &cipher);
        check_true("quota TCP: output exists", f.down->send_len >= MIERU_MUX_FIRST_METADATA_WIRE_LEN);
        if (f.down->send_len >= MIERU_MUX_FIRST_METADATA_WIRE_LEN) {
            check_int("quota TCP: decrypt", mieru_cipher_decrypt(&cipher, f.down->send_q,
                MIERU_MUX_FIRST_METADATA_WIRE_LEN, plain, &got), 0);
            check_int("quota TCP: decode", mieru_session_meta_unmarshal(plain, (uint32_t)(fake_wall_sec / 60), &meta), 0);
            check_int("quota TCP: first protocol", meta.protocol, mode == 1 || mode == 2 ? 3 : 4);
            check_int("quota TCP: status", meta.status_code, mode == 1 || mode == 2 ? 0 : 1);
            check_int("quota TCP: no extra response", f.down->send_len,
                MIERU_MUX_FIRST_METADATA_WIRE_LEN + meta.suffix_len);
        }
        if (mode == 2) check_log_contains("quota TCP: failure logged", "quota");
        dp_fxt_destroy(&f);
    }
    /* Both directions must participate, SOCKS included, once per accepted byte. */
    {
        dp_fxt_t f;
        mieru_cipher_t cipher;
        uint8_t wire[512];
        size_t len = 0;
        dp_fxt_init_quota(&f, 0, 1);
        ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username, 2097152 - 21, 0);
        glue_init_client_cipher((uint64_t)fake_wall_sec, &cipher);
        glue_append_session_segment(&cipher, fake_wall_sec, 2, 902, 0, 0,
                                     socks, sizeof(socks), wire, sizeof(wire), &len);
        dp_feed(&f, wire, len);
        dp_complete_connect(&f);
        check_int("quota TCP meter: not double counted", ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 0);
        {
            ngx_stub_conn_t *up = ngx_stub_last_upstream();
            check_true("quota TCP meter: connected", up != NULL);
            if (up) {
                ngx_stub_conn_feed(up, (const uint8_t *)"x", 1);
                up->c.read->handler(up->c.read);
            }
        }
        check_int("quota TCP meter: both directions counted", ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 1);
        dp_fxt_destroy(&f);
    }
}

static void test_quota_udp(void) {
    int mode;
    const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    for (mode = 0; mode < 3; ++mode) {
        dp_fxt_t f;
        uint8_t wire[1400];
        size_t len;
        mieru_useg_node_t seg = {0};
        udp_fxt_init_quota(&f, "127.0.0.9", 1);
        ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username, 0, 2097152);
        if (mode == 1) ngx_stream_mieru_quota_detach();
        if (mode == 2) ((uint8_t *)quota_zone(&f.cf)->data)[0] ^= 1;
        len = udp_wire(&f, 903, 2, 0, 0, 16, socks, sizeof(socks), wire);
        ngx_stub_udp_first(f.down, wire, len);
        check_int("quota UDP: takeover", f.content(&f.s), NGX_DONE);
        check_int("quota UDP: dial policy", ngx_stub_connect_count, mode ? 1 : 0);
        check_int("quota UDP: decode", udp_decode(f.down, 0, &seg), 0);
        check_int("quota UDP: first protocol", seg.protocol, mode ? 3 : 4);
        check_int("quota UDP: status", seg.status_code, mode ? 0 : 1);
        free(seg.payload);
        if (!mode) {
            check_int("quota UDP: only close, no open response", f.down->datagram_count, 1);
            check_true("quota UDP: no app", dp_conn(&f) == NULL || dp_conn(&f)->uapps == NULL);
        }
        dp_fxt_destroy(&f);
    }
    {
        dp_fxt_t f;
        uint8_t wire[1400];
        size_t len;
        udp_fxt_init_quota(&f, "127.0.0.9", 1);
        ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username, 2097152 - 21, 0);
        len = udp_wire(&f, 904, 2, 0, 0, 16, socks, sizeof(socks), wire);
        ngx_stub_udp_first(f.down, wire, len);
        f.content(&f.s);
        dp_complete_connect(&f);
        check_int("quota UDP meter: not double counted", ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 0);
        check_int("quota UDP meter: final byte", ngx_stream_mieru_udp_write(dp_conn(&f), 904, (const uint8_t *)"x", 1), MIERU_MUX_OK);
        check_int("quota UDP meter: both directions counted", ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 1);
        dp_fxt_destroy(&f);
    }
}

static void test_quota_invalid_socks_udp(void) {
    uint8_t invalid[] = {5, 1, 0, 99, 127, 0, 0, 1, 0, 80};
    int version;
    for (version = 0; version < 2; ++version) {
        dp_fxt_t f;
        uint8_t wire[1400];
        size_t len;
        size_t expected = version ? 3 : 4;
        invalid[0] = version ? 4 : 5;
        udp_fxt_init_quota(&f, "127.0.0.9", 1);
        /* The UDP app reads SOCKS one byte at a time. Match test_mux's same
         * invalid request, including TCP's 3-byte + 7-byte fragmentation. */
        ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username,
                                       2097152 - expected - 1, 0);
        len = udp_wire(&f, 905, 2, 0, 0, 16, invalid, sizeof(invalid), wire);
        check_true("invalid SOCKS UDP: encoded", len != 0);
        ngx_stub_udp_first(f.down, wire, len);
        check_int("invalid SOCKS UDP: takeover", f.content(&f.s), NGX_DONE);
        check_int("invalid SOCKS UDP: never dials", ngx_stub_connect_count, 0);
        check_int("invalid SOCKS UDP: no tail overcount",
                  ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 0);
        ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username, 1, 0);
        check_int(version ? "invalid version UDP: exactly 3 like TCP" :
                  "invalid ATYP UDP: exactly 4 like split TCP",
                  ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 1);
        dp_fxt_destroy(&f);
    }
}

static void test_quota_rejected_socks_tail(void) {
    int udp, connect, split;
    for (udp = 0; udp < 2; ++udp) {
        for (connect = 0; connect < 2; ++connect) {
            for (split = 0; split <= (udp ? 1 : 0); ++split) {
                dp_fxt_t f;
                mieru_cipher_t cipher;
                uint8_t request[] = {5,2,0,1,127,0,0,1,0,80,'a','b','c','d','e','f'};
                uint8_t wire[1400];
                size_t len = 0;
                size_t expected = !udp && connect ? 16 : 10;
                char name[128];
                request[1] = connect ? 1 : 2;
                if (udp) udp_fxt_init_quota(&f, "127.0.0.9", 1);
                else dp_fxt_init_quota(&f, 0, 1);
                ((ngx_stream_mieru_user_pair_t *)f.cf.conf->users->elts)->allow_loopback_ip = 0;
                /* One byte below exhaustion after exactly the expected usage. */
                ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username,
                                               2097152 - expected - 1, 0);
                if (udp) {
                    len = udp_wire(&f, 906, 2, 0, 0, 16, request,
                                   split ? 10 : sizeof(request), wire);
                    check_true("rejected SOCKS UDP: encoded", len != 0);
                    ngx_stub_udp_first(f.down, wire, len);
                    check_int("rejected SOCKS UDP: takeover", f.content(&f.s), NGX_DONE);
                    if (split) {
                        len = udp_wire(&f, 906, 6, 1, 1, 16, request + 10, 6, wire);
                        check_true("rejected SOCKS UDP: tail encoded", len != 0);
                        ngx_stub_udp_deliver(f.down, wire, len);
                    }
                    check_true("rejected SOCKS UDP: app removed",
                               dp_conn(&f) == NULL || dp_conn(&f)->uapps == NULL);
                } else {
                    check_int("rejected SOCKS TCP: cipher", glue_init_client_cipher(fake_wall_sec, &cipher), 0);
                    check_int("rejected SOCKS TCP: encoded", glue_append_session_segment(
                        &cipher, fake_wall_sec, 2, 906, 0, 0, request, sizeof(request),
                        wire, sizeof(wire), &len), 0);
                    mieru_cipher_clean(&cipher);
                    dp_feed(&f, wire, len);
                    check_true("rejected SOCKS TCP: session removed",
                               mieru_mux_session_user(dp_conn(&f)->mux, 906) == NULL);
                }
                check_int("rejected SOCKS: never dials", ngx_stub_connect_count, 0);
                snprintf(name, sizeof(name), "%s %s split=%d: no tail overcount",
                         udp ? "UDP" : "TCP", connect ? "precheck" : "command", split);
                check_int(name, ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 0);
                ngx_stream_mieru_quota_account(&f.cf.log, goldvec_stream_vector.username, 1, 0);
                snprintf(name, sizeof(name), "%s %s split=%d: exactly %zu bytes",
                         udp ? "UDP" : "TCP", connect ? "precheck" : "command", split, expected);
                check_int(name, ngx_stream_mieru_quota_check(goldvec_stream_vector.username, &f.cf.log), 1);
                dp_fxt_destroy(&f);
            }
        }
    }
}

static void test_egress_config(void) {
    conf_fxt_t f;
    conf_fxt_init(&f);
    check_true("egress default merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("egress bypass default off", f.conf->allow_loopback_destination, 0);
    conf_fxt_destroy(&f);
    conf_fxt_init(&f);
    f.prev->allow_loopback_destination = 1;
    check_true("egress inherited merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("egress bypass inherited", f.conf->allow_loopback_destination, 1);
    conf_fxt_destroy(&f);
    conf_fxt_init(&f);
    f.prev->allow_loopback_destination = 1;
    check_true("egress explicit off", conf_directive(&f, f.conf,
        "mieru_allow_loopback_destination", "off", NULL) == NGX_CONF_OK);
    check_true("egress override merge", conf_merge(&f) == NGX_CONF_OK);
    check_int("egress bypass overridden", f.conf->allow_loopback_destination, 0);
    conf_fxt_destroy(&f);
}

static void test_egress_precheck(void) {
    static const struct {
        const char *host;
        mieru_addr_type_t atyp;
        int bypass, user, private_ip, loopback_ip, allow;
    } cases[] = {
        {"127.0.0.1", MIERU_ADDR_IPV4, 0, 1, 0, 0, 0},
        {"127.0.0.1", MIERU_ADDR_IPV4, 0, 1, 0, 1, 1},
        {"127.0.0.1", MIERU_ADDR_IPV4, 1, 0, 0, 0, 1},
        {"127.0.0.1", MIERU_ADDR_IPV4, 0, 0, 0, 1, 0},
        {"10.0.0.1", MIERU_ADDR_IPV4, 0, 0, 1, 0, 0},
        {"10.0.0.1", MIERU_ADDR_IPV4, 1, 1, 0, 1, 0},
        {"10.0.0.1", MIERU_ADDR_IPV4, 0, 1, 1, 0, 1},
        {"127.0.0.1", MIERU_ADDR_IPV4, 0, 1, 1, 0, 0},
        {"::1", MIERU_ADDR_IPV6, 0, 1, 0, 0, 0},
        {"::1", MIERU_ADDR_IPV6, 0, 1, 0, 1, 1},
        {"fc00::1", MIERU_ADDR_IPV6, 0, 1, 0, 1, 0},
        {"fc00::1", MIERU_ADDR_IPV6, 0, 1, 1, 0, 1},
        {"8.8.8.8", MIERU_ADDR_IPV4, 0, 0, 0, 0, 1},
        {"169.254.1.1", MIERU_ADDR_IPV4, 0, 0, 0, 0, 1},
        {"fe80::1", MIERU_ADDR_IPV6, 0, 0, 0, 0, 1},
        {"localhost", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"localhost6", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"LocalHost", MIERU_ADDR_DOMAIN, 0, 0, 0, 0, 0},
        {"example.com", MIERU_ADDR_DOMAIN, 0, 0, 0, 0, 1},
        {"10.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"127.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"::ffff:127.0.0.1", MIERU_ADDR_IPV6, 0, 1, 0, 0, 0},
        {"localhost\0evil", MIERU_ADDR_DOMAIN, 0, 0, 0, 0, 1},
        {"127.0.0.1\0evil", MIERU_ADDR_DOMAIN, 0, 0, 0, 0, 1},
        {"127.0.0.1", MIERU_ADDR_IPV4, 0, 2, 0, 1, 0},
        {"10.0.0.1", MIERU_ADDR_IPV4, 0, 3, 1, 0, 0},
        {"127.0.0.1", MIERU_ADDR_IPV4, 1, 2, 0, 0, 1},
        {"LOCALHOST", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"LOCALHOST", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"LOCALHOST", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 0},
        {"LOCALHOST", MIERU_ADDR_DOMAIN, 1, 0, 0, 0, 1},
        {"localhost.", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"localhost.", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"localhost.", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 0},
        {"localhost.", MIERU_ADDR_DOMAIN, 1, 0, 0, 0, 1},
        {"127.0.0.1.", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"127.0.0.1.", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"127.0.0.1.", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 0},
        {"127.0.0.1.", MIERU_ADDR_DOMAIN, 1, 0, 0, 0, 1},
        {"::1%lo", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"::1%lo", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"::1%lo", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 0},
        {"::1%lo", MIERU_ADDR_DOMAIN, 1, 0, 0, 0, 1},
        {"::ffff:127.0.0.1%eth0", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"::ffff:127.0.0.1%eth0", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"fd00::1%eth0", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 1},
        {"fd00::1%eth0", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 0},
        {"fd00::1%eth0", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"fd00::1%eth0", MIERU_ADDR_DOMAIN, 1, 1, 0, 0, 0},
        {"fd00::1%eth0", MIERU_ADDR_DOMAIN, 1, 1, 1, 0, 1},
        {"0127.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"0127.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"0127.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 0},
        {"0127.0.0.1", MIERU_ADDR_DOMAIN, 1, 0, 0, 0, 1},
        {"127.00.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"127.00.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"127..0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"127..0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 1},
        {"127..0.1", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 0},
        {"010.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 0},
        {"010.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 1, 0, 1},
        {"010.0.0.1", MIERU_ADDR_DOMAIN, 0, 1, 0, 1, 0},
        {"::1%", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 1},
        {"::1%a%b", MIERU_ADDR_DOMAIN, 0, 1, 0, 0, 1}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        dp_fxt_t f;
        mieru_socks_request_t req = {0};
        ngx_stream_mieru_user_pair_t *pair;
        dp_fxt_init(&f, 1);
        pair = f.cf.conf->users->elts;
        pair->allow_private_ip = cases[i].private_ip;
        pair->allow_loopback_ip = cases[i].loopback_ip;
        f.cf.conf->allow_loopback_destination = cases[i].bypass;
        req.cmd = MIERU_SOCKS_CMD_CONNECT;
        req.atyp = cases[i].atyp;
        req.host_len = i == 22 || i == 23 ? 14 : strlen(cases[i].host);
        memcpy(req.host, cases[i].host, req.host_len);
        req.port = 80;
        ngx_stream_mieru_egress_open(dp_conn(&f), 909, &req,
            cases[i].user == 1 ? goldvec_stream_vector.username :
            cases[i].user == 2 ? NULL : cases[i].user == 3 ? "" : "unregistered");
        check_int(cases[i].host, ngx_stub_connect_count +
                  (ngx_stub_resolve_pending() != NULL), cases[i].allow);
        if (!cases[i].allow) check_true("precheck reject: no upstream session",
                                       dp_conn(&f)->usess_head == NULL);
        dp_fxt_destroy(&f);
    }
    /* Authenticated wire: default rejects without dial; user permission dials. */
    for (i = 0; i < 2; ++i) {
        dp_fxt_t f;
        mieru_cipher_t cipher;
        uint8_t wire[256];
        size_t len = 0;
        const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
        dp_fxt_init(&f, 1);
        ((ngx_stream_mieru_user_pair_t *)f.cf.conf->users->elts)->allow_loopback_ip = i;
        check_int("precheck wire cipher", glue_init_client_cipher(
            goldvec_stream_vector.unix_sec, &cipher), 0);
        check_int("precheck wire build", glue_append_session_segment(&cipher,
            goldvec_stream_vector.unix_sec, MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
            910, 0, 0, socks, sizeof(socks), wire, sizeof(wire), &len), 0);
        mieru_cipher_clean(&cipher);
        dp_feed(&f, wire, len);
        check_int("precheck wire dial", ngx_stub_connect_count, i);
        check_int("precheck wire session", dp_conn(&f)->usess_head != NULL, i);
        if (!i) {
            mieru_cipher_t recv;
            size_t off = 0;
            check_int("precheck wire decode init", glue_init_client_cipher(
                goldvec_stream_vector.unix_sec, &recv), 0);
            check_int("precheck wire open response", glue_decrypt_open_resp(&recv,
                f.down->send_q, f.down->send_len, &off), 0);
            check_int("precheck wire silent fail: only open response",
                      f.down->send_len, off);
            check_true("precheck wire session removed",
                       mieru_mux_session_user(dp_conn(&f)->mux, 910) == NULL);
            mieru_cipher_clean(&recv);
        }
        dp_fxt_destroy(&f);
    }
    /* UDP must consume the authenticated app user at the same egress gate. */
    for (i = 0; i < 2; ++i) {
        dp_fxt_t f;
        uint8_t wire[1400];
        size_t len;
        const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
        udp_fxt_init_quota(&f, "127.0.0.9", 0);
        ((ngx_stream_mieru_user_pair_t *)f.cf.conf->users->elts)->allow_loopback_ip = i;
        len = udp_wire(&f, 911, 2, 0, 0, 16, socks, sizeof(socks), wire);
        check_true("precheck UDP wire encoded", len != 0);
        ngx_stub_udp_first(f.down, wire, len);
        check_int("precheck UDP takeover", f.content(&f.s), NGX_DONE);
        check_int("precheck UDP dial", ngx_stub_connect_count, i);
        check_int("precheck UDP upstream", dp_conn(&f)->usess_head != NULL, i);
        if (!i) {
            mieru_useg_node_t seg = {0};
            check_true("precheck UDP app closed", dp_conn(&f)->uapps == NULL);
            check_int("precheck UDP: only open response, ACK and close request",
                      f.down->datagram_count, 3);
            check_int("precheck UDP open response decodes", udp_decode(f.down, 0, &seg), 0);
            check_int("precheck UDP open response protocol", seg.protocol,
                      MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
            check_int("precheck UDP open response session", seg.session_id, 911);
            check_int("precheck UDP open response has no SOCKS payload", seg.payload_len, 0);
            free(seg.payload);
            memset(&seg, 0, sizeof(seg));
            check_int("precheck UDP ACK decodes", udp_decode(f.down, 1, &seg), 0);
            check_int("precheck UDP ACK protocol", seg.protocol,
                      MIERU_PROTOCOL_ACK_SERVER_TO_CLIENT);
            check_int("precheck UDP ACK session", seg.session_id, 911);
            check_int("precheck UDP ACK has no SOCKS payload", seg.payload_len, 0);
            free(seg.payload);
            memset(&seg, 0, sizeof(seg));
            check_int("precheck UDP close request decodes", udp_decode(f.down, 2, &seg), 0);
            check_int("precheck UDP close request protocol", seg.protocol,
                      MIERU_PROTOCOL_CLOSE_SESSION_REQUEST);
            check_int("precheck UDP close request session", seg.session_id, 911);
            check_int("precheck UDP close request status", seg.status_code, 0);
            check_int("precheck UDP close request has no SOCKS error payload", seg.payload_len, 0);
            free(seg.payload);
        }
        dp_fxt_destroy(&f);
    }
}

/* ---------------- traffic pattern 配置与胶水透传 ---------------- */

static ngx_command_t *tp_find_cmd(const char *name)
{
    ngx_command_t *cmd;
    for (cmd = ngx_stream_mieru_module.commands; cmd->name.len != 0; cmd++) {
        if (strcmp((const char *)cmd->name.data, name) == 0) {
            return cmd;
        }
    }
    return NULL;
}

static char *conf_tokens(conf_fxt_t *f, void *conf, const char *name,
                         const char *const *tokens, size_t n)
{
    ngx_command_t *cmd = tp_find_cmd(name);
    ngx_array_t *args;
    ngx_str_t *v;
    size_t i;

    if (cmd == NULL) {
        return "test bug: unknown tp directive";
    }
    args = ngx_array_create(f->pool, (ngx_uint_t)n + 1, sizeof(ngx_str_t));
    if (args == NULL) {
        return "test bug: array alloc";
    }
    for (i = 0; i <= n; i++) {
        const char *src = i ? tokens[i - 1] : name;
        size_t l = strlen(src);

        v = ngx_array_push(args);
        if (v == NULL) {
            return "test bug: push";
        }
        v->data = ngx_pnalloc(f->pool, l + 1);
        if (v->data == NULL) {
            return "test bug: data alloc";
        }
        memcpy(v->data, src, l + 1);
        v->len = l;
    }
    f->cf.args = args;
    return cmd->set(&f->cf, cmd, conf);
}

static char *conf_t1(conf_fxt_t *f, void *conf, const char *name,
                     const char *a1)
{
    const char *t[1] = {a1};
    return conf_tokens(f, conf, name, t, 1);
}

static char *conf_t2(conf_fxt_t *f, void *conf, const char *name,
                     const char *a1, const char *a2)
{
    const char *t[2] = {a1, a2};
    return conf_tokens(f, conf, name, t, 2);
}

static void test_tp_directive_shapes_and_defaults(void)
{
    static const char *names[] = {
        "mieru_traffic_pattern", "mieru_traffic_pattern_seed",
        "mieru_traffic_pattern_unlock_all", "mieru_traffic_pattern_nonce",
        "mieru_traffic_pattern_padding", "mieru_traffic_pattern_low_entropy",
        "mieru_traffic_pattern_encoded", "mieru_traffic_pattern_tcp_fragment"
    };
    size_t i;
    conf_fxt_t f;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        ngx_command_t *cmd = tp_find_cmd(names[i]);

        check_true("tp cmd present", cmd != NULL);
        if (cmd == NULL) continue;
        check_true("tp cmd stream+srv context",
                   (cmd->type & NGX_STREAM_MAIN_CONF) != 0 &&
                   (cmd->type & NGX_STREAM_SRV_CONF) != 0);
        check_true("tp cmd srv conf offset",
                   cmd->conf == NGX_STREAM_SRV_CONF_OFFSET);
    }
    check_true("mieru_traffic_pattern is NGX_CONF_FLAG",
               (tp_find_cmd("mieru_traffic_pattern")->type & NGX_CONF_FLAG) != 0);
    check_true("nonce is NGX_CONF_1MORE",
               (tp_find_cmd("mieru_traffic_pattern_nonce")->type & NGX_CONF_1MORE) != 0);
    check_true("padding is NGX_CONF_1MORE",
               (tp_find_cmd("mieru_traffic_pattern_padding")->type & NGX_CONF_1MORE) != 0);
    check_true("low_entropy is NGX_CONF_1MORE",
               (tp_find_cmd("mieru_traffic_pattern_low_entropy")->type & NGX_CONF_1MORE) != 0);
    check_true("tcp_fragment is NGX_CONF_1MORE",
               (tp_find_cmd("mieru_traffic_pattern_tcp_fragment")->type & NGX_CONF_1MORE) != 0);
    check_true("tcp_fragment cmd stream+srv context",
               (tp_find_cmd("mieru_traffic_pattern_tcp_fragment")->type &
                (NGX_STREAM_MAIN_CONF | NGX_STREAM_SRV_CONF)) ==
               (NGX_STREAM_MAIN_CONF | NGX_STREAM_SRV_CONF));

    conf_fxt_init(&f);
    check_true("tp unconfigured merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_true("tp unconfigured disabled default",
               f.conf->traffic_pattern.enabled == 0 &&
               f.conf->traffic_pattern.nonce_type == MIERU_NONCE_TYPE_RANDOM &&
               f.conf->traffic_pattern.max_middle_padding_len == 255 &&
               f.conf->traffic_pattern.max_end_padding_len == 255 &&
               f.conf->traffic_pattern.low_entropy_enabled == 0 &&
               f.conf->traffic_pattern_enable == NGX_CONF_UNSET);
    conf_fxt_destroy(&f);
}

static void test_tp_scalar_and_flag_directives(void)
{
    static const char *ok_seeds[] = {"-2147483648", "2147483647", "-42", "0"};
    static const int32_t want_seeds[] = {INT32_MIN, INT32_MAX, -42, 0};
    static const char *bad_seeds[] = {
        "", "-", "+1", "- 1", " 1", "1 ", "2147483648", "-2147483649",
        "0x10", "12abc", "abc", "--1"
    };
    conf_fxt_t f;
    size_t i;

    for (i = 0; i < 4; i++) {
        conf_fxt_init(&f);
        check_int("seed valid rc", (long)(intptr_t)(
                  conf_t1(&f, f.conf, "mieru_traffic_pattern_seed", ok_seeds[i])), (long)(intptr_t)(
                  NGX_CONF_OK));
        check_true("seed raw stored", f.conf->traffic_pattern_raw.has_seed &&
                   f.conf->traffic_pattern_raw.seed == want_seeds[i]);
        check_int("seed duplicate rejected", (long)(intptr_t)(
                  conf_t1(&f, f.conf, "mieru_traffic_pattern_seed", "1")), (long)(intptr_t)(
                  NGX_CONF_ERROR));
        check_true("seed duplicate preserves original",
                   f.conf->traffic_pattern_raw.seed == want_seeds[i]);
        conf_fxt_destroy(&f);
    }
    for (i = 0; i < sizeof(bad_seeds) / sizeof(bad_seeds[0]); i++) {
        conf_fxt_init(&f);
        check_int("seed invalid rejected", (long)(intptr_t)(
                  conf_t1(&f, f.conf, "mieru_traffic_pattern_seed", bad_seeds[i])), (long)(intptr_t)(
                  NGX_CONF_ERROR));
        check_true("seed failure leaves has_seed=0",
                   f.conf->traffic_pattern_raw.has_seed == 0 &&
                   f.conf->tp_has_fine == 0);
        conf_fxt_destroy(&f);
    }

    /* mieru_traffic_pattern flag slot: on activates implicit, off disables. */
    conf_fxt_init(&f);
    check_int("flag on parse", (long)(intptr_t)(
              conf_directive(&f, f.conf, "mieru_traffic_pattern", "on", NULL)), (long)(intptr_t)(
              NGX_CONF_OK));
    check_true("flag on merge ok", conf_merge(&f) == NGX_CONF_OK);
    check_true("flag on resolves enabled implicit",
               f.conf->traffic_pattern.enabled == 1 &&
               f.conf->traffic_pattern.nonce_type <= 2 &&
               f.conf->traffic_pattern.nonce_min_len <= 12 &&
               f.conf->traffic_pattern.nonce_min_len <=
                   f.conf->traffic_pattern.nonce_max_len);
    check_true("flag duplicate not OK",
               conf_directive(&f, f.conf, "mieru_traffic_pattern", "off", NULL) !=
               NGX_CONF_OK);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_int("flag invalid value rejected", (long)(intptr_t)(
              conf_directive(&f, f.conf, "mieru_traffic_pattern", "maybe", NULL)), (long)(intptr_t)(
              NGX_CONF_ERROR));
    conf_fxt_destroy(&f);

    /* unlock_all on/off and duplicate. */
    conf_fxt_init(&f);
    check_int("unlock_all on ok", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_unlock_all", "on")), (long)(intptr_t)(
              NGX_CONF_OK));
    check_true("unlock_all raw", f.conf->traffic_pattern_raw.has_unlock_all &&
               f.conf->traffic_pattern_raw.unlock_all == 1);
    check_int("unlock_all duplicate rejected", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_unlock_all", "off")), (long)(intptr_t)(
              NGX_CONF_ERROR));
    check_true("unlock_all merge ok and preserved",
               conf_merge(&f) == NGX_CONF_OK &&
               f.conf->traffic_pattern.enabled == 1);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    check_int("unlock_all off ok", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_unlock_all", "off")), (long)(intptr_t)(
              NGX_CONF_OK));
    check_true("unlock_all off raw", f.conf->traffic_pattern_raw.unlock_all == 0);
    conf_fxt_destroy(&f);

    {
        static const char *bad_ul[] = {"true", "false", "", "1", "ON"};
        for (size_t bi = 0; bi < sizeof(bad_ul) / sizeof(bad_ul[0]); bi++) {
            conf_fxt_init(&f);
            ngx_stub_log_clear();
            char *urc = conf_t1(&f, f.conf, "mieru_traffic_pattern_unlock_all", bad_ul[bi]);
            check_int("unlock_all invalid value rejected on fresh conf (not duplicate branch)",
                      (long)(intptr_t)urc, (long)(intptr_t)NGX_CONF_ERROR);
            check_true("unlock_all invalid on fresh conf leaves has_unlock_all=0",
                       f.conf->traffic_pattern_raw.has_unlock_all == 0);
            check_true("unlock_all invalid value hits value check log, not duplicate",
                       strstr(ngx_stub_last_log, "invalid value") != NULL);
            conf_fxt_destroy(&f);
        }
    }
}

static void test_tp_kv_directives_and_encoded(void)
{
    static const char *nonce_ok[] = {
        "type=fixed", "apply_to_all_udp=on", "min_len=0", "max_len=12",
        "hex=00112233", "hex="
    };
    static const char *bad_nonce_one[] = {
        "unknown=1", "type", "type=", "type=bogus", "apply_to_all_udp=true",
        "min_len=13", "min_len=-1", "max_len=13", "hex=0x00", "hex=abc",
        "hex=00112233445566778899aabbcc", "=5"
    };
    static const char *bad_pad[] = {
        "max_middle=256", "max_middle=-1", "max_end=256", "max_end=-1",
        "middle=1", "max_middle"
    };
    static const char *bad_le[] = {
        "mode=64", "mode=7", "mode=", "mask_rotation=right_0",
        "mask_rotation=right_16", "mask_rotation=left_0",
        "mask_rotation=left_16", "mask_rotation=right_01",
        "mask_rotation=left_00", "mask_rotation=mid_1", "mask_rotation=",
        "mode=ascii"
    };
    conf_fxt_t f;
    size_t i;
    const char *enc_a = "CE0iBggBGAMgBSoECAQQCxoCCAE=";
    const char *ascii_mode_b64 = "MgIIBQ==";

    /* nonce full + cross-directive hex append. */
    conf_fxt_init(&f);
    check_int("nonce multi ok", (long)(intptr_t)(
              conf_tokens(&f, f.conf, "mieru_traffic_pattern_nonce",
                          nonce_ok, sizeof(nonce_ok) / sizeof(nonce_ok[0]))), (long)(intptr_t)(
              NGX_CONF_OK));
    check_int("nonce second hex append ok", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "hex=aabbcc")), (long)(intptr_t)(
              NGX_CONF_OK));
    check_true("nonce custom hex count 3 and values",
               f.conf->traffic_pattern_raw.nonce.n_custom_prefixes == 3 &&
               f.conf->traffic_pattern_raw.nonce.custom_prefixes[0].len == 4 &&
               f.conf->traffic_pattern_raw.nonce.custom_prefixes[1].len == 0 &&
               f.conf->traffic_pattern_raw.nonce.custom_prefixes[2].len == 3 &&
               f.conf->traffic_pattern_raw.nonce.custom_prefixes[2].bytes[0] == 0xaa);
    check_true("nonce merge ok and resolved fixed",
               conf_merge(&f) == NGX_CONF_OK &&
               f.conf->traffic_pattern.enabled == 1 &&
               f.conf->traffic_pattern.nonce_type == MIERU_NONCE_TYPE_FIXED &&
               f.conf->traffic_pattern.nonce_apply_to_all_udp == 1 &&
               f.conf->traffic_pattern.nonce_n_fixed == 3);
    conf_fxt_destroy(&f);

    /* all four type names accepted. */
    {
        static const char *types[] = {
            "type=random", "type=printable", "type=printable_subset", "type=fixed"
        };
        for (i = 0; i < 4; i++) {
            conf_fxt_init(&f);
            check_int("nonce type variant ok", (long)(intptr_t)(
                      conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", types[i])), (long)(intptr_t)(
                      NGX_CONF_OK));
            conf_fxt_destroy(&f);
        }
    }

    for (i = 0; i < sizeof(bad_nonce_one) / sizeof(bad_nonce_one[0]); i++) {
        conf_fxt_init(&f);
        check_int("nonce bad arg rejected", (long)(intptr_t)(
                  conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", bad_nonce_one[i])), (long)(intptr_t)(
                  NGX_CONF_ERROR));
        check_true("nonce failure transactional", f.conf->tp_has_fine == 0);
        conf_fxt_destroy(&f);
    }

    /* duplicate non-hex keys in one call and across calls; transactional hex. */
    conf_fxt_init(&f);
    check_int("nonce dup within call", (long)(intptr_t)(
              conf_t2(&f, f.conf, "mieru_traffic_pattern_nonce",
                      "type=random", "type=fixed")), (long)(intptr_t)( NGX_CONF_ERROR));
    check_int("nonce dup cross call 1", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "min_len=3")), (long)(intptr_t)(
              NGX_CONF_OK));
    check_int("nonce dup cross call 2", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "min_len=4")), (long)(intptr_t)(
              NGX_CONF_ERROR));
    {
        const char *batch[3] = {"hex=aabb", "type=bogus", "hex=ccdd"};
        size_t before_hex = f.conf->traffic_pattern_raw.nonce.n_custom_prefixes;
        check_int("nonce mixed failure rejected", (long)(intptr_t)(
                  conf_tokens(&f, f.conf, "mieru_traffic_pattern_nonce", batch, 3)), (long)(intptr_t)(
                  NGX_CONF_ERROR));
        check_true("nonce failed batch did not append partial hex",
                   f.conf->traffic_pattern_raw.nonce.n_custom_prefixes == before_hex);
    }
    /* 32 hex items fit, 33rd rejected. */
    for (i = f.conf->traffic_pattern_raw.nonce.n_custom_prefixes; i < 32; i++) {
        if (conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "hex=aa") != NGX_CONF_OK) {
            break;
        }
    }
    check_int("32 hex items fit in directive", i, 32);
    check_int("33rd hex item rejected", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "hex=aa")), (long)(intptr_t)(
              NGX_CONF_ERROR));
    conf_fxt_destroy(&f);

    /* padding valid and invalid + merge-time min>max rejection. */
    conf_fxt_init(&f);
    check_int("padding ok", (long)(intptr_t)(
              conf_t2(&f, f.conf, "mieru_traffic_pattern_padding",
                      "max_middle=0", "max_end=255")), (long)(intptr_t)( NGX_CONF_OK));
    check_int("padding dup same call", (long)(intptr_t)(
              conf_t2(&f, f.conf, "mieru_traffic_pattern_padding",
                      "max_end=1", "max_end=2")), (long)(intptr_t)( NGX_CONF_ERROR));
    check_int("padding dup cross call", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_padding", "max_end=1")), (long)(intptr_t)(
              NGX_CONF_ERROR));
    conf_fxt_destroy(&f);
    for (i = 0; i < sizeof(bad_pad) / sizeof(bad_pad[0]); i++) {
        conf_fxt_init(&f);
        check_int("padding bad rejected", (long)(intptr_t)(
                  conf_t1(&f, f.conf, "mieru_traffic_pattern_padding", bad_pad[i])), (long)(intptr_t)(
                  NGX_CONF_ERROR));
        conf_fxt_destroy(&f);
    }
    conf_fxt_init(&f);
    check_int("nonce min>max individually parse ok", (long)(intptr_t)(
              conf_t2(&f, f.conf, "mieru_traffic_pattern_nonce",
                      "min_len=9", "max_len=4")), (long)(intptr_t)( NGX_CONF_OK));
    ngx_stub_log_clear();
    check_int("merge rejects min_len>max_len at config phase", (long)(intptr_t)(
              conf_merge(&f)), (long)(intptr_t)( NGX_CONF_ERROR));
    check_int("min>max merge logs EMERG", ngx_stub_last_log_level, NGX_LOG_EMERG);
    conf_fxt_destroy(&f);

    /* low_entropy modes and rotations. */
    {
        static const struct { const char *arg; int mode; int log_ok; } modes[] = {
            {"mode=off", 0, 1}, {"mode=32", 1, 1}, {"mode=40", 2, 1},
            {"mode=48", 3, 1}, {"mode=56", 4, 1}
        };
        for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
            conf_fxt_init(&f);
            ngx_stub_log_clear();
            check_int("le mode ok", (long)(intptr_t)( conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", modes[i].arg)), (long)(intptr_t)( NGX_CONF_OK));
            check_true("le mode raw value", f.conf->traffic_pattern_raw.low_entropy.mode == modes[i].mode);
            if (modes[i].mode == 4) {
                check_int("mode=56 warns NGX_LOG_WARN", ngx_stub_last_log_level, NGX_LOG_WARN);
                check_log_contains("mode=56 warn text", "deprecated");
            }
            check_true("le mode merge ok", conf_merge(&f) == NGX_CONF_OK);
            if (modes[i].mode == 4) {
                check_true("mode=56 resolved to 48 enum and enabled",
                           f.conf->traffic_pattern.low_entropy_mode == MIERU_LOW_ENTROPY_MODE_48 &&
                           f.conf->traffic_pattern.low_entropy_enabled == 1);
            } else if (modes[i].mode == 0) {
                check_true("mode=off resolves disabled",
                           f.conf->traffic_pattern.low_entropy_enabled == 0 &&
                           f.conf->traffic_pattern.low_entropy_mode == 0);
            }
            conf_fxt_destroy(&f);
        }
    }
    {
        static const struct { const char *arg; uint8_t rot; } rots[] = {
            {"mask_rotation=none", 0}, {"mask_rotation=right_1", 1},
            {"mask_rotation=right_15", 15}, {"mask_rotation=left_1", 16},
            {"mask_rotation=left_2", 32}, {"mask_rotation=left_15", 240}
        };
        for (i = 0; i < sizeof(rots) / sizeof(rots[0]); i++) {
            conf_fxt_init(&f);
            check_int("rotation ok", (long)(intptr_t)( conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", rots[i].arg)), (long)(intptr_t)( NGX_CONF_OK));
            check_true("rotation value stored",
                       f.conf->traffic_pattern_raw.low_entropy.mask_rotation == rots[i].rot);
            conf_fxt_destroy(&f);
        }
    }
    for (i = 0; i < sizeof(bad_le) / sizeof(bad_le[0]); i++) {
        conf_fxt_init(&f);
        ngx_stub_log_clear();
        check_int("le bad arg rejected", (long)(intptr_t)(
                  conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", bad_le[i])), (long)(intptr_t)(
                  NGX_CONF_ERROR));
        if (strcmp(bad_le[i], "mode=ascii") == 0) {
            check_int("mode=ascii EMERG level", ngx_stub_last_log_level, NGX_LOG_EMERG);
            check_log_contains("mode=ascii message", "LOW_ENTROPY_MODE_ASCII");
            check_log_contains("mode=ascii v3 message", "protocol v3");
        }
        conf_fxt_destroy(&f);
    }
    conf_fxt_init(&f);
    check_int("le mode dup", (long)(intptr_t)(
              conf_t2(&f, f.conf, "mieru_traffic_pattern_low_entropy",
                      "mode=32", "mode=48")), (long)(intptr_t)( NGX_CONF_ERROR));
    conf_fxt_destroy(&f);
    conf_fxt_init(&f);
    check_int("le rotation dup", (long)(intptr_t)(
              conf_t2(&f, f.conf, "mieru_traffic_pattern_low_entropy",
                      "mask_rotation=none", "mask_rotation=left_1")), (long)(intptr_t)( NGX_CONF_ERROR));
    conf_fxt_destroy(&f);

    /* encoded base64 + supported tcpFragment (no WARN) + mutual exclusion. */
    conf_fxt_init(&f);
    ngx_stub_log_clear();
    check_int("encoded A ok", (long)(intptr_t)( conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", enc_a)), (long)(intptr_t)( NGX_CONF_OK));
    check_int("encoded tcpFragment no WARN", ngx_stub_last_log_level, 0);
    check_true("encoded A stores tcpFragment.enable", f.conf->traffic_pattern_raw.tcp_fragment.has_enable &&
               f.conf->traffic_pattern_raw.tcp_fragment.enable == 1);
    check_int("encoded A duplicate rejected", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", enc_a)), (long)(intptr_t)(
              NGX_CONF_ERROR));
    check_true("encoded merge ok",
               conf_merge(&f) == NGX_CONF_OK &&
               f.conf->traffic_pattern.tcp_fragment_enabled == 1 &&
               f.conf->traffic_pattern.tcp_fragment_target == MIERU_TCP_FRAGMENT_TARGET_FIRST_WRITE &&
               f.conf->traffic_pattern.enabled == 1 &&
               f.conf->traffic_pattern.nonce_type == MIERU_NONCE_TYPE_PRINTABLE &&
               f.conf->traffic_pattern.nonce_min_len == 3 &&
               f.conf->traffic_pattern.nonce_max_len == 5 &&
               f.conf->traffic_pattern.max_middle_padding_len == 4 &&
               f.conf->traffic_pattern.max_end_padding_len == 11);
    conf_fxt_destroy(&f);

    /* encoded with wire-valid ASCII mode=5 decodes at directive but rejected at merge resolve. */
    conf_fxt_init(&f);
    check_int("encoded ascii wire decodes ok at directive", (long)(intptr_t)(
              conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", ascii_mode_b64)), (long)(intptr_t)(
              NGX_CONF_OK));
    check_int("encoded ascii mode rejected at merge", (long)(intptr_t)(
              conf_merge(&f)), (long)(intptr_t)( NGX_CONF_ERROR));
    conf_fxt_destroy(&f);

    {
        static const char *bad_b64[] = {"!@#$%^&*", "AAA", "A===", "GgIIAQ"};
        for (i = 0; i < 4; i++) {
            conf_fxt_init(&f);
            check_int("bad encoded rejected", (long)(intptr_t)(
                      conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", bad_b64[i])), (long)(intptr_t)(
                      NGX_CONF_ERROR));
            check_true("bad encoded leaves flags clean",
                       f.conf->tp_has_encoded == 0 &&
                       f.conf->traffic_pattern_raw.has_seed == 0);
            conf_fxt_destroy(&f);
        }
    }

    /* fine then encoded (each fine kind) and encoded then fine: both orders fail. */
    for (int order = 0; order < 2; order++) {
        for (int kind = 0; kind < 6; kind++) {
            char *rc1 = NGX_CONF_OK, *rc2 = NGX_CONF_OK;
            conf_fxt_init(&f);
            if (order == 0) {
                switch (kind) {
                case 0: rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_seed", "7"); break;
                case 1: rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_unlock_all", "off"); break;
                case 2: rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "min_len=2"); break;
                case 3: rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_padding", "max_end=4"); break;
                case 4: rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", "mode=off"); break;
                default: rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_tcp_fragment", "enable=on"); break;
                }
                rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", enc_a);
            } else {
                rc1 = conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", enc_a);
                switch (kind) {
                case 0: rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_seed", "7"); break;
                case 1: rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_unlock_all", "off"); break;
                case 2: rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_nonce", "min_len=2"); break;
                case 3: rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_padding", "max_end=4"); break;
                case 4: rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", "mode=off"); break;
                default: rc2 = conf_t1(&f, f.conf, "mieru_traffic_pattern_tcp_fragment", "enable=on"); break;
                }
            }
            check_true("first directive of pair accepted", rc1 == NGX_CONF_OK);
            check_true("mutually exclusive pair rejected in both orders", rc2 == NGX_CONF_ERROR);
            conf_fxt_destroy(&f);
        }
    }

    /* mieru_traffic_pattern on is NOT fine-grained: allowed with encoded. */
    conf_fxt_init(&f);
    check_true("flag on + encoded allowed",
               conf_directive(&f, f.conf, "mieru_traffic_pattern", "on", NULL) == NGX_CONF_OK &&
               conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", enc_a) == NGX_CONF_OK &&
               conf_merge(&f) == NGX_CONF_OK && f.conf->traffic_pattern.enabled == 1);
    conf_fxt_destroy(&f);
}


static void test_tp_cross_level_merge_and_mutex_scope(void)
{
    conf_fxt_t f;
    ngx_stream_mieru_srv_conf_t *sc, *c1, *c2, *c3;

    /* Real nginx does NOT pre-merge stream-level prev. Never call merge_srv_conf
     * on sc here; merge the unmerged stream conf directly into multiple servers. */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    c2 = module_ctx()->create_srv_conf(&f.cf);
    c3 = module_ctx()->create_srv_conf(&f.cf);
    check_true("stream directives ok",
               conf_t1(&f, sc, "mieru_traffic_pattern_seed", "42") == NGX_CONF_OK &&
               conf_t2(&f, sc, "mieru_traffic_pattern_nonce", "min_len=4", "max_len=8") == NGX_CONF_OK &&
               conf_t1(&f, sc, "mieru_traffic_pattern_nonce", "hex=aabb") == NGX_CONF_OK &&
               conf_t2(&f, sc, "mieru_traffic_pattern_padding", "max_middle=10", "max_end=33") == NGX_CONF_OK);
    check_true("parent stream raw never pre-merged", sc->traffic_pattern.enabled == 0);
    check_true("server1 direct merge from unmerged stream prev",
               module_ctx()->merge_srv_conf(&f.cf, sc, c1) == NGX_CONF_OK &&
               c1->traffic_pattern.enabled == 1 &&
               c1->traffic_pattern.nonce_min_len == 4 &&
               c1->traffic_pattern.nonce_max_len == 8 &&
               c1->traffic_pattern.max_middle_padding_len == 10 &&
               c1->traffic_pattern.max_end_padding_len == 33 &&
               c1->traffic_pattern.nonce_n_fixed == 1 &&
               c1->traffic_pattern.nonce_fixed[0].bytes[0] == 0xaa);
    check_true("server2 shares same unmerged parent and overrides fields",
               conf_t1(&f, c2, "mieru_traffic_pattern_padding", "max_middle=20") == NGX_CONF_OK &&
               conf_t1(&f, c2, "mieru_traffic_pattern_nonce", "hex=ccdd") == NGX_CONF_OK &&
               module_ctx()->merge_srv_conf(&f.cf, sc, c2) == NGX_CONF_OK &&
               c2->traffic_pattern.enabled == 1 &&
               c2->traffic_pattern.nonce_min_len == 4 &&
               c2->traffic_pattern.max_middle_padding_len == 20 &&
               c2->traffic_pattern.max_end_padding_len == 33 &&
               c2->traffic_pattern.nonce_n_fixed == 1 &&
               c2->traffic_pattern.nonce_fixed[0].bytes[0] == 0xcc &&
               c2->traffic_pattern.nonce_fixed[0].bytes[1] == 0xdd);
    check_true("server3 explicit off disables without mutating parent",
               conf_directive(&f, c3, "mieru_traffic_pattern", "off", NULL) == NGX_CONF_OK &&
               module_ctx()->merge_srv_conf(&f.cf, sc, c3) == NGX_CONF_OK &&
               c3->traffic_pattern.enabled == 0 &&
               sc->traffic_pattern.enabled == 0);
    conf_fxt_destroy(&f);

    /* stream explicit `mieru_traffic_pattern on` with no sub-items inherited by
     * an unmerged parent. */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    conf_directive(&f, sc, "mieru_traffic_pattern", "on", NULL);
    check_true("unmerged stream explicit on inherited by server",
               module_ctx()->merge_srv_conf(&f.cf, sc, c1) == NGX_CONF_OK &&
               c1->traffic_pattern.enabled == 1);
    conf_fxt_destroy(&f);

    /* Required case 2: parent min_len=8 + child max_len=4 fails at merge. */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    conf_t1(&f, sc, "mieru_traffic_pattern_nonce", "min_len=8");
    conf_t1(&f, c1, "mieru_traffic_pattern_nonce", "max_len=4");
    ngx_stub_log_clear();
    check_int("parent min_len=8 + child max_len=4 rejected at merge",
              (long)(intptr_t)module_ctx()->merge_srv_conf(&f.cf, sc, c1),
              (long)(intptr_t)NGX_CONF_ERROR);
    check_int("min>max cross-level failure logs EMERG", ngx_stub_last_log_level, NGX_LOG_EMERG);
    conf_fxt_destroy(&f);

    /* Required case 3: parent explicit off + parent raw values must NOT leak
     * into child that activates via fine-grained directive alone. */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    conf_directive(&f, sc, "mieru_traffic_pattern", "off", NULL);
    conf_t1(&f, sc, "mieru_traffic_pattern_seed", "42");
    conf_t2(&f, sc, "mieru_traffic_pattern_nonce", "type=fixed", "hex=aabb");
    conf_t1(&f, sc, "mieru_traffic_pattern_padding", "max_end=77");
    conf_t1(&f, c1, "mieru_traffic_pattern_low_entropy", "mode=32");
    check_true("parent off + child fine directive enables child",
               module_ctx()->merge_srv_conf(&f.cf, sc, c1) == NGX_CONF_OK &&
               c1->traffic_pattern.enabled == 1 &&
               c1->traffic_pattern.low_entropy_enabled == 1 &&
               c1->traffic_pattern.low_entropy_mode == 1);
    check_true("parent off suppressed raw not leaked into child",
               c1->traffic_pattern.max_end_padding_len == 255 &&
               c1->traffic_pattern.nonce_n_fixed == 0);
    conf_fxt_destroy(&f);

    /* Parent explicit off + child unconfigured stays off. */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    conf_directive(&f, sc, "mieru_traffic_pattern", "off", NULL);
    conf_t1(&f, sc, "mieru_traffic_pattern_seed", "42");
    check_true("parent off + child unconfigured stays off",
               module_ctx()->merge_srv_conf(&f.cf, sc, c1) == NGX_CONF_OK &&
               c1->traffic_pattern.enabled == 0);
    conf_fxt_destroy(&f);

    /* server encoded wholly overrides unmerged stream fine-grained (no mixing). */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    conf_t1(&f, sc, "mieru_traffic_pattern_seed", "42");
    conf_t2(&f, sc, "mieru_traffic_pattern_nonce", "min_len=2", "max_len=2");
    conf_t2(&f, sc, "mieru_traffic_pattern_padding", "max_middle=99", "max_end=88");
    conf_t1(&f, c1, "mieru_traffic_pattern_encoded", "CPv//////////wEiAggAKgQIABAAMgQIAhAg");
    check_true("server encoded overrides unmerged stream fine-grained",
               module_ctx()->merge_srv_conf(&f.cf, sc, c1) == NGX_CONF_OK &&
               c1->traffic_pattern.enabled == 1 &&
               c1->traffic_pattern.max_middle_padding_len == 0 &&
               c1->traffic_pattern.max_end_padding_len == 0 &&
               c1->traffic_pattern.nonce_type == MIERU_NONCE_TYPE_RANDOM &&
               c1->traffic_pattern.nonce_min_len >= 6 &&
               c1->traffic_pattern.low_entropy_mode == MIERU_LOW_ENTROPY_MODE_40 &&
               c1->traffic_pattern.low_entropy_mask_rotation == 32);
    conf_fxt_destroy(&f);
}

static void test_tp_udp_gate_and_reload(void)
{
    conf_fxt_t f;
    int i;

    /* udp_gate rejects low MTU + low entropy traffic pattern at config phase. */
    conf_fxt_init(&f);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    conf_directive(&f, f.conf, "mieru_mtu", "92", NULL);
    check_true("gate tp low entropy config ok",
               conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", "mode=32") == NGX_CONF_OK &&
               conf_merge(&f) == NGX_CONF_OK);
    udp_config_listen(&f, SOCK_DGRAM);
    ngx_stub_log_clear();
    check_int("udp_gate rejects mtu 92 + LE32", ngx_stream_mieru_udp_gate(&f.cf), NGX_ERROR);
    check_int("gate marked udp listen before rejecting MTU", f.conf->udp_listen, 1);
    check_int("udp_gate MTU failure is EMERG", ngx_stub_last_log_level, NGX_LOG_EMERG);
    conf_fxt_destroy(&f);

    /* Same MTU without enabled traffic-pattern low entropy passes gate. */
    conf_fxt_init(&f);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    conf_directive(&f, f.conf, "mieru_mtu", "92", NULL);
    check_true("gate disabled tp merge ok", conf_merge(&f) == NGX_CONF_OK);
    udp_config_listen(&f, SOCK_DGRAM);
    check_int("udp_gate allows low MTU without LE pattern", ngx_stream_mieru_udp_gate(&f.cf), NGX_OK);
    conf_fxt_destroy(&f);

    /* Gate also accepts via full postconfiguration on normal MTU with LE. */
    conf_fxt_init(&f);
    conf_directive(&f, f.conf, "mieru", "on", NULL);
    conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
    conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
    conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", "mode=32");
    check_true("gate LE32 normal MTU merge ok", conf_merge(&f) == NGX_CONF_OK);
    udp_config_listen(&f, SOCK_DGRAM);
    check_int("udp_gate accepts normal MTU + LE32", ngx_stream_mieru_udp_gate(&f.cf), NGX_OK);
    conf_fxt_destroy(&f);

    /* Reload cycles with traffic pattern (fine and encoded variants) and
     * stream->server merges: pure value struct, LSan checks zero leaks. */
    int ok = 1;
    for (i = 0; i < 30; i++) {
        ngx_stream_mieru_srv_conf_t *sc, *cc;
        conf_fxt_init(&f);
        conf_directive(&f, f.conf, "mieru", "on", NULL);
        conf_directive(&f, f.conf, "mieru_user", "name=alice", "password=pw1");
        sc = module_ctx()->create_srv_conf(&f.cf);
        cc = module_ctx()->create_srv_conf(&f.cf);
        if (i % 2 == 0) {
            /* Unmerged stream f.prev carries seed; sc and cc merge it directly. */
            if (conf_t1(&f, f.prev, "mieru_traffic_pattern_seed", "99") != NGX_CONF_OK ||
                conf_t1(&f, cc, "mieru_traffic_pattern_low_entropy", "mode=32") != NGX_CONF_OK) {
                ok = 0;
            }
        } else {
            if (conf_t1(&f, cc, "mieru_traffic_pattern_encoded", "CE0iBggBGAMgBSoECAQQCxoCCAE=") != NGX_CONF_OK) {
                ok = 0;
            }
        }
        if (module_ctx()->merge_srv_conf(&f.cf, f.prev, sc) != NGX_CONF_OK ||
            module_ctx()->merge_srv_conf(&f.cf, f.prev, cc) != NGX_CONF_OK ||
            conf_merge(&f) != NGX_CONF_OK ||
            cc->traffic_pattern.enabled != 1) {
            ok = 0;
        }
        conf_fxt_destroy(&f);
    }
    check_true("traffic pattern 30 reload merge/destroy cycles clean", ok);
}

/* Decode one server stream segment (control or ordinary/LE data), advancing
 * implicit cipher nonce state identically to sender. */
static int tp_read_server_seg(mieru_cipher_t *dec, const uint8_t *wire,
                              size_t wire_len, size_t *offset,
                              uint8_t *out_pt, size_t *out_pt_len,
                              mieru_session_meta_t *out_sm,
                              mieru_data_meta_t *out_dm)
{
    size_t meta_wire_len = dec->has_implicit_nonce
                               ? MIERU_MUX_METADATA_WIRE_LEN
                               : MIERU_MUX_FIRST_METADATA_WIRE_LEN;
    uint8_t plain_meta[MIERU_METADATA_LEN];
    size_t plain_meta_len = 0, wire_body, body_len;
    uint32_t now_min = (uint32_t)(goldvec_stream_vector.unix_sec / 60U);
    int is_le;

    if (*offset > wire_len || meta_wire_len > wire_len - *offset) return -1;
    if (mieru_cipher_decrypt(dec, wire + *offset, meta_wire_len,
                             plain_meta, &plain_meta_len) != 0 ||
        plain_meta_len != MIERU_METADATA_LEN) return -1;
    *offset += meta_wire_len;
    memset(out_sm, 0, sizeof(*out_sm));
    memset(out_dm, 0, sizeof(*out_dm));

    if (plain_meta[0] >= MIERU_PROTOCOL_OPEN_SESSION_REQUEST &&
        plain_meta[0] <= MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE)
    {
        if (mieru_session_meta_unmarshal(plain_meta, now_min, out_sm) != 0) return -1;
        body_len = out_sm->payload_len;
        wire_body = body_len ? body_len + MIERU_TAG_LEN : 0;
        if (wire_body + out_sm->suffix_len > wire_len - *offset) return -1;
        if (body_len) {
            if (mieru_cipher_decrypt(dec, wire + *offset, wire_body, out_pt, out_pt_len) != 0) return -1;
        } else {
            *out_pt_len = 0;
        }
        *offset += wire_body + out_sm->suffix_len;
        return 0;
    }
    if (plain_meta[0] < MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER ||
        plain_meta[0] > MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY)
    {
        return -1;
    }
    if (mieru_data_meta_unmarshal(plain_meta, now_min, out_dm) != 0) return -1;
    wire_body = out_dm->payload_len ? (size_t)out_dm->payload_len + MIERU_TAG_LEN : 0;
    if ((size_t)out_dm->prefix_len + wire_body + out_dm->suffix_len > wire_len - *offset) return -1;
    *offset += out_dm->prefix_len;
    is_le = out_dm->protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY ||
            out_dm->protocol == MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY;
    if (out_dm->payload_len) {
        if (is_le) {
            size_t decoded_len = 0, pt_len = 0;
            size_t alloc_len = (size_t)out_dm->le_extracted_len + MIERU_TAG_LEN;
            uint8_t *recon = malloc(alloc_len);
            int rc;
            if (!recon) return -1;
            if (mieru_low_entropy_decode(out_dm, wire + *offset, out_dm->payload_len,
                                         recon, &decoded_len) != 0 ||
                decoded_len != out_dm->le_extracted_len)
            {
                free(recon);
                return -1;
            }
            memcpy(recon + decoded_len, wire + *offset + out_dm->payload_len, MIERU_TAG_LEN);
            rc = mieru_cipher_decrypt(dec, recon, alloc_len, out_pt, &pt_len);
            free(recon);
            if (rc != 0) return -1;
            *out_pt_len = pt_len;
        } else {
            if (mieru_cipher_decrypt(dec, wire + *offset, wire_body, out_pt, out_pt_len) != 0) return -1;
        }
    } else {
        *out_pt_len = 0;
    }
    *offset += wire_body + out_dm->suffix_len;
    return 0;
}

static int tp_append_client_le_seg(mieru_cipher_t *cipher, uint64_t unix_sec,
                                   uint32_t sid, uint32_t seq, uint8_t mode,
                                   uint32_t mask, uint8_t rotation,
                                   const uint8_t *payload, size_t payload_len,
                                   uint8_t *wire, size_t capacity,
                                   size_t *wire_len)
{
    mieru_data_meta_t meta;
    uint8_t plain_meta[MIERU_METADATA_LEN];
    uint8_t ct[512];
    size_t ct_len = 0, enc_len = 0, encoded_len = 0;

    if (payload_len == 0 || payload_len > 200 ||
        mieru_low_entropy_encoded_len(payload_len, mode, &encoded_len) != 0)
    {
        return -1;
    }
    memset(&meta, 0, sizeof(meta));
    meta.protocol = MIERU_PROTOCOL_DATA_CLIENT_TO_SERVER_LOW_ENTROPY;
    meta.low_entropy_mode = mode;
    meta.timestamp_min = (uint32_t)(unix_sec / 60U);
    meta.session_id = sid;
    meta.seq = seq;
    meta.window_size = 4096;
    meta.payload_len = (uint16_t)encoded_len;
    meta.le_mask = mask;
    meta.le_extracted_len = (uint16_t)payload_len;
    meta.le_mask_rotation = rotation;
    mieru_data_meta_marshal(&meta, plain_meta);
    if (glue_append_encrypted(cipher, plain_meta, sizeof(plain_meta),
                              wire, capacity, wire_len) != 0 ||
        mieru_cipher_encrypt(cipher, payload, payload_len, ct, &ct_len) != 0 ||
        ct_len != payload_len + MIERU_TAG_LEN ||
        mieru_low_entropy_encode(mode, mask, rotation, 1, ct, payload_len,
                                 wire + *wire_len, &enc_len) != 0 ||
        enc_len != encoded_len)
    {
        return -1;
    }
    if (*wire_len + encoded_len + MIERU_TAG_LEN > capacity) return -1;
    memcpy(wire + *wire_len + encoded_len, ct + payload_len, MIERU_TAG_LEN);
    *wire_len += encoded_len + MIERU_TAG_LEN;
    return 0;
}

static void test_tp_tcp_glue_e2e(void)
{
    static const uint32_t sid = UINT32_C(0x55667788);
    static const uint8_t prefix12[12] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc
    };
    static const uint8_t socks_v4[10] = {5,1,0,1,127,0,0,1,0,80};
    static const uint8_t client_msg[] = "client-le-payload";
    dp_fxt_t f;
    ngx_stream_handler_pt *handlers;
    mieru_cipher_t client_send, server_recv;
    uint8_t *wire = malloc(512 * 1024);
    uint8_t *seg_pt = malloc(MIERU_MAX_PAYLOAD + 64);
    uint8_t *big = malloc(70000);
    uint8_t *joined = malloc(70000);
    char hex_arg[32];
    size_t wire_len = 0, offset, seg_pt_len, total, n_le = 0, down_mark;

    check_true("tcp tp e2e bufs", wire && seg_pt && big && joined);
    if (!wire || !seg_pt || !big || !joined) {
        free(wire); free(seg_pt); free(big); free(joined);
        return;
    }
    for (size_t i = 0; i < 70000; i++) big[i] = (uint8_t)(i * 29u + 5u);

    memset(&f, 0, sizeof(f));
    conf_fxt_init(&f.cf);
    conf_directive(&f.cf, f.cf.main_conf, "mieru_replay_shm_size", "1m", NULL);
    conf_directive(&f.cf, f.cf.conf, "mieru", "on", NULL);
    {
        char user[100], pass[180];
        snprintf(user, sizeof(user), "name=%s", goldvec_stream_vector.username);
        snprintf(pass, sizeof(pass), "password=%s", goldvec_stream_vector.password);
        conf_fixture_user(&f.cf, user, pass, 0);
    }
    for (int i = 0; i < 12; i++) sprintf(hex_arg + i * 2, "%02x", prefix12[i]);
    hex_arg[24] = '\0';
    {
        const char *nt2[2];
        char hex_kv[36];
        snprintf(hex_kv, sizeof(hex_kv), "hex=%s", hex_arg);
        nt2[0] = "type=fixed"; nt2[1] = hex_kv;
        check_true("tcp tp nonce directive",
                   conf_tokens(&f.cf, f.cf.conf, "mieru_traffic_pattern_nonce",
                               nt2, 2) == NGX_CONF_OK);
    }
    check_true("tcp tp padding directive",
               conf_t2(&f.cf, f.cf.conf, "mieru_traffic_pattern_padding", "max_middle=0", "max_end=0") == NGX_CONF_OK);
    check_true("tcp tp le directive",
               conf_t2(&f.cf, f.cf.conf, "mieru_traffic_pattern_low_entropy", "mode=32", "mask_rotation=left_1") == NGX_CONF_OK);
    check_true("tcp tp merge ok", conf_merge(&f.cf) == NGX_CONF_OK);
    check_true("tcp tp merged values",
               f.cf.conf->traffic_pattern.enabled == 1 &&
               f.cf.conf->traffic_pattern.max_middle_padding_len == 0 &&
               f.cf.conf->traffic_pattern.max_end_padding_len == 0 &&
               f.cf.conf->traffic_pattern.low_entropy_mode == 1 &&
               f.cf.conf->traffic_pattern.low_entropy_mask_rotation == 16);
    check_int("tcp tp postconfiguration", conf_postconfiguration(&f.cf, NULL), NGX_OK);
    handlers = f.cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
    f.content = handlers[0];
    set_fake_clocks(goldvec_stream_vector.unix_sec, 123456789000ULL);
    check_int("tcp tp init_process", ngx_stream_mieru_module.init_process(&f.cf.cycle), NGX_OK);
    f.resolver = NULL;
    f.cscf.resolver = NULL;
    f.down = ngx_stub_conn_new();
    f.s.connection = &f.down->c;
    f.s.ctx = f.sess_ctx;
    f.s.srv_conf = f.sess_srv_conf;
    f.down->c.data = &f.s;
    f.sess_srv_conf[MOD_IDX] = f.cf.conf;
    f.sess_srv_conf[CORE_IDX] = &f.cscf;
    ngx_stub_finalize_reset();
    ngx_stub_connect_reset();
    f.takeover_rc = f.content(&f.s);
    check_int("tcp tp takeover NGX_DONE", f.takeover_rc, NGX_DONE);
    check_true("tcp tp mux exists", dp_conn(&f) != NULL && dp_conn(&f)->mux != NULL);

    check_int("tp client send cipher", glue_init_client_cipher(goldvec_stream_vector.unix_sec, &client_send), 0);
    check_int("tp server recv cipher", glue_init_client_cipher(goldvec_stream_vector.unix_sec, &server_recv), 0);
    check_int("tp build open",
              glue_append_session_segment(&client_send, goldvec_stream_vector.unix_sec,
                                          MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                          0, 0, socks_v4, sizeof(socks_v4),
                                          wire, 512 * 1024, &wire_len), 0);
    dp_feed(&f, wire, wire_len);
    check_true("tp connect attempted", ngx_stub_connect_count >= 1);
    dp_complete_connect(&f);

    /* Verify open response: FIXED nonce prefix + zero suffix padding. */
    check_true("tp downstream wire present", f.down->send_len >= 72);
    check_mem("tp TCP first nonce has FIXED prefix", f.down->send_q, prefix12, 12);
    {
        uint8_t want_hint[4];
        mieru_cipher_nonce_user_hint(goldvec_stream_vector.username, f.down->send_q, want_hint);
        check_mem("tp TCP hint computed after prefix", f.down->send_q + 20, want_hint, 4);
    }
    offset = 0;
    {
        mieru_session_meta_t sm;
        mieru_data_meta_t dm;
        check_int("tp decrypt open response",
                  tp_read_server_seg(&server_recv, f.down->send_q, f.down->send_len,
                                     &offset, seg_pt, &seg_pt_len, &sm, &dm), 0);
        check_int("tp open resp protocol", sm.protocol, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
        check_int("tp open resp suffix_len 0", sm.suffix_len, 0);
        /* Remaining pre-LE data (e.g. socks5 reply) must be ordinary protocol 7
         * with zero prefix/suffix. */
        while (offset < f.down->send_len) {
            size_t before_off = offset;
            int lrc = tp_read_server_seg(&server_recv, f.down->send_q, f.down->send_len,
                                         &offset, seg_pt, &seg_pt_len, &sm, &dm);
            check_int("tp pre-LE segment decrypt", lrc, 0);
            if (lrc != 0) break;
            check_true("tp pre-LE offset strictly increasing within wire",
                       offset > before_off && offset <= f.down->send_len);
            if (offset <= before_off || offset > f.down->send_len) break;
            if (dm.protocol != 0) {
                check_int("tp pre-LE data protocol 7", dm.protocol, MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT);
                check_int("tp pre-LE prefix 0", dm.prefix_len, 0);
                check_int("tp pre-LE suffix 0", dm.suffix_len, 0);
            }
        }
    }
    down_mark = offset;

    /* Feed client protocol 10 -> switch server to protocol 11. */
    wire_len = 0;
    check_int("tp build client LE data",
              tp_append_client_le_seg(&client_send, goldvec_stream_vector.unix_sec,
                                      sid, 2, 1, UINT32_C(0x0f0f0f0f), 1,
                                      client_msg, sizeof(client_msg) - 1,
                                      wire, 512 * 1024, &wire_len), 0);
    {
        size_t up_before = 0;
        ngx_stub_conn_t *up = ngx_stub_last_upstream();
        check_true("tp upstream exists", up != NULL);
        up_before = up->send_len;
        dp_feed(&f, wire, wire_len);
        check_int("tp client LE plaintext delivered to upstream",
                   (long) up->send_len - (long) up_before, (long)(sizeof(client_msg) - 1));
        if (up->send_len >= sizeof(client_msg) - 1) {
            check_mem("tp client LE bytes match", up->send_q + up_before,
                      client_msg, sizeof(client_msg) - 1);
        }
        /* Pump upstream -> downstream in chunks, collecting protocol 11 wire. */
        total = 0;
        for (size_t sent = 0; sent < 70000; ) {
            size_t chunk = 70000 - sent > 8000 ? 8000 : 70000 - sent;
            ngx_stub_conn_feed(up, big + sent, chunk);
            up->c.read->handler(up->c.read);
            ngx_stub_drain_posted();
            sent += chunk;
        }
        /* Decrypt any segments queued between down_mark and current send_len
         * (none expected from protocol 10, but drain if any non-data). */
        size_t end_wire = f.down->send_len;
        offset = down_mark;
        while (offset < end_wire) {
            mieru_session_meta_t sm;
            mieru_data_meta_t dm;
            size_t before_off = offset;
            if (tp_read_server_seg(&server_recv, f.down->send_q, end_wire,
                                   &offset, seg_pt, &seg_pt_len, &sm, &dm) != 0) {
                check_true("tp LE segment decrypt failed", 0);
                break;
            }
            if (dm.protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT_LOW_ENTROPY) {
                check_int("tp LE mode 32 enum", dm.low_entropy_mode, 1);
                check_int("tp LE rotation 16", dm.le_mask_rotation, 16);
                check_int("tp LE prefix 0", dm.prefix_len, 0);
                check_int("tp LE suffix 0", dm.suffix_len, 0);
                check_true("tp LE part <= 32764 and encoded len match",
                           seg_pt_len > 0 && seg_pt_len <= MIERU_MAX_PAYLOAD_LE32 &&
                           dm.le_extracted_len == seg_pt_len &&
                           dm.payload_len == (seg_pt_len + 3) / 4 * 8);
                if (total + seg_pt_len <= 70000) memcpy(joined + total, seg_pt, seg_pt_len);
                total += seg_pt_len;
                n_le++;
            } else if (dm.protocol == 0) {
                /* control segment (close etc.) — should not appear here */
                check_true("unexpected control segment in LE data phase", 0);
            } else {
                check_true("unexpected non-LE data segment after protocol 10", 0);
            }
            check_true("tp LE parser advanced offset", offset > before_off && offset <= end_wire);
            if (offset <= before_off || offset > end_wire) break;
        }
        check_int("tp LE wire fully consumed", offset, f.down->send_len);
        check_int("tp LE reassembled total", total, 70000);
        check_true("tp LE multiple fragments produced", n_le >= 3);
        check_true("tp LE reassembled bytes match", memcmp(joined, big, 70000) == 0);
    }

    mieru_cipher_clean(&client_send);
    mieru_cipher_clean(&server_recv);
    free(wire); free(seg_pt); free(big); free(joined);
    dp_fxt_destroy(&f);
}


static size_t tp_udp_client_wire(dp_fxt_t *f, uint32_t sid, uint8_t proto,
                                 uint32_t seq, uint8_t le_mode, uint8_t rot,
                                 const uint8_t *data, size_t len,
                                 uint8_t *out)
{
    mieru_packet_config_t cfg;
    mieru_packet_t *pk;
    mieru_cipher_t cipher;
    mieru_useg_node_t seg;
    ptrdiff_t n;
    size_t enc_len = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.mtu = 1400;
    cfg.users = f->cf.conf->user_table;
    pk = mieru_packet_new(&cfg);
    check_true("tp udp client encoder pk", pk != NULL);
    check_int("tp udp client cipher",
              glue_init_client_cipher((uint64_t)fake_wall_sec, &cipher), 0);
    memset(&seg, 0, sizeof(seg));
    seg.protocol = proto;
    seg.session_id = sid;
    seg.seq = seq;
    seg.window_size = 16;
    seg.low_entropy_mode = le_mode;
    seg.low_entropy_mask_rotation = rot;
    seg.payload = (uint8_t *)data;
    seg.payload_len = (uint32_t)len;
    seg.wire_payload_len = (uint16_t)len;
    seg.extracted_payload_len = (uint16_t)len;
    if (proto == 10 || proto == 11) {
        check_int("tp udp client LE encoded len calc",
                  mieru_low_entropy_encoded_len(len, le_mode, &enc_len), 0);
        seg.wire_payload_len = (uint16_t)enc_len;
    }
    seg.block = &cipher;
    mieru_packet_set_time(pk, 0, (uint64_t)fake_wall_sec);
    n = mieru_packet_encode_seg(pk, &seg, out, 1400);
    mieru_packet_free(pk);
    mieru_cipher_clean(&cipher);
    check_true("tp udp client wire encoded", n > 0);
    return n > 0 ? (size_t)n : 0;
}

static int tp_udp_datagram_meta(ngx_stub_conn_t *down, size_t idx,
                                const uint8_t key[32], uint8_t meta[32])
{
    size_t got = 0;
    int rc = mieru_cipher_decrypt_with_nonce(key,
        down->send_q + down->datagram_offset[idx], 72, meta, &got);
    return (rc == 0 && got == 32) ? 0 : -1;
}

static void test_tp_udp_glue_e2e(void)
{
    static const uint8_t prefix12[12] = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x99, 0x88, 0x77, 0x66, 0x55
    };
    static const uint8_t socks[] = {5,1,0,1,127,0,0,1,0,80};
    static const uint8_t le_in[] = "client-le-udp-20byte";
    uint8_t expected_body[300];

    for (size_t i = 0; i < sizeof(expected_body); i++) {
        expected_body[i] = (uint8_t)(i * 13u + 17u);
    }

    for (int a = 0; a < 2; a++) {
        dp_fxt_t f;
        ngx_stream_handler_pt *handlers;
        mieru_cipher_t key_cipher;
        uint8_t wire[4096], meta[32];
        uint8_t *collected = malloc(4096);
        size_t len, before, total_le = 0, le_segments = 0;
        ngx_stub_conn_t *up;
        mieru_useg_node_t seg;
        char hex_kv[36], apply_kv[32];
        const char *nt[3] = {"type=fixed", hex_kv, apply_kv};

        check_true("udp tp collected buffer", collected != NULL);
        if (collected == NULL) return;

        memset(&f, 0, sizeof(f));
        conf_fxt_init(&f.cf);
        conf_directive(&f.cf, f.cf.conf, "mieru", "on", NULL);
        {
            char user[100], pass[180];
            snprintf(user, sizeof(user), "name=%s", goldvec_stream_vector.username);
            snprintf(pass, sizeof(pass), "password=%s",
                     goldvec_stream_vector.password);
            conf_fixture_user(&f.cf, user, pass, 0);
        }
        conf_directive(&f.cf, f.cf.main_conf, "mieru_replay_shm_size", "1m", NULL);
        for (int i = 0; i < 12; i++) sprintf(hex_kv + 4 + i * 2, "%02x", prefix12[i]);
        memcpy(hex_kv, "hex=", 4);
        hex_kv[28] = '\0';
        snprintf(apply_kv, sizeof(apply_kv), "apply_to_all_udp=%s", a ? "on" : "off");

        check_true("udp tp nonce directive ok",
                   conf_tokens(&f.cf, f.cf.conf, "mieru_traffic_pattern_nonce",
                               nt, 3) == NGX_CONF_OK);
        check_true("udp tp padding directive ok",
                   conf_t2(&f.cf, f.cf.conf, "mieru_traffic_pattern_padding",
                           "max_middle=0", "max_end=0") == NGX_CONF_OK);
        check_true("udp tp le directive ok",
                   conf_t2(&f.cf, f.cf.conf, "mieru_traffic_pattern_low_entropy",
                           "mode=32", "mask_rotation=left_1") == NGX_CONF_OK);
        check_true("udp tp merge ok",
                   conf_merge(&f.cf) == NGX_CONF_OK &&
                   f.cf.conf->traffic_pattern.enabled == 1 &&
                   f.cf.conf->traffic_pattern.nonce_apply_to_all_udp == (a ? 1 : 0) &&
                   f.cf.conf->traffic_pattern.low_entropy_enabled == 1);

        udp_config_listen(&f.cf, SOCK_DGRAM);
        check_int("udp tp postconfiguration", conf_postconfiguration(&f.cf, NULL), NGX_OK);
        set_fake_clocks(goldvec_stream_vector.unix_sec, 123456789000ULL);
        check_int("udp tp init_process (runs udp_init)",
                  ngx_stream_mieru_module.init_process(&f.cf.cycle), NGX_OK);
        check_true("udp tp ngx_stream_mieru_udp_init attached runtime",
                   f.cf.conf->udp != NULL);

        handlers = f.cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
        f.content = handlers[0];
        f.down = ngx_stub_conn_new();
        ngx_stub_udp_set_peer(f.down, "127.0.0.2", 40123);
        f.s.connection = &f.down->c;
        f.s.ctx = f.sess_ctx;
        f.s.srv_conf = f.sess_srv_conf;
        f.down->c.data = &f.s;
        f.sess_srv_conf[MOD_IDX] = f.cf.conf;
        f.sess_srv_conf[CORE_IDX] = &f.cscf;
        ngx_stub_connect_reset();
        ngx_stub_finalize_reset();
        udp_input_calls = 0;
        check_int("udp tp client key cipher",
                  glue_init_client_cipher((uint64_t)fake_wall_sec, &key_cipher), 0);

        /* First client datagram: openSessionRequest via ngx_stream_mieru_udp_content. */
        len = tp_udp_client_wire(&f, 71, 2, 0, 0, 0, NULL, 0, wire);
        ngx_stub_udp_first(f.down, wire, len);
        check_int("udp tp content handler NGX_DONE", f.content(&f.s), NGX_DONE);
        check_true("udp tp datagram 0 emitted", f.down->datagram_count >= 1);
        memset(&seg, 0, sizeof(seg));
        check_int("udp tp datagram 0 decodes", udp_decode(f.down, 0, &seg), 0);
        check_int("udp tp open response protocol", seg.protocol, 3);
        free(seg.payload);
        check_int("udp tp datagram 0 metadata decrypt",
                  tp_udp_datagram_meta(f.down, 0, key_cipher.key, meta), 0);
        check_int("udp tp open response suffix_len=0", meta[17], 0);
        check_mem("udp tp first packet FIXED nonce prefix (apply off/on)",
                  f.down->send_q + f.down->datagram_offset[0], prefix12, 12);

        /* Client SOCKS request -> dial upstream. */
        len = tp_udp_client_wire(&f, 71, 6, 1, 0, 0, socks, 3, wire);
        fake_mono_ms += 17;
        ngx_stub_udp_deliver(f.down, wire, len);
        len = tp_udp_client_wire(&f, 71, 6, 2, 0, 0, socks + 3, sizeof(socks) - 3, wire);
        fake_mono_ms += 17;
        ngx_stub_udp_deliver(f.down, wire, len);
        check_int("udp tp connect dialed", ngx_stub_connect_count, 1);
        up = ngx_stub_last_upstream();
        check_true("udp tp upstream exists", up != NULL);
        dp_complete_connect(&f);

        /* Client protocol 10 enables server low-entropy replies. */
        size_t up_before = up->send_len;
        len = tp_udp_client_wire(&f, 71, 10, 3, 1, 1, le_in, (sizeof(le_in) - 1), wire);
        fake_mono_ms += 17;
        ngx_stub_udp_deliver(f.down, wire, len);
        check_int("udp tp client LE input forwarded plaintext",
                   (long)up->send_len - (long)up_before, (long)(sizeof(le_in) - 1));
        if (up->send_len >= up_before + (sizeof(le_in) - 1)) {
            check_mem("udp tp client LE input content matches",
                      up->send_q + up_before, le_in, (sizeof(le_in) - 1));
        }

        /* Upstream -> client low-entropy protocol 11 datagrams. */
        before = f.down->datagram_count;
        ngx_stub_conn_feed(up, expected_body, sizeof(expected_body));
        up->rev.handler(&up->rev);
        ngx_stub_drain_posted();
        check_true("udp tp server emitted datagrams after upstream data",
                   f.down->datagram_count > before);
        for (size_t idx = before; idx < f.down->datagram_count; idx++) {
            memset(&seg, 0, sizeof(seg));
            if (udp_decode(f.down, idx, &seg) != 0) {
                check_true("udp tp decode emitted datagram failed", 0);
                continue;
            }
            if (seg.protocol == 11) {
                const uint8_t *raw = f.down->send_q + f.down->datagram_offset[idx];
                check_int("udp tp protocol 11 LE mode", seg.low_entropy_mode, 1);
                check_int("udp tp protocol 11 rotation", seg.low_entropy_mask_rotation, 16);
                check_int("udp tp protocol 11 meta decrypt",
                          tp_udp_datagram_meta(f.down, idx, key_cipher.key, meta), 0);
                check_int("udp tp protocol 11 prefix_len=0", meta[21], 0);
                check_int("udp tp protocol 11 suffix_len=0", meta[24], 0);
                if (a == 1) {
                    check_mem("udp tp apply_to_all_udp=on applies prefix to later packet",
                              raw, prefix12, 12);
                } else {
                    check_true("udp tp apply_to_all_udp=off leaves later nonce random",
                               memcmp(raw, prefix12, 12) != 0);
                }
                if (total_le + seg.payload_len <= 4096) {
                    memcpy(collected + total_le, seg.payload, seg.payload_len);
                }
                total_le += seg.payload_len;
                le_segments++;
            }
            free(seg.payload);
        }
        check_true("udp tp received protocol 11 data segments", le_segments >= 1);
        check_int("udp tp reassembled LE bytes equal upstream body",
                   total_le, sizeof(expected_body));
        if (total_le == sizeof(expected_body)) {
            check_mem("udp tp reassembled LE payload matches upstream body",
                      collected, expected_body, sizeof(expected_body));
        }

        mieru_cipher_clean(&key_cipher);
        free(collected);
        dp_fxt_destroy(&f);
    }
}


static void test_tp_udp_mtu_boundaries_consistency(void)
{
    static const struct {
        int mtu;
        int le_on;
        int expected_ok;
    } cases[] = {
        {88, 0, 0}, {88, 1, 0},
        {89, 0, 1}, {89, 1, 0},
        {95, 0, 1}, {95, 1, 0},
        {96, 0, 1}, {96, 1, 1}
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        conf_fxt_t f;
        char mtu_str[16];
        conf_fxt_init(&f);
        conf_directive(&f, f.conf, "mieru", "on", NULL);
        conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
        conf_directive(&f, f.main_conf, "mieru_replay_shm_size", "1m", NULL);
        snprintf(mtu_str, sizeof(mtu_str), "%d", cases[i].mtu);
        conf_directive(&f, f.conf, "mieru_mtu", mtu_str, NULL);
        if (cases[i].le_on) {
            conf_t1(&f, f.conf, "mieru_traffic_pattern_low_entropy", "mode=32");
        }
        check_true("mtu boundary merge ok", conf_merge(&f) == NGX_CONF_OK);
        udp_config_listen(&f, SOCK_DGRAM);
        ngx_stub_log_clear();
        if (cases[i].expected_ok) {
            check_int("mtu boundary config phase accepts",
                      conf_postconfiguration(&f, NULL), NGX_OK);
            ngx_stub_log_clear();
            check_int("mtu boundary init_process agrees OK",
                      ngx_stream_mieru_module.init_process(&f.cycle), NGX_OK);
            ngx_stream_mieru_module.exit_process(&f.cycle);
        } else {
            check_int("mtu boundary config phase rejects via gate",
                      conf_postconfiguration(&f, NULL), NGX_ERROR);
            check_int("mtu boundary gate rejection is EMERG",
                      ngx_stub_last_log_level, NGX_LOG_EMERG);
            check_true("mtu boundary rejected before worker init (udp worker absent)",
                       ((ngx_stream_mieru_main_conf_t *)f.main_conf)->udp_worker == NULL);
        }
        conf_fxt_destroy(&f);
    }
}

static void test_tp_tcp_fragment_directive(void)
{
    const char *dn = "mieru_traffic_pattern_tcp_fragment";
    const char *bad_vals[] = {
        "enable=yes", "enable=1", "enable=",
        "max_sleep_ms=-1", "max_sleep_ms=101", "max_sleep_ms=abc", "max_sleep_ms=",
        "target=all", "target=0", "target=",
        "min_len=-1", "min_len=1025", "min_len=abc",
        "max_len=-1", "max_len=1025",
        "max_fragments=1", "max_fragments=17", "max_fragments=-1",
        "max_fragments=abc", "foo=1", "enable", "min_len"
    };
    const char *full_keys[6] = {
        "enable=on", "max_sleep_ms=100", "target=session",
        "min_len=1024", "max_len=1024", "max_fragments=16"
    };
    conf_fxt_t f;
    size_t i;

    for (i = 0; i < sizeof(bad_vals) / sizeof(bad_vals[0]); i++) {
        conf_fxt_init(&f);
        check_int("tf bad arg rejected", (long)(intptr_t)
                  conf_t1(&f, f.conf, dn, bad_vals[i]), (long)(intptr_t)NGX_CONF_ERROR);
        check_true("tf bad arg zero pollution",
                   memcmp(&f.conf->traffic_pattern_raw,
                          &(mieru_traffic_pattern_raw_t){0},
                          sizeof(f.conf->traffic_pattern_raw)) == 0 &&
                   f.conf->tp_has_fine == 0);
        conf_fxt_destroy(&f);
    }

    conf_fxt_init(&f);
    check_int("tf all 6 keys parse ok", (long)(intptr_t)
              conf_tokens(&f, f.conf, dn, full_keys, 6), (long)(intptr_t)NGX_CONF_OK);
    check_true("tf all 6 raw fields set and exact",
               f.conf->tp_has_fine == 1 &&
               f.conf->traffic_pattern_raw.tcp_fragment.has_enable &&
               f.conf->traffic_pattern_raw.tcp_fragment.enable == 1 &&
               f.conf->traffic_pattern_raw.tcp_fragment.has_max_sleep_ms &&
               f.conf->traffic_pattern_raw.tcp_fragment.max_sleep_ms == 100 &&
               f.conf->traffic_pattern_raw.tcp_fragment.has_target &&
               f.conf->traffic_pattern_raw.tcp_fragment.target == 0 &&
               f.conf->traffic_pattern_raw.tcp_fragment.has_min_len &&
               f.conf->traffic_pattern_raw.tcp_fragment.min_len == 1024 &&
               f.conf->traffic_pattern_raw.tcp_fragment.has_max_len &&
               f.conf->traffic_pattern_raw.tcp_fragment.max_len == 1024 &&
               f.conf->traffic_pattern_raw.tcp_fragment.max_fragments == 16);
    check_int("tf all 6 merge ok", (long)(intptr_t)conf_merge(&f), (long)(intptr_t)NGX_CONF_OK);
    check_true("tf all 6 effective fields exact",
               f.conf->traffic_pattern.tcp_fragment_enabled == 1 &&
               f.conf->traffic_pattern.tcp_fragment_max_sleep_ms == 100 &&
               f.conf->traffic_pattern.tcp_fragment_target == 0 &&
               f.conf->traffic_pattern.tcp_fragment_min_len == 1024 &&
               f.conf->traffic_pattern.tcp_fragment_max_len == 1024 &&
               f.conf->traffic_pattern.tcp_fragment_max_fragments == 16);

    /* Duplicate / rollback checks on a dirty config. */
    {
        mieru_traffic_pattern_raw_t snap = f.conf->traffic_pattern_raw;
        check_int("tf cross-directive duplicate key rejected", (long)(intptr_t)
                  conf_t1(&f, f.conf, dn, "min_len=30"), (long)(intptr_t)NGX_CONF_ERROR);
        check_int("tf rollback preserves prior raw fields",
                  memcmp(&snap, &f.conf->traffic_pattern_raw, sizeof(snap)), 0);
    }
    conf_fxt_destroy(&f);

    /* Off / zero values accepted and resolve preserved. */
    {
        const char *zkeys[6] = {
            "enable=off", "max_sleep_ms=0", "target=first_write",
            "min_len=0", "max_len=0", "max_fragments=0"
        };
        conf_fxt_init(&f);
        check_int("tf zero/off keys parse ok", (long)(intptr_t)
                  conf_tokens(&f, f.conf, dn, zkeys, 6), (long)(intptr_t)NGX_CONF_OK);
        check_int("tf zero/off merge ok", (long)(intptr_t)conf_merge(&f), (long)(intptr_t)NGX_CONF_OK);
        check_true("tf explicit enable=off overrides fields",
                   f.conf->traffic_pattern.enabled == 1 &&
                   f.conf->traffic_pattern.tcp_fragment_enabled == 0 &&
                   f.conf->traffic_pattern.tcp_fragment_target == 1 &&
                   f.conf->traffic_pattern.tcp_fragment_max_fragments == 0);
        conf_fxt_destroy(&f);
    }

    /* Same-call duplicate, min>max, cross-key rollback on dirty config. */
    conf_fxt_init(&f);
    check_int("tf initial min_len=10 ok", (long)(intptr_t)
              conf_t1(&f, f.conf, dn, "min_len=10"), (long)(intptr_t)NGX_CONF_OK);
    {
        mieru_traffic_pattern_raw_t snap = f.conf->traffic_pattern_raw;
        check_int("tf same-call dup min_len rejected", (long)(intptr_t)
                  conf_t2(&f, f.conf, dn, "max_len=50", "max_len=60"), (long)(intptr_t)NGX_CONF_ERROR);
        check_int("tf failures leave raw untouched",
                  memcmp(&snap, &f.conf->traffic_pattern_raw, sizeof(snap)), 0);
    }
    conf_fxt_destroy(&f);

    /* L5: min>max on fresh fixtures must hit range error, never duplicate. */
    for (int variant = 0; variant < 2; variant++) {
        char *rc;
        conf_fxt_init(&f);
        ngx_stub_log_clear();
        if (variant == 0) {
            rc = conf_t2(&f, f.conf, dn, "min_len=100", "max_len=50");
        } else {
            rc = conf_t2(&f, f.conf, dn, "max_len=20", "min_len=200");
        }
        check_int("L5 fresh min>max directive rejected", (long)(intptr_t)rc,
                  (long)(intptr_t)NGX_CONF_ERROR);
        check_int("L5 min>max logs EMERG", ngx_stub_last_log_level, NGX_LOG_EMERG);
        check_log_contains("L5 min>max log has TCPFragment minLen", "TCPFragment minLen");
        check_true("L5 min>max error is not duplicate key message",
                   strstr(ngx_stub_last_log, "duplicate") == NULL);
        check_true("L5 failed min>max left raw clean",
                   f.conf->traffic_pattern_raw.tcp_fragment.has_min_len == 0 &&
                   f.conf->traffic_pattern_raw.tcp_fragment.has_max_len == 0);
        conf_fxt_destroy(&f);
    }

    /* Mutual exclusion with encoded in both directions. */
    for (int order = 0; order < 2; order++) {
        conf_fxt_init(&f);
        if (order == 0) {
            check_true("tf then encoded first ok",
                       conf_t1(&f, f.conf, dn, "enable=on") == NGX_CONF_OK);
            check_int("encoded after tcp_fragment rejected", (long)(intptr_t)
                      conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", "GgwIARAoGAAgDCg8MAU="),
                      (long)(intptr_t)NGX_CONF_ERROR);
        } else {
            check_true("encoded then tf first ok",
                       conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded", "GgwIARAoGAAgDCg8MAU=") == NGX_CONF_OK);
            check_int("tcp_fragment after encoded rejected", (long)(intptr_t)
                      conf_t1(&f, f.conf, dn, "enable=on"), (long)(intptr_t)NGX_CONF_ERROR);
        }
        conf_fxt_destroy(&f);
    }

    /* encoded carrying full TCPFragment 6 fields: no WARN, all fields active. */
    conf_fxt_init(&f);
    ngx_stub_log_clear();
    check_int("encoded full tf 6 fields decodes",
              (long)(intptr_t)conf_t1(&f, f.conf, "mieru_traffic_pattern_encoded",
                                      "GgwIARAoGAAgDCg8MAU="), (long)(intptr_t)NGX_CONF_OK);
    check_int("encoded full tf emits no WARN/log", ngx_stub_last_log_level, 0);
    check_true("encoded full tf log buffer empty", ngx_stub_last_log[0] == '\0');
    check_int("encoded full tf merge ok", (long)(intptr_t)conf_merge(&f), (long)(intptr_t)NGX_CONF_OK);
    check_true("encoded full tf all 6 resolved exact",
               f.conf->traffic_pattern.tcp_fragment_enabled == 1 &&
               f.conf->traffic_pattern.tcp_fragment_max_sleep_ms == 40 &&
               f.conf->traffic_pattern.tcp_fragment_target == 0 &&
               f.conf->traffic_pattern.tcp_fragment_min_len == 12 &&
               f.conf->traffic_pattern.tcp_fragment_max_len == 60 &&
               f.conf->traffic_pattern.tcp_fragment_max_fragments == 5);
    conf_fxt_destroy(&f);
}

static void test_tp_tcp_fragment_cross_level_and_udp(void)
{
    const char *dn = "mieru_traffic_pattern_tcp_fragment";
    conf_fxt_t f;
    ngx_stream_mieru_srv_conf_t *sc, *c1, *c2, *c3, *c4;

    /* Unmerged stream parent field-level inheritance + server override. */
    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    c2 = module_ctx()->create_srv_conf(&f.cf);
    c3 = module_ctx()->create_srv_conf(&f.cf);
    c4 = module_ctx()->create_srv_conf(&f.cf);
    check_int("tf parent tcp_fragment ok", (long)(intptr_t)
              conf_t1(&f, sc, dn, "enable=on"), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf parent more keys ok", (long)(intptr_t)
              conf_t2(&f, sc, dn, "min_len=20", "max_sleep_ms=10"), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf parent target/frag ok", (long)(intptr_t)
              conf_t2(&f, sc, dn, "target=first_write", "max_fragments=4"), (long)(intptr_t)NGX_CONF_OK);
    check_true("tf parent raw not pre-merged", sc->traffic_pattern.enabled == 0);

    check_int("tf child max_len=50 directive ok", (long)(intptr_t)
              conf_t1(&f, c1, dn, "max_len=50"), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf child target=session directive ok", (long)(intptr_t)
              conf_t1(&f, c2, dn, "target=session"), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf c3 explicit off flag ok", (long)(intptr_t)
              conf_directive(&f, c3, "mieru_traffic_pattern", "off", NULL), (long)(intptr_t)NGX_CONF_OK);

    check_int("tf merge c1 ok", (long)(intptr_t)
              module_ctx()->merge_srv_conf(&f.cf, sc, c1), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf merge c2 ok", (long)(intptr_t)
              module_ctx()->merge_srv_conf(&f.cf, sc, c2), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf merge c3 off ok", (long)(intptr_t)
              module_ctx()->merge_srv_conf(&f.cf, sc, c3), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf merge c4 pure inherit ok", (long)(intptr_t)
              module_ctx()->merge_srv_conf(&f.cf, sc, c4), (long)(intptr_t)NGX_CONF_OK);

    check_true("tf c1 inherits and overrides per field",
               c1->traffic_pattern.enabled == 1 &&
               c1->traffic_pattern.tcp_fragment_enabled == 1 &&
               c1->traffic_pattern.tcp_fragment_min_len == 20 &&
               c1->traffic_pattern.tcp_fragment_max_len == 50 &&
               c1->traffic_pattern.tcp_fragment_max_sleep_ms == 10 &&
               c1->traffic_pattern.tcp_fragment_target == 1 &&
               c1->traffic_pattern.tcp_fragment_max_fragments == 4);
    check_true("tf c2 overrides target",
               c2->traffic_pattern.tcp_fragment_target == 0 &&
               c2->traffic_pattern.tcp_fragment_min_len == 20);
    check_int("tf c3 off disables pattern", c3->traffic_pattern.enabled, 0);
    check_true("tf c4 pure inherit has defaults for unset max",
               c4->traffic_pattern.tcp_fragment_max_len == 0);
    check_true("tf parent stream raw untouched after 4 server merges",
               sc->traffic_pattern_raw.tcp_fragment.min_len == 20 &&
               sc->traffic_pattern_raw.tcp_fragment.has_max_len == 0);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    sc = module_ctx()->create_srv_conf(&f.cf);
    c1 = module_ctx()->create_srv_conf(&f.cf);
    check_int("tf cross-level 20/10 parent min_len=20 ok", (long)(intptr_t)
              conf_t1(&f, sc, dn, "min_len=20"), (long)(intptr_t)NGX_CONF_OK);
    check_int("tf cross-level 20/10 child max_len=10 ok", (long)(intptr_t)
              conf_t1(&f, c1, dn, "max_len=10"), (long)(intptr_t)NGX_CONF_OK);
    ngx_stub_log_clear();
    check_int("tf cross-level 20/10 merge rejected", (long)(intptr_t)
              module_ctx()->merge_srv_conf(&f.cf, sc, c1), (long)(intptr_t)NGX_CONF_ERROR);
    check_int("tf cross-level 20/10 merge logs EMERG", ngx_stub_last_log_level, NGX_LOG_EMERG);
    check_log_contains("tf cross-level 20/10 message", "TCPFragment minLen");
    conf_fxt_destroy(&f);

    /* UDP server configured or inheriting tcp_fragment does not error. */
    for (int use_child = 0; use_child < 2; use_child++) {
        conf_fxt_init(&f);
        conf_directive(&f, f.conf, "mieru", "on", NULL);
        conf_directive(&f, f.conf, "mieru_user", "name=a", "password=b");
        if (use_child == 0) {
            check_int("udp child tf directive ok", (long)(intptr_t)
                      conf_t2(&f, f.conf, dn, "enable=on", "max_sleep_ms=5"), (long)(intptr_t)NGX_CONF_OK);
        } else {
            check_int("udp parent tf directive ok", (long)(intptr_t)
                      conf_t2(&f, f.prev, dn, "enable=on", "max_sleep_ms=5"), (long)(intptr_t)NGX_CONF_OK);
        }
        check_int("udp merge with tcp_fragment ok", (long)(intptr_t)conf_merge(&f), (long)(intptr_t)NGX_CONF_OK);
        check_int("udp tcp_fragment resolved enabled", f.conf->traffic_pattern.tcp_fragment_enabled, 1);
        udp_config_listen(&f, SOCK_DGRAM);
        check_int("udp gate allows tcp_fragment", ngx_stream_mieru_udp_gate(&f.cf), NGX_OK);
        conf_fxt_destroy(&f);
    }
}

typedef struct {
    size_t req[512];
    size_t got[512];
    size_t ncalls;
    int script;
    int step;
} frag_send_log_t;

static frag_send_log_t frag_log;
static ngx_send_pt frag_orig_send;

static ssize_t frag_record_send(ngx_connection_t *c, u_char *buf, size_t size)
{
    ssize_t n;
    size_t req_sz = size;

    if (frag_log.script == 1) {
        if (frag_log.step == 0) {
            size_t half = size / 2;
            frag_log.step = 1;
            req_sz = size;
            n = frag_orig_send(c, buf, half);
        } else if (frag_log.step == 1) {
            frag_log.step = 2;
            c->write->ready = 0;
            n = NGX_AGAIN;
        } else {
            n = frag_orig_send(c, buf, size);
        }
    } else {
        n = frag_orig_send(c, buf, size);
    }
    if (frag_log.ncalls < 512) {
        frag_log.req[frag_log.ncalls] = req_sz;
        frag_log.got[frag_log.ncalls] = n > 0 ? (size_t)n : 0;
    }
    frag_log.ncalls++;
    return n;
}

static void frag_dp_init(dp_fxt_t *f, const char *const *keys, size_t nkeys)
{
    ngx_stream_handler_pt *handlers;
    char user_arg[128], pass_arg[180];

    memset(f, 0, sizeof(*f));
    conf_fxt_init(&f->cf);
    conf_directive(&f->cf, f->cf.main_conf, "mieru_replay_shm_size", "1m", NULL);
    conf_directive(&f->cf, f->cf.conf, "mieru", "on", NULL);
    snprintf(user_arg, sizeof(user_arg), "name=%s", goldvec_stream_vector.username);
    snprintf(pass_arg, sizeof(pass_arg), "password=%s",
             goldvec_stream_vector.password);
    conf_fixture_user(&f->cf, user_arg, pass_arg, 0);
    check_int("frag dp zero padding ok", (long)(intptr_t)
              conf_t2(&f->cf, f->cf.conf, "mieru_traffic_pattern_padding",
                      "max_middle=0", "max_end=0"), (long)(intptr_t)NGX_CONF_OK);
    if (nkeys > 0) {
        check_int("frag dp tcp_fragment directive ok", (long)(intptr_t)
                  conf_tokens(&f->cf, f->cf.conf, "mieru_traffic_pattern_tcp_fragment",
                              keys, nkeys), (long)(intptr_t)NGX_CONF_OK);
    }
    check_int("frag dp merge ok", (long)(intptr_t)conf_merge(&f->cf),
              (long)(intptr_t)NGX_CONF_OK);
    check_int("frag dp postconfig", conf_postconfiguration(&f->cf, NULL), NGX_OK);
    handlers = f->cf.cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers.elts;
    f->content = handlers[0];
    set_fake_clocks(goldvec_stream_vector.unix_sec, 123456789000ULL);
    check_int("frag dp init_process", ngx_stream_mieru_module.init_process(&f->cf.cycle), NGX_OK);
    f->resolver = NULL;
    f->cscf.resolver = NULL;
    f->down = ngx_stub_conn_new();
    f->down->c.data = &f->s;
    f->s.connection = &f->down->c;
    f->s.ctx = f->sess_ctx;
    f->s.srv_conf = f->sess_srv_conf;
    f->sess_srv_conf[MOD_IDX] = f->cf.conf;
    f->sess_srv_conf[CORE_IDX] = &f->cscf;
    ngx_stub_finalize_reset();
    ngx_stub_connect_reset();
    f->takeover_rc = f->content(&f->s);
    check_int("frag dp takeover NGX_DONE", f->takeover_rc, NGX_DONE);

    memset(&frag_log, 0, sizeof(frag_log));
    frag_orig_send = f->down->c.send;
    f->down->c.send = frag_record_send;
}

static size_t frag_client_open_wire(uint8_t protocol_open, uint32_t sid,
                                    mieru_cipher_t *cs, uint8_t *wire, size_t cap)
{
    static const uint8_t socks_v4[10] = {5,1,0,1,127,0,0,1,0,80};
    size_t wlen = 0;
    int rc = glue_append_session_segment(cs, goldvec_stream_vector.unix_sec,
                                         protocol_open, sid, 0, 0,
                                         socks_v4, sizeof(socks_v4),
                                         wire, cap, &wlen);
    return rc == 0 ? wlen : 0;
}


static void frag_complete_up(dp_fxt_t *f)
{
    ngx_resolver_ctx_t *rctx = ngx_stub_resolve_pending();
    if (rctx != NULL) {
        ngx_stub_resolve_ok(rctx, "127.0.0.1");
    }
    dp_complete_connect(f);
    ngx_stub_drain_posted();
}

static void frag_fire_timers(ngx_stream_mieru_conn_t *conn, int max_n)
{
    int n = 0;
    while (ngx_stub_timer_active(&conn->frag_timer) && n < max_n) {
        ngx_stub_fire_timer(&conn->frag_timer);
        n++;
    }
}

/* Decrypt all server wire bytes sequentially; return count of segments or -1. */
static int frag_count_segs(mieru_cipher_t *dec, const uint8_t *w, size_t wlen,
                           int *first_proto, size_t *first_seg_end,
                           size_t *app_bytes, int *saw_close)
{
    uint8_t *pt = malloc(MIERU_MAX_PAYLOAD + 64);
    size_t off = 0, plen = 0, abytes = 0;
    int count = 0, fproto = -1, close_seen = 0;
    mieru_session_meta_t sm;
    mieru_data_meta_t dm;

    if (pt == NULL) return -1;
    while (off < wlen) {
        if (tp_read_server_seg(dec, w, wlen, &off, pt, &plen, &sm, &dm) != 0) {
            free(pt);
            return -1;
        }
        if (count == 0) {
            fproto = sm.protocol != 0 ? sm.protocol : (int)dm.protocol;
            *first_seg_end = off;
        }
        if (dm.protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT) {
            abytes += plen;
        }
        if (sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST ||
            sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_RESPONSE) {
            close_seen = 1;
        }
        count++;
    }
    *first_proto = fproto;
    *app_bytes = abytes;
    *saw_close = close_seen;
    free(pt);
    return off == wlen ? count : -1;
}

static void test_tp_frag_fw_zero_sleep(void)
{
    const char *keys[6] = {
        "enable=on", "target=first_write", "max_sleep_ms=0",
        "min_len=8", "max_len=16", "max_fragments=2"
    };
    const uint32_t sid = 0x24681012u;
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cs, cr;
    uint8_t *wire = malloc(64 * 1024);
    size_t wlen, seg_end = 0, app_bytes = 0, i;
    int fp = 0, saw_close = 0, close_clean = 1;

    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    check_true("fw0 frag timer initialized",
               conn->frag_timer.data == conn &&
               conn->frag_timer.handler != NULL &&
               !conn->frag_timer.timer_set);

    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                 &cs, wire, 64 * 1024);
    check_true("fw0 open wire built", wlen > 0);
    dp_feed(&f, wire, wlen);

    check_int("fw0 exactly two c->send calls for first segment",
               (long)frag_log.ncalls, 2);
    check_true("fw0 piece1 [8,16] and piece2 remainder sum 72",
               frag_log.req[0] >= 8 && frag_log.req[0] <= 16 &&
               frag_log.req[0] + frag_log.req[1] == 72 &&
               frag_log.got[0] == frag_log.req[0] &&
               frag_log.got[1] == frag_log.req[1]);
    check_int("fw0 total wire bytes 72", (long)f.down->send_len, 72);
    check_true("fw0 no frag timer when sleep=0",
               !conn->frag_timer.timer_set &&
               !ngx_stub_timer_active(&conn->frag_timer));

    frag_complete_up(&f);
    {
        ngx_stub_conn_t *up = ngx_stub_last_upstream();
        check_true("fw0 upstream exists", up != NULL);
        for (i = 0; i < 3; i++) {
            ngx_stub_conn_feed(up, (const uint8_t *)"upstream-payload-chunk-0123456789", 33);
            up->c.read->ready = 1;
            up->c.read->handler(up->c.read);
        }
        ngx_stub_drain_posted();
    }

    frag_log.ncalls = 0;
    wlen = 0;
    check_int("fw0 client close append", glue_append_session_segment(
                  &cs, goldvec_stream_vector.unix_sec,
                  MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, sid, 1,
                  MIERU_SESSION_STATUS_OK, NULL, 0,
                  wire, 64 * 1024, &wlen), 0);
    dp_feed(&f, wire, wlen);
    check_true("fw0 close emitted and not fragmented", frag_log.ncalls >= 1);
    for (i = 0; i < frag_log.ncalls && i < 512; i++) {
        if (frag_log.req[i] <= 16) close_clean = 0;
    }
    check_true("fw0 no close piece <=16B (non-fragmented)", close_clean);

    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
    check_int("fw0 reassembled stream decrypts all segments",
              frag_count_segs(&cr, f.down->send_q, f.down->send_len,
                              &fp, &seg_end, &app_bytes, &saw_close) > 0, 1);
    check_int("fw0 first protocol openSessionResponse", fp, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_int("fw0 first segment wire boundary is 72", (long)seg_end, 72);
    check_true("fw0 close seen and data present", saw_close && app_bytes > 0);
    mieru_cipher_clean(&cs);
    mieru_cipher_clean(&cr);
    dp_fxt_destroy(&f);
    free(wire);
}

static void test_tp_frag_session_data_close_order(void)
{
    const char *keys[6] = {
        "enable=on", "target=session", "max_sleep_ms=0",
        "min_len=8", "max_len=12", "max_fragments=2"
    };
    const uint32_t sid = 0x11223344u;
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cs, cr;
    uint8_t *wire = malloc(64 * 1024);
    uint8_t data[2000];
    size_t wlen = 0, i;
    size_t dlen = 0;
    int pflag = 0;

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 3u + 1u);
    }
    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                 &cs, wire, 64 * 1024);
    check_true("sess order open built", wlen > 0);
    dp_feed(&f, wire, wlen);
    check_int("sess openResp split into 2 sends", (long)frag_log.ncalls, 2);
    check_true("sess openResp first piece [8,12] sum 72",
               frag_log.req[0] >= 8 && frag_log.req[0] <= 12 &&
               frag_log.req[0] + frag_log.req[1] == 72);

    frag_complete_up(&f);
    /* Queue [Data(0), Close(1)] directly in mux, then flush via down_flush. */
    {
        size_t zero_cap = 0;
        check_int("sess mux session_write no immediate drain",
                  mieru_mux_session_write(conn->mux, sid, data, sizeof(data),
                                          NULL, &zero_cap), MIERU_MUX_OK);
        check_int("sess queue server close session",
                  mieru_mux_close_session(conn->mux, sid), MIERU_MUX_OK);
    }
    check_int("sess peek Data flag 0",
              mieru_mux_peek_output_segment(conn->mux, &dlen, &pflag), MIERU_MUX_OK);
    check_int("sess Data should_fragment=0", pflag, 0);

    /* Consume the non-frag Data first with cap smaller than dlen to verify seg_done. */
    frag_log.ncalls = 0;
    check_int("sess down_flush sends queued Data+Close",
              ngx_stream_mieru_down_flush(conn), NGX_OK);
    check_true("sess Data merged (first send size == Data wire len dlen)",
               frag_log.ncalls >= 2 && frag_log.req[0] == dlen &&
               frag_log.req[0] > 1000);
    check_int("sess Close(1) split into exactly 2 following sends",
               (long)frag_log.ncalls, 3);
    check_true("sess Close piece0 in [8,12] and piece0+piece1==close seg wire len",
               frag_log.req[1] >= 8 && frag_log.req[1] <= 12 &&
               frag_log.req[1] + frag_log.req[2] == 48);

    /* Remaining close control output (closeResponse etc.) all flushes and decrypts. */
    wlen = 0;
    glue_append_session_segment(&cs, goldvec_stream_vector.unix_sec,
                                MIERU_PROTOCOL_CLOSE_SESSION_REQUEST, sid, 1,
                                MIERU_SESSION_STATUS_OK, NULL, 0,
                                wire, 64 * 1024, &wlen);
    dp_feed(&f, wire, wlen);

    {
        mieru_session_meta_t sm;
        mieru_data_meta_t dm;
        uint8_t *pt = malloc(MIERU_MAX_PAYLOAD + 64);
        size_t off = 0, plen = 0, idx = 0, dsum = 0;
        long data_idx = -1, close_idx = -1;
        int proto_seq_ok = 1, saw_close_resp = 0;
        while (off < f.down->send_len) {
            if (tp_read_server_seg(&cr, f.down->send_q, f.down->send_len, &off,
                                   pt, &plen, &sm, &dm) != 0) {
                proto_seq_ok = 0;
                break;
            }
            if (idx == 0 && sm.protocol != 3) proto_seq_ok = 0;
            if (dm.protocol == MIERU_PROTOCOL_DATA_SERVER_TO_CLIENT && plen == 2000) {
                if (memcmp(pt, data, 2000) != 0) proto_seq_ok = 0;
                dsum += plen;
                data_idx = (long)idx;
            }
            if (sm.protocol == MIERU_PROTOCOL_CLOSE_SESSION_REQUEST) {
                if (close_idx < 0) close_idx = (long)idx;
            }
            idx++;
        }
        check_true("sess decrypt order [open(3), ...Data(2000B), CloseReq(4)...] exact",
                   proto_seq_ok && off == f.down->send_len && dsum == 2000 &&
                   data_idx > 0 && close_idx > data_idx);
                (void)saw_close_resp;
        free(pt);
    }
    mieru_cipher_clean(&cs);
    mieru_cipher_clean(&cr);
    dp_fxt_destroy(&f);
    free(wire);
}

static void test_frag_pause_and_resume_flow(void)
{
    const char *keys[6] = {
        "enable=on", "target=first_write", "max_sleep_ms=20",
        "min_len=8", "max_len=12", "max_fragments=3"
    };
    const uint32_t sid = 0x10203040u;
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    ngx_stub_conn_t *up;
    mieru_cipher_t cs, cr;
    uint8_t *wire = malloc(64 * 1024);
    uint8_t payload[32];
    size_t wlen = 0, seg_end = 0, app_bytes = 0;
    size_t l0, l1, l2;
    int fp = -1, saw_close = 0;

    memset(payload, 'p', sizeof(payload));
    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                 &cs, wire, 64 * 1024);
    check_true("frag pause open wire built", wlen > 0);
    dp_feed(&f, wire, wlen);

    check_int("frag pause only piece1 sent on feed",
              (long)frag_log.ncalls, 1);
    check_true("frag pause piece1 request in [8,12]",
               frag_log.req[0] >= 8 && frag_log.req[0] <= 12);
    check_true("frag pause timer armed",
               conn->frag_timer.timer_set == 1 &&
               ngx_stub_timer_active(&conn->frag_timer));
    check_true("frag pause timer_key in [1,20]",
               conn->frag_timer.timer_key >= 1 &&
               conn->frag_timer.timer_key <= 20);
    check_true("frag pause timer armed via native write handling",
               ngx_stub_handle_write_count >= 1 && f.down->c.write->active == 1);
    l0 = conn->frag_plan.lens[0];
    l1 = conn->frag_plan.lens[1];
    l2 = conn->frag_plan.lens[2];
    check_int("frag pause plan count 3", (long)conn->frag_plan.count, 3);
    check_int("frag pause plan lens sum 72", (long)(l0 + l1 + l2), 72);

    check_int("frag pause direct down_flush gated NGX_OK",
              ngx_stream_mieru_down_flush(conn), NGX_OK);
    check_int("frag pause direct down_flush keeps send_len l0",
              (long)f.down->send_len, (long)l0);
    check_int("frag pause direct down_flush keeps ncalls 1",
              (long)frag_log.ncalls, 1);

    f.down->c.write->active = 1;
    ngx_stub_handle_reset();
    f.down->c.write->handler(f.down->c.write);
    check_int("frag pause write handler keeps send_len l0",
              (long)f.down->send_len, (long)l0);
    check_int("frag pause write handler keeps ncalls 1",
              (long)frag_log.ncalls, 1);
    check_int("frag pause write event handled via ngx_handle_write_event",
              ngx_stub_handle_write_count, 1);
    check_int("frag pause wev active follows ngx_handle_write_event stub",
              f.down->c.write->active, 1);
    check_true("frag pause timer still armed after write",
               conn->frag_timer.timer_set == 1 &&
               ngx_stub_timer_active(&conn->frag_timer));

    frag_complete_up(&f);
    up = ngx_stub_last_upstream();
    check_true("frag pause upstream exists", up != NULL);
    for (int i = 0; i < 3; i++) {
        ngx_stub_conn_feed(up, payload, sizeof(payload));
        up->c.read->ready = 1;
        up->c.read->handler(up->c.read);
    }
    ngx_stub_drain_posted();
    check_true("frag pause mux output queued behind timer",
               mieru_mux_pending_output_size(conn->mux) > 0);
    check_true("frag pause timer still pending before fire",
               conn->frag_timer.timer_set == 1 &&
               ngx_stub_timer_active(&conn->frag_timer));

    ngx_stub_fire_timer(&conn->frag_timer);
    check_int("frag pause timer1 sent only piece2",
              (long)frag_log.ncalls, 2);
    check_int("frag pause piece2 request matches l1",
              (long)frag_log.req[1], (long)l1);
    check_int("frag pause wire send_len l0+l1",
              (long)f.down->send_len, (long)(l0 + l1));
    check_int("frag pause timer rearmed for piece3",
              conn->frag_timer.timer_set, 1);

    frag_fire_timers(conn, 16);
    check_true("frag pause timer cleared after drain",
               !conn->frag_timer.timer_set &&
               !ngx_stub_timer_active(&conn->frag_timer));
    check_int("frag pause frag_active cleared", conn->frag_active, 0);
    check_int("frag pause mux output fully drained",
              (long)mieru_mux_pending_output_size(conn->mux), 0);
    check_true("frag pause piece3 own send call",
               frag_log.ncalls >= 3 && frag_log.req[2] == l2);

    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
    check_true("frag pause full stream decrypts >=3 segments",
               frag_count_segs(&cr, f.down->send_q, f.down->send_len,
                               &fp, &seg_end, &app_bytes, &saw_close) >= 3);
    check_int("frag pause first protocol openSessionResponse",
              fp, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_int("frag pause first segment ends at 72",
              (long)seg_end, 72);
    mieru_cipher_clean(&cs);
    mieru_cipher_clean(&cr);
    dp_fxt_destroy(&f);
    free(wire);
}

static void test_frag_half_again_flow(void)
{
    const char *keys[6] = {
        "enable=on", "target=first_write", "max_sleep_ms=20",
        "min_len=8", "max_len=12", "max_fragments=3"
    };
    const uint32_t sid = 0x11223344u;
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cs, cr;
    uint8_t *wire = malloc(64 * 1024);
    uint8_t *pt = malloc(MIERU_MAX_PAYLOAD + 64);
    size_t wlen = 0, l1, half, off = 0, pt_len = 0;
    mieru_session_meta_t sm;
    mieru_data_meta_t dm;

    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sid,
                                 &cs, wire, 64 * 1024);
    check_true("frag half open wire built", wlen > 0);

    frag_log.ncalls = 0;
    frag_log.script = 1;
    frag_log.step = 0;
    dp_feed(&f, wire, wlen);

    l1 = conn->frag_plan.lens[0];
    half = l1 / 2;
    check_int("frag half ncalls 2 after feed",
              (long)frag_log.ncalls, 2);
    check_int("frag half req0 is full l1",
              (long)frag_log.req[0], (long)l1);
    check_int("frag half got0 is half",
              (long)frag_log.got[0], (long)half);
    check_int("frag half req1 is remainder",
              (long)frag_log.req[1], (long)(l1 - half));
    check_int("frag half write event active",
              f.down->c.write->active, 1);
    check_true("frag half timer not armed",
               conn->frag_timer.timer_set == 0 &&
               !ngx_stub_timer_active(&conn->frag_timer));
    check_int("frag half down_len is l1",
              (long)conn->down_len, (long)l1);
    check_int("frag half down_sent is half",
              (long)conn->down_sent, (long)half);
    check_int("frag half send_q len is half",
              (long)f.down->send_len, (long)half);
    check_true("frag half frag_active still set", conn->frag_active != 0);

    frag_log.script = 0;
    f.down->c.write->ready = 1;
    f.down->c.write->handler(f.down->c.write);

    check_int("frag half write completion ncalls 3",
              (long)frag_log.ncalls, 3);
    check_int("frag half write completion req2 remainder",
              (long)frag_log.req[2], (long)(l1 - half));
    check_int("frag half write completion got2 remainder",
              (long)frag_log.got[2], (long)(l1 - half));
    check_int("frag half send_q len is l1",
              (long)f.down->send_len, (long)l1);
    check_true("frag half timer armed after piece complete",
               conn->frag_timer.timer_set != 0 &&
               ngx_stub_timer_active(&conn->frag_timer));
    check_true("frag half timer_key in [1,20]",
               conn->frag_timer.timer_key >= 1 &&
               conn->frag_timer.timer_key <= 20);
    check_true("frag half native write handling after piece complete",
               f.down->c.write->active == 1 && conn->frag_timer.timer_set);

    frag_fire_timers(conn, 16);
    check_true("frag half final timer cleared",
               !conn->frag_timer.timer_set);
    check_int("frag half final frag_active 0", conn->frag_active, 0);
    check_int("frag half final wire len 72",
              (long)f.down->send_len, 72);

    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cr);
    check_int("frag half first segment decrypts",
              tp_read_server_seg(&cr, f.down->send_q, f.down->send_len, &off,
                                 pt, &pt_len, &sm, &dm), 0);
    check_int("frag half decrypted protocol openSessionResponse",
              sm.protocol, MIERU_PROTOCOL_OPEN_SESSION_RESPONSE);
    check_int("frag half decrypted offset 72", (long)off, 72);

    mieru_cipher_clean(&cs);
    mieru_cipher_clean(&cr);
    dp_fxt_destroy(&f);
    free(pt);
    free(wire);
}

static void test_frag_high_water_pump_flow(void)
{
    const char *keys[6] = {
        "enable=on", "target=session", "max_sleep_ms=20",
        "min_len=32", "max_len=32", "max_fragments=2"
    };
    const uint32_t sidA = 0x11223344u;
    const uint32_t sidB = 0x55667788u;
    const size_t big_len = 4 * 1024 * 1024;
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    ngx_stream_mieru_usess_t *u;
    ngx_connection_t *pc;
    ngx_stub_conn_t *upA;
    mieru_cipher_t cs;
    uint8_t *wire = malloc(64 * 1024);
    uint8_t *big;
    size_t wlenA, wlenB;

    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);

    wlenA = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sidA,
                                  &cs, wire, 64 * 1024);
    check_true("frag hwm session A open built", wlenA > 0);
    dp_feed(&f, wire, wlenA);
    frag_complete_up(&f);
    for (int i = 0; i < 8 && conn->frag_timer.timer_set; i++) {
        frag_fire_timers(conn, 32);
        ngx_stub_drain_posted();
    }
    check_true("frag hwm session A frag timer finished",
               !conn->frag_timer.timer_set);
    ngx_stub_drain_posted();

    u = conn->usess_head;
    while (u != NULL && u->sid != sidA) {
        u = u->next;
    }
    check_true("frag hwm session A usess found", u != NULL);
    pc = u != NULL ? u->pc.connection : NULL;
    check_true("frag hwm session A upstream conn found", pc != NULL);
    upA = (ngx_stub_conn_t *)pc;

    wlenB = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, sidB,
                                  &cs, wire + wlenA, 64 * 1024 - wlenA);
    check_true("frag hwm session B open built", wlenB > 0);
    dp_feed(&f, wire + wlenA, wlenB);
    check_true("frag hwm session B frag timer armed",
               conn->frag_timer.timer_set == 1 &&
               ngx_stub_timer_active(&conn->frag_timer));

    big = malloc(big_len);
    check_true("frag hwm big alloc", big != NULL);
    if (big == NULL || pc == NULL) {
        free(big);
        mieru_cipher_clean(&cs);
        dp_fxt_destroy(&f);
        free(wire);
        return;
    }
    memset(big, 'B', big_len);
    ngx_stub_conn_feed(upA, big, big_len);
    free(big);

    ngx_stub_handle_reset();
    upA->c.read->ready = 1;
    upA->c.read->handler(upA->c.read);
    ngx_stub_drain_posted();

    check_true("frag hwm mux pending >= high water",
               mieru_mux_pending_output_size(conn->mux) >=
                   NGX_STREAM_MIERU_WIRE_HIGH_WATER);
    check_true("frag hwm upstream A has unread bytes",
               upA->recv_off < upA->recv_len);
    check_true("frag hwm upstream read not posted at high water",
               !ngx_stub_posted_has(pc->read));

    f.down->c.write->handler(f.down->c.write);
    check_true("frag hwm down write during timer keeps pending >= high water",
               mieru_mux_pending_output_size(conn->mux) >=
                   NGX_STREAM_MIERU_WIRE_HIGH_WATER);
    check_int("frag hwm no upstream read posted while timer active",
              ngx_stub_posted_count(pc->read), 0);

    ngx_stub_fire_timer(&conn->frag_timer);
    check_true("frag hwm after timer fire pending dropped below high water",
               mieru_mux_pending_output_size(conn->mux) <
                   NGX_STREAM_MIERU_WIRE_HIGH_WATER);
    check_true("frag hwm frag timer cleared after last piece",
               !conn->frag_timer.timer_set);
    check_int("frag hwm upstream A read re-posted once",
              ngx_stub_posted_count(pc->read), 1);
    check_int("frag hwm conn alive after pump",
              ngx_stub_finalize_count, 0);

    ngx_stub_drain_posted();
    mieru_cipher_clean(&cs);
    dp_fxt_destroy(&f);
    free(wire);
}

static void test_frag_teardown_timer_uaf_flow(void)
{
    const char *keys[6] = {
        "enable=on", "target=first_write", "max_sleep_ms=20",
        "min_len=8", "max_len=12", "max_fragments=2"
    };
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cs;
    uint8_t *wire = malloc(64 * 1024);
    size_t wlen;
    ngx_event_t *evp;

    /* Run 0: frag timer handler sees closing and tears down. */
    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                                 0x10203040u, &cs, wire, 64 * 1024);
    check_true("frag uaf run0 open built", wlen > 0);
    dp_feed(&f, wire, wlen);
    check_true("frag uaf run0 frag timer active",
               conn->frag_timer.timer_set == 1);
    evp = &conn->frag_timer;
    conn->closing = 1;
    ngx_stub_fire_timer(evp);
    check_int("frag uaf run0 timer inactive after free",
              ngx_stub_timer_active(evp), 0);
    check_int("frag uaf run0 all timers removed",
              ngx_stub_timer_count(), 0);
    check_int("frag uaf run0 finalize count 1",
              ngx_stub_finalize_count, 1);
    check_true("frag uaf run0 module ctx cleared", dp_conn(&f) == NULL);
    mieru_cipher_clean(&cs);
    dp_fxt_destroy(&f);

    /* Run 1: direct teardown removes armed frag timer without UAF. */
    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST,
                                 0x10203040u, &cs, wire, 64 * 1024);
    check_true("frag uaf run1 open built", wlen > 0);
    dp_feed(&f, wire, wlen);
    check_true("frag uaf run1 frag timer active",
               conn->frag_timer.timer_set == 1 &&
               ngx_stub_timer_active(&conn->frag_timer));
    evp = &conn->frag_timer;
    ngx_stream_mieru_teardown(conn);
    check_int("frag uaf run1 timer inactive after teardown",
              ngx_stub_timer_active(evp), 0);
    check_int("frag uaf run1 all timers removed",
              ngx_stub_timer_count(), 0);
    mieru_cipher_clean(&cs);
    dp_fxt_destroy(&f);
    free(wire);
}

static void test_frag_write_event_fail_paths(void)
{
    static const char *keys[] = {
        "enable=on", "target=first_write", "max_sleep_ms=20",
        "min_len=8", "max_len=20", "max_fragments=2"
    };
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cs;
    uint8_t *w = malloc(65536);
    size_t wlen = 0, ncalls0, bytes0;
    ngx_event_t *evp;

    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, 0x41424344u, &cs, w, 65536);
    dp_feed(&f, w, wlen);
    check_int("h1 timer armed after first piece", conn->frag_timer.timer_set, 1);
    evp = &conn->frag_timer;
    ncalls0 = frag_log.ncalls;
    bytes0 = f.down->send_len;

    ngx_stub_handle_reset();
    ngx_stub_handle_write_fail = 1;
    f.down->c.write->handler(f.down->c.write);
    ngx_stub_handle_write_fail = 0;
    check_int("h1 downstream write during timer calls handle_write_event", ngx_stub_handle_write_count, 1);
    check_int("h1 timer still set on write fail path", conn->frag_timer.timer_set, 1);
    check_true("h1 defer_teardown marks closing", conn->closing == 1);
    check_int("h1 write fail never sends early bytes", (long)f.down->send_len, (long)bytes0);
    check_int("h1 write fail never invokes send", (long)frag_log.ncalls, (long)ncalls0);
    ngx_stream_mieru_teardown(conn);
    check_int("h1 teardown after defer removes frag timer", ngx_stub_timer_active(evp), 0);
    mieru_cipher_clean(&cs);
    dp_fxt_destroy(&f);
    free(w);
}

static void test_frag_flush_timer_arm_fail(void)
{
    static const char *keys[] = {
        "enable=on", "target=first_write", "max_sleep_ms=20",
        "min_len=8", "max_len=20", "max_fragments=2"
    };
    dp_fxt_t f;
    ngx_stream_mieru_conn_t *conn;
    mieru_cipher_t cs;
    uint8_t *w = malloc(65536);
    size_t wlen = 0;
    ngx_event_t *evp;

    frag_dp_init(&f, keys, 6);
    conn = dp_conn(&f);
    evp = &conn->frag_timer;
    glue_init_client_cipher(goldvec_stream_vector.unix_sec, &cs);
    wlen = frag_client_open_wire(MIERU_PROTOCOL_OPEN_SESSION_REQUEST, 0x51525354u, &cs, w, 65536);

    ngx_stub_handle_reset();
    ngx_stub_handle_write_fail = 1;
    dp_feed(&f, w, wlen);
    ngx_stub_handle_write_fail = 0;
    check_true("h2 arm-timer write event failure handled via handle_write_event",
               ngx_stub_handle_write_count >= 1);
    check_int("h2 failure tears down connection once", ngx_stub_finalize_count, 1);
    check_int("h2 teardown removes armed frag timer", ngx_stub_timer_active(evp), 0);
    mieru_cipher_clean(&cs);
    dp_fxt_destroy(&f);
    free(w);
}

int main(void) {
    test_quota_rejected_socks_tail();
    test_egress_config();
    test_egress_precheck();
    test_quota_invalid_socks_udp();
    test_quota_config();
    test_quota_lifecycle();
    test_quota_tcp();
    test_quota_udp();
    test_udp_worker_ownership();
    test_udp_gate_order();
    test_udp_gate();
    test_udp_data_and_timers();
    test_tp_directive_shapes_and_defaults();
    test_tp_scalar_and_flag_directives();
    test_tp_kv_directives_and_encoded();
    test_tp_cross_level_merge_and_mutex_scope();
    test_tp_udp_gate_and_reload();
    test_tp_udp_mtu_boundaries_consistency();
    test_tp_tcp_glue_e2e();
    test_tp_udp_glue_e2e();
    test_udp_off_and_errors();
    test_udp_backpressure_and_cleanup();
    test_udp_binding_and_multiple_sessions();
    test_udp_close_after_disorder();
    test_udp_close_waits_upbuf_flush();
    test_udp_error_close_drops_upbuf();
    test_udp_async_connect_error_drops_upbuf();
    test_udp_backpressure_close_zero_payload_drain();
    test_udp_same_sid_drain_isolation();
    test_udp_drain_timeout();
    test_udp_open_emit_error_discards_tail();
    test_udp_uapp_alloc_failure_cleanup();
    test_udp_discard_unread_sweep();
    test_udp_arm_skips_proto_closed_socks_deadline();
    /* 行缓冲：崩溃时保留到崩溃点为止的全部断言输出，便于定位。 */
    setvbuf(stdout, NULL, _IOLBF, 0);

    test_conf_defaults();
    test_conf_replay_shm_size();
    test_conf_users();
    test_conf_user_errors();
    test_conf_mtu();
    test_conf_tcp_idle_timeout();
    test_conf_egress();
    test_conf_disabled_wipes_password();
    test_conf_password_plaintext_wiped();
    test_conf_password_wiped_on_failure();
    test_conf_reload_cycles();
    test_init_process();
    test_replay_zone_reload_inheritance();
    test_replay_old_cycle_respawn_after_discarded_reload();
    test_takeover_declined_when_off();
    test_takeover_done_when_on();
    test_takeover_event_registration();
    test_takeover_preread_buffer();
    test_dp_happy_path();
    test_dp_connect_sends_socks5_reply();
    test_dp_close_before_dial();
    test_dp_byte_slicing();
    test_dp_egress_reject();
    test_dp_no_resolver();
    test_dp_resolve_fail();
    test_dp_connect_fail();
    test_dp_connect_fail_multi_addr();
    test_stub_event_state();
    test_dp_blackhole();
    test_dp_upstream_stall();
    test_dp_upstream_write_event_fail();
    test_dp_upstream_high_water();
    test_dp_upstream_read_event_fail();
    test_dp_downstream_stall();
    test_dp_static_ip_targets();
    test_dp_domain_ip_literal();
    test_dp_egress_name_formatter();
    test_dp_open_trailing_data_reentrant_free();
    test_dp_sync_connect_downstream_send_err();
    test_dp_down_flush_write_reg_fail();
    test_dp_downstream_read_reg_fail();
    test_dp_downstream_write_reg_fail();
    test_dp_tick();
    test_tcp_idle_timeout_runtime();
    test_tp_tcp_fragment_directive();
    test_tp_tcp_fragment_cross_level_and_udp();
    test_frag_write_event_fail_paths();
    test_frag_flush_timer_arm_fail();
    test_tp_frag_fw_zero_sleep();
    test_tp_frag_session_data_close_order();
    test_frag_pause_and_resume_flow();
    test_frag_half_again_flow();
    test_frag_high_water_pump_flow();
    test_frag_teardown_timer_uaf_flow();

    if (failures != 0) {
        printf("FAILED: %d check(s)\n", failures);
        return 1;
    }

    /* 末轮 upstream stub 连接由 reset 统一回收（最后一个测试无后续 reset）。 */
    ngx_stub_connect_reset();

    printf("ALL OK\n");
    return 0;
}
