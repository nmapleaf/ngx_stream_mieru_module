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
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_mieru_srv_conf_t *prev;
    ngx_stream_mieru_srv_conf_t *conf;
} conf_fxt_t;

static ngx_stream_module_t *module_ctx(void) {
    return (ngx_stream_module_t *) ngx_stream_mieru_module.ctx;
}

static void conf_fxt_init(conf_fxt_t *f) {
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
    ngx_cycle = &f->cycle;

    ngx_stream_mieru_module.ctx_index = MOD_IDX;
    ngx_stream_core_module.ctx_index = CORE_IDX;

    f->cmcf = ngx_pcalloc(f->pool, sizeof(*f->cmcf));
    for (i = 0; i <= (ngx_uint_t) NGX_STREAM_LOG_PHASE; i++) {
        ngx_array_t *a = ngx_array_create(f->pool, 1,
                                          sizeof(ngx_stream_handler_pt));
        f->cmcf->phases[i].handlers = *a;
    }
    f->main_confs[CORE_IDX] = f->cmcf;
    f->main_confs[MOD_IDX] = NULL;
    f->stream_ctx.main_conf = f->main_confs;
    f->stream_ctx.srv_conf = NULL;

    f->cf.pool = f->pool;
    f->cf.cycle = &f->cycle;
    f->cf.log = &f->log;
    f->cf.ctx = &f->stream_ctx;
    f->cf.args = NULL;

    f->prev = module_ctx()->create_srv_conf(&f->cf);
    f->conf = module_ctx()->create_srv_conf(&f->cf);
}

static void conf_fxt_destroy(conf_fxt_t *f) {
    ngx_destroy_pool(f->pool);
    ngx_cycle = NULL;
}

/* 以指令名查找并执行 handler。arg2 可为 NULL（单参数指令）。 */
static char *conf_directive(conf_fxt_t *f, ngx_stream_mieru_srv_conf_t *conf,
                            const char *name, const char *arg1,
                            const char *arg2) {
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

static char *conf_merge(conf_fxt_t *f) {
    return module_ctx()->merge_srv_conf(&f->cf, f->prev, f->conf);
}

/* ---------------- 测试：指令与 merge ---------------- */

static void test_conf_defaults(void) {
    conf_fxt_t f;
    char *rc;

    conf_fxt_init(&f);
    rc = conf_merge(&f);
    check_true("defaults: merge ok", rc == NGX_CONF_OK);
    check_int("defaults: enable off", f.conf->enable, 0);
    check_int("defaults: mtu 1400", (long) f.conf->mtu, 1400);
    check_int("defaults: hint off", f.conf->user_hint_mandatory, 0);
    check_int("defaults: egress allow", f.conf->egress_default, 0);
    check_true("defaults: no user table", f.conf->user_table == NULL);
    check_true("defaults: no egress", f.conf->egress == NULL);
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

    conf_fxt_init(&f);
    f.ccf.worker_processes = 1;
    check_int("init_process: single worker ok",
              ngx_stream_mieru_module.init_process(&f.cycle), NGX_OK);
    ngx_stream_mieru_module.exit_process(&f.cycle);
    conf_fxt_destroy(&f);

    conf_fxt_init(&f);
    f.ccf.worker_processes = 4;
    ngx_stub_log_clear();
    check_int("init_process: multi worker rejected",
              ngx_stream_mieru_module.init_process(&f.cycle), NGX_ERROR);
    check_log_contains("init_process: emerg msg", "worker_processes");
    conf_fxt_destroy(&f);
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
static void dp_fxt_init(dp_fxt_t *f, int with_resolver) {
    ngx_stream_handler_pt *handlers;
    char user_arg[128];
    char pass_arg[160];

    memset(f, 0, sizeof(*f));
    conf_fxt_init(&f->cf);

    snprintf(user_arg, sizeof(user_arg), "name=%s",
             goldvec_stream_vector.username);
    snprintf(pass_arg, sizeof(pass_arg), "password=%s",
             goldvec_stream_vector.password);

    conf_directive(&f->cf, f->cf.conf, "mieru", "on", NULL);
    conf_directive(&f->cf, f->cf.conf, "mieru_user", user_arg, pass_arg);
    if (conf_merge(&f->cf) != NGX_CONF_OK) {
        fprintf(stderr, "dp_fxt_init: merge failed: %s\n",
                ngx_stub_last_log);
    }

    if (module_ctx()->postconfiguration(&f->cf.cf) != NGX_OK) {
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

/* ---------------- 接管语义 ---------------- */

static void test_takeover_declined_when_off(void) {
    dp_fxt_t f;

    conf_fxt_init(&f.cf);
    conf_directive(&f.cf, f.cf.conf, "mieru_user", "name=a", "password=b");
    /* 不开 mieru */
    if (conf_merge(&f.cf) != NGX_CONF_OK) {
        fprintf(stderr, "takeover off: merge failed\n");
    }
    module_ctx()->postconfiguration(&f.cf.cf);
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
    module_ctx()->postconfiguration(&f.cf.cf);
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
     * （加密的 mux 帧），不序列化任何 socks5 reply 字节。socks5 CONNECT 失败
     * 响应是明文 10 字节帧 05 REP 00 01 00 00 00 00 00 00（REP 非零表示失败）。
     * 加密 mux 帧与这些明文模式碰撞的概率可忽略（1/2^80），故在下游输出中
     * 搜不到任一 socks5 failure reply 模式即可证明未发出 socks5 reply；错误实现
     * 即便额外发送也会被本断言拒绝。
     *
     * 修复轮 2：搜索所有非零 REP 的 SOCKS5 failure frame（05 [非0] 00 01
     * 00 00 00 00 00 00），而非仅固定的 0x01/0x05 两种模式——实际策略拒绝码
     * 是 MIERU_SOCKS5_REPLY_NOT_ALLOWED_BY_RULESET==2，命令拒绝是 7。 */
    {
        size_t total = f.down->send_len;
        size_t i;
        int found_socks5 = 0;

        for (i = 0; i + 10 <= total; i++) {
            if (f.down->send_q[i] == 0x05 &&       /* VER */
                f.down->send_q[i + 1] != 0x00 &&   /* REP 非零 = failure */
                f.down->send_q[i + 2] == 0x00 &&   /* RSV */
                f.down->send_q[i + 3] == 0x01 &&   /* ATYP = IPv4 */
                f.down->send_q[i + 4] == 0x00 &&   /* BND.ADDR 0.0.0.0 */
                f.down->send_q[i + 5] == 0x00 &&
                f.down->send_q[i + 6] == 0x00 &&
                f.down->send_q[i + 7] == 0x00 &&
                f.down->send_q[i + 8] == 0x00 &&   /* BND.PORT 0 */
                f.down->send_q[i + 9] == 0x00)
            {
                found_socks5 = 1;
                break;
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

    /* 第一条异步失败。先模拟 connect 期间注册的 read/write 事件进入
     * posted 队列（真实 nginx 的 ngx_event_connect_peer 会设置事件并
     * 由事件后端跟踪），使后续断言非空——验证 ngx_close_connection
     * 确实从 posted 队列移除了旧连接的事件（UAF/泄漏防护）。 */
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
     * ngx_close_connection 从 posted 队列移除本连接的 read/write 事件。 */
    check_true("multi: no posted old read",
              !ngx_stub_posted_has(up0->c.read));
    check_true("multi: no posted old write",
              !ngx_stub_posted_has(up0->c.write));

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

/* 修复轮 2 Minor 3：高水位 / 低水位恢复测试。
 * 构造 mux_pending_output_size >= HIGH_WATER 的 upstream-read 场景，
 * 验证 handler 在高水位 break、重挂读事件；下游 flush 降至低水位后
 * egress_pump 重新投递 upstream read event。 */
static void test_dp_upstream_high_water(void) {
    dp_fxt_t f;
    ngx_resolver_ctx_t *rctx;
    ngx_stub_conn_t *up;
    size_t s0 = seg_lens()[0];
    size_t big_len = 4 * 1024 * 1024;  /* 4MB：足够填满 3MB 高水位 */
    uint8_t *big;

    dp_fxt_init(&f, 1);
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

    /* 高水位命中：handler break 并重挂读事件。 */
    check_true("hwm: handle_read_event called",
              ngx_stub_handle_read_count > 0);
    check_true("hwm: registered upstream read",
              ngx_stub_last_handle_read == up->c.read);
    check_int("hwm: conn alive", ngx_stub_finalize_count, 0);
    /* 未消费全部上游数据：高水位中断了读循环。 */
    check_true("hwm: upstream data remaining", up->recv_len > 0);

    /* 恢复：解除下游停滞，写事件冲刷 wire 缓冲降至低水位，
     * egress_pump 重新投递 upstream read event。 */
    ngx_stub_conn_unstall_send(f.down);
    f.down->c.write->handler(f.down->c.write);
    /* 不立即 drain：先断言 read event 已被 egress_pump 投递。 */
    check_true("hwm: upstream read re-posted",
              ngx_stub_posted_has(up->c.read));
    ngx_stub_drain_posted();

    f.down->recv_eof = 1;
    f.down->c.read->ready = 1;
    f.down->c.read->handler(f.down->c.read);
    check_int("hwm: eof finalize", ngx_stub_finalize_count, 1);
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
    ngx_stream_mieru_egress_open(dp_conn(&f), 77, &req);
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
    ngx_stream_mieru_egress_open(dp_conn(&f), 78, &req);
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
    ngx_stream_mieru_egress_open(dp_conn(&f), 90, &req);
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
    ngx_stream_mieru_egress_open(dp_conn(&f), 42, &req);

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
    check_true("tick: timer removed", !ngx_stub_timer_active(&conn->tick));
    dp_fxt_destroy(&f);
}

int main(void) {
    test_conf_defaults();
    test_conf_users();
    test_conf_user_errors();
    test_conf_mtu();
    test_conf_egress();
    test_conf_disabled_wipes_password();
    test_conf_password_plaintext_wiped();
    test_conf_password_wiped_on_failure();
    test_conf_reload_cycles();
    test_init_process();
    test_takeover_declined_when_off();
    test_takeover_done_when_on();
    test_takeover_event_registration();
    test_takeover_preread_buffer();
    test_dp_happy_path();
    test_dp_close_before_dial();
    test_dp_byte_slicing();
    test_dp_egress_reject();
    test_dp_no_resolver();
    test_dp_resolve_fail();
    test_dp_connect_fail();
    test_dp_connect_fail_multi_addr();
    test_dp_blackhole();
    test_dp_upstream_stall();
    test_dp_upstream_write_event_fail();
    test_dp_upstream_high_water();
    test_dp_downstream_stall();
    test_dp_static_ip_targets();
    test_dp_domain_ip_literal();
    test_dp_egress_name_formatter();
    test_dp_tick();

    if (failures != 0) {
        printf("FAILED: %d check(s)\n", failures);
        return 1;
    }

    /* 末轮 upstream stub 连接由 reset 统一回收（最后一个测试无后续 reset）。 */
    ngx_stub_connect_reset();

    printf("ALL OK\n");
    return 0;
}
