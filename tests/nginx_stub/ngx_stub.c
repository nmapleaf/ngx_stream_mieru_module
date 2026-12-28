/* nginx 最小 stub 实现：pool/array/conf/事件/连接/解析器/finalize。
 * 仅支撑胶水层单测；语义尽量对齐真实 nginx 1.28.0。 */
#include "ngx_stub.h"

/* ================= 日志 ================= */

char ngx_stub_last_log[1024];
int ngx_stub_last_log_level;

void
ngx_stub_log_clear(void)
{
    ngx_stub_last_log[0] = '\0';
    ngx_stub_last_log_level = 0;
}

/* nginx 风格迷你格式化：%V=ngx_str_t* %s=d(char*) %d/%i=int %u=uint
 * %z=ssize_t %Z=size_t %c=char %p=ptr %x/%X=hex；%% 与未知原样输出。 */
static u_char *
stub_vslprintf(u_char *buf, u_char *last, const char *fmt, va_list ap)
{
    u_char *p = buf;

    while (*fmt != '\0' && p < last) {
        if (*fmt != '%') {
            *p++ = (u_char) *fmt++;
            continue;
        }
        fmt++;
        switch (*fmt) {
        case 'V': {
            ngx_str_t *v = va_arg(ap, ngx_str_t *);
            size_t n = v != NULL ? v->len : 0;
            size_t i;
            if (n > (size_t) (last - p)) {
                n = (size_t) (last - p);
            }
            for (i = 0; i < n; i++) {
                p[i] = v->data[i] != 0 ? v->data[i] : '?';
            }
            p += n;
            fmt++;
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (s == NULL) {
                s = "(null)";
            }
            while (*s != '\0' && p < last) {
                *p++ = (u_char) *s++;
            }
            fmt++;
            break;
        }
        case 'd':
        case 'i':
            p += snprintf((char *) p, (size_t) (last - p), "%d",
                          va_arg(ap, int));
            fmt++;
            break;
        case 'u':
            p += snprintf((char *) p, (size_t) (last - p), "%u",
                          va_arg(ap, unsigned int));
            fmt++;
            break;
        case 'z':
            p += snprintf((char *) p, (size_t) (last - p), "%zd",
                          va_arg(ap, ssize_t));
            fmt++;
            break;
        case 'Z':
            p += snprintf((char *) p, (size_t) (last - p), "%zu",
                          va_arg(ap, size_t));
            fmt++;
            break;
        case 'c':
            if (p < last) {
                *p++ = (u_char) va_arg(ap, int);
            }
            fmt++;
            break;
        case 'p':
            p += snprintf((char *) p, (size_t) (last - p), "%p",
                          va_arg(ap, void *));
            fmt++;
            break;
        case 'x':
            p += snprintf((char *) p, (size_t) (last - p), "%x",
                          va_arg(ap, unsigned int));
            fmt++;
            break;
        default:
            *p++ = (u_char) '%';
            if (p < last && *fmt != '\0') {
                *p++ = (u_char) *fmt++;
            }
            break;
        }
    }
    return p;
}

u_char *
ngx_vslprintf(u_char *buf, u_char *last, const char *fmt, va_list ap)
{
    return stub_vslprintf(buf, last, fmt, ap);
}

/* 非零时 ngx_snprintf 不自动补 NUL，并在格式化内容后的剩余缓冲填充
 * 0xFD 哨兵——模拟真实 nginx ngx_snprintf 不写 NUL 的行为，使基于
 * ngx_strlen 的旧代码读越界形成可检测失败。 */
int ngx_stub_snprintf_no_nul;

u_char *
ngx_snprintf(u_char *buf, size_t max, const char *fmt, ...)
{
    va_list ap;
    u_char *end;

    va_start(ap, fmt);
    end = stub_vslprintf(buf, buf + max, fmt, ap);
    va_end(ap);
    if (ngx_stub_snprintf_no_nul) {
        /* 模拟真实 nginx：不写 NUL。填充剩余缓冲为 0xFD 哨兵，
         * 使 ngx_strlen 旧代码读出格式化区域后不立即遇到 NUL。 */
        if (end < buf + max) {
            memset(end, 0xFD, (size_t) (buf + max - end));
        }
    } else if (end < buf + max) {
        *end = '\0';
    }
    return end;
}

void
ngx_stub_log(int level, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    *stub_vslprintf((u_char *) ngx_stub_last_log,
                    (u_char *) ngx_stub_last_log +
                        sizeof(ngx_stub_last_log) - 1,
                    fmt, ap) = '\0';
    va_end(ap);
    ngx_stub_last_log_level = level;
}

void
ngx_explicit_memzero(void *buf, size_t n)
{
    volatile uint8_t *p = buf;

    while (n-- != 0) {
        *p++ = 0;
    }
}

/* ================= pool ================= */

typedef struct stub_pool_alloc {
    void *ptr;
    struct stub_pool_alloc *next;
} stub_pool_alloc_t;

struct ngx_pool_s {
    stub_pool_alloc_t *allocs;
    ngx_pool_cleanup_t *cleanups;
};

ngx_pool_t *
ngx_create_pool(size_t size)
{
    (void) size;
    return calloc(1, sizeof(ngx_pool_t));
}

static void *
stub_pool_track(ngx_pool_t *pool, size_t size, int zeroed)
{
    stub_pool_alloc_t *a;
    void *ptr;

    ptr = zeroed ? calloc(1, size == 0 ? 1 : size)
                 : malloc(size == 0 ? 1 : size);
    a = malloc(sizeof(*a));
    if (ptr == NULL || a == NULL) {
        free(ptr);
        free(a);
        return NULL;
    }
    a->ptr = ptr;
    a->next = pool->allocs;
    pool->allocs = a;
    return ptr;
}

void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    return stub_pool_track(pool, size, 0);
}

void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    return stub_pool_track(pool, size, 0);
}

void *
ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    return stub_pool_track(pool, size, 1);
}

ngx_pool_cleanup_t *
ngx_pool_cleanup_add(ngx_pool_t *p, size_t size)
{
    ngx_pool_cleanup_t *cln;

    cln = calloc(1, sizeof(*cln));
    if (cln == NULL) {
        return NULL;
    }
    if (size != 0) {
        cln->data = stub_pool_track(p, size, 0);
        if (cln->data == NULL) {
            free(cln);
            return NULL;
        }
    }
    cln->next = p->cleanups;
    p->cleanups = cln;
    return cln;
}

void
ngx_destroy_pool(ngx_pool_t *pool)
{
    if (pool == NULL) {
        return;
    }
    while (pool->cleanups != NULL) {
        ngx_pool_cleanup_t *cln = pool->cleanups;
        pool->cleanups = cln->next;
        if (cln->handler != NULL) {
            cln->handler(cln->data);
        }
        free(cln);
    }
    while (pool->allocs != NULL) {
        stub_pool_alloc_t *a = pool->allocs;
        pool->allocs = a->next;
        free(a->ptr);
        free(a);
    }
    free(pool);
}

/* ================= list ================= */

ngx_int_t
ngx_list_init(ngx_list_t *list, ngx_pool_t *pool, ngx_uint_t n, size_t size)
{
    list->part.elts = ngx_palloc(pool, n * size);
    if (list->part.elts == NULL) {
        return NGX_ERROR;
    }
    list->part.nelts = 0;
    list->part.next = NULL;
    list->last = &list->part;
    list->size = size;
    list->nalloc = n;
    list->pool = pool;
    return NGX_OK;
}

void *
ngx_list_push(ngx_list_t *list)
{
    ngx_list_part_t *last = list->last;
    void *elt;

    if (last->nelts == list->nalloc) {
        last = ngx_pcalloc(list->pool, sizeof(*last));
        if (last == NULL) {
            return NULL;
        }
        last->elts = ngx_palloc(list->pool, list->nalloc * list->size);
        if (last->elts == NULL) {
            return NULL;
        }
        list->last->next = last;
        list->last = last;
    }
    elt = (u_char *) last->elts + list->size * last->nelts;
    last->nelts++;
    return elt;
}

/* ================= array ================= */

ngx_array_t *
ngx_array_create(ngx_pool_t *p, ngx_uint_t n, size_t size)
{
    ngx_array_t *a;

    a = ngx_pcalloc(p, sizeof(*a));
    if (a == NULL) {
        return NULL;
    }
    a->elts = ngx_palloc(p, n * size);
    if (a->elts == NULL) {
        return NULL;
    }
    a->nelts = 0;
    a->size = size;
    a->nalloc = n;
    a->pool = p;
    return a;
}

void *
ngx_array_push(ngx_array_t *a)
{
    void *elt;

    if (a->nelts == a->nalloc) {
        ngx_uint_t new_nalloc = a->nalloc == 0 ? 2 : a->nalloc * 2;
        void *new_elts = ngx_palloc(a->pool, new_nalloc * a->size);

        if (new_elts == NULL) {
            return NULL;
        }
        ngx_memcpy(new_elts, a->elts, a->nelts * a->size);
        a->elts = new_elts;
        a->nalloc = new_nalloc;
    }
    elt = (char *) a->elts + a->nelts * a->size;
    a->nelts++;
    return elt;
}

/* ================= conf slot handlers ================= */

char *
ngx_conf_set_flag_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char *p = conf;
    ngx_flag_t *fp;
    ngx_str_t *value;

    fp = (ngx_flag_t *) (p + cmd->offset);
    if (*fp != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;
    if (value[1].len == 2 &&
        ngx_strncmp(value[1].data, "on", 2) == 0)
    {
        *fp = 1;
    } else if (value[1].len == 3 &&
               ngx_strncmp(value[1].data, "off", 3) == 0)
    {
        *fp = 0;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\" in \"%V\" directive, "
                           "it must be \"on\" or \"off\"",
                           &value[1], &cmd->name);
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}

char *
ngx_conf_set_size_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char *p = conf;
    size_t *sp;
    ngx_str_t *value;
    size_t size;
    size_t i;
    size_t scale;

    sp = (size_t *) (p + cmd->offset);
    if (*sp != NGX_CONF_UNSET_SIZE) {
        return "is duplicate";
    }

    value = cf->args->elts;
    size = 0;
    scale = 1;
    if (value[1].len == 0) {
        goto invalid;
    }
    for (i = 0; i < value[1].len; i++) {
        u_char ch = value[1].data[i];

        if (ch >= '0' && ch <= '9') {
            size = size * 10 + (size_t) (ch - '0');
            continue;
        }
        if (i == value[1].len - 1 && (ch == 'k' || ch == 'K')) {
            scale = 1024;
            continue;
        }
        if (i == value[1].len - 1 && (ch == 'm' || ch == 'M')) {
            scale = 1024 * 1024;
            continue;
        }
        goto invalid;
    }
    *sp = size * scale;
    return NGX_CONF_OK;

invalid:
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "invalid size value \"%V\"", &value[1]);
    return NGX_CONF_ERROR;
}

static ngx_int_t ngx_stub_parse_time(ngx_str_t *line, ngx_uint_t is_sec);

char *
ngx_conf_set_msec_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char *p = conf;
    ngx_msec_t *mp;
    ngx_str_t *value;
    ngx_int_t ms;

    mp = (ngx_msec_t *) (p + cmd->offset);
    if (*mp != NGX_CONF_UNSET_MSEC) {
        return "is duplicate";
    }

    value = cf->args->elts;
    ms = ngx_stub_parse_time(&value[1], 0);
    if (ms == NGX_ERROR) {
        return (char *) "invalid value";
    }
    *mp = (ngx_msec_t) ms;
    return NGX_CONF_OK;
}

static ngx_int_t
ngx_stub_parse_time(ngx_str_t *line, ngx_uint_t is_sec)
{
    u_char      *p, *last;
    ngx_int_t    value, total, scale;
    ngx_int_t    max, cutoff, cutlim;
    ngx_uint_t   valid;
    enum {
        st_start = 0,
        st_year,
        st_month,
        st_week,
        st_day,
        st_hour,
        st_min,
        st_sec,
        st_msec,
        st_last
    } step;

    valid = 0;
    value = 0;
    total = 0;
    cutoff = NGX_MAX_INT_T_VALUE / 10;
    cutlim = NGX_MAX_INT_T_VALUE % 10;
    step = is_sec ? st_start : st_month;

    p = line->data;
    last = p + line->len;

    while (p < last) {

        if (*p >= '0' && *p <= '9') {
            if (value >= cutoff && (value > cutoff || *p - '0' > cutlim)) {
                return NGX_ERROR;
            }

            value = value * 10 + (*p++ - '0');
            valid = 1;
            continue;
        }

        switch (*p++) {

        case 'y':
            if (step > st_start) {
                return NGX_ERROR;
            }
            step = st_year;
            max = NGX_MAX_INT_T_VALUE / (60 * 60 * 24 * 365);
            scale = 60 * 60 * 24 * 365;
            break;

        case 'M':
            if (step >= st_month) {
                return NGX_ERROR;
            }
            step = st_month;
            max = NGX_MAX_INT_T_VALUE / (60 * 60 * 24 * 30);
            scale = 60 * 60 * 24 * 30;
            break;

        case 'w':
            if (step >= st_week) {
                return NGX_ERROR;
            }
            step = st_week;
            max = NGX_MAX_INT_T_VALUE / (60 * 60 * 24 * 7);
            scale = 60 * 60 * 24 * 7;
            break;

        case 'd':
            if (step >= st_day) {
                return NGX_ERROR;
            }
            step = st_day;
            max = NGX_MAX_INT_T_VALUE / (60 * 60 * 24);
            scale = 60 * 60 * 24;
            break;

        case 'h':
            if (step >= st_hour) {
                return NGX_ERROR;
            }
            step = st_hour;
            max = NGX_MAX_INT_T_VALUE / (60 * 60);
            scale = 60 * 60;
            break;

        case 'm':
            if (p < last && *p == 's') {
                if (is_sec || step >= st_msec) {
                    return NGX_ERROR;
                }
                p++;
                step = st_msec;
                max = NGX_MAX_INT_T_VALUE;
                scale = 1;
                break;
            }

            if (step >= st_min) {
                return NGX_ERROR;
            }
            step = st_min;
            max = NGX_MAX_INT_T_VALUE / 60;
            scale = 60;
            break;

        case 's':
            if (step >= st_sec) {
                return NGX_ERROR;
            }
            step = st_sec;
            max = NGX_MAX_INT_T_VALUE;
            scale = 1;
            break;

        case ' ':
            if (step >= st_sec) {
                return NGX_ERROR;
            }
            step = st_last;
            max = NGX_MAX_INT_T_VALUE;
            scale = 1;
            break;

        default:
            return NGX_ERROR;
        }

        if (step != st_msec && !is_sec) {
            scale *= 1000;
            max /= 1000;
        }

        if (value > max) {
            return NGX_ERROR;
        }

        value *= scale;

        if (total > NGX_MAX_INT_T_VALUE - value) {
            return NGX_ERROR;
        }

        total += value;

        value = 0;

        while (p < last && *p == ' ') {
            p++;
        }
    }

    if (!valid) {
        return NGX_ERROR;
    }

    if (!is_sec) {
        if (value > NGX_MAX_INT_T_VALUE / 1000) {
            return NGX_ERROR;
        }

        value *= 1000;
    }

    if (total > NGX_MAX_INT_T_VALUE - value) {
        return NGX_ERROR;
    }

    return total + value;
}

in_addr_t
ngx_inet_addr(u_char *text, size_t len)
{
    u_char      *p, c;
    in_addr_t    addr;
    ngx_uint_t   octet, n;

    addr = 0;
    octet = 0;
    n = 0;

    for (p = text; p < text + len; p++) {
        c = *p;

        if (c >= '0' && c <= '9') {
            octet = octet * 10 + (c - '0');

            if (octet > 255) {
                return INADDR_NONE;
            }

            continue;
        }

        if (c == '.') {
            addr = (addr << 8) + octet;
            octet = 0;
            n++;
            continue;
        }

        return INADDR_NONE;
    }

    if (n == 3) {
        addr = (addr << 8) + octet;
        return htonl(addr);
    }

    return INADDR_NONE;
}

/* ================= 模块/周期全局 ================= */

ngx_module_t ngx_core_module = {
    NGX_MODULE_UNSET_INDEX, 0, (char *) "ngx_core_module", 0, 0,
    1028000, "stub", NULL, NULL, 0,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    0, 0, 0, 0, 0, 0, 0, 0
};

ngx_module_t ngx_stream_core_module = {
    NGX_MODULE_UNSET_INDEX, 1, (char *) "ngx_stream_core_module", 0, 0,
    1028000, "stub", NULL, NULL, 0x4d525453,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    0, 0, 0, 0, 0, 0, 0, 0
};

ngx_cycle_t *ngx_cycle;
ngx_queue_t ngx_posted_events;
ngx_uint_t ngx_event_flags;
ngx_pid_t ngx_pid = 1;

long
ngx_stub_random(void)
{
    static long counter = 0x1234abcd;

    return counter++;
}

/* ================= shared memory / atomic lock ================= */

ngx_uint_t ngx_stub_atomic_cmp_set_calls;
ngx_uint_t ngx_stub_cpu_pause_calls;
ngx_uint_t ngx_stub_sched_yield_calls;

void
ngx_stub_atomic_reset(void)
{
    ngx_stub_atomic_cmp_set_calls = 0;
    ngx_stub_cpu_pause_calls = 0;
    ngx_stub_sched_yield_calls = 0;
}

ngx_uint_t
ngx_stub_atomic_cmp_set(ngx_atomic_t *lock, ngx_atomic_t old,
                        ngx_atomic_t set)
{
    uintptr_t expected = old;

    ngx_stub_atomic_cmp_set_calls++;
    return __atomic_compare_exchange_n(lock, &expected, set, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

void
ngx_stub_cpu_pause(void)
{
    ngx_stub_cpu_pause_calls++;
}

void
ngx_stub_sched_yield(void)
{
    ngx_stub_sched_yield_calls++;
}

ngx_shm_zone_t *
ngx_shared_memory_add(ngx_conf_t *cf, ngx_str_t *name, size_t size, void *tag)
{
    ngx_list_part_t *part;
    ngx_shm_zone_t *zone;
    ngx_uint_t i;

    part = &cf->cycle->shared_memory.part;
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
        if (zone[i].shm.name.len != name->len ||
            ngx_strncmp(zone[i].shm.name.data, name->data, name->len) != 0)
        {
            continue;
        }
        if (zone[i].tag != tag ||
            (size != 0 && zone[i].shm.size != size))
        {
            return NULL;
        }
        return &zone[i];
    }

    zone = ngx_list_push(&cf->cycle->shared_memory);
    if (zone == NULL) {
        return NULL;
    }
    ngx_memzero(zone, sizeof(*zone));
    zone->shm.log = cf->cycle->log;
    zone->shm.size = size;
    zone->shm.name = *name;
    zone->tag = tag;
    return zone;
}

static ngx_shm_zone_t *
ngx_stub_find_old_zone(ngx_cycle_t *old_cycle, ngx_shm_zone_t *want)
{
    ngx_list_part_t *part;
    ngx_shm_zone_t *zone;
    ngx_uint_t i;

    if (old_cycle == NULL) {
        return NULL;
    }
    part = &old_cycle->shared_memory.part;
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
        if (zone[i].tag == want->tag &&
            zone[i].shm.size == want->shm.size &&
            zone[i].shm.name.len == want->shm.name.len &&
            ngx_strncmp(zone[i].shm.name.data, want->shm.name.data,
                        want->shm.name.len) == 0)
        {
            return &zone[i];
        }
    }
    return NULL;
}

ngx_int_t
ngx_stub_shared_memory_init(ngx_cycle_t *cycle, ngx_cycle_t *old_cycle)
{
    ngx_list_part_t *part = &cycle->shared_memory.part;
    ngx_shm_zone_t *zone = part->elts;
    ngx_uint_t i;

    for (i = 0; /* void */ ; i++) {
        ngx_shm_zone_t *old;

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            zone = part->elts;
            i = 0;
        }
        if (zone[i].init == NULL || zone[i].shm.size == 0) {
            return NGX_ERROR;
        }
        old = ngx_stub_find_old_zone(old_cycle, &zone[i]);
        if (old != NULL && old->shm.addr != NULL) {
            zone[i].shm.addr = old->shm.addr;
            zone[i].shm.exists = 1;
            if (zone[i].init(&zone[i], old->data) != NGX_OK) {
                return NGX_ERROR;
            }
            continue;
        }
        zone[i].shm.addr = ngx_pcalloc(cycle->pool, zone[i].shm.size);
        if (zone[i].shm.addr == NULL) {
            return NGX_ERROR;
        }
        {
            ngx_slab_pool_t *sp = (ngx_slab_pool_t *) zone[i].shm.addr;
            uintptr_t start = (uintptr_t) zone[i].shm.addr + 4096u;
            uintptr_t end = (uintptr_t) zone[i].shm.addr + zone[i].shm.size;

            start = (start + 4095u) & ~(uintptr_t) 4095u;
            if (start >= end) {
                return NGX_ERROR;
            }
            sp->start = (u_char *) start;
        }
        if (zone[i].init(&zone[i], NULL) != NGX_OK) {
            return NGX_ERROR;
        }
    }
    return NGX_OK;
}

/* ================= 事件 ================= */

#define STUB_MAX_TIMERS 64
static ngx_event_t *stub_timers[STUB_MAX_TIMERS];
static int stub_ntimers;

#define STUB_MAX_POSTED 64
static ngx_event_t *stub_posted[STUB_MAX_POSTED];
static int stub_nposted;

ngx_int_t
ngx_del_event(ngx_event_t *ev, ngx_int_t event, ngx_uint_t flags)
{
    (void) event;
    (void) flags;
    ev->active = 0;
    return NGX_OK;
}

void
ngx_event_add_timer(ngx_event_t *ev, ngx_msec_t timer)
{
    ev->timer_key = timer;
    if (ev->timer_set) {
        return;
    }
    ev->timer_set = 1;
    ev->timer_active = 1;
    if (stub_ntimers < STUB_MAX_TIMERS) {
        stub_timers[stub_ntimers++] = ev;
    }
}

void
ngx_event_del_timer(ngx_event_t *ev)
{
    int i;

    ev->timer_set = 0;
    ev->timer_active = 0;
    for (i = 0; i < stub_ntimers; i++) {
        if (stub_timers[i] == ev) {
            stub_timers[i] = stub_timers[--stub_ntimers];
            return;
        }
    }
}

int
ngx_stub_timer_active(ngx_event_t *ev)
{
    int i;

    /* 仅按指针身份判断（成员资格），不解引用：定时器所属对象可能
     * 已被释放（如 teardown 后的 conn）。 */
    for (i = 0; i < stub_ntimers; i++) {
        if (stub_timers[i] == ev) {
            return 1;
        }
    }
    return 0;
}

int
ngx_stub_timer_count(void)
{
    return stub_ntimers;
}

ngx_event_t *
ngx_stub_timer_at(int index)
{
    return index >= 0 && index < stub_ntimers ? stub_timers[index] : NULL;
}

void
ngx_stub_fire_timer(ngx_event_t *ev)
{
    if (ev != NULL && ngx_stub_timer_active(ev)) {
        ngx_event_del_timer(ev);
        ev->handler(ev);
    }
}

/* 记录事件注册调用，供测试断言下游/upstream 事件被正确挂到事件后端。 */
int ngx_stub_handle_read_count;
int ngx_stub_handle_write_count;
void *ngx_stub_last_handle_read;
void *ngx_stub_last_handle_write;
/* 非零时 ngx_handle_read_event 返回 NGX_ERROR，模拟事件注册失败。 */
int ngx_stub_handle_read_fail;
/* 非零时 ngx_handle_write_event 返回 NGX_ERROR，模拟事件注册失败。 */
int ngx_stub_handle_write_fail;

ngx_int_t
ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags)
{
    (void) flags;
    ngx_stub_handle_read_count++;
    ngx_stub_last_handle_read = rev;
    if (ngx_stub_handle_read_fail) {
        return NGX_ERROR;
    }
    /* 注册成功：事件已挂到事件后端（对齐真实 nginx 的 active 语义）。 */
    rev->active = 1;
    return NGX_OK;
}

ngx_int_t
ngx_handle_write_event(ngx_event_t *wev, ngx_uint_t flags)
{
    (void) flags;
    ngx_stub_handle_write_count++;
    ngx_stub_last_handle_write = wev;
    if (ngx_stub_handle_write_fail) {
        return NGX_ERROR;
    }
    wev->active = 1;
    return NGX_OK;
}

void
ngx_stub_handle_reset(void)
{
    ngx_stub_handle_read_count = 0;
    ngx_stub_handle_write_count = 0;
    ngx_stub_last_handle_read = NULL;
    ngx_stub_last_handle_write = NULL;
    ngx_stub_handle_read_fail = 0;
    ngx_stub_handle_write_fail = 0;
}

void
ngx_stub_post_event(ngx_event_t *ev)
{
    /* 对齐真实 ngx_post_event：同一事件重复 post 只入队一次。 */
    if (ev->posted) {
        return;
    }
    if (stub_nposted < STUB_MAX_POSTED) {
        ev->posted = 1;
        stub_posted[stub_nposted++] = ev;
    }
}

void
ngx_stub_drain_posted(void)
{
    while (stub_nposted != 0) {
        ngx_event_t *ev = stub_posted[0];
        ngx_event_handler_pt handler = ev->handler;

        memmove(stub_posted, stub_posted + 1,
                (size_t) (stub_nposted - 1) * sizeof(stub_posted[0]));
        stub_nposted--;
        ev->posted = 0;
        /* stale 判定：所属连接已关闭的事件不再派发（对齐真实事件层
         * 不驱动已关闭连接的语义；ngx_close_connection 已摘除本连接
         * 事件，这里是防御手工构造的悬挂投递）。 */
        if (ev->closed) {
            continue;
        }
        if (handler != NULL) {
            handler(ev);
        }
    }
}

int
ngx_stub_posted_has(ngx_event_t *ev)
{
    int i;

    for (i = 0; i < stub_nposted; i++) {
        if (stub_posted[i] == ev) {
            return 1;
        }
    }
    return 0;
}

int
ngx_stub_posted_count(ngx_event_t *ev)
{
    int i;
    int n = 0;

    for (i = 0; i < stub_nposted; i++) {
        if (stub_posted[i] == ev) {
            n++;
        }
    }
    return n;
}

void
ngx_stub_fire_timers(void)
{
    ngx_event_t *snapshot[STUB_MAX_TIMERS];
    int n = stub_ntimers;
    int i;

    ngx_memcpy(snapshot, stub_timers, (size_t) n * sizeof(snapshot[0]));
    for (i = 0; i < n; i++) {
        ngx_event_t *ev = snapshot[i];
        ngx_event_handler_pt handler;

        if (!ev->timer_active) {
            continue;
        }
        handler = ev->handler;
        ngx_event_del_timer(ev);
        if (handler != NULL) {
            handler(ev);
        }
    }
}

/* ================= 连接 ================= */

static ngx_socket_t stub_next_fd = 100;

static ssize_t
stub_conn_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    ngx_stub_conn_t *sc = (ngx_stub_conn_t *) c;
    size_t avail = sc->recv_len - sc->recv_off;
    size_t n;

    if (sc->recv_err) {
        return NGX_ERROR;
    }
    if (avail == 0) {
        if (sc->recv_eof) {
            return 0;
        }
        c->read->ready = 0;
        return NGX_AGAIN;
    }
    n = avail < size ? avail : size;
    ngx_memcpy(buf, sc->recv_q + sc->recv_off, n);
    sc->recv_off += n;
    if (sc->recv_off == sc->recv_len) {
        sc->recv_off = sc->recv_len = 0;
    }
    return (ssize_t) n;
}

static ssize_t
stub_conn_send(ngx_connection_t *c, u_char *buf, size_t size)
{
    ngx_stub_conn_t *sc = (ngx_stub_conn_t *) c;

    if (sc->send_err) {
        return NGX_ERROR;
    }
    if (sc->send_stall) {
        c->write->ready = 0;
        return NGX_AGAIN;
    }
    if (sc->send_max != 0 && size > sc->send_max) {
        size = sc->send_max;
    }
    if (sc->send_len + size > sc->send_cap) {
        size_t cap = sc->send_cap == 0 ? 8192 : sc->send_cap;
        uint8_t *q;

        while (cap < sc->send_len + size) {
            cap *= 2;
        }
        q = realloc(sc->send_q, cap);
        if (q == NULL) {
            return NGX_ERROR;
        }
        sc->send_q = q;
        sc->send_cap = cap;
    }
    ngx_memcpy(sc->send_q + sc->send_len, buf, size);
    sc->send_len += size;
    return (ssize_t) size;
}

ssize_t
ngx_udp_send(ngx_connection_t *c, u_char *data, size_t len)
{
    ngx_stub_conn_t *sc = (ngx_stub_conn_t *) c;
    ssize_t n;
    size_t off = sc->send_len;
    n = stub_conn_send(c, data, len);
    if (n == (ssize_t) len) {
        if (sc->datagram_count < 256) {
            sc->datagram_offset[sc->datagram_count] = off;
            sc->datagram_len[sc->datagram_count++] = len;
        }
        memcpy(&sc->sent_to, c->sockaddr, c->socklen);
    }
    return n;
}

void
ngx_stub_udp_set_peer(ngx_stub_conn_t *sc, const char *ip, uint16_t port)
{
    struct sockaddr_in *sin = (struct sockaddr_in *) &sc->remote;
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &sc->remote;
    memset(&sc->remote, 0, sizeof(sc->remote));
    if (inet_pton(AF_INET, ip, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sc->c.socklen = sizeof(*sin);
    } else {
        (void) inet_pton(AF_INET6, ip, &sin6->sin6_addr);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sc->c.socklen = sizeof(*sin6);
    }
    sc->c.type = SOCK_DGRAM;
    sc->c.pool = ngx_create_pool(0);
    sc->c.sockaddr = (struct sockaddr *) &sc->remote;
    sc->c.udp = &sc->udp;
    sc->c.send = ngx_udp_send;
}

void
ngx_stub_udp_first(ngx_stub_conn_t *sc, const uint8_t *data, size_t len)
{
    ngx_stub_conn_feed(sc, data, len);
    sc->c.buffer = calloc(1, sizeof(*sc->c.buffer));
    sc->c.buffer->pos = sc->recv_q;
    sc->c.buffer->last = sc->recv_q + len;
}

void
ngx_stub_udp_deliver(ngx_stub_conn_t *sc, const uint8_t *data, size_t len)
{
    ngx_buf_t buf;
    memset(&buf, 0, sizeof(buf));
    buf.pos = (u_char *) data;
    buf.last = buf.pos + len;
    sc->udp.buffer = &buf;
    sc->rev.ready = 1;
    sc->rev.handler(&sc->rev);
    sc->udp.buffer = NULL;
}

ngx_stub_conn_t *
ngx_stub_conn_new(void)
{
    ngx_stub_conn_t *sc;

    sc = calloc(1, sizeof(*sc));
    if (sc == NULL) {
        return NULL;
    }
    sc->c.fd = stub_next_fd++;
    sc->c.recv = stub_conn_recv;
    sc->c.send = stub_conn_send;
    sc->c.read = &sc->rev;
    sc->c.write = &sc->wev;
    sc->c.log = &sc->log;
    sc->c.type = SOCK_STREAM;
    sc->rev.data = &sc->c;
    sc->rev.log = &sc->log;
    sc->wev.data = &sc->c;
    sc->wev.write = 1;
    sc->wev.log = &sc->log;
    sc->log.log_level = NGX_LOG_DEBUG;
    return sc;
}

void
ngx_stub_conn_free(ngx_stub_conn_t *sc)
{
    if (sc == NULL) {
        return;
    }
    ngx_destroy_pool(sc->c.pool);
    free(sc->recv_q);
    free(sc->send_q);
    free(sc->c.buffer);
    free(sc);
}

void
ngx_stub_conn_feed(ngx_stub_conn_t *sc, const uint8_t *data, size_t len)
{
    if (sc->recv_len + len > sc->recv_cap) {
        size_t cap = sc->recv_cap == 0 ? 8192 : sc->recv_cap;
        uint8_t *q;

        while (cap < sc->recv_len + len) {
            cap *= 2;
        }
        q = realloc(sc->recv_q, cap);
        if (q == NULL) {
            return;
        }
        sc->recv_q = q;
        sc->recv_cap = cap;
    }
    ngx_memcpy(sc->recv_q + sc->recv_len, data, len);
    sc->recv_len += len;
    sc->c.read->ready = 1;
}

void
ngx_stub_conn_unstall_send(ngx_stub_conn_t *sc)
{
    sc->send_stall = 0;
    sc->c.write->ready = 1;
}

void
ngx_close_connection(ngx_connection_t *c)
{
    ngx_stub_conn_t *sc = (ngx_stub_conn_t *) c;
    int i;

    /* 对齐真实 nginx ngx_close_connection：从 posted 队列移除本连接的
     * read/write 事件，避免关闭后残留事件被派发解引用已释放对象。 */
    for (i = 0; i < stub_nposted; ) {
        if (stub_posted[i] == c->read || stub_posted[i] == c->write) {
            memmove(&stub_posted[i], &stub_posted[i + 1],
                    (size_t) (stub_nposted - 1 - i) * sizeof(stub_posted[0]));
            stub_nposted--;
        } else {
            i++;
        }
    }

    /* 清除事件状态：从事件后端摘除（active=0）、标记 closed 使 drain
     * 对残留投递（若有）判 stale 跳过。 */
    c->read->posted = 0;
    c->read->active = 0;
    c->read->closed = 1;
    c->write->posted = 0;
    c->write->active = 0;
    c->write->closed = 1;

    sc->closed = 1;
    c->destroyed = 1;
}

/* ================= connect hook ================= */

int ngx_stub_connect_mode;
int ngx_stub_so_error;
int ngx_stub_connect_auto_post;
int ngx_stub_connect_send_stall;
struct sockaddr_storage ngx_stub_connect_addrs[NGX_STUB_MAX_ATTEMPTS];
ngx_stub_conn_t *ngx_stub_connect_conns[NGX_STUB_MAX_ATTEMPTS];
int ngx_stub_connect_count;

void
ngx_stub_connect_reset(void)
{
    int i;

    /* 释放上一轮拨号创建的 upstream stub 连接：模块的 close 路径只
     * 标记 destroyed（避免已投递事件 use-after-free），不释放对象，故
     * 由本处在安全点（无在飞事件、无 usess 引用）统一回收。 */
    for (i = 0; i < ngx_stub_connect_count && i < NGX_STUB_MAX_ATTEMPTS;
         i++) {
        ngx_stub_conn_free(ngx_stub_connect_conns[i]);
        ngx_stub_connect_conns[i] = NULL;
    }
    ngx_stub_connect_mode = 0;
    ngx_stub_so_error = 0;
    ngx_stub_connect_auto_post = 0;
    ngx_stub_connect_send_stall = 0;
    ngx_stub_connect_count = 0;
    ngx_memzero(ngx_stub_connect_addrs, sizeof(ngx_stub_connect_addrs));
    ngx_memzero(ngx_stub_connect_conns, sizeof(ngx_stub_connect_conns));
}

ngx_stub_conn_t *
ngx_stub_last_upstream(void)
{
    if (ngx_stub_connect_count == 0) {
        return NULL;
    }
    return ngx_stub_connect_conns[ngx_stub_connect_count - 1];
}

ngx_int_t
ngx_event_get_peer(ngx_peer_connection_t *pc, void *data)
{
    (void) pc;
    (void) data;
    return NGX_OK;
}

ngx_int_t
ngx_event_connect_peer(ngx_peer_connection_t *pc)
{
    ngx_stub_conn_t *up;

    if (pc->get != NULL &&
        pc->get(pc, pc->data) != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* 记录本次尝试的目标地址：即使立即失败（mode==2）也算一次 attempt，
     * 对齐真实 nginx“peer 已选定并 connect()”的可观察语义。 */
    if (ngx_stub_connect_count < NGX_STUB_MAX_ATTEMPTS &&
        pc->sockaddr != NULL && pc->socklen <= sizeof(struct sockaddr_storage))
    {
        ngx_memcpy(&ngx_stub_connect_addrs[ngx_stub_connect_count],
                   pc->sockaddr, pc->socklen);
    }

    if (ngx_stub_connect_mode == 2) {
        /* 立即失败：记录 attempt，但不创建连接（对齐失败路径不产生
         * upstream 连接对象）。 */
        if (ngx_stub_connect_count < NGX_STUB_MAX_ATTEMPTS) {
            ngx_stub_connect_conns[ngx_stub_connect_count] = NULL;
        }
        ngx_stub_connect_count++;
        return NGX_ERROR;
    }

    up = ngx_stub_conn_new();
    if (up == NULL) {
        return NGX_ERROR;
    }
    pc->connection = &up->c;
    if (ngx_stub_connect_count < NGX_STUB_MAX_ATTEMPTS) {
        ngx_stub_connect_conns[ngx_stub_connect_count] = up;
    }
    ngx_stub_connect_count++;
    if (ngx_stub_connect_send_stall) {
        up->send_stall = 1;
    }
    if (ngx_stub_connect_mode == 1) {
        return NGX_OK;
    }
    /* NGX_AGAIN：对齐真实 ngx_event_connect_peer，异步连接立即把
     * read/write 事件注册到事件后端（active）；ngx_stub_connect_auto_post
     * 非零时再自动投递（连接完成通知），默认仍由测试手工驱动完成时机。 */
    (void) ngx_handle_read_event(up->c.read, 0);
    (void) ngx_handle_write_event(up->c.write, 0);
    if (ngx_stub_connect_auto_post) {
        ngx_stub_post_event(up->c.read);
        ngx_stub_post_event(up->c.write);
    }
    return NGX_AGAIN;
}

/* ================= resolver ================= */

struct ngx_resolver_s {
    int dummy;
};

#define STUB_MAX_PENDING_RESOLVE 16
static ngx_resolver_ctx_t *stub_pending_resolve[STUB_MAX_PENDING_RESOLVE];
static int stub_npending_resolve;

ngx_resolver_t *
ngx_stub_resolver_new(void)
{
    return calloc(1, sizeof(ngx_resolver_t));
}

ngx_resolver_ctx_t *
ngx_resolve_start(ngx_resolver_t *r, ngx_resolver_ctx_t *temp)
{
    ngx_resolver_ctx_t *ctx;

    if (r == NULL) {
        return NGX_NO_RESOLVER;
    }
    (void) temp;
    ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->resolver = r;
    return ctx;
}

ngx_int_t
ngx_resolve_name(ngx_resolver_ctx_t *ctx)
{
    /* stub 不支持 quick 缓存路径（胶水层已先消化 IP 字面量）。 */
    if (stub_npending_resolve < STUB_MAX_PENDING_RESOLVE) {
        stub_pending_resolve[stub_npending_resolve++] = ctx;
    }
    return NGX_OK;
}

void
ngx_resolve_name_done(ngx_resolver_ctx_t *ctx)
{
    int i;
    ngx_uint_t n;

    if (ctx == NULL) {
        return;
    }
    for (i = 0; i < stub_npending_resolve; i++) {
        if (stub_pending_resolve[i] == ctx) {
            stub_pending_resolve[i] =
                stub_pending_resolve[--stub_npending_resolve];
            break;
        }
    }
    for (n = 0; n < ctx->naddrs; n++) {
        free(ctx->addrs[n].sockaddr);
    }
    free(ctx->addrs);
    free(ctx);
}

ngx_resolver_ctx_t *
ngx_stub_resolve_pending(void)
{
    return stub_npending_resolve != 0 ? stub_pending_resolve[0] : NULL;
}

/* 以多个 IPv4/IPv6 文本地址完成解析并触发 handler。 */
void
ngx_stub_resolve_ok_multi(ngx_resolver_ctx_t *ctx, const char **ip_texts,
                          int n)
{
    int idx;
    ngx_resolver_handler_pt handler;

    if (n <= 0) {
        ctx->state = NGX_ERROR;
        goto trigger;
    }

    ctx->state = NGX_OK;
    ctx->naddrs = 0;
    ctx->addrs = calloc((size_t) n, sizeof(ngx_resolver_addr_t));
    if (ctx->addrs == NULL) {
        ctx->state = NGX_ERROR;
        goto trigger;
    }

    for (idx = 0; idx < n; idx++) {
        struct sockaddr_in sin;
        struct sockaddr_in6 sin6;
        struct sockaddr *sa = NULL;
        socklen_t salen = 0;

        ngx_memzero(&sin, sizeof(sin));
        ngx_memzero(&sin6, sizeof(sin6));
        if (inet_pton(AF_INET, ip_texts[idx], &sin.sin_addr) == 1) {
            sin.sin_family = AF_INET;
            sa = (struct sockaddr *) &sin;
            salen = sizeof(sin);
        } else if (inet_pton(AF_INET6, ip_texts[idx], &sin6.sin6_addr) == 1) {
            sin6.sin6_family = AF_INET6;
            sa = (struct sockaddr *) &sin6;
            salen = sizeof(sin6);
        }
        if (sa == NULL) {
            continue;
        }
        ctx->addrs[ctx->naddrs].sockaddr = malloc((size_t) salen);
        ngx_memcpy(ctx->addrs[ctx->naddrs].sockaddr, sa, (size_t) salen);
        ctx->addrs[ctx->naddrs].socklen = salen;
        ctx->naddrs++;
    }
    if (ctx->naddrs == 0) {
        ctx->state = NGX_ERROR;
        free(ctx->addrs);
        ctx->addrs = NULL;
        goto trigger;
    }

trigger:
    handler = ctx->handler;
    (void) ctx->data;
    handler(ctx);
}

void
ngx_stub_resolve_ok(ngx_resolver_ctx_t *ctx, const char *ip_text)
{
    const char *one[1];

    one[0] = ip_text;
    ngx_stub_resolve_ok_multi(ctx, one, 1);
}

void
ngx_stub_resolve_fail(ngx_resolver_ctx_t *ctx, ngx_int_t state)
{
    ngx_resolver_handler_pt handler = ctx->handler;

    ctx->state = state;
    handler(ctx);
}

/* ================= stream finalize ================= */

ngx_uint_t ngx_stub_finalize_rc;
int ngx_stub_finalize_count;

void
ngx_stub_finalize_reset(void)
{
    ngx_stub_finalize_rc = 0;
    ngx_stub_finalize_count = 0;
}

void
ngx_stream_finalize_session(ngx_stream_session_t *s, ngx_uint_t rc)
{
    s->status = rc;
    ngx_stub_finalize_rc = rc;
    ngx_stub_finalize_count++;
    if (s->connection != NULL) {
        ngx_close_connection(s->connection);
    }
}
