/* Fixed quota zone; mutable rows shared, configuration inherited read-only. */
#include "ngx_stream_mieru_module.h"

static ngx_str_t quota_name = ngx_string("mieru_quota");
static void *quota_block;
static size_t quota_size;
static uint64_t next_generation;
static int quota_expected;
static int attach_warning_logged;
static time_t attach_warning_time;

/* Mirror ngx_slab_init: min_shift is 3 in ngx_init_zone_pool. Shared
 * mappings are page aligned; round the descriptor prefix to sp->start. */
static size_t
configured_block_size(size_t size)
{
    size_t slots = ngx_pagesize_shift - 3;
    size_t prefix = sizeof(ngx_slab_pool_t) +
        slots * (sizeof(ngx_slab_page_t) + sizeof(ngx_slab_stat_t));
    size_t pages;
    if (size <= prefix) return 0;
    pages = (size - prefix) / (ngx_pagesize + sizeof(ngx_slab_page_t));
    prefix += pages * sizeof(ngx_slab_page_t);
    if (prefix > SIZE_MAX - (ngx_pagesize - 1)) return 0;
    prefix = (prefix + ngx_pagesize - 1) & ~(ngx_pagesize - 1);
    return size > prefix ? size - prefix : 0;
}

_Static_assert(sizeof(ngx_atomic_t) <= MIERU_QUOTA_SHM_LOCK_BYTES,
               "ngx_atomic_t exceeds quota lock slot");

static size_t
block_size(ngx_shm_zone_t *zone)
{
    uintptr_t start = (uintptr_t) zone->shm.addr;
    uintptr_t block = (uintptr_t) zone->data;
    if (!start || !block || block < start || block - start >= zone->shm.size)
        return 0;
    return zone->shm.size - (size_t) (block - start);
}

static ngx_int_t
zone_init(ngx_shm_zone_t *zone, void *data)
{
    size_t size;
    mieru_quota_table_t *config = zone->data;
    if (!config) goto failed;
    if (data) {
        int rc;
        zone->data = data;
        size = block_size(zone);
        if (size < MIERU_QUOTA_SHM_LOCK_OFFSET + MIERU_QUOTA_SHM_LOCK_BYTES)
            goto failed;
        ngx_stream_mieru_replay_lock(mieru_quota_shm_lock(data));
        rc = mieru_quota_shm_format(data, size, 0);
        ngx_stream_mieru_replay_unlock(mieru_quota_shm_lock(data));
        if (rc) goto failed;
        /* Read-only candidate validation: never sync or modify inherited rows. */
        if (mieru_quota_shm_required_size(config->n_users) > size)
            goto capacity_failed;
        ngx_log_error(NGX_LOG_NOTICE, zone->shm.log, 0,
                      "mieru quota zone inherited across reload");
        return NGX_OK;
    }
    if (!zone->shm.addr) goto failed;
    zone->data = ((ngx_slab_pool_t *) zone->shm.addr)->start;
    size = block_size(zone);
    if (mieru_quota_shm_required_size(config->n_users) > size)
        goto capacity_failed;
    if (size && !mieru_quota_shm_format(zone->data, size, 1)) return NGX_OK;
failed:
    zone->data = NULL;
    ngx_log_error(NGX_LOG_EMERG, zone->shm.log, 0,
                  "mieru quota shared memory initialization failed");
    return NGX_ERROR;
capacity_failed:
    zone->data = NULL;
    ngx_log_error(NGX_LOG_EMERG, zone->shm.log, 0,
                  "mieru quota shared memory capacity insufficient");
    return NGX_ERROR;
}

ngx_int_t
ngx_stream_mieru_quota_register(ngx_conf_t *cf)
{
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_core_srv_conf_t **servers;
    ngx_stream_mieru_main_conf_t *main;
    ngx_stream_mieru_srv_conf_t *conf;
    ngx_stream_mieru_user_pair_t *pairs;
    ngx_shm_zone_t *zone;
    mieru_quota_table_t *table;
    size_t count = 0, rules = 0, k, j;
    ngx_uint_t i;

    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    main = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_mieru_module);
    servers = cmcf->servers.elts;
    for (i = 0; i < cmcf->servers.nelts; ++i) {
        if (!servers[i] || !servers[i]->ctx) continue;
        conf = servers[i]->ctx->srv_conf[ngx_stream_mieru_module.ctx_index];
        if (!conf || !conf->enable || !conf->users) continue;
        pairs = conf->users->elts;
        count += conf->users->nelts;
        for (j = 0; j < conf->users->nelts; ++j) rules += pairs[j].n_quotas;
    }
    if (!rules) return NGX_OK;
    if (!main || count > SIZE_MAX / sizeof(mieru_quota_user_t)) return NGX_ERROR;
    table = ngx_pcalloc(cf->pool, sizeof(*table));
    if (!table) return NGX_ERROR;
    table->users = ngx_pcalloc(cf->pool, count * sizeof(*table->users));
    if (!table->users) return NGX_ERROR;
    table->max_users = count;
    for (i = 0; i < cmcf->servers.nelts; ++i) {
        if (!servers[i] || !servers[i]->ctx) continue;
        conf = servers[i]->ctx->srv_conf[ngx_stream_mieru_module.ctx_index];
        if (!conf || !conf->enable || !conf->users) continue;
        pairs = conf->users->elts;
        for (j = 0; j < conf->users->nelts; ++j) {
            const char *name = (const char *) pairs[j].name.data;
            for (k = 0; k < table->n_users; ++k)
                if (!strcmp(table->users[k].name, name)) break;
            if (k != table->n_users) {
                /* A global name has one budget; conflicting listener rules
                 * cannot be resolved by whichever worker attaches first. */
                if (table->users[k].n_rules != pairs[j].n_quotas ||
                    memcmp(table->users[k].rules, pairs[j].quotas,
                           pairs[j].n_quotas * sizeof(*pairs[j].quotas)))
                {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "conflicting quota rules for user %s", name);
                    return NGX_ERROR;
                }
                continue;
            }
            if (mieru_quota_table_add_user(table, name, pairs[j].quotas,
                                           pairs[j].n_quotas)) return NGX_ERROR;
        }
    }
    if (mieru_quota_shm_required_size(table->n_users) >
        configured_block_size(main->quota_shm_size))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                          "mieru quota shared memory capacity insufficient");
        return NGX_ERROR;
    }
    main->quota_config = table;
    main->quota_generation = ++next_generation;
    zone = ngx_shared_memory_add(cf, &quota_name, main->quota_shm_size,
                                 &ngx_stream_mieru_module);
    if (!zone) return NGX_ERROR;
    /* init consumes the candidate table and publishes the raw shm block. */
    zone->data = table;
    zone->init = zone_init;
    return NGX_OK;
}

void
ngx_stream_mieru_quota_detach(void)
{
    quota_block = NULL;
    quota_size = 0;
}

ngx_int_t
ngx_stream_mieru_quota_attach(ngx_cycle_t *cycle)
{
    ngx_list_part_t *part;
    ngx_shm_zone_t *zones, *zone = NULL;
    ngx_stream_mieru_main_conf_t *main;
    ngx_uint_t i;
    int changed;
    ngx_stream_mieru_quota_detach();
    quota_expected = 0;
    attach_warning_logged = 0;
    for (part = &cycle->shared_memory.part; part; part = part->next) {
        zones = part->elts;
        for (i = 0; i < part->nelts; ++i) {
            if (zones[i].tag == &ngx_stream_mieru_module &&
                zones[i].shm.name.len == quota_name.len &&
                !ngx_strncmp(zones[i].shm.name.data, quota_name.data, quota_name.len))
                zone = &zones[i];
        }
    }
    if (!zone) return NGX_OK;
    quota_expected = 1;
    main = ngx_stream_cycle_get_module_main_conf(cycle, ngx_stream_mieru_module);
    quota_size = block_size(zone);
    if (!main || quota_size < MIERU_QUOTA_SHM_LOCK_OFFSET + MIERU_QUOTA_SHM_LOCK_BYTES)
        goto failed;
    ngx_stream_mieru_replay_lock(mieru_quota_shm_lock(zone->data));
    changed = mieru_quota_shm_sync(zone->data, quota_size,
                                  main->quota_config, main->quota_generation);
    ngx_stream_mieru_replay_unlock(mieru_quota_shm_lock(zone->data));
    if (changed < 0) goto failed;
    if (changed) ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
                              "mieru quota rebuilt %d changed user rows", changed);
    quota_block = zone->data;
    return NGX_OK;
failed:
    ngx_stream_mieru_quota_detach();
    ngx_log_error(NGX_LOG_EMERG, cycle->log, 0,
                  "mieru quota shared memory validation/attach failed");
    return NGX_ERROR;
}

int
ngx_stream_mieru_quota_check(const char *user, ngx_log_t *log)
{
    int rc;
    (void) log;
    if (!user || !*user) return 0;
    if (!quota_block) {
        time_t now;
        if (!quota_expected) return 0;
        now = ngx_time();
        if (!attach_warning_logged ||
            (now >= attach_warning_time && now - attach_warning_time >= 60)) {
            attach_warning_logged = 1;
            attach_warning_time = now;
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "mieru quota worker not attached; allowing session");
        }
        return 0;
    }
    ngx_stream_mieru_replay_lock(mieru_quota_shm_lock(quota_block));
    rc = mieru_quota_shm_check(quota_block, quota_size, user, (uint64_t) ngx_time());
    ngx_stream_mieru_replay_unlock(mieru_quota_shm_lock(quota_block));
    if (rc < 0) ngx_log_error(NGX_LOG_WARN, log, 0,
                             "mieru quota check failed; allowing session");
    return rc;
}

void
ngx_stream_mieru_quota_account(void *ctx, const char *user,
    uint64_t up, uint64_t down)
{
    int rc;
    ngx_log_t *log = ctx;
    (void) log;
    if (!quota_block) return;
    ngx_stream_mieru_replay_lock(mieru_quota_shm_lock(quota_block));
    rc = mieru_quota_shm_add(quota_block, quota_size, user, up, down,
                            (uint64_t) ngx_time());
    ngx_stream_mieru_replay_unlock(mieru_quota_shm_lock(quota_block));
    if (rc < 0) ngx_log_error(NGX_LOG_WARN, log, 0,
                             "mieru quota accounting failed; continuing");
}
