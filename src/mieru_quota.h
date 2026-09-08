#ifndef MIERU_QUOTA_H
#define MIERU_QUOTA_H

#include <stddef.h>
#include <stdint.h>

#define MIERU_QUOTA_MAX_USERNAME_LEN 255
#define MIERU_QUOTA_MAX_RULES 8
#define MIERU_QUOTA_MAX_DAYS 32
#define MIERU_QUOTA_BUCKETS 33

typedef struct {
    uint32_t days;
    uint32_t megabytes;
} mieru_quota_rule_t;

typedef struct {
    uint64_t buckets[MIERU_QUOTA_BUCKETS];
    uint64_t bucket_day[MIERU_QUOTA_BUCKETS];
} mieru_quota_counter_t;

typedef struct {
    char name[MIERU_QUOTA_MAX_USERNAME_LEN + 1];
    mieru_quota_counter_t upload;
    mieru_quota_counter_t download;
    uint32_t days_max;
    mieru_quota_rule_t rules[MIERU_QUOTA_MAX_RULES];
    size_t n_rules;
    uint64_t current_day;
} mieru_quota_user_t;

typedef struct {
    mieru_quota_user_t *users;
    size_t max_users;
    size_t n_users;
} mieru_quota_table_t;

/* Fixed capacity; zero capacity is valid. No allocation after construction.
 * The caller must serialize all access, including check's lazy maintenance. */
mieru_quota_table_t *mieru_quota_table_new(size_t max_users);
void mieru_quota_table_free(mieru_quota_table_t *table);
int mieru_quota_table_add_user(mieru_quota_table_t *table, const char *name,
    const mieru_quota_rule_t *rules, size_t n_rules);
/* Unknown users are a successful no-op; invalid arguments return -1. */
int mieru_quota_add(mieru_quota_table_t *table, const char *user,
    uint64_t up_bytes, uint64_t down_bytes, uint64_t now_unix_sec);
/* 1 exhausted, 0 allowed, -1 missing user/invalid arguments (caller fail-open).
 * const preserves table/configuration, not lazy clearing of pointed-to rows.
 * UTC days are injected; a backward clock is clamped to each row's latest day
 * to avoid erasing newer accounting. Such a rollback can overcount further. */
int mieru_quota_check(const mieru_quota_table_t *table, const char *user,
    uint64_t now_unix_sec);

/* Native-ABI shared layout, versioned and pointer-free. All operations require
 * the caller's zone lock; lock bytes are never changed on validation/reload. */
#define MIERU_QUOTA_SHM_LOCK_OFFSET 16
#define MIERU_QUOTA_SHM_LOCK_BYTES 16
/* Header plus complete row table; SIZE_MAX on arithmetic overflow. */
size_t mieru_quota_shm_required_size(size_t n_users);
int mieru_quota_shm_format(void *block, size_t size, int init);
void *mieru_quota_shm_lock(void *block);
/* Reconcile a complete immutable cycle configuration. Unchanged rows survive;
 * changed/removed rows reset. Returns changed row count, or -1. */
int mieru_quota_shm_sync(void *block, size_t size,
    const mieru_quota_table_t *config, uint64_t generation);
int mieru_quota_shm_check(void *block, size_t size, const char *user,
    uint64_t now_unix_sec);
int mieru_quota_shm_add(void *block, size_t size, const char *user,
    uint64_t up_bytes, uint64_t down_bytes, uint64_t now_unix_sec);

#endif
