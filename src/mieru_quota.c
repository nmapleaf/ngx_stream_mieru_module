#include "mieru_quota.h"

#include <stdlib.h>
#include <string.h>

#define SECONDS_PER_DAY UINT64_C(86400)
#define BYTES_PER_MIB UINT64_C(1048576)

static mieru_quota_user_t *
find_user(const mieru_quota_table_t *table, const char *name)
{
    size_t i;
    for (i = 0; i < table->n_users; ++i) {
        if (strncmp(table->users[i].name, name, MIERU_QUOTA_MAX_USERNAME_LEN + 1) == 0) {
            return &table->users[i];
        }
    }
    return NULL;
}

/* Overflow must never turn an exhausted quota into an allowance. */
static uint64_t
saturating_add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static uint64_t
advance_day(mieru_quota_user_t *user, uint64_t now_unix_sec)
{
    uint64_t day = now_unix_sec / SECONDS_PER_DAY;
    size_t i;
    if (day < user->current_day) {
        day = user->current_day;
    }
    user->current_day = day;
    /* Physical index is day % 33; only ages 0..days_max remain active.
     * Checking tags also clears everything on jumps beyond 33 days. */
    for (i = 0; i < MIERU_QUOTA_BUCKETS; ++i) {
        if (day - user->upload.bucket_day[i] > user->days_max) {
            user->upload.buckets[i] = 0;
            user->upload.bucket_day[i] = 0;
        }
        if (day - user->download.bucket_day[i] > user->days_max) {
            user->download.buckets[i] = 0;
            user->download.bucket_day[i] = 0;
        }
    }
    return day;
}

mieru_quota_table_t *
mieru_quota_table_new(size_t max_users)
{
    mieru_quota_table_t *table;
    if (max_users > SIZE_MAX / sizeof(mieru_quota_user_t)) {
        return NULL;
    }
    table = calloc(1, sizeof(*table));
    if (table == NULL) {
        return NULL;
    }
    if (max_users != 0) {
        table->users = calloc(max_users, sizeof(*table->users));
        if (table->users == NULL) {
            free(table);
            return NULL;
        }
    }
    table->max_users = max_users;
    return table;
}

void
mieru_quota_table_free(mieru_quota_table_t *table)
{
    if (table != NULL) {
        free(table->users);
        free(table);
    }
}

int
mieru_quota_table_add_user(mieru_quota_table_t *table, const char *name,
    const mieru_quota_rule_t *rules, size_t n_rules)
{
    size_t i, name_len;
    uint32_t days_max = 0;
    mieru_quota_user_t *user;
    if (table == NULL || name == NULL || n_rules > MIERU_QUOTA_MAX_RULES ||
        (n_rules != 0 && rules == NULL) || table->n_users >= table->max_users) {
        return -1;
    }
    for (name_len = 0; name_len <= MIERU_QUOTA_MAX_USERNAME_LEN; ++name_len) {
        if (name[name_len] == '\0') {
            break;
        }
    }
    if (name_len == 0 || name_len > MIERU_QUOTA_MAX_USERNAME_LEN ||
        find_user(table, name) != NULL) {
        return -1;
    }
    for (i = 0; i < n_rules; ++i) {
        if (rules[i].days == 0 || rules[i].days > MIERU_QUOTA_MAX_DAYS ||
            rules[i].megabytes == 0 || rules[i].megabytes > INT32_MAX) {
            return -1;
        }
        if (rules[i].days > days_max) {
            days_max = rules[i].days;
        }
    }
    user = &table->users[table->n_users];
    memcpy(user->name, name, name_len + 1);
    for (i = 0; i < n_rules; ++i) {
        user->rules[i] = rules[i];
    }
    user->n_rules = n_rules;
    user->days_max = days_max;
    ++table->n_users;
    return 0;
}

static void
counter_add(mieru_quota_counter_t *counter, uint64_t day, uint64_t bytes)
{
    size_t index = (size_t)(day % MIERU_QUOTA_BUCKETS);
    if (counter->bucket_day[index] != day) {
        counter->buckets[index] = 0;
        counter->bucket_day[index] = day;
    }
    counter->buckets[index] = saturating_add(counter->buckets[index], bytes);
}

int
mieru_quota_add(mieru_quota_table_t *table, const char *name,
    uint64_t up_bytes, uint64_t down_bytes, uint64_t now_unix_sec)
{
    mieru_quota_user_t *user;
    uint64_t day;
    if (table == NULL || name == NULL) {
        return -1;
    }
    user = find_user(table, name);
    if (user == NULL) {
        return 0;
    }
    day = advance_day(user, now_unix_sec);
    counter_add(&user->upload, day, up_bytes);
    counter_add(&user->download, day, down_bytes);
    return 0;
}

int
mieru_quota_check(const mieru_quota_table_t *table, const char *name,
    uint64_t now_unix_sec)
{
    mieru_quota_user_t *user;
    uint64_t day;
    size_t i, j;
    if (table == NULL || name == NULL) {
        return -1;
    }
    user = find_user(table, name);
    if (user == NULL) {
        return -1;
    }
    if (user->n_rules > MIERU_QUOTA_MAX_RULES ||
        user->days_max > MIERU_QUOTA_MAX_DAYS) return -1;
    for (i = 0; i < user->n_rules; ++i) {
        if (!user->rules[i].days || user->rules[i].days > MIERU_QUOTA_MAX_DAYS ||
            !user->rules[i].megabytes || user->rules[i].megabytes > INT32_MAX)
            return -1;
    }
    day = advance_day(user, now_unix_sec);
    for (i = 0; i < user->n_rules; ++i) {
        uint64_t total = 0;
        /* D2: today's partial bucket PLUS the preceding rule.days full days.
         * The left edge is earlier than Go's now-days*24h, never later. */
        for (j = 0; j < MIERU_QUOTA_BUCKETS; ++j) {
            if (day - user->upload.bucket_day[j] <= user->rules[i].days) {
                total = saturating_add(total, user->upload.buckets[j]);
            }
            if (day - user->download.bucket_day[j] <= user->rules[i].days) {
                total = saturating_add(total, user->download.buckets[j]);
            }
        }
        /* Go session.go:1411-1417: integer MiB, strictly greater. */
        if (total / BYTES_PER_MIB > user->rules[i].megabytes) {
            return 1;
        }
    }
    return 0;
}

#define QUOTA_MAGIC UINT64_C(0x4d51554f54413031)
typedef struct {
    uint64_t magic;
    uint32_t version, stride;
    uint64_t lock[2];
    uint64_t capacity, n_users, generation;
} quota_shm_header_t;

_Static_assert(offsetof(quota_shm_header_t, lock) == MIERU_QUOTA_SHM_LOCK_OFFSET,
    "quota lock offset");

size_t
mieru_quota_shm_required_size(size_t n_users)
{
    if (n_users > (SIZE_MAX - sizeof(quota_shm_header_t)) / sizeof(mieru_quota_user_t))
        return SIZE_MAX;
    return sizeof(quota_shm_header_t) + n_users * sizeof(mieru_quota_user_t);
}

int
mieru_quota_shm_format(void *block, size_t size, int init)
{
    quota_shm_header_t *h = block;
    size_t capacity, i, j;
    mieru_quota_user_t *rows;
    if (!block || (uintptr_t) block % _Alignof(quota_shm_header_t) ||
        size < sizeof(*h) + sizeof(mieru_quota_user_t)) return -1;
    capacity = (size - sizeof(*h)) / sizeof(mieru_quota_user_t);
    if (init) {
        memset(block, 0, size);
        h->magic = QUOTA_MAGIC;
        h->version = 1;
        h->stride = sizeof(mieru_quota_user_t);
        h->capacity = capacity;
    }
    if (h->magic != QUOTA_MAGIC || h->version != 1 ||
        h->stride != sizeof(mieru_quota_user_t) || h->capacity != capacity ||
        h->n_users > capacity) return -1;
    rows = (mieru_quota_user_t *) (h + 1);
    for (i = 0; i < h->n_users; ++i) {
        uint32_t days_max = 0;
        if (!rows[i].name[0] || !memchr(rows[i].name, 0, sizeof(rows[i].name)) ||
            rows[i].n_rules > MIERU_QUOTA_MAX_RULES) return -1;
        for (j = 0; j < rows[i].n_rules; ++j) {
            if (!rows[i].rules[j].days || rows[i].rules[j].days > MIERU_QUOTA_MAX_DAYS ||
                !rows[i].rules[j].megabytes || rows[i].rules[j].megabytes > INT32_MAX)
                return -1;
            if (rows[i].rules[j].days > days_max) days_max = rows[i].rules[j].days;
        }
        if (rows[i].days_max != days_max) return -1;
    }
    return 0;
}

void *mieru_quota_shm_lock(void *block)
{
    return block ? (unsigned char *) block + MIERU_QUOTA_SHM_LOCK_OFFSET : NULL;
}

/* Stack-only view lets heap and shm share ALL accounting/window algorithms. */
static mieru_quota_table_t
shm_view(void *block)
{
    quota_shm_header_t *h = block;
    mieru_quota_table_t t = { (mieru_quota_user_t *) (h + 1),
        (size_t) h->capacity, (size_t) h->n_users };
    return t;
}

int
mieru_quota_shm_sync(void *block, size_t size,
    const mieru_quota_table_t *config, uint64_t generation)
{
    quota_shm_header_t *h = block;
    mieru_quota_table_t t;
    size_t i, j;
    int changed = 0;
    if (mieru_quota_shm_format(block, size, 0) || !config || !generation ||
        config->n_users > h->capacity) return -1;
    if (generation <= h->generation) return 0;
    t = shm_view(block);
    /* Remove first so additions can reuse the capacity, preserving named rows
     * even when the order of configuration directives changes. */
    for (i = 0; i < t.n_users;) {
        if (!find_user(config, t.users[i].name)) {
            t.users[i] = t.users[--t.n_users];
            memset(&t.users[t.n_users], 0, sizeof(*t.users));
            ++changed;
        } else ++i;
    }
    for (i = 0; i < config->n_users; ++i) {
        const mieru_quota_user_t *c = &config->users[i];
        mieru_quota_user_t *u = find_user(&t, c->name);
        int same = u && u->n_rules == c->n_rules;
        if (same) for (j = 0; j < c->n_rules; ++j) {
            if (u->rules[j].days != c->rules[j].days ||
                u->rules[j].megabytes != c->rules[j].megabytes) same = 0;
        }
        if (same) continue;
        if (!u) u = &t.users[t.n_users++];
        memset(u, 0, sizeof(*u));
        memcpy(u->name, c->name, sizeof(u->name));
        memcpy(u->rules, c->rules, sizeof(u->rules));
        u->n_rules = c->n_rules;
        u->days_max = c->days_max;
        ++changed;
    }
    h->n_users = t.n_users;
    h->generation = generation;
    return changed;
}

int
mieru_quota_shm_check(void *block, size_t size, const char *user, uint64_t now)
{
    mieru_quota_table_t t;
    if (mieru_quota_shm_format(block, size, 0)) return -1;
    t = shm_view(block);
    return mieru_quota_check(&t, user, now);
}

int
mieru_quota_shm_add(void *block, size_t size, const char *user,
    uint64_t up, uint64_t down, uint64_t now)
{
    mieru_quota_table_t t;
    if (mieru_quota_shm_format(block, size, 0)) return -1;
    t = shm_view(block);
    return mieru_quota_add(&t, user, up, down, now);
}
