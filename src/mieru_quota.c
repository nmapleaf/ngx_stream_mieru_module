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
        if (strcmp(table->users[i].name, name) == 0) {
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
            rules[i].megabytes == 0) {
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
