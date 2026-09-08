#define _GNU_SOURCE
#include <assert.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Same include-and-wrap allocation injection pattern as test_usession.c. */
static int fail_alloc = -1;
static void *test_calloc(size_t count, size_t size)
{
    if (fail_alloc == 0) return NULL;
    if (fail_alloc > 0) --fail_alloc;
    return calloc(count, size);
}
#define calloc test_calloc
#include "../../src/mieru_quota.c"
#undef calloc

#define DAY UINT64_C(86400)
#define MIB UINT64_C(1048576)

static mieru_quota_table_t *one_user(uint32_t days, uint32_t mb)
{
    mieru_quota_rule_t rule = { days, mb };
    mieru_quota_table_t *table = mieru_quota_table_new(1);
    assert(table != NULL);
    assert(mieru_quota_table_add_user(table, "alice", &rule, 1) == 0);
    return table;
}

static void test_basic(void)
{
    mieru_quota_table_t *t = one_user(2, 2);
    assert(mieru_quota_add(t, "alice", MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_add(t, "alice", 0, MIB, 101 * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 102 * DAY + DAY / 2) == 0);
    assert(mieru_quota_add(t, "alice", MIB, 0, 102 * DAY + DAY / 2) == 0);
    assert(mieru_quota_check(t, "alice", 102 * DAY + DAY / 2) == 1);
    mieru_quota_table_free(t);
}

static void test_boundary(void)
{
    /* At midnight AND late in the day, the Nth previous day must count. */
    mieru_quota_table_t *t = one_user(2, 1);
    assert(mieru_quota_add(t, "alice", 2 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 102 * DAY) == 1);
    assert(mieru_quota_check(t, "alice", 103 * DAY - 1) == 1);
    assert(mieru_quota_check(t, "alice", 103 * DAY) == 0);
    assert(t->users[0].upload.buckets[100 % 33] == 0);
    /* With a longer retention rule, old data remains but the short rule
     * must still exclude it (not merely depend on clearing days_max). */
    mieru_quota_table_free(t);
    t = mieru_quota_table_new(1);
    const mieru_quota_rule_t rules[] = {{2, 1}, {4, 100}};
    assert(mieru_quota_table_add_user(t, "alice", rules, 2) == 0);
    assert(mieru_quota_add(t, "alice", 2 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 102 * DAY) == 1);
    assert(mieru_quota_check(t, "alice", 103 * DAY) == 0);
    assert(t->users[0].upload.buckets[100 % 33] == 2 * MIB);
    mieru_quota_table_free(t);
}

static void test_jump(void)
{
    mieru_quota_table_t *t = one_user(32, 1);
    for (uint64_t d = 100; d <= 132; ++d)
        assert(mieru_quota_add(t, "alice", MIB, MIB, d * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 132 * DAY) == 1);
    assert(mieru_quota_check(t, "alice", 172 * DAY) == 0);
    for (size_t i = 0; i < 33; ++i) {
        assert(t->users[0].upload.buckets[i] == 0);
        assert(t->users[0].download.buckets[i] == 0);
    }
    assert(mieru_quota_add(t, "alice", 2 * MIB, 0, 172 * DAY) == 0);
    /* add also performs the jump maintenance, before writing a fresh bucket. */
    assert(mieru_quota_add(t, "alice", 0, 1, 212 * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 212 * DAY) == 0);
    assert(t->users[0].upload.buckets[172 % 33] == 0);
    assert(t->users[0].download.buckets[212 % 33] == 1);
    mieru_quota_table_free(t);
}

static void test_multiple_rules(void)
{
    const mieru_quota_rule_t rules[] = {{1, 1}, {3, 3}};
    mieru_quota_table_t *t = mieru_quota_table_new(3);
    assert(t != NULL);
    assert(mieru_quota_table_add_user(t, "short", rules, 2) == 0);
    assert(mieru_quota_table_add_user(t, "long", rules, 2) == 0);
    assert(mieru_quota_table_add_user(t, "neither", rules, 2) == 0);
    assert(mieru_quota_add(t, "short", 2 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "short", 100 * DAY) == 1);
    assert(mieru_quota_add(t, "long", 4 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "long", 102 * DAY) == 1);
    assert(mieru_quota_add(t, "neither", MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "neither", 102 * DAY) == 0);
    mieru_quota_table_free(t);
}

static void test_strict_integer_threshold(void)
{
    mieru_quota_table_t *t = one_user(1, 1);
    assert(mieru_quota_add(t, "alice", MIB, 0, 0) == 0);
    assert(mieru_quota_check(t, "alice", 0) == 0);
    assert(mieru_quota_add(t, "alice", 1, 0, 0) == 0);
    assert(mieru_quota_check(t, "alice", 0) == 0); /* NOT a byte threshold */
    assert(mieru_quota_add(t, "alice", MIB - 2, 0, 0) == 0);
    assert(mieru_quota_check(t, "alice", 0) == 0); /* 2 MiB - 1 */
    assert(mieru_quota_add(t, "alice", 1, 0, 0) == 0);
    assert(mieru_quota_check(t, "alice", 0) == 1); /* integer quotient = mb+1 */
    mieru_quota_table_free(t);
}

static void test_unknown(void)
{
    mieru_quota_table_t *t = one_user(1, 1);
    assert(mieru_quota_check(t, "missing", 0) == -1);
    assert(mieru_quota_add(t, "missing", UINT64_MAX, UINT64_MAX, 0) == 0);
    assert(mieru_quota_check(t, "alice", 0) == 0);
    assert(mieru_quota_check(t, "Alice", 0) == -1);
    assert(mieru_quota_check(t, "alic", 0) == -1);
    assert(mieru_quota_check(NULL, "alice", 0) == -1);
    assert(mieru_quota_add(NULL, "alice", 1, 1, 0) == -1);
    assert(mieru_quota_check(t, NULL, 0) == -1);
    assert(mieru_quota_add(t, NULL, 1, 1, 0) == -1);
    mieru_quota_table_free(t);
}

static void test_no_rules(void)
{
    mieru_quota_table_t *t = mieru_quota_table_new(1);
    assert(t != NULL);
    assert(mieru_quota_table_add_user(t, "free", NULL, 0) == 0);
    assert(mieru_quota_add(t, "free", UINT64_MAX, UINT64_MAX, 0) == 0);
    assert(mieru_quota_check(t, "free", 0) == 0);
    assert(mieru_quota_check(t, "free", 40 * DAY) == 0);
    mieru_quota_table_free(t);
}

static void test_validation_and_max_window(void)
{
    mieru_quota_table_t *t = mieru_quota_table_new(4);
    mieru_quota_rule_t rules[9];
    char longest[256], too_long[257];
    assert(t != NULL);
    for (size_t i = 0; i < 9; ++i) rules[i] = (mieru_quota_rule_t){32, 1};
    assert(mieru_quota_table_add_user(t, "alice", rules, 9) == -1);
    rules[0].days = 33;
    assert(mieru_quota_table_add_user(t, "alice", rules, 1) == -1);
    rules[0].days = 0;
    assert(mieru_quota_table_add_user(t, "alice", rules, 1) == -1);
    rules[0] = (mieru_quota_rule_t){32, 0};
    assert(mieru_quota_table_add_user(t, "alice", rules, 1) == -1);
    assert(mieru_quota_table_add_user(t, "alice", NULL, 1) == -1);
    assert(mieru_quota_table_add_user(t, NULL, NULL, 0) == -1);
    assert(mieru_quota_table_add_user(t, "", NULL, 0) == -1);
    assert(mieru_quota_table_add_user(NULL, "alice", NULL, 0) == -1);
    rules[0].megabytes = 1;
    assert(mieru_quota_table_add_user(t, "alice", rules, 8) == 0);
    rules[0].megabytes = 100; /* owned rule copy must not change */
    assert(t->users[0].rules[0].megabytes == 1);
    assert(t->users[0].days_max == 32);
    assert(mieru_quota_table_add_user(t, "alice", rules, 1) == -1);
    assert(mieru_quota_table_add_user(t, "Alice", rules, 1) == 0);
    memset(longest, 'x', sizeof(longest) - 1); longest[255] = '\0';
    memset(too_long, 'x', sizeof(too_long) - 1); too_long[256] = '\0';
    assert(mieru_quota_table_add_user(t, too_long, NULL, 0) == -1);
    assert(mieru_quota_table_add_user(t, longest, NULL, 0) == 0);
    longest[254] = 'y'; /* full bytes, not a truncated prefix */
    assert(mieru_quota_table_add_user(t, longest, NULL, 0) == 0);
    assert(mieru_quota_table_add_user(t, "full", NULL, 0) == -1);
    assert(mieru_quota_add(t, "alice", 2 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 132 * DAY + DAY - 1) == 1);
    assert(mieru_quota_check(t, "alice", 133 * DAY) == 0);
    /* Same modulo-33 slot now belongs to a new day. */
    assert(mieru_quota_add(t, "alice", 1, 0, 133 * DAY) == 0);
    assert(t->users[0].upload.bucket_day[100 % 33] == 133);
    assert(t->users[0].upload.buckets[100 % 33] == 1);
    mieru_quota_table_free(t);
}

static void test_directions_and_overflow(void)
{
    mieru_quota_table_t *t = one_user(1, 1);
    assert(mieru_quota_add(t, "alice", MIB, 0, DAY) == 0);
    assert(mieru_quota_check(t, "alice", DAY) == 0);
    assert(mieru_quota_add(t, "alice", 0, MIB, DAY) == 0);
    assert(t->users[0].upload.buckets[1] == MIB);
    assert(t->users[0].download.buckets[1] == MIB);
    assert(mieru_quota_check(t, "alice", DAY) == 1);
    assert(mieru_quota_add(t, "alice", UINT64_MAX, 0, DAY) == 0);
    assert(t->users[0].upload.buckets[1] == UINT64_MAX);
    assert(mieru_quota_add(t, "alice", 0, UINT64_MAX, 2 * DAY) == 0);
    assert(mieru_quota_check(t, "alice", 2 * DAY) == 1);
    assert(mieru_quota_check(t, "alice", UINT64_MAX) == 0);
    mieru_quota_table_free(t);
}

static void test_oom(void)
{
    for (int allocation = 0; allocation < 2; ++allocation) {
        fail_alloc = allocation;
        assert(mieru_quota_table_new(1) == NULL);
    }
    fail_alloc = -1;
    assert(mieru_quota_table_new(SIZE_MAX) == NULL);
    mieru_quota_table_t *t = mieru_quota_table_new(0);
    assert(t != NULL);
    assert(mieru_quota_table_add_user(t, "alice", NULL, 0) == -1);
    mieru_quota_table_free(t);
    t = mieru_quota_table_new(1);
    assert(t != NULL);
    fail_alloc = 0; /* fixed capacity: registration/add/check do not allocate */
    assert(mieru_quota_table_add_user(t, "alice", NULL, 0) == 0);
    assert(mieru_quota_add(t, "alice", 1, 1, 0) == 0);
    assert(mieru_quota_check(t, "alice", 0) == 0);
    mieru_quota_table_free(t);
    mieru_quota_table_free(NULL);
    fail_alloc = -1;
}

static void test_clock_rollback_and_per_user_retention(void)
{
    mieru_quota_table_t *t = mieru_quota_table_new(2);
    const mieru_quota_rule_t short_rule = {1, 1}, long_rule = {32, 1};
    assert(t != NULL);
    assert(mieru_quota_table_add_user(t, "short", &short_rule, 1) == 0);
    assert(mieru_quota_table_add_user(t, "long", &long_rule, 1) == 0);
    assert(mieru_quota_add(t, "short", 2 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_add(t, "long", 2 * MIB, 0, 100 * DAY) == 0);
    assert(mieru_quota_check(t, "short", 102 * DAY) == 0);
    assert(mieru_quota_check(t, "long", 102 * DAY) == 1);
    assert(t->users[0].upload.buckets[100 % 33] == 0);
    assert(t->users[1].upload.buckets[100 % 33] == 2 * MIB);
    assert(mieru_quota_add(t, "long", 1, 0, 69 * DAY) == 0);
    assert(t->users[1].upload.buckets[102 % 33] == 1);
    assert(mieru_quota_check(t, "long", 69 * DAY) == 1);
    mieru_quota_table_free(t);
}

static void test_shm(void)
{
    size_t size = 65536;
    void *block = calloc(1, size), *copy = calloc(1, size);
    mieru_quota_table_t *config = one_user(2, 1);
    quota_shm_header_t *h = block;
    assert(block && copy);
    assert(mieru_quota_shm_format(NULL, size, 1) == -1);
    assert(mieru_quota_shm_format(block, 8, 1) == -1);
    assert(mieru_quota_shm_format((char *)block + 1, size - 1, 1) == -1);
    assert(mieru_quota_shm_format(block, size, 0) == -1);
    assert(mieru_quota_shm_format(block, size, 1) == 0);
    assert(mieru_quota_shm_lock(block) == (char *)block + 16);
    assert(mieru_quota_shm_sync(block, size, config, 1) == 1);
    assert(mieru_quota_shm_add(block, size, "alice", MIB, MIB, 100 * DAY) == 0);
    assert(mieru_quota_shm_check(block, size, "alice", 100 * DAY) == 1);
    assert(mieru_quota_shm_check(block, size, "unknown", 100 * DAY) == -1);
    assert(mieru_quota_shm_add(block, size, "unknown", 1, 1, 100 * DAY) == 0);
    h->lock[0] = 123;
    assert(mieru_quota_shm_format(block, size, 0) == 0);
    assert(h->lock[0] == 123); /* Inheritance never resets a live worker lock. */
    h->lock[0] = 0;
    memcpy(copy, block, size); /* No process-private pointer is in the block. */
    assert(mieru_quota_shm_check(copy, size, "alice", 102 * DAY) == 1);
    assert(mieru_quota_shm_check(copy, size, "alice", 103 * DAY) == 0);
    assert(mieru_quota_shm_sync(block, size, config, 2) == 0);
    assert(mieru_quota_shm_check(block, size, "alice", 101 * DAY) == 1);
    config->users[0].rules[0].megabytes = 2;
    assert(mieru_quota_shm_sync(block, size, config, 3) == 1);
    assert(mieru_quota_shm_check(block, size, "alice", 101 * DAY) == 0);
    assert(mieru_quota_shm_add(block, size, "alice", 3 * MIB, 0, 101 * DAY) == 0);
    assert(mieru_quota_shm_sync(block, size, config, 3) == 0);
    assert(mieru_quota_shm_check(block, size, "alice", 101 * DAY) == 1);
    config->users[0].rules[0].megabytes = 1;
    assert(mieru_quota_shm_sync(block, size, config, 2) == 0); /* Stale worker. */
    assert(shm_view(block).users[0].rules[0].megabytes == 2);
    config->n_users = 0;
    assert(mieru_quota_shm_sync(block, size, config, 4) == 1);
    assert(mieru_quota_shm_check(block, size, "alice", 101 * DAY) == -1);
    config->n_users = 1;
    assert(mieru_quota_shm_sync(block, size, config, 5) == 1);
    assert(mieru_quota_shm_check(block, size, "alice", 101 * DAY) == 0);
    shm_view(block).users[0].n_rules = 100;
    assert(mieru_quota_shm_check(block, size, "alice", 101 * DAY) == -1);
    h->magic ^= 1;
    assert(mieru_quota_shm_format(block, size, 0) == -1);
    assert(mieru_quota_shm_add(block, size, "alice", 1, 1, 0) == -1);
    h->magic ^= 1;
    h->n_users = h->capacity + 1;
    assert(mieru_quota_shm_format(block, size, 0) == -1);
    free(copy);
    free(block);
    mieru_quota_table_free(config);
}

static void test_shm_workers(void)
{
    const size_t size = 65536;
    void *block = mmap(NULL, size, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mieru_quota_table_t *config = one_user(1, 1);
    uint64_t *lock;
    pid_t workers[4];
    assert(block != MAP_FAILED);
    assert(mieru_quota_shm_format(block, size, 1) == 0);
    assert(mieru_quota_shm_sync(block, size, config, 1) == 1);
    lock = mieru_quota_shm_lock(block);
    for (int i = 0; i < 4; ++i) {
        workers[i] = fork();
        assert(workers[i] >= 0);
        if (!workers[i]) {
            for (int j = 0; j < 1000; ++j) {
                while (__sync_lock_test_and_set(lock, 1)) {}
                assert(mieru_quota_shm_add(block, size, "alice", 7, 11, 100 * DAY) == 0);
                __sync_lock_release(lock);
            }
            _exit(0);
        }
    }
    for (int i = 0; i < 4; ++i) {
        int status;
        assert(waitpid(workers[i], &status, 0) == workers[i]);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    assert(shm_view(block).users[0].upload.buckets[100 % 33] == 28000);
    assert(shm_view(block).users[0].download.buckets[100 % 33] == 44000);
    assert(munmap(block, size) == 0);
    mieru_quota_table_free(config);
}

int main(void)
{
    test_basic();
    test_boundary();
    test_jump();
    test_multiple_rules();
    test_strict_integer_threshold();
    test_unknown();
    test_no_rules();
    test_validation_and_max_window();
    test_directions_and_overflow();
    test_oom();
    test_clock_rollback_and_per_user_retention();
    test_shm();
    test_shm_workers();
    puts("quota: daily buckets + shm format/reload/4-worker accounting passed");
    return 0;
}
