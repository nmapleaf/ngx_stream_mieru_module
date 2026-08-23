/* Tests for src/mieru_replay.c：双 map 轮换 + expireInterval 到期清理，
 * 行为对齐 pkg/replay/replay.go 的 IsDuplicate（空 tag 简化版）。
 * main() returns non-zero on failure. */
#include <stdio.h>
#include <string.h>
#include "../src/mieru_replay.h"

static int failures = 0;

static void check_int(const char *name, int got, int want) {
    if (got != want) {
        printf("FAIL %s: got %d want %d\n", name, got, want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_ptr_null(const char *name, const void *p) {
    if (p != NULL) {
        printf("FAIL %s: got %p want NULL\n", name, p);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_ptr_nonnull(const char *name, const void *p) {
    if (p == NULL) {
        printf("FAIL %s: got NULL want non-NULL\n", name);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

/* splitmix64 finalizer 是 64-bit 双射：不同 seed 必得不同输出，
 * 因此 key 前 8 字节按 i 唯一，测试内不会意外撞 key。 */
static uint64_t sm64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void make_key(uint64_t i, uint8_t key[16]) {
    uint64_t a = sm64(i);
    uint64_t b = sm64(i ^ 0xdeadbeefcafebabeULL);
    memcpy(key, &a, 8);
    memcpy(key + 8, &b, 8);
}

#define CAP 64
#define INTERVAL 360
#define SEED UINT64_C(0x5eed5eed5eed5eed) /* 固定种子：测试确定性 */
#define N_BATCH (CAP + 10) /* 触发一次容量轮换后再多 10 条 */
#define N_FRESH 50         /* 配合已晋升的 20 条触发第二次容量轮换 */

int main(void) {
    mieru_replay_cache_t *rc, *rc2, *rc3, *rc0, *rc4;
    uint8_t keys[N_BATCH][16];
    uint8_t fresh[N_FRESH][16];
    uint8_t ka[16], kb[16], kc[16];
    char name[128];
    int i;

    for (i = 0; i < N_BATCH; i++) {
        make_key((uint64_t)i, keys[i]);
    }
    for (i = 0; i < N_FRESH; i++) {
        make_key((uint64_t)(100 + i), fresh[i]);
    }
    make_key(500, ka);
    make_key(501, kb);
    make_key(502, kc);

    /* ---- 容量轮换（rc：cap=64，interval=360s，构造于 now=1000） ---- */
    rc = mieru_replay_new(CAP, INTERVAL, 1000, SEED);
    check_ptr_nonnull("new(cap=64)", rc);

    /* Phase A：插入 capacity+10 个新 key，全部不得假阳性。
     * 第 65 条触发轮换 #1：previous = keys[0..63]，current = keys[64..73]。 */
    for (i = 0; i < N_BATCH; i++) {
        snprintf(name, sizeof(name), "A: insert new key[%d]", i);
        check_int(name, mieru_replay_is_dup(rc, keys[i], 1000), 0);
    }

    /* Phase B：轮换后旧 key 仍可判重。
     * keys[64..73] 命中 current；keys[0..9] 命中 previous 并晋升 current
     * （之后 current 共 20 条，留足余量避免意外轮换）。 */
    for (i = CAP; i < N_BATCH; i++) {
        snprintf(name, sizeof(name), "B: current key[%d] still dup", i);
        check_int(name, mieru_replay_is_dup(rc, keys[i], 1000), 1);
    }
    for (i = 0; i < 10; i++) {
        snprintf(name, sizeof(name), "B: previous key[%d] still dup", i);
        check_int(name, mieru_replay_is_dup(rc, keys[i], 1000), 1);
    }

    /* Phase C：重复插入同一 key（已在 Phase B 晋升）返回 1。 */
    check_int("C: re-insert same key", mieru_replay_is_dup(rc, keys[5], 1000), 1);

    /* Phase D：再插入 50 个新 key。current 20 条起步，第 45 条触发
     * 轮换 #2：previous = {keys[64..73], keys[0..9], fresh[0..43]}。 */
    for (i = 0; i < N_FRESH; i++) {
        snprintf(name, sizeof(name), "D: insert fresh[%d]", i);
        check_int(name, mieru_replay_is_dup(rc, fresh[i], 1000), 0);
    }

    /* Phase E：轮换两次后最旧 key 不再判重（对齐 Go：旧 previous 被丢弃）。
     * keys[0..9] 因 Phase B 晋升而幸存；keys[10..39] 已淘汰。
     * （只验 30 条：current 16 条起步，+30 不触发轮换 #3。） */
    for (i = 0; i < 10; i++) {
        snprintf(name, sizeof(name), "E: promoted key[%d] survives", i);
        check_int(name, mieru_replay_is_dup(rc, keys[i], 1000), 1);
    }
    for (i = 10; i < 40; i++) {
        snprintf(name, sizeof(name), "E: aged-out key[%d] not dup", i);
        check_int(name, mieru_replay_is_dup(rc, keys[i], 1000), 0);
    }
    mieru_replay_free(rc);

    /* ---- 到期轮换（rc2：构造于 2000，expire_time=2360 在构造时钉住） ---- */
    rc2 = mieru_replay_new(CAP, INTERVAL, 2000, SEED);
    check_ptr_nonnull("new rc2", rc2);
    check_int("F: first insert A", mieru_replay_is_dup(rc2, ka, 2000), 0);
    check_int("F: immediate dup A", mieru_replay_is_dup(rc2, ka, 2000), 1);
    /* now == expire_time：Go 的 time.Now().After 为假，不轮换。 */
    check_int("F: at expire_time no rotation",
              mieru_replay_is_dup(rc2, ka, 2360), 1);
    /* now > expire_time：轮换，A 落入 previous 仍判重（并晋升）。 */
    check_int("F: past expire_time rotates, A kept",
              mieru_replay_is_dup(rc2, ka, 2361), 1);
    mieru_replay_free(rc2);

    /* ---- 双过期整体清空（对齐 time.Since(expireTime) > interval）。
     * 注意：任何落在轮换窗口内的调用都会经普通轮换重置 expire_time，
     * 因此双过期只在 expire_time 后完整静默一个 interval 才触发；
     * 边界两侧各用独立缓存钉住。 ---- */
    rc3 = mieru_replay_new(CAP, INTERVAL, 5000, SEED);
    check_ptr_nonnull("new rc3", rc3);
    check_int("G: first insert B", mieru_replay_is_dup(rc3, kb, 5000), 0);
    /* now == expire_time + interval：严格大于不成立，只走普通轮换，
     * B 经 previous 幸存（证明未整体清空）。 */
    check_int("G: at expire+interval B kept",
              mieru_replay_is_dup(rc3, kb, 5720), 1);
    mieru_replay_free(rc3);

    rc3 = mieru_replay_new(CAP, INTERVAL, 5000, SEED);
    check_ptr_nonnull("new rc3 (clear)", rc3);
    check_int("G: first insert B (clear)",
              mieru_replay_is_dup(rc3, kb, 5000), 0);
    /* now > expire_time + interval：双 map 全清，B 被遗忘。 */
    check_int("G: past expire+interval B forgotten",
              mieru_replay_is_dup(rc3, kb, 5721), 0);
    check_int("G: B re-recorded", mieru_replay_is_dup(rc3, kb, 5721), 1);
    mieru_replay_free(rc3);

    /* ---- 禁用与非法参数（对齐 Go：capacity==0 禁用，interval==0 panic） ---- */
    rc0 = mieru_replay_new(0, INTERVAL, 1, SEED);
    check_ptr_nonnull("new(cap=0) disabled cache", rc0);
    check_int("H: disabled never dup #1", mieru_replay_is_dup(rc0, kc, 1), 0);
    check_int("H: disabled never dup #2", mieru_replay_is_dup(rc0, kc, 1), 0);
    check_int("H: NULL cache never dup", mieru_replay_is_dup(NULL, kc, 1), 0);
    mieru_replay_free(rc0);
    mieru_replay_free(NULL); /* 不得崩溃 */
    check_ptr_null("new(interval=0) rejected",
                   mieru_replay_new(CAP, 0, 1000, SEED));

    /* ---- 构造时锚定 expire_time（对齐 Go NewCache，修复轮 1） ----
     * rc4 构造于 1000 → expire_time=1360，与首次访问时刻无关。
     * 时间线：1300 首插 kb；1361（>1360）轮换 #1，kb 落 previous，
     * 插入 kc；1722（>1721）轮换 #2，kb 随旧 previous 被丢弃。
     * 若错用首次访问锚定（expire=1660），1361 不轮换、1722 才轮换 #1，
     * 1730 时 kb 仍判重——末条断言区分两者。
     * 注意轮换窗口内不得再访问 kb，否则它会晋升 current 而幸存。 */
    rc4 = mieru_replay_new(CAP, INTERVAL, 1000, SEED);
    check_ptr_nonnull("new rc4", rc4);
    check_int("I: first access after construction",
              mieru_replay_is_dup(rc4, kb, 1300), 0);
    check_int("I: rotation #1 anchored at construction",
              mieru_replay_is_dup(rc4, kc, 1361), 0);
    check_int("I: kc recorded in new current",
              mieru_replay_is_dup(rc4, kc, 1400), 1);
    check_int("I: rotation #2 (ka fills new current)",
              mieru_replay_is_dup(rc4, ka, 1722), 0);
    check_int("I: kb forgotten (construction anchor)",
              mieru_replay_is_dup(rc4, kb, 1730), 0);
    mieru_replay_free(rc4);

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
