/* Tests for src/mieru_key.c against goldvec key/time-salt vectors.
 * main() returns non-zero on failure. */
#include <stdio.h>
#include <string.h>
#include "vectors/vectors.h"
#include "../src/mieru_key.h"

#include "vectors/key_vectors.c"

static int failures = 0;

/* Wipe key material after use: volatile pointer defeats compiler elision. */
static void wipe(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t len) {
    if (memcmp(got, want, len) != 0) {
        size_t i;
        printf("FAIL %s\n  got  ", name);
        for (i = 0; i < len; i++) printf("%02x", got[i]);
        printf("\n  want ");
        for (i = 0; i < len; i++) printf("%02x", want[i]);
        printf("\n");
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void check_u64(const char *name, uint64_t got, uint64_t want) {
    if (got != want) {
        printf("FAIL %s: got %llu want %llu\n", name,
               (unsigned long long)got, (unsigned long long)want);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

int main(void) {
    size_t i, j;
    char name[128];

    /* 3 组 (username, password) 在固定 unixTime 下的派生结果。 */
    for (i = 0; i < 3; i++) {
        const gv_key_vector_t *v = &goldvec_key_vectors[i];
        uint8_t hashed[MIERU_SHA256_LEN];
        uint8_t salts[3][MIERU_SHA256_LEN];
        uint8_t key[MIERU_KEY_LEN];

        mieru_hash_password(v->username, v->password, hashed);
        snprintf(name, sizeof(name), "hash_password(%s)", v->username);
        check_bytes(name, hashed, v->hashed_password, MIERU_SHA256_LEN);

        mieru_time_salts(goldvec_key_unix_time, salts);
        for (j = 0; j < GV_NUM_TIME_SALTS; j++) {
            snprintf(name, sizeof(name), "time_salts(fixed)[%zu]", j);
            check_bytes(name, salts[j], goldvec_time_salts[j], MIERU_SHA256_LEN);

            mieru_derive_key(hashed, salts[j], key);
            snprintf(name, sizeof(name), "derive_key(%s)[%zu]", v->username, j);
            check_bytes(name, key, v->keys[j], MIERU_KEY_LEN);
        }

        wipe(hashed, sizeof(hashed));
        wipe(salts, sizeof(salts));
        wipe(key, sizeof(key));
    }

    /* 时间边界向量：钉住就近舍入（%120 == 0 / ==60 / >60 / <60）。 */
    for (i = 0; i < 4; i++) {
        const gv_time_salt_vector_t *v = &goldvec_time_boundary_vectors[i];
        uint8_t salts[3][MIERU_SHA256_LEN];

        mieru_time_salts(v->unix_time, salts);
        for (j = 0; j < GV_NUM_TIME_SALTS; j++) {
            snprintf(name, sizeof(name), "boundary(%llu)[%zu]",
                     (unsigned long long)v->unix_time, j);
            check_bytes(name, salts[j], v->salts[j], MIERU_SHA256_LEN);
        }

        /* unixTime 恰好整除 120 时 rounded == t。 */
        if (v->unix_time % MIERU_KEY_REFRESH_SEC == 0) {
            check_u64("boundary rounded == t (mod 120 == 0)",
                      v->rounded, v->unix_time);
        }
        wipe(salts, sizeof(salts));
    }

    /* Catches uint64 overflow in the old ((now + 60) / 120) formula. Values
     * outside Go's signed Unix-second range have one documented clamp point. */
    {
        uint8_t limit[3][MIERU_SHA256_LEN];
        uint8_t near_wrap[3][MIERU_SHA256_LEN];
        uint8_t at_wrap[3][MIERU_SHA256_LEN];

        mieru_time_salts(MIERU_MAX_GO_UNIX_SEC, limit);
        mieru_time_salts(UINT64_MAX - 59U, near_wrap);
        mieru_time_salts(UINT64_MAX, at_wrap);
        check_bytes("time salts near uint64 wrap clamp", &near_wrap[0][0],
                    &limit[0][0], sizeof(limit));
        check_bytes("time salts at uint64 wrap clamp", &at_wrap[0][0],
                    &limit[0][0], sizeof(limit));
        wipe(limit, sizeof(limit));
        wipe(near_wrap, sizeof(near_wrap));
        wipe(at_wrap, sizeof(at_wrap));
    }

    if (failures) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
