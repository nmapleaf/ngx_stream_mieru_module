/* libFuzzer target for the mieru StreamUnderlay server input path.
 *
 * Feeds an arbitrary byte stream to mieru_mux_input() with a fixed user table
 * and a fixed key window (pinned to the goldvec stream vector's unix_sec so
 * that the seed corpus — valid encrypted segments — exercises the
 * decrypt-success paths). Garbage input exercises the parser robustness: the
 * metadata unmarshal, AEAD open, SOCKS request parse, low-entropy decode and
 * session-state machine all run against attacker-controlled bytes here.
 *
 * Build with clang -fsanitize=fuzzer,address,undefined (see fuzz/build.sh).
 * When clang/libFuzzer is unavailable, build the standalone corpus-loop driver
 * with gcc -DFUZZ_STANDALONE -fsanitize=address,undefined; build.sh picks the
 * mode automatically.
 *
 * The harness is libc + libsodium only; it never touches sockets or nginx.
 *
 * Invariant policy (Major 5 fix): harness infrastructure failures (user table
 * / replay / mux allocation, handler/time setup) are bugs in the test harness,
 * not protocol errors — they abort immediately. Only mieru_mux_input protocol
 * errors (decrypt failure, malformed metadata, etc.) are treated as normal
 * fuzz outcomes (return 0 so the fuzzer continues). */
#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "../src/mieru_key.h"
#include "../src/mieru_mux.h"
#include "../src/mieru_sha256.h"
#include "../tests/vectors/stream_vectors.c"

/* Fixed identity and clock window shared by every execution. */
static mieru_user_table_t *g_users;

/* Drain scratch: large enough for one control segment response. Re-running the
 * harness never accumulates state because the mux is rebuilt per call. */
static uint8_t g_drain[4096];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    uint8_t hashed[MIERU_SHA256_LEN];

    (void)argc;
    (void)argv;
    mieru_hash_password(goldvec_stream_vector.username,
                        goldvec_stream_vector.password, hashed);
    g_users = mieru_user_table_new(NULL, 0);
    if (g_users == NULL) {
        /* Harness invariant failure: abort, do not silently no-op. */
        fprintf(stderr, "fuzz: user table alloc failed — harness bug\n");
        abort();
    }
    if (mieru_user_table_add(g_users, goldvec_stream_vector.username,
                             hashed) != 0) {
        mieru_user_table_free(g_users);
        g_users = NULL;
        fprintf(stderr, "fuzz: user table add failed — harness bug\n");
        abort();
    }
    return 0;
}

/* One fuzz execution: build a fresh mux, feed the bytes, drain any queued
 * response, tear down. A fresh replay cache per call keeps repeated identical
 * seed inputs from being rejected as replays (we want the decrypt-success
 * path reachable on seeds, not bounced by replay protection). */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mieru_replay_cache_t *replay;
    mieru_mux_t *mux;
    mieru_mux_handler_t handler;
    size_t drain_len;

    if (g_users == NULL) {
        /* Should be unreachable after LLVMFuzzerInitialize aborts. */
        abort();
    }

    /* Cap input length to keep executions bounded; the mux itself enforces
     * internal limits, but capping avoids pathological allocations under the
     * fuzzer. */
    if (size > 70000) {
        size = 70000;
    }

    replay = mieru_replay_new(256, 360, 123456, 0xDEADBEEFULL);
    if (replay == NULL) {
        /* Harness invariant: replay alloc failure is a harness bug, not a
         * protocol error. Abort so we don't silently skip all fuzz work. */
        fprintf(stderr, "fuzz: replay alloc failed — harness bug\n");
        abort();
    }

    mux = mieru_mux_new(g_users, replay, 1, goldvec_stream_vector.mtu);
    if (mux == NULL) {
        mieru_replay_free(replay);
        fprintf(stderr, "fuzz: mux alloc failed — harness bug\n");
        abort();
    }

    memset(&handler, 0, sizeof(handler));
    /* No callbacks: we only need the parser to run without crashing. Leaving
     * the handlers NULL is supported by the mux (callbacks are optional). */
    if (mieru_mux_set_handler(mux, &handler) != MIERU_MUX_OK) {
        mieru_mux_free(mux);
        mieru_replay_free(replay);
        fprintf(stderr, "fuzz: set_handler failed — harness bug\n");
        abort();
    }
    /* Pin both clocks so the goldvec key window and metadata timestamp are
     * valid for the seed corpus. */
    if (mieru_mux_set_time(mux, goldvec_stream_vector.unix_sec,
                           123456ULL * 1000ULL) != MIERU_MUX_OK) {
        mieru_mux_free(mux);
        mieru_replay_free(replay);
        fprintf(stderr, "fuzz: set_time failed — harness bug\n");
        abort();
    }

    /* Protocol errors from mux_input are NORMAL fuzz outcomes — the parser
     * is expected to reject most mutated inputs. Return 0 so the fuzzer
     * continues. Only harness infrastructure failures abort. */
    mieru_mux_input(mux, data, size);

    drain_len = sizeof(g_drain);
    mieru_mux_drain_output(mux, g_drain, &drain_len);

    mieru_mux_free(mux);
    mieru_replay_free(replay);
    return 0;
}

#ifdef FUZZ_STANDALONE

/* Hand-rolled corpus-loop driver used when libFuzzer (clang) is unavailable.
 * Loads seed files from a corpus directory, runs each through the harness, then
 * mutates seeds with byte-level operators for a bounded duration or execution
 * count. Duration (monotonic clock) is the primary termination condition.
 * ASan/UBSan abort on any memory error — that is the crash signal. A signal
 * handler saves the crashing input to crash-<sha256prefix> before re-raising.
 * No coverage guidance, so this is a smoke run, not a full fuzz campaign. */

#include <dirent.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define STANDALONE_DEFAULT_MAX_INPUT 70000
#define STANDALONE_MAX_SEEDS 256
#define STANDALONE_SEED_CAP  70000

typedef struct {
    uint8_t *data;
    size_t   len;
} blob_t;

static blob_t g_seeds[STANDALONE_MAX_SEEDS];
static size_t g_seed_count;

/* Last input fed to the harness, saved for crash artifact on signal. */
static uint8_t *g_last_input;
static size_t g_last_input_len;
static const char *g_crash_dir = ".";

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

/* Monotonic wall-clock in milliseconds. */
static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Save crash artifact: crash-<sha256prefix>.<pid> */
static void save_crash_artifact(void)
{
    char path[256];
    uint8_t digest[MIERU_SHA256_LEN];
    char hex[41]; /* first 20 bytes = 40 hex chars + NUL */

    if (g_last_input == NULL || g_last_input_len == 0) {
        return;
    }
    mieru_sha256(g_last_input, g_last_input_len, digest);
    for (int i = 0; i < 20; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    snprintf(path, sizeof(path), "%s/crash-%s.%d", g_crash_dir, hex,
             (int)getpid());
    FILE *fp = fopen(path, "wb");
    if (fp != NULL) {
        fwrite(g_last_input, 1, g_last_input_len, fp);
        fclose(fp);
        fprintf(stderr, "fuzz: crash artifact saved to %s\n", path);
    }
}

static void crash_handler(int sig)
{
    (void)sig;
    save_crash_artifact();
    /* Restore default handler and re-raise so ASan's diagnostic prints. */
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Compare function for qsort of filename strings. */
static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char **)a, *(const char **)b);
}

static int load_file(const char *path, blob_t *out)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    size_t n;

    if (fp == NULL) {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    sz = ftell(fp);
    if (sz < 0 || sz > (long)STANDALONE_SEED_CAP) {
        fclose(fp);
        return -1;
    }
    rewind(fp);
    out->data = malloc((size_t)sz + 1);
    if (out->data == NULL) {
        fclose(fp);
        return -1;
    }
    n = fread(out->data, 1, (size_t)sz, fp);
    fclose(fp);
    if ((long)n != sz) {
        free(out->data);
        return -1;
    }
    out->len = (size_t)sz;
    return 0;
}

static int load_corpus_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char path[1024];
    char *names[STANDALONE_MAX_SEEDS * 4];
    size_t name_count = 0;
    size_t i;

    if (d == NULL) {
        return -1;
    }
    /* Collect filenames first so we can sort them for deterministic order. */
    while ((e = readdir(d)) != NULL && name_count < STANDALONE_MAX_SEEDS * 4) {
        if (e->d_name[0] == '.') {
            continue;
        }
        names[name_count] = strdup(e->d_name);
        if (names[name_count] != NULL) {
            name_count++;
        }
    }
    closedir(d);

    qsort(names, name_count, sizeof(char *), cmp_str);

    for (i = 0; i < name_count && g_seed_count < STANDALONE_MAX_SEEDS; i++) {
        struct stat st;
        int n;

        n = snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            continue;
        }
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (load_file(path, &g_seeds[g_seed_count]) == 0) {
            g_seed_count++;
        }
        free(names[i]);
    }
    /* Free any remaining names if we broke early. */
    for (; i < name_count; i++) {
        free(names[i]);
    }
    return 0;
}

/* In-memory seed set used when no corpus directory is supplied: the goldvec
 * stream segments (valid encrypted frames) plus the full client wire. These
 * give the mutator real decrypt-success material to perturb. */
static void load_goldvec_seeds(void)
{
    size_t offset = 0;
    size_t i;

    /* Cumulative wire prefixes: seg0, seg0+seg1, seg0+seg1+seg2, ... so each
     * seed is a valid wire prefix the mux can consume incrementally. An
     * isolated later segment cannot decrypt (implicit nonce has advanced). */
    for (i = 0; i < goldvec_stream_vector.segment_count &&
                g_seed_count < STANDALONE_MAX_SEEDS; i++) {
        size_t cum = 0;
        size_t j;

        for (j = 0; j <= i; j++) {
            cum += goldvec_stream_vector.segment_lengths[j];
        }
        if (cum > goldvec_stream_vector.client_wire_len) {
            break;
        }
        g_seeds[g_seed_count].data = malloc(cum);
        if (g_seeds[g_seed_count].data != NULL) {
            memcpy(g_seeds[g_seed_count].data,
                   goldvec_stream_vector.client_wire, cum);
            g_seeds[g_seed_count].len = cum;
            g_seed_count++;
        }
        offset = cum;
    }
    (void)offset;

    /* Whole wire as one seed. */
    if (g_seed_count < STANDALONE_MAX_SEEDS) {
        g_seeds[g_seed_count].data = malloc(
            goldvec_stream_vector.client_wire_len);
        if (g_seeds[g_seed_count].data != NULL) {
            memcpy(g_seeds[g_seed_count].data,
                   goldvec_stream_vector.client_wire,
                   goldvec_stream_vector.client_wire_len);
            g_seeds[g_seed_count].len =
                goldvec_stream_vector.client_wire_len;
            g_seed_count++;
        }
    }
}

/* Simple mutators. dst_cap must be >= 1. Returns mutated length (<= dst_cap).
 *
 * Operators (7 types):
 *   0  bit flip
 *   1  random byte
 *   2  set to interesting value
 *   3  truncate
 *   4  duplicate a region (splice within) — saves source to temp first
 *   5  insert random byte at random position (grow by 1)
 *   6  expand: insert N random bytes at random position (grow by N, up to 64)
 *   7  fill to max: if len < dst_cap, extend with random bytes (grow to cap)
 *
 * Operators 5-7 allow the mutator to reach max_len from small seeds. */
static size_t mutate(const uint8_t *src, size_t src_len, uint8_t *dst,
                     size_t dst_cap, uint32_t *rng)
{
    size_t len = src_len;

    if (len > dst_cap) {
        len = dst_cap;
    }
    if (len == 0) {
        dst[0] = (uint8_t)(xorshift32(rng) & 0xff);
        return 1;
    }
    memcpy(dst, src, len);

    /* Apply 1..4 random mutations. */
    {
        uint32_t rounds = 1 + (xorshift32(rng) % 4);
        while (rounds-- > 0) {
            uint32_t op = xorshift32(rng) % 8;
            size_t idx = xorshift32(rng) % len;
            switch (op) {
            case 0: /* bit flip */
                dst[idx] ^= (uint8_t)(1U << (xorshift32(rng) % 8));
                break;
            case 1: /* random byte */
                dst[idx] = (uint8_t)(xorshift32(rng) & 0xff);
                break;
            case 2: /* set to interesting value */
                {
                    static const uint8_t interesting[] = {
                        0, 1, 0x7f, 0x80, 0xff, 0xfe
                    };
                    dst[idx] = interesting[xorshift32(rng) %
                                            (sizeof(interesting))];
                }
                break;
            case 3: /* truncate */
                len = 1 + (xorshift32(rng) % len);
                break;
            case 4: /* duplicate a region (splice within) */
                if (len > 4 && len + 8 <= dst_cap) {
                    size_t from = xorshift32(rng) % (len - 4);
                    size_t span = 1 + (xorshift32(rng) % 4);
                    size_t at = xorshift32(rng) % len;
                    uint8_t tmp[8];
                    if (from + span > len) {
                        span = len - from;
                    }
                    if (span > sizeof(tmp)) {
                        span = sizeof(tmp);
                    }
                    /* Save the source region before memmove shifts it. */
                    memcpy(tmp, dst + from, span);
                    memmove(dst + at + span, dst + at, len - at);
                    memcpy(dst + at, tmp, span);
                    len += span;
                    if (len > dst_cap) {
                        len = dst_cap;
                    }
                }
                break;
            case 5: /* insert one random byte at random position */
                if (len + 1 <= dst_cap) {
                    size_t at = xorshift32(rng) % (len + 1);
                    memmove(dst + at + 1, dst + at, len - at);
                    dst[at] = (uint8_t)(xorshift32(rng) & 0xff);
                    len++;
                }
                break;
            case 6: /* expand: insert N random bytes (1..64) */
                {
                    uint32_t n = 1 + (xorshift32(rng) % 64);
                    if (n > dst_cap - len) {
                        n = (uint32_t)(dst_cap - len);
                    }
                    if (n > 0) {
                        size_t at = xorshift32(rng) % (len + 1);
                        memmove(dst + at + n, dst + at, len - at);
                        for (uint32_t k = 0; k < n; k++) {
                            dst[at + k] =
                                (uint8_t)(xorshift32(rng) & 0xff);
                        }
                        len += n;
                    }
                }
                break;
            case 7: /* fill to max: extend with random bytes to cap */
                if (len < dst_cap) {
                    size_t fill = dst_cap - len;
                    for (size_t k = 0; k < fill; k++) {
                        dst[len + k] =
                            (uint8_t)(xorshift32(rng) & 0xff);
                    }
                    len = dst_cap;
                }
                break;
            }
        }
    }
    /* Keep length within cap. */
    if (len > dst_cap) {
        len = dst_cap;
    }
    return len;
}

/* Selftest: verify the mutator's splice (case 4) operator handles boundaries
 * correctly without overlap. Runs a few iterations with a fixed seed and
 * checks output validity. Returns 0 on success, 1 on failure. */
static int run_selftest(void)
{
    uint8_t src[32];
    uint8_t dst[STANDALONE_DEFAULT_MAX_INPUT];
    uint32_t rng = 0x5E1F1234U;
    int i;

    fprintf(stderr, "fuzz: running mutator selftest...\n");
    memset(src, 0xAB, sizeof(src));

    for (i = 0; i < 10000; i++) {
        size_t len = mutate(src, sizeof(src), dst, sizeof(dst), &rng);
        if (len == 0 || len > sizeof(dst)) {
            fprintf(stderr, "fuzz: selftest FAIL — len=%zu out of range\n",
                    len);
            return 1;
        }
        /* Copy result back as next seed to exercise growth/shrink paths. */
        if (len <= sizeof(src)) {
            memcpy(src, dst, len);
        }
    }

    /* Verify we can reach a large length from a small seed. */
    {
        uint8_t small[STANDALONE_DEFAULT_MAX_INPUT];
        size_t small_len = 4;
        size_t max_reached = 0;
        uint8_t buf[STANDALONE_DEFAULT_MAX_INPUT];
        rng = 0xCAFE0001U;

        memset(small, 0, sizeof(small));
        small[0] = 0x01; small[1] = 0x02; small[2] = 0x03; small[3] = 0x04;

        for (i = 0; i < 100000; i++) {
            size_t len = mutate(small, small_len, buf, sizeof(buf), &rng);
            if (len > max_reached) {
                max_reached = len;
            }
            /* Feed result back as next seed (buffer is large enough). */
            small_len = len;
            memcpy(small, buf, len);
        }
        if (max_reached < STANDALONE_DEFAULT_MAX_INPUT) {
            fprintf(stderr,
                    "fuzz: selftest FAIL — max_reached=%zu < %d\n",
                    max_reached, STANDALONE_DEFAULT_MAX_INPUT);
            return 1;
        }
    }

    fprintf(stderr, "fuzz: selftest PASS\n");
    return 0;
}

/* Check RSS against limit by reading /proc/self/status. Returns 1 if over. */
static int rss_over_limit(unsigned long limit_mb)
{
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    unsigned long vmsize_kb = 0;

    if (fp == NULL) {
        return 0; /* Can't check — don't false-positive. */
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%lu", &vmsize_kb);
            break;
        }
    }
    fclose(fp);
    return vmsize_kb > limit_mb * 1024;
}

int main(int argc, char **argv)
{
    const char *corpus_dir = NULL;
    unsigned long duration_sec = 300;
    long target_execs = 100000000;
    size_t max_input = STANDALONE_DEFAULT_MAX_INPUT;
    unsigned long rss_limit_mb = 512;
    uint32_t rng = 0xC0FFEE11U;
    uint8_t *buf;
    long execs = 0;
    int i;
    uint64_t start_ms, now_ms;

    LLVMFuzzerInitialize(&argc, &argv);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--corpus") == 0 && i + 1 < argc) {
            corpus_dir = argv[++i];
        } else if (strcmp(argv[i], "--execs") == 0 && i + 1 < argc) {
            target_execs = atol(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_sec = (unsigned long)atol(argv[++i]);
        } else if (strcmp(argv[i], "--max-len") == 0 && i + 1 < argc) {
            max_input = (size_t)atol(argv[++i]);
            if (max_input == 0 || max_input > STANDALONE_DEFAULT_MAX_INPUT) {
                max_input = STANDALONE_DEFAULT_MAX_INPUT;
            }
        } else if (strcmp(argv[i], "--rss-limit") == 0 && i + 1 < argc) {
            rss_limit_mb = (unsigned long)atol(argv[++i]);
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            rng = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--selftest") == 0) {
            return run_selftest();
        }
    }

    /* RSS limit is enforced by polling /proc/self/status VmRSS during the
     * fuzz loop (see rss_over_limit). We do NOT use setrlimit(RLIMIT_AS)
     * because ASan's shadow memory requires far more virtual address space
     * than the RSS limit would allow, causing mmap failures. */

    /* Register crash handlers for artifact saving. */
    signal(SIGABRT, crash_handler);
    signal(SIGSEGV, crash_handler);
    signal(SIGBUS, crash_handler);

    buf = malloc(max_input);
    g_last_input = malloc(max_input);
    if (buf == NULL || g_last_input == NULL) {
        fprintf(stderr, "fuzz: alloc failed\n");
        return 1;
    }

    if (corpus_dir != NULL) {
        load_corpus_dir(corpus_dir);
        g_crash_dir = corpus_dir;
    }
    if (g_seed_count == 0) {
        load_goldvec_seeds();
    }
    if (g_seed_count == 0) {
        fprintf(stderr, "fuzz_segment: no seeds available; aborting\n");
        return 1;
    }

    fprintf(stderr,
            "fuzz_segment: %zu seeds; target_execs=%ld duration=%lus "
            "max_len=%zu rss=%luMB seed=0x%08x\n",
            g_seed_count, target_execs, duration_sec, max_input,
            rss_limit_mb, rng);

    start_ms = monotonic_ms();

    /* Duration is the primary termination condition (checked every
     * iteration via monotonic clock). Exec count is a high safety valve
     * to bound total work in pathological scenarios. */
    for (;;) {
        size_t idx = xorshift32(&rng) % g_seed_count;
        size_t len;

        now_ms = monotonic_ms();
        if ((now_ms - start_ms) / 1000 >= duration_sec) {
            break;
        }
        if (execs >= target_execs) {
            break;
        }

        /* Periodic RSS check (every 50K execs to limit overhead). */
        if (execs > 0 && execs % 50000 == 0) {
            if (rss_over_limit(rss_limit_mb)) {
                fprintf(stderr,
                        "fuzz_segment: RSS over %luMB at exec %ld; "
                        "stopping\n",
                        rss_limit_mb, execs);
                break;
            }
        }

        len = mutate(g_seeds[idx].data, g_seeds[idx].len, buf,
                     max_input, &rng);

        /* Save input for crash artifact before calling the harness. */
        memcpy(g_last_input, buf, len);
        g_last_input_len = len;

        LLVMFuzzerTestOneInput(buf, len);
        execs++;
    }

    /* Also run each original seed verbatim to confirm no crash on the valid
     * corpus itself. */
    for (i = 0; (size_t)i < g_seed_count; i++) {
        memcpy(g_last_input, g_seeds[i].data, g_seeds[i].len);
        g_last_input_len = g_seeds[i].len;
        LLVMFuzzerTestOneInput(g_seeds[i].data, g_seeds[i].len);
        execs++;
    }

    now_ms = monotonic_ms();
    fprintf(stderr,
            "fuzz_segment: done execs=%ld elapsed=%llus (0 crash; "
            "ASan would abort on crash)\n",
            execs, (unsigned long long)((now_ms - start_ms) / 1000));

    free(buf);
    free(g_last_input);
    return 0;
}

#endif /* FUZZ_STANDALONE */