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
 * The harness is libc + libsodium only; it never touches sockets or nginx. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../src/mieru_key.h"
#include "../src/mieru_mux.h"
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
    if (g_users == NULL ||
        mieru_user_table_add(g_users, goldvec_stream_vector.username,
                             hashed) != 0) {
        /* Fail closed: leave g_users NULL; the harness becomes a no-op. */
        if (g_users != NULL) {
            mieru_user_table_free(g_users);
            g_users = NULL;
        }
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
        return 0;
    }

    /* Cap input length to keep executions bounded; the mux itself enforces
     * internal limits, but capping avoids pathological allocations under the
     * fuzzer. 70000 matches the libFuzzer -max_len used in build.sh. */
    if (size > 70000) {
        size = 70000;
    }

    replay = mieru_replay_new(256, 360, 123456, 0xDEADBEEFULL);
    if (replay == NULL) {
        return 0;
    }

    mux = mieru_mux_new(g_users, replay, 1, goldvec_stream_vector.mtu);
    if (mux == NULL) {
        mieru_replay_free(replay);
        return 0;
    }

    memset(&handler, 0, sizeof(handler));
    /* No callbacks: we only need the parser to run without crashing. Leaving
     * the handlers NULL is supported by the mux (callbacks are optional). */
    mieru_mux_set_handler(mux, &handler);
    /* Pin both clocks so the goldvec key window and metadata timestamp are
     * valid for the seed corpus. */
    mieru_mux_set_time(mux, goldvec_stream_vector.unix_sec,
                       123456ULL * 1000ULL);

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
 * mutates seeds with simple byte-level operators for a bounded number of
 * executions or duration. ASan/UBSan abort on any memory error — that is the
 * crash signal. No coverage guidance, so this is a smoke run, not a full fuzz
 * campaign; it verifies the parser does not crash on seeds and their local
 * mutations. */

#include <dirent.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>

#define STANDALONE_MAX_INPUT 70000
#define STANDALONE_MAX_SEEDS 256
#define STANDALONE_SEED_CAP  70000

typedef struct {
    uint8_t *data;
    size_t   len;
} blob_t;

static blob_t g_seeds[STANDALONE_MAX_SEEDS];
static size_t g_seed_count;

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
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

    if (d == NULL) {
        return -1;
    }
    while ((e = readdir(d)) != NULL) {
        struct stat st;
        int n;

        if (e->d_name[0] == '.') {
            continue;
        }
        n = snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            continue;
        }
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (g_seed_count >= STANDALONE_MAX_SEEDS) {
            break;
        }
        if (load_file(path, &g_seeds[g_seed_count]) == 0) {
            g_seed_count++;
        }
    }
    closedir(d);
    return 0;
}

/* In-memory seed set used when no corpus directory is supplied: the goldvec
 * stream segments (valid encrypted frames) plus the full client wire. These
 * give the mutator real decrypt-success material to perturb. */
static void load_goldvec_seeds(void)
{
    size_t offset = 0;
    size_t i;

    for (i = 0; i < goldvec_stream_vector.segment_count &&
                g_seed_count < STANDALONE_MAX_SEEDS; i++) {
        size_t seg = goldvec_stream_vector.segment_lengths[i];
        if (offset + seg > goldvec_stream_vector.client_wire_len) {
            break;
        }
        g_seeds[g_seed_count].data = malloc(seg);
        if (g_seeds[g_seed_count].data != NULL) {
            memcpy(g_seeds[g_seed_count].data,
                   goldvec_stream_vector.client_wire + offset, seg);
            g_seeds[g_seed_count].len = seg;
            g_seed_count++;
        }
        offset += seg;
    }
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

/* Simple mutators. dst_cap must be >= 1. Returns mutated length (<= dst_cap). */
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
            uint32_t op = xorshift32(rng) % 5;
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
            }
        }
    }
    /* Keep length within cap. */
    if (len > dst_cap) {
        len = dst_cap;
    }
    return len;
}

int main(int argc, char **argv)
{
    const char *corpus_dir = NULL;
    const char *duration_arg = NULL;
    uint32_t rng = 0xC0FFEE11U;
    uint8_t buf[STANDALONE_MAX_INPUT];
    long execs = 0;
    long crashes = 0;
    long target_execs = 1000000;
    unsigned long duration_sec = 300;
    time_t start;
    int i;

    LLVMFuzzerInitialize(&argc, &argv);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--corpus") == 0 && i + 1 < argc) {
            corpus_dir = argv[++i];
        } else if (strcmp(argv[i], "--execs") == 0 && i + 1 < argc) {
            target_execs = atol(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_sec = (unsigned long)atol(argv[++i]);
            duration_arg = argv[i];
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            rng = (uint32_t)strtoul(argv[++i], NULL, 0);
        }
    }

    if (corpus_dir != NULL) {
        load_corpus_dir(corpus_dir);
    }
    if (g_seed_count == 0) {
        load_goldvec_seeds();
    }
    if (g_seed_count == 0) {
        fprintf(stderr, "fuzz_segment: no seeds available; aborting\n");
        return 1;
    }

    fprintf(stderr,
            "fuzz_segment: %zu seeds; target_execs=%ld duration=%lus\n",
            g_seed_count, target_execs, duration_sec);

    start = time(NULL);

    while (execs < target_execs) {
        size_t idx = xorshift32(&rng) % g_seed_count;
        size_t len;

        len = mutate(g_seeds[idx].data, g_seeds[idx].len, buf,
                     sizeof(buf), &rng);
        LLVMFuzzerTestOneInput(buf, len);
        execs++;

        if (execs % 100000 == 0) {
            time_t now = time(NULL);
            if (duration_arg != NULL &&
                (unsigned long)(now - start) >= duration_sec) {
                break;
            }
            if ((unsigned long)(now - start) >= duration_sec) {
                break;
            }
        }
    }

    /* Also run each original seed verbatim to confirm no crash on the valid
     * corpus itself. */
    for (i = 0; (size_t)i < g_seed_count; i++) {
        LLVMFuzzerTestOneInput(g_seeds[i].data, g_seeds[i].len);
        execs++;
    }

    fprintf(stderr,
            "fuzz_segment: done execs=%ld crashes=%ld (ASan would abort on "
            "crash)\n",
            execs, crashes);
    (void)crashes;
    return 0;
}

#endif /* FUZZ_STANDALONE */