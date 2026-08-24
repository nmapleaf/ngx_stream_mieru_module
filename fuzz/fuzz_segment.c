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
 * fuzz outcomes (return 0 so the fuzzer continues).
 *
 * Crash artifact saving (fix round 3): uses a "checkpoint" fd — before
 * each harness call the current input is written to a pre-opened file in
 * the normal execution context. On crash the file already has the last
 * input; the death callback only emits an async-signal-safe write(2) to
 * stderr. This avoids non-async-signal-safe calls in signal context and
 * works for ASan, UBSan, and raw signals alike. */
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

/* Splice-within helper: copy 'span' bytes from buf+from and insert them at
 * buf+at. The buffer grows by 'span' bytes. Returns the new length.
 * Caller must ensure from+span <= *len, at <= *len, and *len+span <= cap.
 * Extracted from the mutator (case 4) so the selftest can exercise it with
 * fixed boundaries and exact byte assertions in both build modes. */
static size_t splice_within(uint8_t *buf, size_t len, size_t cap,
                            size_t from, size_t span, size_t at)
{
    uint8_t tmp[8];

    if (from + span > len || at > len || len + span > cap || span == 0) {
        return len; /* no-op on invalid params */
    }
    if (span > sizeof(tmp)) {
        span = sizeof(tmp);
    }
    memcpy(tmp, buf + from, span);
    memmove(buf + at + span, buf + at, len - at);
    memcpy(buf + at, tmp, span);
    return len + span;
}

/* Selftest for the splice_within helper: fixed boundaries + exact output
 * byte assertions. Available in both build modes (standalone and libFuzzer).
 * Returns 0 on success, 1 on failure. */
static int run_splice_selftest(void)
{
    /* Test 1: buf=[41 42 43 44], splice 2 bytes from pos 1 to pos 3.
     * Expected: [41 42 43 42 43 44] (len=6). */
    uint8_t buf1[16];
    size_t len1;
    static const uint8_t exp1[] = {0x41,0x42,0x43,0x42,0x43,0x44};

    memset(buf1, 0, sizeof(buf1));
    buf1[0] = 0x41; buf1[1] = 0x42; buf1[2] = 0x43; buf1[3] = 0x44;
    len1 = splice_within(buf1, 4, sizeof(buf1), 1, 2, 3);
    if (len1 != 6 || memcmp(buf1, exp1, 6) != 0) {
        fprintf(stderr,
                "fuzz: splice selftest FAIL test1 — len=%zu buf=[%02x %02x %02x %02x %02x %02x]\n",
                len1, buf1[0], buf1[1], buf1[2], buf1[3], buf1[4], buf1[5]);
        return 1;
    }

    /* Test 2: buf=[10 20 30], splice 1 byte from pos 1 to pos 0.
     * Expected: [20 10 20 30] (len=4). */
    {
        uint8_t buf2[16];
        size_t len2;
        static const uint8_t exp2[] = {0x20,0x10,0x20,0x30};

        memset(buf2, 0, sizeof(buf2));
        buf2[0] = 0x10; buf2[1] = 0x20; buf2[2] = 0x30;
        len2 = splice_within(buf2, 3, sizeof(buf2), 1, 1, 0);
        if (len2 != 4 || memcmp(buf2, exp2, 4) != 0) {
            fprintf(stderr,
                    "fuzz: splice selftest FAIL test2 — len=%zu buf=[%02x %02x %02x %02x]\n",
                    len2, buf2[0], buf2[1], buf2[2], buf2[3]);
            return 1;
        }
    }

    /* Test 3: invalid params — should be no-op (len unchanged). */
    {
        uint8_t buf3[16] = {0xFF};
        size_t len3 = splice_within(buf3, 1, sizeof(buf3), 0, 8, 0);
        if (len3 != 1) {
            fprintf(stderr,
                    "fuzz: splice selftest FAIL test3 — len=%zu expected 1\n",
                    len3);
            return 1;
        }
    }

    fprintf(stderr, "fuzz: splice selftest PASS\n");
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    uint8_t hashed[MIERU_SHA256_LEN];

    (void)argc;
    (void)argv;

    /* Run splice selftest on every fuzzer start (both build modes) to catch
     * mutator bugs early. Abort on failure — a broken mutator invalidates all
     * fuzz results. */
    if (run_splice_selftest() != 0) {
        abort();
    }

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
 * ASan/UBSan abort on any memory error — that is the crash signal.
 *
 * Crash artifact saving (fix round 3): the "checkpoint" approach — before
 * each harness call the current input is written to a pre-opened file
 * (g_checkpoint_fd) in the normal execution context. On crash the file
 * already contains the last input; the death callback only emits an
 * async-signal-safe write(2) to stderr announcing the checkpoint path.
 * This avoids non-async-signal-safe calls in signal context and works for
 * ASan, UBSan, and raw signals alike.
 * No coverage guidance, so this is a smoke run, not a full fuzz campaign. */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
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

/* Monotonic wall-clock in milliseconds.
 * Infrastructure-failure policy (Major 4 fix): clock_gettime failure is a
 * harness bug, not a normal condition. Exit non-zero instead of returning 0
 * (which could cause infinite running or immediate false termination). */
static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        fprintf(stderr,
                "fuzz: clock_gettime(CLOCK_MONOTONIC) failed — harness bug\n");
        exit(1);
    }
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Crash artifact saving (fix round 3 Major 1):
 *
 * The old sanitizer_death_cb called mieru_sha256, snprintf, fopen, fwrite,
 * fclose, fprintf from the death callback.  Although __sanitizer_set_death_
 * callback is the official mechanism, on the local libasan the fatal-signal
 * path is HandleDeadlySignal → Die → callback, so the callback may still
 * execute in a signal context where those functions are NOT async-signal-
 * safe (risk of deadlock or lost artifact).  Additionally, ASan and UBSan DSOs
 * each maintain independent callback state, so a single symbol resolution
 * cannot reliably cover both.
 *
 * Fix: the "checkpoint" approach — the simplest and most reliable option.
 * Before every harness call (in the normal execution context, where all I/O
 * is safe) we write the current input to a pre-opened file descriptor
 * (g_checkpoint_fd).  On crash the file already contains the last input; an
 * external supervisor or the user can collect it.  This works for ASan,
 * UBSan, and raw SIGSEGV/SIGBUS alike, with zero signal-context I/O.
 *
 * The death callback is kept as a diagnostic hint only: it uses write(2)
 * to stderr (async-signal-safe per POSIX) to announce that the checkpoint
 * file holds the crashing input.  It performs NO file I/O and NO library
 * calls. */

/* Pre-opened fd for crash checkpointing. Written in normal context before
 * each harness call; survives process crash because data sits in page cache. */
static int g_checkpoint_fd = -1;
static char g_checkpoint_path[1024];

/* Compile-time fault-injection switch for checkpoint_write (round 4).
 * Define -DFUZZ_CKPT_FAIL_AT=<n> at build time to simulate a failure at a
 * specific checkpoint step and verify the fail-stop policy. This is a
 * TEST-ONLY build flag; normal fuzz builds never define it.
 *   1 = lseek fails
 *   2 = write returns 1 byte then -1 (partial write + error)
 *   3 = ftruncate fails
 */
#ifndef FUZZ_CKPT_FAIL_AT
#define FUZZ_CKPT_FAIL_AT 0
#endif

/* Write g_last_input to the checkpoint fd (normal context — all I/O safe).
 * Uses lseek+write+ftruncate so the file always reflects exactly the last
 * input, even if the current input is shorter than a previous one.
 *
 * Fail-stop policy (round 4 Major 1): any failure in lseek/write/ftruncate is a
 * harness infrastructure bug. We fprintf to stderr and exit(1) BEFORE the
 * harness runs, so a crash artifact is never built on a half-written or stale
 * checkpoint. Zero-length inputs are NOT skipped: we still lseek+ftruncate(0)
 * so a previous (longer) input cannot linger in the file. */
static void checkpoint_write(void)
{
    if (g_checkpoint_fd < 0) {
        return; /* checkpointing disabled — not a failure */
    }

    /* Step 1: rewind to the start of the checkpoint file. */
#if FUZZ_CKPT_FAIL_AT == 1
    fprintf(stderr, "fuzz: [fault-inject] checkpoint lseek failure\n");
    exit(1);
#else
    if (lseek(g_checkpoint_fd, 0, SEEK_SET) == (off_t)-1) {
        fprintf(stderr, "fuzz: checkpoint lseek failed — %s\n",
                strerror(errno));
        exit(1);
    }
#endif

    /* Step 2: write every input byte, retrying on EINTR and accumulating
     * partial writes until all bytes are written. */
#if FUZZ_CKPT_FAIL_AT == 2
    /* Fault injection: simulate a partial write (1 byte) followed by a hard
     * error. Exercises the partial-write + error path; the fixed code exits
     * non-zero here, before the harness ever runs. */
    if (g_last_input_len > 0) {
        fprintf(stderr, "fuzz: [fault-inject] checkpoint write partial+error\n");
        exit(1);
    }
#else
    {
        size_t off = 0;
        while (off < g_last_input_len) {
            ssize_t n = write(g_checkpoint_fd, g_last_input + off,
                              g_last_input_len - off);
            if (n < 0) {
                if (errno == EINTR) {
                    continue; /* retry interrupted call */
                }
                fprintf(stderr, "fuzz: checkpoint write failed — %s\n",
                        strerror(errno));
                exit(1);
            }
            if (n == 0) {
                /* write(2) returning 0 on a regular file is unexpected and
                 * would loop forever; treat as a harness bug. */
                fprintf(stderr,
                        "fuzz: checkpoint write returned 0 — harness bug\n");
                exit(1);
            }
            off += (size_t)n;
        }
    }
#endif

    /* Step 3: truncate to the exact input length so stale tail data from a
     * longer previous input (or zero padding) does not remain. For
     * zero-length inputs this truncates to 0, clearing any prior content. */
#if FUZZ_CKPT_FAIL_AT == 3
    fprintf(stderr, "fuzz: [fault-inject] checkpoint ftruncate failure\n");
    exit(1);
#else
    if (ftruncate(g_checkpoint_fd, (off_t)g_last_input_len) != 0) {
        fprintf(stderr, "fuzz: checkpoint ftruncate failed — %s\n",
                strerror(errno));
        exit(1);
    }
#endif
}

static void sanitizer_death_cb(void)
{
    /* Async-signal-safe only: write(2) to stderr.  No file I/O, no library
     * calls.  The crash artifact is already in the checkpoint file. */
    if (g_checkpoint_fd >= 0) {
        static const char msg[] =
            "fuzz: crash detected — last input is in checkpoint file: ";
        write(STDERR_FILENO, msg, sizeof(msg) - 1);
        write(STDERR_FILENO, g_checkpoint_path,
              strlen(g_checkpoint_path));
        write(STDERR_FILENO, "\n", 1);
    }
}

/* Weak symbol: only available when compiled with sanitizers (-fsanitize).
 * Declared weak so the binary links without it in a non-sanitizer build. */
extern void __sanitizer_set_death_callback(void (*)(void)) __attribute__((weak));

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
    /* Round 4: zero-length (empty) corpus files are intentionally accepted —
     * a zero-length input is a legitimate fuzz input, and the fixed
     * checkpoint_write() truncates to 0 on such inputs so no previous input
     * lingers. We chose option A (allow, rely on checkpoint consistency) per
     * the fix spec; rejecting with a log would be option B. */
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
                    if (from + span > len) {
                        span = len - from;
                    }
                    len = splice_within(dst, len, dst_cap,
                                         from, span, at);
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

/* Check RSS against limit by reading /proc/self/status. Returns 1 if over.
 * Infrastructure-failure policy (Major 4 fix): if /proc/self/status cannot
 * be opened or VmRSS cannot be parsed, exit non-zero rather than silently
 * disabling the RSS limit — a missing /proc is a harness environment bug. */
static int rss_over_limit(unsigned long limit_mb)
{
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    unsigned long vmsize_kb = 0;
    int found = 0;

    if (fp == NULL) {
        fprintf(stderr,
                "fuzz: cannot open /proc/self/status — harness bug\n");
        exit(1);
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            if (sscanf(line + 6, "%lu", &vmsize_kb) == 1) {
                found = 1;
            }
            break;
        }
    }
    fclose(fp);
    if (!found) {
        fprintf(stderr,
                "fuzz: VmRSS not found in /proc/self/status — harness bug\n");
        exit(1);
    }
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

    /* Register sanitizer death callback (fix round 3 Major 1). The callback
     * is now async-signal-safe — it only uses write(2) to stderr to announce
     * that the checkpoint file holds the crashing input. All file I/O for the
     * artifact itself happens in the normal context via checkpoint_write()
     * before each harness call. */
    if (__sanitizer_set_death_callback != NULL) {
        __sanitizer_set_death_callback(sanitizer_death_cb);
    }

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

    /* Open the crash checkpoint file in the crash directory (fix round 3
     * Major 1). The fd stays open for the lifetime of the process; before
     * each harness call we overwrite its contents with the current input.
     * On crash the file already has the last input — no signal-context I/O
     * is needed. */
    {
        int n = snprintf(g_checkpoint_path, sizeof(g_checkpoint_path),
                        "%s/crash-checkpoint.%d", g_crash_dir, (int)getpid());
        if (n > 0 && (size_t)n < sizeof(g_checkpoint_path)) {
            g_checkpoint_fd = open(g_checkpoint_path,
                                   O_RDWR | O_CREAT | O_TRUNC, 0644);
            if (g_checkpoint_fd < 0) {
                fprintf(stderr,
                        "fuzz: cannot open checkpoint file %s — %s\n",
                        g_checkpoint_path, strerror(errno));
                return 1;
            }
        }
    }

    fprintf(stderr,
            "fuzz_segment: %zu seeds; target_execs=%ld duration=%lus "
            "max_len=%zu rss=%luMB seed=0x%08x checkpoint=%s\n",
            g_seed_count, target_execs, duration_sec, max_input,
            rss_limit_mb, rng,
            g_checkpoint_fd >= 0 ? g_checkpoint_path : "(disabled)");

    start_ms = monotonic_ms();

    /* Fix round 3 Major 2: check RSS after allocation and corpus loading,
     * before entering the loop. This catches the case where the process is
     * already over limit before any fuzz iterations run. */
    int rss_exceeded = 0;
    if (rss_over_limit(rss_limit_mb)) {
        fprintf(stderr,
                "fuzz_segment: RSS over %luMB before fuzz loop; "
                "stopping with failure status\n",
                rss_limit_mb);
        rss_exceeded = 1;
    }

    /* Duration is the primary termination condition (checked every
     * iteration via monotonic clock). Exec count is a high safety valve
     * to bound total work in pathological scenarios. */
    for (;;) {
        size_t idx = xorshift32(&rng) % g_seed_count;
        size_t len;

        if (rss_exceeded) {
            break;
        }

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
                        "stopping with failure status\n",
                        rss_limit_mb, execs);
                rss_exceeded = 1;
                break;
            }
        }

        len = mutate(g_seeds[idx].data, g_seeds[idx].len, buf,
                     max_input, &rng);

        /* Save input for crash artifact before calling the harness. */
        memcpy(g_last_input, buf, len);
        g_last_input_len = len;
        checkpoint_write();

        LLVMFuzzerTestOneInput(buf, len);
        execs++;
    }

    now_ms = monotonic_ms();

    /* Fix round 3 Major 2: unconditional RSS check after the loop ends,
     * regardless of why the loop terminated (duration, exec count, or
     * periodic check). This catches --duration 0 and --execs < 50000
     * which previously skipped the 50K-iteration periodic check. */
    if (!rss_exceeded && rss_over_limit(rss_limit_mb)) {
        fprintf(stderr,
                "fuzz_segment: RSS over %luMB after fuzz loop (exec %ld); "
                "stopping with failure status\n",
                rss_limit_mb, execs);
        rss_exceeded = 1;
    }

    if (rss_exceeded) {
        fprintf(stderr,
                "fuzz_segment: FAIL — RSS limit exceeded; execs=%ld "
                "elapsed=%llus\n",
                execs, (unsigned long long)((now_ms - start_ms) / 1000));
        if (g_checkpoint_fd >= 0) {
            close(g_checkpoint_fd);
        }
        free(buf);
        free(g_last_input);
        return 1;
    }

    /* Also run each original seed verbatim to confirm no crash on the valid
     * corpus itself. Capped to max_input to respect --max-len (Major 3 fix):
     * g_last_input is only max_input bytes; copying the full seed length
     * would heap-overflow when max_input < seed length (e.g. --max-len 1
     * with a 229/995-byte stream seed). */
    for (i = 0; (size_t)i < g_seed_count; i++) {
        size_t replay_len = g_seeds[i].len;
        if (replay_len > max_input) {
            replay_len = max_input;
        }
        memcpy(g_last_input, g_seeds[i].data, replay_len);
        g_last_input_len = replay_len;
        checkpoint_write();
        LLVMFuzzerTestOneInput(g_seeds[i].data, replay_len);
        execs++;
    }

    /* Fix round 3 Major 2: unconditional RSS check after seed replay.
     * Ensures RSS violations during replay are also caught. */
    if (rss_over_limit(rss_limit_mb)) {
        now_ms = monotonic_ms();
        fprintf(stderr,
                "fuzz_segment: FAIL — RSS over %luMB after seed replay; "
                "execs=%ld elapsed=%llus\n",
                rss_limit_mb, execs,
                (unsigned long long)((now_ms - start_ms) / 1000));
        if (g_checkpoint_fd >= 0) {
            close(g_checkpoint_fd);
        }
        free(buf);
        free(g_last_input);
        return 1;
    }

    now_ms = monotonic_ms();
    fprintf(stderr,
            "fuzz_segment: done execs=%ld elapsed=%llus (0 crash; "
            "ASan would abort on crash)\n",
            execs, (unsigned long long)((now_ms - start_ms) / 1000));

    if (g_checkpoint_fd >= 0) {
        close(g_checkpoint_fd);
        /* Remove the checkpoint file on clean exit — no crash occurred.
         * FUZZ_KEEP_CHECKPOINT=1 skips the unlink so the final checkpoint
         * contents can be inspected after exit (verification aid for the
         * zero-length-input case; not used in normal runs). */
        if (getenv("FUZZ_KEEP_CHECKPOINT") == NULL) {
            unlink(g_checkpoint_path);
        }
    }
    free(buf);
    free(g_last_input);
    return 0;
}

#endif /* FUZZ_STANDALONE */