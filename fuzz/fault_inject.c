/* LD_PRELOAD fault-injection library for checkpoint_write red-green
 * verification (round 4). Test-only; NOT wired into build.sh or any normal
 * build. Compile with:
 *   gcc -shared -fPIC -o fuzz/bin/fault_inject.so fuzz/fault_inject.c -ldl
 * and use:
 *   LD_PRELOAD=fuzz/bin/fault_inject.so FUZZ_FAULT_WRITE=1 ./fuzz_segment ...
 *   LD_PRELOAD=fuzz/bin/fault_inject.so FUZZ_FAULT_FTRUNCATE=1 ./fuzz_segment ...
 *
 * It intercepts write(2)/ftruncate(2) on the file descriptor whose /proc/self
 * fd link target contains "crash-checkpoint" (the checkpoint file), and
 * simulates a failure when the matching FUZZ_FAULT_* env var is set:
 *   FUZZ_FAULT_WRITE=1       -> first write returns 1 byte, second returns -1
 *   FUZZ_FAULT_FTRUNCATE=1   -> ftruncate returns -1 (EIO)
 *
 * This lets the SAME binary be run under identical injection to compare the
 * old (buggy) checkpoint_write (which ignores failures and proceeds to the
 * harness) against the new fail-stop one (which exits non-zero first). The fd
 * is resolved per-call via readlink("/proc/self/fd/N"), so no open() intercept
 * is needed. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>

static ssize_t (*real_write)(int, const void *, size_t) = NULL;
static int (*real_ftruncate)(int, off_t) = NULL;
static int g_write_state = 0;

static void init_real(void)
{
    if (real_write == NULL) {
        real_write = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    }
    if (real_ftruncate == NULL) {
        real_ftruncate = (int (*)(int, off_t))dlsym(RTLD_NEXT, "ftruncate");
    }
}

/* Return 1 if fd refers to a file whose path contains "crash-checkpoint". */
static int is_checkpoint_fd(int fd)
{
    char link[64];
    char target[256];
    ssize_t n;
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = readlink(link, target, sizeof(target) - 1);
    if (n <= 0) {
        return 0;
    }
    target[n] = '\0';
    return strstr(target, "crash-checkpoint") != NULL;
}

ssize_t write(int fd, const void *buf, size_t count)
{
    init_real();
    if (getenv("FUZZ_FAULT_WRITE") != NULL && is_checkpoint_fd(fd)) {
        if (g_write_state == 0) {
            g_write_state = 1;
            fprintf(stderr, "[fault_inject] write partial (1 byte) on checkpoint fd=%d\n", fd);
            return 1; /* partial write */
        }
        g_write_state = 0;
        fprintf(stderr, "[fault_inject] write error (-1) on checkpoint fd=%d\n", fd);
        errno = EIO;
        return -1;
    }
    return real_write(fd, buf, count);
}

int ftruncate(int fd, off_t length)
{
    init_real();
    if (getenv("FUZZ_FAULT_FTRUNCATE") != NULL && is_checkpoint_fd(fd)) {
        fprintf(stderr, "[fault_inject] ftruncate error (-1) on checkpoint fd=%d len=%lld\n",
                fd, (long long)length);
        errno = EIO;
        return -1;
    }
    return real_ftruncate(fd, length);
}