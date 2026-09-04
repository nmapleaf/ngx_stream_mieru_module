#!/bin/sh
# Build and run the mieru segment parser fuzz target.
#
# Prefers clang + libFuzzer (-fsanitize=fuzzer,address,undefined). When clang
# is unavailable, falls back to a hand-rolled corpus-loop driver compiled with
# gcc -DFUZZ_STANDALONE -fsanitize=address,undefined. The fallback has no
# coverage guidance, so it is a smoke run (seeds + byte-level mutations), not a
# full fuzz campaign — but it still catches memory errors via ASan/UBSan.
#
# Usage:
#   fuzz/build.sh            # build + 5-minute smoke run
#   fuzz/build.sh build      # build only
#   fuzz/build.sh run        # run only (requires prior build)
#
# Environment overrides:
#   CC, CFLAGS, FUZZ_DURATION_SEC (default 300), FUZZ_MAX_EXEC (default 100000000),
#   FUZZ_MAX_LEN (default 70000), FUZZ_RSS_LIMIT_MB (default 512)
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
FUZZ_DIR="$ROOT/fuzz"
CORE_SRCS="$ROOT/src/mieru_cipher.c $ROOT/src/mieru_egress.c $ROOT/src/mieru_key.c \
$ROOT/src/mieru_mux.c $ROOT/src/mieru_replay_shm.c $ROOT/src/mieru_segment.c \
$ROOT/src/mieru_session.c $ROOT/src/mieru_sha256.c $ROOT/src/mieru_socks.c \
$ROOT/src/mieru_user.c"
SODIUM_PREFIX="$ROOT/build/deps"
SODIUM_CFLAGS="-I$SODIUM_PREFIX/include"
SODIUM_LIBS="-L$SODIUM_PREFIX/lib -Wl,-rpath,$SODIUM_PREFIX/lib -lsodium"

FUZZ_DURATION_SEC=${FUZZ_DURATION_SEC:-300}
FUZZ_MAX_EXEC=${FUZZ_MAX_EXEC:-100000000}
FUZZ_MAX_LEN=${FUZZ_MAX_LEN:-70000}
FUZZ_RSS_LIMIT_MB=${FUZZ_RSS_LIMIT_MB:-512}

CC_BIN=${CC:-gcc}
CFLAGS_BIN=${CFLAGS:-"-Wall -Wextra -Werror -std=c11 -g"}

have_clang=0
if command -v clang >/dev/null 2>&1; then
    have_clang=1
fi

mode=${1:-all}  # all | build | run

mkdir -p "$FUZZ_DIR/bin" "$FUZZ_DIR/corpus"

build_seedgen() {
    if [ "$have_clang" = 1 ]; then
        clang $CFLAGS_BIN $SODIUM_CFLAGS -o "$FUZZ_DIR/bin/seedgen" \
            "$FUZZ_DIR/seedgen.c" $SODIUM_LIBS
    else
        "$CC_BIN" $CFLAGS_BIN $SODIUM_CFLAGS -o "$FUZZ_DIR/bin/seedgen" \
            "$FUZZ_DIR/seedgen.c" $SODIUM_LIBS
    fi
}

build_libfuzzer() {
    # Use CFLAGS_BIN for strict warnings; sanitizer flags are link-only.
    clang -g -O1 $CFLAGS_BIN \
        -fsanitize=fuzzer,address,undefined \
        $SODIUM_CFLAGS \
        -o "$FUZZ_DIR/bin/fuzz_segment" \
        "$FUZZ_DIR/fuzz_segment.c" $CORE_SRCS $SODIUM_LIBS
}

build_standalone() {
    "$CC_BIN" $CFLAGS_BIN -DFUZZ_STANDALONE -fsanitize=address,undefined \
        $SODIUM_CFLAGS \
        -o "$FUZZ_DIR/bin/fuzz_segment" \
        "$FUZZ_DIR/fuzz_segment.c" $CORE_SRCS $SODIUM_LIBS
}

gen_corpus() {
    rm -rf "$FUZZ_DIR/corpus"
    mkdir -p "$FUZZ_DIR/corpus"
    "$FUZZ_DIR/bin/seedgen" "$FUZZ_DIR/corpus" >&2
    # Corpus files are sorted by name at load time in the standalone driver
    # (qsort) for deterministic ordering.
}

do_build() {
    build_seedgen
    if [ "$have_clang" = 1 ]; then
        echo "fuzz/build.sh: clang + libFuzzer mode" >&2
        build_libfuzzer
    else
        echo "fuzz/build.sh: no clang; using gcc standalone corpus-loop driver" >&2
        build_standalone
    fi
    gen_corpus
}

do_run() {
    if [ "$have_clang" = 1 ]; then
        echo "fuzz/build.sh: running libFuzzer for ${FUZZ_DURATION_SEC}s..." >&2
        "$FUZZ_DIR/bin/fuzz_segment" \
            -max_len="$FUZZ_MAX_LEN" \
            -rss_limit_mb="$FUZZ_RSS_LIMIT_MB" \
            -max_total_time="$FUZZ_DURATION_SEC" \
            "$FUZZ_DIR/corpus"
    else
        echo "fuzz/build.sh: running standalone driver (duration=${FUZZ_DURATION_SEC}s, execs=$FUZZ_MAX_EXEC, max_len=$FUZZ_MAX_LEN, rss=${FUZZ_RSS_LIMIT_MB}MB)..." >&2
        ASAN_OPTIONS=abort_on_error=1:halt_on_error=1 \
        UBSAN_OPTIONS=halt_on_error=1 \
        "$FUZZ_DIR/bin/fuzz_segment" \
            --corpus "$FUZZ_DIR/corpus" \
            --execs "$FUZZ_MAX_EXEC" \
            --duration "$FUZZ_DURATION_SEC" \
            --max-len "$FUZZ_MAX_LEN" \
            --rss-limit "$FUZZ_RSS_LIMIT_MB"
    fi
}

case "$mode" in
    build) do_build ;;
    run)   do_run ;;
    all)   do_build; do_run ;;
    *) echo "usage: $0 [build|run|all]" >&2; exit 2 ;;
esac