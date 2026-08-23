CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -std=c11 -g
CORE_SRCS ?=

# 本地 libsodium（任务 0 构建于 build/deps；系统无 libsodium-dev）。
SODIUM_PREFIX := ../build/deps
SODIUM_CFLAGS := -I$(SODIUM_PREFIX)/include
SODIUM_LIBS := -L$(SODIUM_PREFIX)/lib -Wl,-rpath,$(abspath $(SODIUM_PREFIX)/lib) -lsodium

TESTS := $(patsubst test_%.c,bin/test_%,$(wildcard test_*.c))

.PHONY: run
run: $(TESTS)
	@fail=0; \
	for t in $(TESTS); do \
		echo "=== $$t ==="; \
		./$$t || fail=1; \
	done; \
	exit $$fail

# test_replay_security 用 #include 方式编译 mieru_replay.c（内部可见性 +
# malloc 故障注入宏），不能再链接 CORE_SRCS 中的 mieru_replay.c。
bin/test_replay_security: override CORE_SRCS := $(filter-out ../src/mieru_replay.c,$(CORE_SRCS))

# test_mux directly includes the generated static stream fixture. Linker
# wrappers let it inject independent wall/monotonic clocks while still calling
# the real replay implementation.
bin/test_mux: TEST_LDFLAGS := \
	-Wl,--wrap=time -Wl,--wrap=timespec_get \
	-Wl,--wrap=clock_gettime -Wl,--wrap=mieru_replay_is_dup
bin/test_mux: vectors/stream_vectors.c vectors/vectors.h

bin/test_%: test_%.c $(CORE_SRCS) | bin
	$(CC) $(CFLAGS) $(SODIUM_CFLAGS) -o $@ $< $(CORE_SRCS) \
	    $(SODIUM_LIBS) $(TEST_LDFLAGS)

bin:
	mkdir -p bin

.PHONY: clean
clean:
	rm -rf bin
