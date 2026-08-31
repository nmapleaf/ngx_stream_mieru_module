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

# test_replay_shm 同样用 #include 方式编译 mieru_replay_shm.c（内部可见性 +
# calloc/open/read 故障注入宏），不能再链接 CORE_SRCS 中的 mieru_replay_shm.c。
bin/test_replay_shm: override CORE_SRCS := $(filter-out ../src/mieru_replay_shm.c,$(CORE_SRCS))

# test_mux directly includes the generated static stream fixture. Linker
# wrappers let it inject independent wall/monotonic clocks while still calling
# the real replay implementation.
bin/test_mux: TEST_LDFLAGS := \
	-Wl,--wrap=time -Wl,--wrap=timespec_get \
	-Wl,--wrap=clock_gettime -Wl,--wrap=mieru_replay_is_dup
bin/test_mux: vectors/stream_vectors.c vectors/vectors.h

# test_glue 编译 nginx 胶水层（模块 + egress_ngx）与 nginx 最小 stub，
# --wrap 固定时钟到黄金向量的 unix_sec（AEAD 密钥窗可复现），
# --wrap=getsockopt 用于注入 connect 的 SO_ERROR。stub 头目录优先，
# 使 <ngx_config.h> 等解析到 stub 而非真实 nginx。
bin/test_glue: TEST_LDFLAGS := \
	-Wl,--wrap=time -Wl,--wrap=timespec_get -Wl,--wrap=clock_gettime \
	-Wl,--wrap=getsockopt
bin/test_glue: GLUE_SRCS := \
	../src/ngx_stream_mieru_module.c ../src/mieru_egress_ngx.c \
	nginx_stub/ngx_stub.c
bin/test_glue: test_glue.c nginx_stub/ngx_stub.c nginx_stub/ngx_stub.h \
	nginx_stub/ngx_config.h nginx_stub/ngx_core.h nginx_stub/ngx_stream.h \
	$(GLUE_SRCS) $(CORE_SRCS) vectors/stream_vectors.c vectors/vectors.h | bin
	$(CC) $(CFLAGS) -Inginx_stub -I../src $(SODIUM_CFLAGS) -o $@ \
		test_glue.c $(GLUE_SRCS) $(CORE_SRCS) $(SODIUM_LIBS) $(TEST_LDFLAGS)

bin/test_%: test_%.c $(CORE_SRCS) | bin
	$(CC) $(CFLAGS) $(SODIUM_CFLAGS) -o $@ $< $(CORE_SRCS) \
	    $(SODIUM_LIBS) $(TEST_LDFLAGS)

bin:
	mkdir -p bin

.PHONY: clean
clean:
	rm -rf bin
