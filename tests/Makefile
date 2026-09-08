CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -std=c11 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie
CORE_SRCS ?=

# 本地 libsodium（任务 0 构建于 build/deps；系统无 libsodium-dev）。
SODIUM_PREFIX := ../build/deps
SODIUM_CFLAGS := -I$(SODIUM_PREFIX)/include
SODIUM_LIBS := -L$(SODIUM_PREFIX)/lib -Wl,-rpath,$(abspath $(SODIUM_PREFIX)/lib) -lsodium -lm

TESTS := $(patsubst test_%.c,bin/test_%,$(wildcard test_*.c))
# TSAN 并发测试与 ASan 互斥、需 pthread，排除出默认 make test 套件，
# 由 tsan target（独立 CFLAGS）构建/运行。
TESTS := $(filter-out bin/test_replay_shm_concurrent,$(TESTS))
TESTS += bin/test_quota

.PHONY: run
run: $(TESTS)
	@fail=0; \
	for t in $(TESTS); do \
		echo "=== $$t ==="; \
		./$$t || fail=1; \
	done; \
	exit $$fail

# test_replay_shm 用 #include 方式编译 mieru_replay_shm.c（内部可见性 +
# calloc/open/read 故障注入宏），不能再链接 CORE_SRCS 中的 mieru_replay_shm.c。
bin/test_replay_shm: override CORE_SRCS := $(filter-out ../src/mieru_replay_shm.c,$(CORE_SRCS))
# usession simulation observes private trees and injects allocation failures.
bin/test_usession: override CORE_SRCS := $(filter-out ../src/mieru_usession.c,$(CORE_SRCS))
bin/test_usession: ../src/mieru_usession.c ../src/mieru_usession.h ../src/mieru_useg.h

# packet tests observe cache, candidate order and session rejection snapshots.
bin/test_packet: override CORE_SRCS := $(filter-out ../src/mieru_packet.c ../src/mieru_usession.c,$(CORE_SRCS))
bin/test_packet: ../src/mieru_packet.c ../src/mieru_packet.h ../src/mieru_usession.c ../src/mieru_usession.h ../src/mieru_useg.h vectors/packet_vectors.c

# test_mux directly includes the generated static stream fixture. Linker
# wrappers let it inject independent wall/monotonic clocks while still calling
# the real replay implementation.
bin/test_mux: TEST_LDFLAGS := \
	-Wl,--wrap=time -Wl,--wrap=timespec_get \
	-Wl,--wrap=clock_gettime -Wl,--wrap=mieru_replay_shm_is_dup
bin/test_mux: vectors/stream_vectors.c vectors/vectors.h

# test_glue 编译 nginx 胶水层（模块 + egress_ngx）与 nginx 最小 stub，
# --wrap 固定时钟到黄金向量的 unix_sec（AEAD 密钥窗可复现），
# --wrap=getsockopt 用于注入 connect 的 SO_ERROR。stub 头目录优先，
# 使 <ngx_config.h> 等解析到 stub 而非真实 nginx。
bin/test_glue: TEST_LDFLAGS := \
	-Wl,--wrap=time -Wl,--wrap=timespec_get -Wl,--wrap=clock_gettime \
	-Wl,--wrap=getsockopt -Wl,--wrap=mieru_packet_input \
	-Wl,--wrap=mieru_usession_write
bin/test_glue: GLUE_SRCS := \
	../src/ngx_stream_mieru_module.c ../src/mieru_egress_ngx.c ../src/mieru_udp_ngx.c ../src/mieru_quota_ngx.c \
	nginx_stub/ngx_stub.c
bin/test_glue: ../src/ngx_stream_mieru_module.h ../src/mieru_packet.h ../src/mieru_usession.h
bin/test_glue: test_glue.c nginx_stub/ngx_stub.c nginx_stub/ngx_stub.h \
	nginx_stub/ngx_config.h nginx_stub/ngx_core.h nginx_stub/ngx_stream.h \
	$(GLUE_SRCS) $(CORE_SRCS) vectors/stream_vectors.c vectors/vectors.h | bin
	$(CC) $(CFLAGS) -Inginx_stub -I../src $(SODIUM_CFLAGS) -o $@ \
		test_glue.c $(GLUE_SRCS) $(CORE_SRCS) $(SODIUM_LIBS) $(TEST_LDFLAGS)

# Quota is libc-only; source inclusion provides allocation-failure injection.
bin/test_quota: unit/test_quota.c ../src/mieru_quota.c ../src/mieru_quota.h | bin
	$(CC) $(CFLAGS) -o $@ $<

bin/test_%: test_%.c $(CORE_SRCS) | bin
	$(CC) $(CFLAGS) $(SODIUM_CFLAGS) -o $@ $< $(CORE_SRCS) \
	    $(SODIUM_LIBS) $(TEST_LDFLAGS)

# E2E wire adapter links only the nginx-independent protocol implementation.
UDP_CODEC_SRCS := $(filter-out ../src/ngx_stream_mieru_module.c ../src/mieru_egress_ngx.c ../src/mieru_udp_ngx.c ../src/mieru_quota_ngx.c,$(wildcard ../src/*.c))
bin/udp_codec: e2e/udp_codec.c $(UDP_CODEC_SRCS) $(wildcard ../src/*.h) | bin
	$(CC) $(CFLAGS) -I../src $(SODIUM_CFLAGS) -o $@ $< $(UDP_CODEC_SRCS) $(SODIUM_LIBS)

bin:
	mkdir -p bin

# TSAN 套件（独立于默认 make test，与 ASan 互斥：-fsanitize=thread）。
# tsan-noop 用 no-op 锁构建同一测试，红绿有效性验证——必须 FAIL（证明
# 测试对锁真实生效敏感），不属回归套件，单独手动运行。
TSAN_CFLAGS := -Wall -Wextra -Werror -std=c11 -g -O1 -fsanitize=thread -pthread

.PHONY: tsan tsan-noop
tsan: bin/test_replay_shm_concurrent
	./bin/test_replay_shm_concurrent

bin/test_replay_shm_concurrent: test_replay_shm_concurrent.c ../src/mieru_replay_shm.c ../src/mieru_replay_shm.h | bin
	$(CC) $(TSAN_CFLAGS) -I../src -o $@ test_replay_shm_concurrent.c

tsan-noop: bin/test_replay_shm_concurrent_noop
	./bin/test_replay_shm_concurrent_noop

bin/test_replay_shm_concurrent_noop: test_replay_shm_concurrent.c ../src/mieru_replay_shm.c ../src/mieru_replay_shm.h | bin
	$(CC) $(TSAN_CFLAGS) -DMIERU_REPLAY_CONC_NOOP_LOCKS=1 -I../src -o $@ test_replay_shm_concurrent.c

.PHONY: clean
clean:
	rm -rf bin
