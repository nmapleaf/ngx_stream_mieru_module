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

bin/test_%: test_%.c $(CORE_SRCS) | bin
	$(CC) $(CFLAGS) $(SODIUM_CFLAGS) -o $@ $< $(CORE_SRCS) $(SODIUM_LIBS)

bin:
	mkdir -p bin

.PHONY: clean
clean:
	rm -rf bin
