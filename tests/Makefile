CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -std=c11 -g
CORE_SRCS ?=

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
	$(CC) $(CFLAGS) -o $@ $< $(CORE_SRCS)

bin:
	mkdir -p bin

.PHONY: clean
clean:
	rm -rf bin
