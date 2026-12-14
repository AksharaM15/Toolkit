CC      ?= gcc
CFLAGS  := -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -std=c11
LDFLAGS :=

BENCH_SRC := bench/bench_syscalls.c
BENCH_BIN := bench/bench_syscalls
BENCH_STATIC := bench/bench_syscalls_static

.PHONY: all bench bench-static run-bench clean

all: bench

bench: $(BENCH_BIN)

$(BENCH_BIN): $(BENCH_SRC)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

bench-static: $(BENCH_STATIC)

$(BENCH_STATIC): $(BENCH_SRC)
	$(CC) $(CFLAGS) -static $< -o $@ $(LDFLAGS)

run-bench: $(BENCH_BIN)
	./$(BENCH_BIN)

clean:
	rm -f $(BENCH_BIN) $(BENCH_STATIC)
