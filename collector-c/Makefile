CC      ?= gcc
CFLAGS  := -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -std=c11 -Iinclude
LDFLAGS :=

SRCS := \
	src/main.c \
	src/sha256.c \
	src/safe_io.c \
	src/sandbox.c \
	src/impact_ledger.c \
	src/collect_volatile.c \
	src/collect_files.c \
	src/crossview.c \
	src/tar_stream.c

BIN        := bin/toolkit-collect
BIN_STATIC := bin/toolkit-collect-static

BENCH_SRC    := bench/bench_syscalls.c
BENCH_BIN    := bench/bench_syscalls
BENCH_STATIC := bench/bench_syscalls_static

PTRACE_BIN   := bin/ptrace_write_audit
PRELOAD_SO   := bin/fake_l3_preload.so
DELPROBE_BIN := bin/deleted_probe

.PHONY: all static bench bench-static run-bench test-helpers clean

all: $(BIN)

static: $(BIN_STATIC)

$(BIN): $(SRCS) include/toolkit.h
	@mkdir -p bin
	$(CC) $(CFLAGS) $(SRCS) -o $@ $(LDFLAGS)

$(BIN_STATIC): $(SRCS) include/toolkit.h
	@mkdir -p bin
	$(CC) $(CFLAGS) -static $(SRCS) -o $@ $(LDFLAGS)

bench: $(BENCH_BIN)

$(BENCH_BIN): $(BENCH_SRC)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

bench-static: $(BENCH_STATIC)

$(BENCH_STATIC): $(BENCH_SRC)
	$(CC) $(CFLAGS) -static $< -o $@ $(LDFLAGS)

run-bench: $(BENCH_BIN)
	./$(BENCH_BIN)

test-helpers: $(PTRACE_BIN) $(PRELOAD_SO) $(DELPROBE_BIN)

$(PTRACE_BIN): tests/ptrace_write_audit.c
	@mkdir -p bin
	$(CC) $(CFLAGS) -static $< -o $@

$(PRELOAD_SO): tests/fake_l3_preload.c
	@mkdir -p bin
	$(CC) -O2 -Wall -Wextra -Werror -fPIC -shared $< -o $@ -ldl

$(DELPROBE_BIN): tests/deleted_probe.c
	@mkdir -p bin
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -rf bin $(BENCH_BIN) $(BENCH_STATIC)
