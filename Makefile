CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Iinclude
LDFLAGS ?= -l:libssl.so.3 -l:libcrypto.so.3

ifeq ($(ASAN),1)
BUILD := build-asan
CFLAGS += -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS += -fsanitize=address,undefined
else
BUILD := build
endif

CFLAGS += -D_GNU_SOURCE

LIB_SRCS := src/util.c src/tls.c src/store.c src/queue.c src/smtp.c src/imap.c src/imap_fetch.c src/imap_search.c src/server.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD)/%.o,$(LIB_SRCS))
ALL_OBJS := $(LIB_OBJS) $(BUILD)/main.o

.PHONY: all clean test fuzz bench

all: mailvault

mailvault: $(ALL_OBJS)
	$(CC) $(CFLAGS) $(ALL_OBJS) -o mailvault $(LDFLAGS)

$(BUILD)/%.o: src/%.c include/mailvault.h src/mv_internal.h src/tls.h src/imap_internal.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/test_mailvault: tests/test_mailvault.c $(LIB_OBJS) | $(BUILD)
	$(CC) $(CFLAGS) tests/test_mailvault.c $(LIB_OBJS) -o $@ $(LDFLAGS)

$(BUILD)/test_fuzz: tests/test_fuzz.c $(LIB_OBJS) | $(BUILD)
	$(CC) $(CFLAGS) tests/test_fuzz.c $(LIB_OBJS) -o $@ $(LDFLAGS)

test: mailvault $(BUILD)/test_mailvault
	./$(BUILD)/test_mailvault
	bash tests/integration.sh ./mailvault

fuzz: $(BUILD)/test_fuzz
	./$(BUILD)/test_fuzz 400

bench: mailvault
	python3 tests/bench.py ./mailvault

clean:
	rm -rf build build-asan mailvault
