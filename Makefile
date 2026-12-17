CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Iinclude
LDFLAGS ?= -l:libssl.so.3 -l:libcrypto.so.3
all: mailvault
mailvault: src/server.c src/main.c include/mailvault.h
	$(CC) $(CFLAGS) src/server.c src/main.c -o mailvault $(LDFLAGS)
clean:
	rm -f mailvault
