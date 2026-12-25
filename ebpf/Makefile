# Build Redis TCP GET-cache eBPF baseline against system libbpf.
CLANG ?= clang
CC    ?= gcc

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 \
	-Wall -Wno-unused-value -Wno-pointer-sign \
	-Wno-compare-distinct-pointer-types \
	-Wno-address-of-packed-member

CFLAGS  := -O2 -g -Wall -I. $(shell pkg-config --cflags libbpf)
LDFLAGS := $(shell pkg-config --libs libbpf) -lelf -lz

.PHONY: all clean

all: redis_cache redis_kern.o

redis_kern.o: redis_kern.c redis_cache.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

redis_cache: redis_user.c redis_cache.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f redis_cache redis_kern.o redis_kern.ll
