# Build Redis GET-cache eBPF baseline and the kTLS socket-hook module.
# Stock 7.3 rejects sockmap on TLS ULP sockets, so the live kTLS path
# loads redis_ktls.ko.
CLANG ?= clang
CC    ?= gcc
KDIR  ?= /lib/modules/$(shell uname -r)/build
PWD   := $(shell pwd)
BUILD := $(PWD)/build

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 \
	-Wall -Wno-unused-value -Wno-pointer-sign \
	-Wno-compare-distinct-pointer-types \
	-Wno-address-of-packed-member

CFLAGS  := -O2 -g -Wall -I. $(shell pkg-config --cflags libbpf)
LDFLAGS := $(shell pkg-config --libs libbpf) -lelf -lz

.PHONY: all clean

all: redis_cache redis_kern.o ktls

redis_kern.o: redis_kern.c redis_cache.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

redis_cache: redis_user.c redis_cache.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

ktls:
	@mkdir -p "$(BUILD)"
	$(MAKE) -C "$(KDIR)" M="$(PWD)" MO="$(BUILD)" modules

clean:
	rm -f redis_cache redis_kern.o redis_kern.ll
	rm -rf "$(BUILD)"
