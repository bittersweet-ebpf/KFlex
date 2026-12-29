# SPDX-License-Identifier: GPL-2.0
KDIR           ?= /lib/modules/$(shell uname -r)/build
PWD            := $(shell pwd)
BUILD          := $(PWD)/build
HOOK_DIR       := $(PWD)/hook
RUNTIME_DIR    ?= $(abspath $(PWD)/../../../runtime)
RUNTIME_SYM    := $(RUNTIME_DIR)/build/core/Module.symvers
RUNTIME_KO     := $(RUNTIME_DIR)/build/core/aegean_rt.ko
HOOK_KO        := $(HOOK_DIR)/build/kflex_stream_hook.ko
POLICY_KO      := $(BUILD)/redis_aegean.ko

PORT ?= 6379

.PHONY: all hook policy clean load unload stats status

all: hook policy

hook:
	$(MAKE) -C "$(HOOK_DIR)" all

policy: hook
	@if [ ! -f "$(RUNTIME_SYM)" ]; then \
		echo "[redis_aegean] Building runtime first ..."; \
		$(MAKE) -C "$(RUNTIME_DIR)" core; \
	fi
	@mkdir -p "$(BUILD)"
	$(MAKE) -C "$(KDIR)" M="$(PWD)" MO="$(BUILD)" \
		RUNTIME_INC="$(RUNTIME_DIR)/include" \
		KBUILD_EXTRA_SYMBOLS="$(RUNTIME_SYM)" modules

clean:
	$(MAKE) -C "$(HOOK_DIR)" clean
	rm -rf "$(BUILD)"

load: all
	@if ! lsmod | awk '{print $$1}' | grep -qx aegean_rt; then \
		sudo insmod "$(RUNTIME_KO)"; \
	fi
	@if ! lsmod | awk '{print $$1}' | grep -qx kflex_stream_hook; then \
		sudo insmod "$(HOOK_KO)"; \
	fi
	@if lsmod | awk '{print $$1}' | grep -qx redis_aegean; then \
		echo "[redis_aegean] already loaded"; \
	else \
		sudo insmod "$(POLICY_KO)" port="$(PORT)"; \
		echo "[redis_aegean] loaded on TCP port $(PORT)"; \
	fi

unload:
	@if lsmod | awk '{print $$1}' | grep -qx redis_aegean; then \
		sudo rmmod redis_aegean; \
		echo "[redis_aegean] unloaded"; \
	else \
		echo "[redis_aegean] not loaded"; \
	fi
	@if lsmod | awk '{print $$1}' | grep -qx kflex_stream_hook; then \
		sudo rmmod kflex_stream_hook; \
		echo "[kflex_stream_hook] unloaded"; \
	fi

stats:
	@sudo cat /sys/kernel/debug/aegean_redis/stats

status:
	@sudo cat /sys/kernel/debug/aegean_rt/status
	@echo ""
	@sudo cat /sys/kernel/debug/aegean_redis/stats 2>/dev/null || echo "[redis_aegean] not loaded"
