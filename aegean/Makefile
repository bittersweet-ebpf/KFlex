# SPDX-License-Identifier: GPL-2.0
KDIR           ?= /lib/modules/$(shell uname -r)/build
PWD            := $(shell pwd)
BUILD          := $(PWD)/build
AEGEAN_DIR     ?= $(abspath $(PWD)/../../../aegean)
AEGEAN_SYM     := $(AEGEAN_DIR)/build/core/Module.symvers

PORT ?= 6379

.PHONY: all clean load unload stats status

all:
	@if [ ! -f "$(AEGEAN_SYM)" ]; then \
		echo "[redis_aegean] Building aegean.ko first ..."; \
		$(MAKE) -C "$(AEGEAN_DIR)" core; \
	fi
	@mkdir -p "$(BUILD)"
	$(MAKE) -C "$(KDIR)" M="$(PWD)" MO="$(BUILD)" \
		AEGEAN_INC="$(AEGEAN_DIR)/include" \
		KBUILD_EXTRA_SYMBOLS="$(AEGEAN_SYM)" modules

clean:
	rm -rf "$(BUILD)"

load: all
	@if ! lsmod | awk '{print $$1}' | grep -qx aegean; then \
		sudo insmod "$(AEGEAN_DIR)/build/core/aegean.ko"; \
	fi
	@if ! lsmod | awk '{print $$1}' | grep -qx aegean_net; then \
		sudo insmod "$(AEGEAN_DIR)/build/core/aegean_net.ko"; \
	fi
	@if lsmod | awk '{print $$1}' | grep -qx redis_aegean; then \
		echo "[redis_aegean] already loaded"; \
	else \
		sudo insmod "$(BUILD)/redis_aegean.ko" port="$(PORT)"; \
		echo "[redis_aegean] loaded on TCP port $(PORT)"; \
	fi

unload:
	@if lsmod | awk '{print $$1}' | grep -qx redis_aegean; then \
		sudo rmmod redis_aegean; \
		echo "[redis_aegean] unloaded"; \
	else \
		echo "[redis_aegean] not loaded"; \
	fi

stats:
	@sudo cat /sys/kernel/debug/aegean_redis/stats

status:
	@sudo cat /sys/kernel/debug/aegean/status
	@echo ""
	@sudo cat /sys/kernel/debug/aegean_redis/stats 2>/dev/null || echo "[redis_aegean] not loaded"
