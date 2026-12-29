# SPDX-License-Identifier: GPL-2.0
KDIR         ?= /lib/modules/$(shell uname -r)/build
PWD          := $(shell pwd)
BUILD        := $(PWD)/build
RUNTIME_DIR  ?= $(abspath $(PWD)/../../../../runtime)
RUNTIME_SYM  := $(RUNTIME_DIR)/build/core/Module.symvers

.PHONY: all clean

all:
	@if [ ! -f "$(RUNTIME_SYM)" ]; then \
		echo "[kflex_stream_hook] Building runtime first ..."; \
		$(MAKE) -C "$(RUNTIME_DIR)" core; \
	fi
	@mkdir -p "$(BUILD)"
	$(MAKE) -C "$(KDIR)" M="$(PWD)" MO="$(BUILD)" \
		RUNTIME_INC="$(RUNTIME_DIR)/include" \
		KBUILD_EXTRA_SYMBOLS="$(RUNTIME_SYM)" modules

clean:
	rm -rf "$(BUILD)"
