# SPDX-License-Identifier: GPL-2.0
#
# Makefile - Kernel module build wrapper
#
# This is a convenience wrapper that delegates to the kernel build system.
# Use this Makefile directly or include it from the top-level build.

# Module name
MODULE_NAME := k_slm_bridge

# Kernel build directory
KDIR ?= /lib/modules/$(shell uname -r)/build

# Current directory
PWD := $(shell pwd)

# Build target
.PHONY: all modules clean install

all modules:
	@echo "Building SLM Kernel Modules from $(PWD)"
	@$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	@echo "Cleaning SLM Kernel Modules from $(PWD)"
	@$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	@echo "Installing SLM Kernel Modules"
	@$(MAKE) -C $(KDIR) M=$(PWD) modules_install

# Debug target - build with debug symbols
debug: KBUILD_CFLAGS += -g -DDEBUG
debug: all

# Out-of-tree build
out-of-tree:
	@mkdir -p build
	@cd build && cmake -DKERNEL_DIR=/lib/modules/$(shell uname -r)/build ..
	@$(MAKE) -C build
