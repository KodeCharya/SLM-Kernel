# SPDX-License-Identifier: GPL-2.0
#
# Makefile - Top-level build for SLM Kernel Project
#
# This Makefile provides convenient targets for building all project components:
# - Kernel modules
# - eBPF programs
# - User-space daemon
# - Documentation
# - Tests
#
# Usage:
#   make              # Build everything
#   make clean        # Clean all builds
#   make test         # Run tests
#   make install      # Install to system
#
# Author: SLM Kernel Team
# License: GPL v2
# Version: 1.0

.PHONY: all clean test install help kernel ebpf daemon docs

# Default target
all: kernel ebpf daemon

# ============================================================================
# Configuration
# ============================================================================

# Kernel source directory
KDIR ?= /lib/modules/$(shell uname -r)/build

# Installation prefix
PREFIX ?= /usr/local

# Build directory
BUILD_DIR ?= build

# ============================================================================
# Help
# ============================================================================

help:
	@echo "SLM Kernel - Build System"
	@echo ""
	@echo "Available targets:"
	@echo "  all       - Build all components (default)"
	@echo "  kernel    - Build kernel modules"
	@echo "  ebpf      - Build eBPF programs"
	@echo "  daemon    - Build user-space daemon"
	@echo "  docs      - Build documentation"
	@echo "  test      - Run tests"
	@echo "  install   - Install to system"
	@echo "  clean     - Remove all build artifacts"
	@echo "  help      - Show this help message"
	@echo ""
	@echo "Environment Variables:"
	@echo "  KDIR      - Kernel build directory"
	@echo "  PREFIX    - Installation prefix (default: /usr/local)"
	@echo "  BUILD_DIR - Build directory (default: build)"
	@echo ""
	@echo "Examples:"
	@echo "  make                    # Build everything"
	@echo "  make kernel             # Build kernel modules only"
	@echo "  make test               # Run tests"
	@echo "  make install PREFIX=/usr # Install to /usr"

# ============================================================================
# Kernel Modules
# ============================================================================

kernel:
	@echo "Building kernel modules..."
	@$(MAKE) -C kernel_module KDIR=$(KDIR)
	@echo "Kernel modules built successfully."

# ============================================================================
# eBPF Programs
# ============================================================================

ebpf:
	@echo "Building eBPF programs..."
	@$(MAKE) -C ebpf
	@echo "eBPF programs built successfully."

# ============================================================================
# User-space Daemon
# ============================================================================

daemon:
	@echo "Building user-space daemon..."
	@if [ -f daemon/CMakeLists.txt ]; then \
		mkdir -p $(BUILD_DIR); \
		cd $(BUILD_DIR) && cmake .. && make; \
	else \
		@echo "CMakeLists.txt not found in daemon directory."; \
		@echo "C++ daemon components will be skipped."; \
	fi
	@echo "Daemon build complete."

# ============================================================================
# Documentation
# ============================================================================

docs:
	@echo "Checking documentation..."
	@ls -la docs/*.md
	@echo "Documentation files present."

# ============================================================================
# Tests
# ============================================================================

test:
	@echo "Running tests..."
	@cd tests && python3 -m pytest test_guardrail.py -v || true
	@cd tests && python3 -m pytest test_ooda.py -v || true
	@cd tests && python3 -m pytest test_integration.py -v || true
	@echo "Tests complete."

test-unit: test

test-coverage:
	@echo "Running tests with coverage..."
	@cd tests && python3 -m pytest --cov=daemon --cov-report=html --cov-report=term || true

# ============================================================================
# Installation
# ============================================================================

install: all
	@echo "Installing SLM Kernel..."
	@mkdir -p $(DESTDIR)$(PREFIX)/bin
	@mkdir -p $(DESTDIR)$(PREFIX)/lib/modules/$(shell uname -r)/extra/slm
	@mkdir -p $(DESTDIR)/var/lib/slm/models
	@mkdir -p $(DESTDIR)/var/log/slm
	@mkdir -p $(DESTDIR)/etc/sysctl.d
	@mkdir -p $(DESTDIR)/lib/systemd/system
	@mkdir -p $(DESTDIR)/lib/slm

	@echo "Installing kernel modules..."
	@install -m 644 kernel_module/*.ko $(DESTDIR)$(PREFIX)/lib/modules/$(shell uname -r)/extra/slm/ 2>/dev/null || true

	@echo "Installing daemon..."
	@install -m 755 daemon/slmd.py $(DESTDIR)$(PREFIX)/bin/slmd
	@install -m 644 daemon/requirements.txt $(DESTDIR)$(PREFIX)/bin/slmd-requirements.txt

	@echo "Installing configuration..."
	@install -m 644 config/sysctl-safe.conf $(DESTDIR)/etc/sysctl.d/99-slm-safe.conf
	@install -m 644 config/slmd.service $(DESTDIR)/lib/systemd/system/slmd.service
	@install -m 755 config/setup_slm_cpuset.sh $(DESTDIR)/lib/slm/setup_slm_cpuset.sh

	@echo "Installing documentation..."
	@mkdir -p $(DESTDIR)$(PREFIX)/share/doc/slm
	@install -m 644 docs/*.md $(DESTDIR)$(PREFIX)/share/doc/slm/

	@echo "SLM Kernel installed successfully."
	@echo ""
	@echo "Next steps:"
	@echo "  1. Load kernel modules: insmod $(PREFIX)/lib/modules/.../k_slm_bridge.ko"
	@echo "  2. Setup CPU isolation: $(DESTDIR)/lib/slm/setup_slm_cpuset.sh --setup"
	@echo "  3. Start daemon: systemctl start slmd"

# ============================================================================
# Loading/Unloading
# ============================================================================

load: kernel
	@echo "Loading kernel modules..."
	@sudo insmod kernel_module/k_slm_bridge.ko
	@sudo insmod kernel_module/k_slm_reserve.ko
	@echo "Modules loaded."

unload:
	@echo "Unloading kernel modules..."
	@sudo rmmod k_slm_reserve 2>/dev/null || true
	@sudo rmmod k_slm_bridge 2>/dev/null || true
	@echo "Modules unloaded."

load-ebpf: ebpf
	@echo "Loading eBPF programs..."
	@sudo make -C ebpf load
	@echo "eBPF programs loaded."

unload-ebpf:
	@echo "Unloading eBPF programs..."
	@sudo make -C ebpf unload
	@echo "eBPF programs unloaded."

# ============================================================================
# Cleanup
# ============================================================================

clean:
	@echo "Cleaning build artifacts..."
	@$(MAKE) -C kernel_module clean 2>/dev/null || true
	@$(MAKE) -C ebpf clean 2>/dev/null || true
	@rm -rf $(BUILD_DIR)
	@rm -rf tests/__pycache__ tests/*.pyc tests/.pytest_cache
	@rm -rf daemon/__pycache__ daemon/*.pyc daemon/*.so 2>/dev/null || true
	@find . -name "*.o" -delete 2>/dev/null || true
	@find . -name "*.ko" -delete 2>/dev/null || true
	@find . -name "*.mod.c" -delete 2>/dev/null || true
	@find . -name "*.symvers" -delete 2>/dev/null || true
	@find . -name ".tmp_versions" -type d -exec rm -rf {} + 2>/dev/null || true
	@echo "Clean complete."

# ============================================================================
# Development
# ============================================================================

dev-setup:
	@echo "Setting up development environment..."
	@pip3 install -r daemon/requirements.txt 2>/dev/null || true
	@pip3 install pytest pytest-cov black flake8 mypy 2>/dev/null || true
	@echo "Development environment ready."

format:
	@echo "Formatting code..."
	@black daemon/*.py tests/*.py 2>/dev/null || true
	@clang-format -i kernel_module/*.c kernel_module/*.h 2>/dev/null || true
	@clang-format -i ebpf/*.c 2>/dev/null || true
	@echo "Code formatted."

lint:
	@echo "Running linters..."
	@flake8 daemon/*.py tests/*.py 2>/dev/null || true
	@mypy daemon/*.py 2>/dev/null || true
	@echo "Linting complete."

# ============================================================================
# Docker
# ============================================================================

docker-build:
	@echo "Building Docker image..."
	@docker build -t slm-kernel .

docker-run:
	@echo "Running Docker container..."
	@docker run --privileged -v /lib/modules:/lib/modules:ro slm-kernel

# ============================================================================
# Release
# ============================================================================

release:
	@echo "Creating release..."
	@git tag -a v1.0.0 -m "Release v1.0.0"
	@git push origin v1.0.0
	@echo "Release v1.0.0 created."

# ============================================================================
# Dependencies
# ============================================================================

deps-debian:
	@echo "Installing dependencies (Debian/Ubuntu)..."
	@sudo apt-get update
	@sudo apt-get install -y \
		build-essential \
		linux-headers-$$(uname -r) \
		clang \
		llvm \
		bpftool \
		python3 \
		python3-pip \
		python3-dev \
		cmake

deps-rhel:
	@echo "Installing dependencies (RHEL/CentOS)..."
	@sudo yum groupinstall -y "Development Tools"
	@sudo yum install -y \
		kernel-devel \
		clang \
		llvm \
		python3 \
		python3-pip \
		python3-devel \
		cmake

# ============================================================================
# Documentation
# ============================================================================

.PHONY: deps-debian deps-rhel
