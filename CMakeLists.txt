# SPDX-License-Identifier: GPL-2.0
#
# CMakeLists.txt - Build configuration for SLM Kernel Project
#
# This file configures the build system for all components:
# - Kernel modules
# - eBPF programs
# - User-space daemon (C++ components)
# - Tests
#
# Usage:
#   mkdir build && cd build
#   cmake ../
#   make
#
# Author: SLM Kernel Team
# License: GPL v2
# Version: 1.0

cmake_minimum_required(VERSION 3.18)
project(SLM_KERNEL LANGUAGES C CXX ASM)

# ============================================================================
# Version Information
# ============================================================================

set(PROJECT_VERSION_MAJOR 1)
set(PROJECT_VERSION_MINOR 0)
set(PROJECT_VERSION_PATCH 0)
set(PROJECT_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}")

# ============================================================================
# Build Options
# ============================================================================

option(BUILD_TESTS "Build test programs" ON)
option(BUILD_DOCS "Build documentation" OFF)
option(BUILD_PYTHON_BINDINGS "Build Python bindings for guardrail" ON)
option(BUILD_KERNEL_MODULES "Build kernel modules" ON)
option(BUILD_EBPF "Build eBPF programs" ON)

# Installation paths
set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "Installation prefix")
set(INstallPrefix "${CMAKE_INSTALL_PREFIX}")

# ============================================================================
# Compiler Flags
# ============================================================================

# C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Debug/Release settings
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-g -O0 -DDEBUG)
else()
    add_compile_options(-O3 -DNDEBUG)
endif()

# Warning flags
add_compile_options(
    -Wall
    -Wextra
    -Wpedantic
    -Werror=return-type
    -Werror=unused-parameter
)

# ============================================================================
# Find Packages
# ============================================================================

# Threads (required)
find_package(Threads REQUIRED)

# Python (for bindings)
find_package(Python3 COMPONENTS Interpreter Development QUIET)

# ============================================================================
# Kernel Module Configuration
# ============================================================================

if(BUILD_KERNEL_MODULES)
    # Kernel source directory
    set(KERNEL_DIR "/lib/modules/${CMAKE_SYSTEM_VERSION}/build" CACHE PATH "Kernel build directory")
    
    if(NOT EXISTS "${KERNEL_DIR}")
        message(WARNING "Kernel headers not found at ${KERNEL_DIR}. Kernel module build will be skipped.")
        set(BUILD_KERNEL_MODULES OFF)
    endif()
endif()

# ============================================================================
# eBPF Configuration
# ============================================================================

if(BUILD_EBPF)
    # Check for clang
    find_program(CLANG_EXECUTABLE clang REQUIRED)
    
    # Check for bpftool
    find_program(BPFTOOL_EXECUTABLE bpftool QUIET)
    if(NOT BPFTOOL_EXECUTABLE)
        message(STATUS "bpftool not found. eBPF tools will be skipped.")
    endif()
endif()

# ============================================================================
# Subdirectories
# ============================================================================

# Daemon C++ components
add_subdirectory(daemon)

# Tests
if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Documentation
if(BUILD_DOCS)
    add_subdirectory(docs)
endif()

# ============================================================================
# Kernel Module Target (External Make)
# ============================================================================

if(BUILD_KERNEL_MODULES)
    # Create a custom target for kernel modules
    # These are built with the kernel build system, not CMake
    add_custom_target(kernel_modules
        COMMAND ${CMAKE_MAKE_PROGRAM} -C ${CMAKE_SOURCE_DIR}/kernel_module KDIR=${KERNEL_DIR}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/kernel_module
        COMMENT "Building kernel modules..."
    )
endif()

# ============================================================================
# eBPF Target (External Make)
# ============================================================================

if(BUILD_EBPF AND BPFTOOL_EXECUTABLE)
    add_custom_target(ebpf_programs
        COMMAND ${CMAKE_MAKE_PROGRAM} -C ${CMAKE_SOURCE_DIR}/ebpf
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/ebpf
        COMMENT "Building eBPF programs..."
    )
endif()

# ============================================================================
# Installation
# ============================================================================

# Kernel modules
install(DIRECTORY kernel_module/
    DESTINATION lib/modules/${CMAKE_SYSTEM_VERSION}/extra/slm
    FILES_MATCHING PATTERN "*.ko"
)

# User-space daemon
install(TARGETS slmd_guardrail slmd
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

# Python scripts
install(PROGRAMS daemon/slmd.py
    DESTINATION bin
    RENAME slmd
)

# Configuration files
install(FILES config/slmd.service
    DESTINATION lib/systemd/system
)
install(FILES config/sysctl-safe.conf
    DESTINATION etc/sysctl.d
)
install(PROGRAMS config/setup_slm_cpuset.sh
    DESTINATION lib/slm
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
)

# Documentation
install(FILES docs/ARCHITECTURE.md docs/QUICKSTART.md docs/TROUBLESHOOTING.md
    DESTINATION share/doc/slm
)

# Models directory
install(DIRECTORY models/
    DESTINATION var/lib/slm/models
    PATTERN "README.md" EXCLUDE
)

# ============================================================================
# Export
# ============================================================================

export(TARGETS slmd_guardrail slmd
    FILE "${CMAKE_BINARY_DIR}/SLMExports.cmake"
)

# ============================================================================
# Summary
# ============================================================================

message(STATUS "")
message(STATUS "=== SLM Kernel Build Configuration ===")
message(STATUS "Version: ${PROJECT_VERSION}")
message(STATUS "Install prefix: ${CMAKE_INSTALL_PREFIX}")
message(STATUS "")
message(STATUS "Build options:")
message(STATUS "  Kernel modules: ${BUILD_KERNEL_MODULES}")
message(STATUS "  eBPF programs: ${BUILD_EBPF}")
message(STATUS "  Python bindings: ${BUILD_PYTHON_BINDINGS}")
message(STATUS "  Tests: ${BUILD_TESTS}")
message(STATUS "  Documentation: ${BUILD_DOCS}")
message(STATUS "")
message(STATUS "To build, run:")
message(STATUS "  mkdir build && cd build")
message(STATUS "  cmake ..")
message(STATUS "  make")
message(STATUS "")
