cmake_minimum_required(VERSION 3.20)
project(whisky_ntmm LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(KDIR "" CACHE PATH "Configured Linux kernel build directory")
if(NOT KDIR)
    execute_process(
            COMMAND uname -r
            OUTPUT_VARIABLE WHISKY_KERNEL_RELEASE
            OUTPUT_STRIP_TRAILING_WHITESPACE
            COMMAND_ERROR_IS_FATAL ANY
    )
    set(KDIR "/lib/modules/${WHISKY_KERNEL_RELEASE}/build" CACHE PATH
            "Configured Linux kernel build directory" FORCE)
endif()
find_program(WHISKY_KBUILD_MAKE NAMES gmake make REQUIRED)

# 1. Actual Kbuild compilation
add_custom_target(whisky_ntmm ALL
        COMMAND "${WHISKY_KBUILD_MAKE}" -C "${KDIR}" "M=${CMAKE_CURRENT_SOURCE_DIR}" modules
        BYPRODUCTS "${CMAKE_CURRENT_SOURCE_DIR}/whisky_ntmm.ko"
        SOURCES whisky_ntmm_core.c whisky_ntmm.h Makefile
        USES_TERMINAL
        VERBATIM
)

add_custom_target(whisky_ntmm_clean
        COMMAND "${WHISKY_KBUILD_MAKE}" -C "${KDIR}" "M=${CMAKE_CURRENT_SOURCE_DIR}" clean
        USES_TERMINAL
        VERBATIM
)

# 2. Kernel code model for CLion / clangd indexing only
# Query compiler's built-in header path (needed when -nostdinc is used)
execute_process(
        COMMAND "${CMAKE_C_COMPILER}" -print-file-name=include
        OUTPUT_VARIABLE COMPILER_BUILTIN_INCLUDE
        OUTPUT_STRIP_TRAILING_WHITESPACE
)

add_library(whisky_ntmm_index OBJECT EXCLUDE_FROM_ALL
        whisky_ntmm_core.c
        whisky_seh.c
        whisky_ntmm.h
        whisky_seh.h
)

target_include_directories(whisky_ntmm_index SYSTEM PRIVATE
        "${COMPILER_BUILTIN_INCLUDE}"
        "${KDIR}/arch/x86/include"
        "${KDIR}/arch/x86/include/generated"
        "${KDIR}/include"
        "${KDIR}/arch/x86/include/uapi"
        "${KDIR}/arch/x86/include/generated/uapi"
        "${KDIR}/include/uapi"
        "${KDIR}/include/generated/uapi"
)

target_include_directories(whisky_ntmm_index PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_definitions(whisky_ntmm_index PRIVATE
        __KERNEL__
        MODULE
        KBUILD_MODNAME="whisky_ntmm"
        KBUILD_BASENAME="whisky_ntmm"
)

target_compile_options(whisky_ntmm_index PRIVATE
        -nostdinc
        -m64
        -mno-red-zone
        -fno-strict-aliasing
        -Wno-incompatible-pointer-types
        -Wno-int-conversion
        "SHELL:-include ${KDIR}/include/linux/compiler-version.h"
        "SHELL:-include ${KDIR}/include/linux/kconfig.h"
        "SHELL:-include ${KDIR}/include/linux/compiler_types.h"
)

# 3. User-space test executables (cleanly isolated from __KERNEL__)
set(THREADS_PREFER_PTHREAD_FLAG TRUE)
find_package(Threads REQUIRED)

foreach(test IN ITEMS probe_test nt_dispatch_test pe_loader_test)
    add_executable(${test} "${test}.c")
    target_include_directories(${test} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_options(${test} PRIVATE -O2 -Wall -Wextra)
endforeach()

target_link_libraries(nt_dispatch_test PRIVATE Threads::Threads)

# Preserve Makefile hyphenated test target names
add_custom_target(probe-test DEPENDS probe_test)
add_custom_target(nt-dispatch-test DEPENDS nt_dispatch_test)
add_custom_target(pe-loader-test DEPENDS pe_loader_test)
