# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

include_guard(GLOBAL)

# A deployment target, never a free-form compiler option. In particular,
# Xeon 6 P-cores and E-cores have different instruction sets.
function(kanhe_select_cpu)
    set(x86
        epyc-7002=znver2 epyc-7003=znver3 epyc-9004=znver4 epyc-9005=znver5
        xeon-haswell=haswell xeon-broadwell=broadwell
        xeon-skylake=skylake-avx512 xeon-gold-6138=skylake-avx512
        xeon-cascade-lake=cascadelake xeon-cooper-lake=cooperlake
        xeon-ice-lake=icelake-server xeon-sapphire-rapids=sapphirerapids
        xeon-emerald-rapids=emeraldrapids xeon-granite-rapids=graniterapids
        xeon-sierra-forest=sierraforest)
    set(arm_arch armv8-a armv8.2-a armv9-a)
    set(arm_cpu cortex-a72 cortex-a76 neoverse-n1 neoverse-n2
        neoverse-v1 neoverse-v2 neoverse-v3 apple-m1 apple-m2 apple-m3 apple-m4 apple-m5)
    set(names ${x86})
    list(TRANSFORM names REPLACE "=.*$" "")
    set(profiles portable native ${names} ${arm_arch} ${arm_cpu})
    set(KANHE_CPU "portable" CACHE STRING "CPU target for Kanhe C++ code. Named targets may require newer instructions.")
    set_property(CACHE KANHE_CPU PROPERTY STRINGS ${profiles})
    set(KANHE_CPU_FLAG "" PARENT_SCOPE)
    if(KANHE_CPU STREQUAL "portable")
        return()
    endif()
    if(NOT KANHE_CPU IN_LIST profiles)
        list(JOIN profiles ", " choices)
        message(FATAL_ERROR "Unknown KANHE_CPU '${KANHE_CPU}'. Choose from ${choices}.")
    endif()
    list(LENGTH CMAKE_OSX_ARCHITECTURES slices)
    if(EMSCRIPTEN OR slices GREATER 1 OR CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
        message(FATAL_ERROR "KANHE_CPU=${KANHE_CPU} requires one native GCC or Clang target. Use portable.")
    endif()

    if(KANHE_CPU STREQUAL "native")
        if(CMAKE_CROSSCOMPILING)
            message(FATAL_ERROR "KANHE_CPU=native cannot be used when cross-compiling. Name the target CPU.")
        endif()
        string(TOLOWER "${CMAKE_HOST_SYSTEM_PROCESSOR}" host)
        if(host MATCHES "^(amd64|x86_64)$")
            set(arch __x86_64__)
            set(flag -march=native)
        elseif(host MATCHES "^(aarch64|arm64)$")
            set(arch __aarch64__)
            set(flag -mcpu=native)
        else()
            message(FATAL_ERROR "KANHE_CPU=native requires an x86-64 or AArch64 host. Use portable.")
        endif()
    elseif(KANHE_CPU IN_LIST names)
        set(arch __x86_64__)
        list(FIND names "${KANHE_CPU}" index)
        list(GET x86 ${index} pair)
        string(REGEX REPLACE "^.*=" "-march=" flag "${pair}")
    else()
        set(arch __aarch64__)
        if(KANHE_CPU IN_LIST arm_arch)
            set(flag "-march=${KANHE_CPU}")
        else()
            set(flag "-mcpu=${KANHE_CPU}")
        endif()
    endif()

    # Check the actual compiler target, which can differ from the host.
    # Never execute target code or cache a result across profile changes.
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    try_compile(supported
        SOURCE_FROM_CONTENT cpu.cpp "
            #if !defined(${arch})
            #error Wrong CPU architecture
            #endif
            static_assert(sizeof(void*) == 8, \"A 64-bit target is required\");"
        NO_CACHE
        COMPILE_DEFINITIONS "${flag}" -Werror
        OUTPUT_VARIABLE diagnostics)
    if(NOT supported)
        message(FATAL_ERROR "KANHE_CPU=${KANHE_CPU} (${flag}) is unsupported for this compiler or target. "
            "Choose a matching toolchain or use portable.\n${diagnostics}")
    endif()
    message(STATUS "Kanhe CPU target: ${KANHE_CPU} (${flag}). Check the deployment CPU before running.")
    set(KANHE_CPU_FLAG "${flag}" PARENT_SCOPE)
endfunction()

kanhe_select_cpu()
