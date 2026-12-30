# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

# The Bo front end and the console embed files in C++26 translation units.
# Keep the probe local so it cannot change the standard of other targets.
include(CheckCXXSourceCompiles)
block()
    set(CMAKE_CXX_STANDARD 26)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/embed_probe.txt" "ab")
    check_cxx_source_compiles("
static const unsigned char probe[] = {
#embed \"${CMAKE_CURRENT_BINARY_DIR}/embed_probe.txt\"
};
static_assert(sizeof probe == 2);
int main() {}" KANHE_HAVE_EMBED)
endblock()

# Without #embed, each input has its own build rule. Editing a screen or
# a language pack updates just that byte list, without reconfiguring CMake.
function(kanhe_byte_list target source output)
    set(writer "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/WriteByteList.cmake")
    add_custom_command(OUTPUT "${output}"
        COMMAND "${CMAKE_COMMAND}" "-DINPUT=${source}" "-DOUTPUT=${output}" -P "${writer}"
        DEPENDS "${source}" "${writer}"
        COMMENT "Embedding ${source}"
        VERBATIM)
    target_sources("${target}" PRIVATE "${output}")
endfunction()
