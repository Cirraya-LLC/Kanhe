# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

# The web console's server side (C++26): the page's files, compiled into the
# binary, the headers every answer carries, and the Host and Origin checks.
# The node serves it beside its API through a hook (ApiOptions::console), so
# the node does not depend on this library.
add_library(kanhe_console
    src/console.cpp
    src/web_assets.cpp
    src/passkeys.cpp
    src/sessions.cpp
    src/users.cpp
    src/views.cpp
    src/keystore.cpp
    src/unlock.cpp
    src/approve.cpp
    src/setup.cpp
    src/deferred.cpp
    src/recover.cpp
    src/settings.cpp
    src/kinds.cpp
    src/documents.cpp
    src/access.cpp
    src/exchange.cpp
    src/instances.cpp
    src/parties.cpp
    src/things.cpp
    src/search.cpp
    src/rules.cpp
    src/witnessing.cpp
    src/relaying.cpp
    src/people.cpp
    src/permissions.cpp
    src/activity.cpp
    src/qr.cpp
    src/certificates.cpp
    src/certifying.cpp
    src/claiming.cpp
    src/automation.cpp
    src/backups.cpp
    src/storage.cpp
    src/provenance.cpp
    src/approvals.cpp
    src/long_term.cpp
    src/ranges.cpp
    src/archives.cpp
    src/projects.cpp
    src/project_validation.cpp
    src/project_routes.cpp
    src/project_schedule.cpp)
add_library(kanhe::console ALIAS kanhe_console)
target_include_directories(kanhe_console PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(kanhe_console
    PUBLIC kanhe::client kanhe::bo_front kanhe::node kanhe::search
           nlohmann_json::nlohmann_json
    PRIVATE kanhe_qrcodegen)
target_compile_features(kanhe_console PUBLIC cxx_std_26)
kanhe_target_defaults(kanhe_console)

# Only explicitly listed files can be served. Check the directory as well,
# so an omitted module fails the build instead of a later visit to a page.
set(web_root "${CMAKE_CURRENT_SOURCE_DIR}/web")
set(manifest "${CMAKE_CURRENT_SOURCE_DIR}/web-files.txt")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${manifest}")
file(STRINGS "${manifest}" web_files REGEX "^[^#]")
file(GLOB_RECURSE unlisted RELATIVE "${web_root}" CONFIGURE_DEPENDS "${web_root}/*")
list(FILTER unlisted EXCLUDE REGEX "(^|/)[.]|~$|[.]swp$")
foreach(path IN LISTS web_files)
    if(NOT path IN_LIST unlisted)
        message(FATAL_ERROR "Missing or duplicate console file in web-files.txt: ${path}")
    endif()
    if(path MATCHES "^(api|wasm)/" OR IS_SYMLINK "${web_root}/${path}")
        message(FATAL_ERROR "Reserved path or symbolic link in web-files.txt: ${path}")
    endif()
    list(REMOVE_ITEM unlisted "${path}")
endforeach()
if(unlisted)
    message(FATAL_ERROR "Console files missing from web-files.txt: ${unlisted}")
endif()
if(NOT "index.html" IN_LIST web_files)
    message(FATAL_ERROR "The console needs web/index.html")
endif()

# Browser checks are optional and supplied separately by tools/wasm/build.sh.
set(KANHE_CONSOLE_WASM_DIR "" CACHE PATH
    "Directory with kanhe-console.mjs and kanhe-console.wasm (tools/wasm/build.sh)")
if(KANHE_CONSOLE_WASM_DIR)
    if(NOT KANHE_HAVE_EMBED)
        message(FATAL_ERROR "KANHE_CONSOLE_WASM_DIR requires a compiler with #embed support")
    endif()
    foreach(module kanhe-console.mjs kanhe-console.wasm)
        if(NOT EXISTS "${KANHE_CONSOLE_WASM_DIR}/${module}")
            message(FATAL_ERROR "Missing console check: ${KANHE_CONSOLE_WASM_DIR}/${module}")
        endif()
        list(APPEND web_files "wasm/${module}")
    endforeach()
    message(STATUS "Console: with its checks in the browser (${KANHE_CONSOLE_WASM_DIR})")
endif()

# Generate both the embedded bytes and a sorted table for exact path lookup.
# The root is /console/ and all other paths are relative to it.
list(REMOVE_ITEM web_files index.html)
list(SORT web_files)
list(PREPEND web_files index.html)
set(mime.html "text/html; charset=utf-8")
set(mime.css "text/css; charset=utf-8")
set(mime.js "text/javascript; charset=utf-8")
set(mime.mjs "${mime.js}")
set(mime.json "application/json; charset=utf-8")
set(mime.webmanifest "application/manifest+json")
set(mime.svg "image/svg+xml")
set(mime.wasm "application/wasm")

set(generated "${CMAKE_CURRENT_BINARY_DIR}/web")
set(arrays "")
set(rows "")
set(index 0)
foreach(path IN LISTS web_files)
    if(path MATCHES "^wasm/(.+)$")
        set(source "${KANHE_CONSOLE_WASM_DIR}/${CMAKE_MATCH_1}")
    else()
        set(source "${web_root}/${path}")
    endif()
    get_filename_component(ext "${path}" LAST_EXT)
    if(NOT DEFINED mime${ext})
        message(FATAL_ERROR "No console media type for ${path}")
    endif()
    set(route "${path}")
    if(path STREQUAL "index.html")
        set(route "")
    endif()

    # bo/ probes for #embed. Otherwise ask CMake to write the byte lists.
    if(KANHE_HAVE_EMBED)
        set_property(SOURCE src/web_assets.cpp APPEND PROPERTY OBJECT_DEPENDS "${source}")
        set(data "#embed \"${source}\"")
    else()
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
        file(READ "${source}" bytes HEX)
        string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${bytes}")
        file(CONFIGURE OUTPUT "${generated}/${path}.inc" CONTENT "${bytes}\n" @ONLY)
        set(data "#include \"${path}.inc\"")
    endif()
    math(EXPR index "${index} + 1")
    string(APPEND arrays "constexpr unsigned char asset_${index}[] = {\n${data}\n};\n")
    string(APPEND rows "    WebAsset{\"/console/${route}\", \"${mime${ext}}\", asset_${index}},\n")
endforeach()
file(CONFIGURE OUTPUT "${generated}/web_assets.inc"
    CONTENT "${arrays}\nconstexpr std::array files{\n${rows}};\n" @ONLY)
set_property(SOURCE src/web_assets.cpp PROPERTY INCLUDE_DIRECTORIES "${generated}")
