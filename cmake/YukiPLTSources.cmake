# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

# This manifest is also usable by source-embedding hosts.
set(_yukiplt_implementation_sources
    "${CMAKE_CURRENT_LIST_DIR}/../src/c_metadata.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/c_metadata_rows.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/c_rules.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/c_session.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/c_api.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/c_store.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/imports.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/import_results.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/yukiplt.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/session.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/memory.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/maps_cache.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/maps_snapshot.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/fork.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/registry.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/rules.cpp"
)
set(YUKIPLT_SOURCES "${_yukiplt_implementation_sources}")
if(NOT YUKIPLT_EMBEDDED)
    list(APPEND YUKIPLT_SOURCES "${CMAKE_CURRENT_LIST_DIR}/../src/sdk_compat.cpp")
endif()

# Keep the same compiler contract for production units and SDK tests.
function(yukiplt_configure_parsers)
    get_property(configured DIRECTORY PROPERTY YUKIPLT_PARSERS_CONFIGURED)
    if(configured)
        return()
    endif()
    if(YUKIPLT_EMBEDDED)
        set(checked_sources "${_yukiplt_implementation_sources}")
    else()
        set(checked_sources
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/memory.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/registry.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/imports.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/c_metadata_rows.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/c_store.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/elf.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/fork.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/maps_cache.cpp"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/maps_snapshot.cpp")
    endif()
    set_property(SOURCE ${checked_sources} APPEND PROPERTY COMPILE_OPTIONS -fno-exceptions)
    set_property(SOURCE ${checked_sources} APPEND PROPERTY COMPILE_DEFINITIONS YUKIPLT_REQUIRE_NO_EXCEPTIONS=1)
    if(NOT YUKIPLT_EMBEDDED)
        set_property(SOURCE "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/sdk_compat.cpp"
            APPEND PROPERTY COMPILE_OPTIONS -fexceptions)
    endif()
    set_property(DIRECTORY PROPERTY YUKIPLT_PARSERS_CONFIGURED TRUE)
endfunction()

# Source embedders may still call the original helper in a child directory.
function(yukiplt_configure_elf_parser)
    yukiplt_configure_parsers()
endfunction()

if(NOT CMAKE_SCRIPT_MODE_FILE)
    yukiplt_configure_parsers()
endif()
