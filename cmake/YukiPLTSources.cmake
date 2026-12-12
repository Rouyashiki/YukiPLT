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
set_property(GLOBAL PROPERTY _YUKIPLT_IMPLEMENTATION_SOURCES "${_yukiplt_implementation_sources}")

if(MSVC)
    set(_yukiplt_exception_flag "/EHs-c-")
else()
    set(_yukiplt_exception_flag "-fno-exceptions")
endif()
set_property(GLOBAL PROPERTY _YUKIPLT_EXCEPTION_FLAG "${_yukiplt_exception_flag}")

# Only the implementation files receive compiler flags, even in a mixed target.
function(yukiplt_configure_parsers)
    get_property(configured DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" PROPERTY YUKIPLT_PARSERS_CONFIGURED)
    if(configured)
        return()
    endif()
    get_property(_yukiplt_sources GLOBAL PROPERTY _YUKIPLT_IMPLEMENTATION_SOURCES)
    get_property(_yukiplt_exception_flag GLOBAL PROPERTY _YUKIPLT_EXCEPTION_FLAG)
    set_property(SOURCE ${_yukiplt_sources} DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        APPEND PROPERTY COMPILE_OPTIONS "${_yukiplt_exception_flag}")
    set_property(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" PROPERTY YUKIPLT_PARSERS_CONFIGURED TRUE)
endfunction()

function(yukiplt_configure_target target)
    get_target_property(_target_dir "${target}" SOURCE_DIR)
    get_property(configured DIRECTORY "${_target_dir}" PROPERTY YUKIPLT_PARSERS_CONFIGURED)
    if(NOT configured)
        get_property(_yukiplt_sources GLOBAL PROPERTY _YUKIPLT_IMPLEMENTATION_SOURCES)
        get_property(_yukiplt_exception_flag GLOBAL PROPERTY _YUKIPLT_EXCEPTION_FLAG)
        set_property(SOURCE ${_yukiplt_sources} TARGET_DIRECTORY "${target}"
            APPEND PROPERTY COMPILE_OPTIONS "${_yukiplt_exception_flag}")
        set_property(DIRECTORY "${_target_dir}" PROPERTY YUKIPLT_PARSERS_CONFIGURED TRUE)
    endif()
    if(YUKIPLT_EMBEDDED)
        target_compile_definitions(${target} PUBLIC YUKIPLT_EMBEDDED=1)
    endif()
endfunction()

# Source embedders may still call the original helper in a child directory.
function(yukiplt_configure_elf_parser)
    yukiplt_configure_parsers()
endfunction()

if(NOT CMAKE_SCRIPT_MODE_FILE)
    yukiplt_configure_parsers()
endif()
