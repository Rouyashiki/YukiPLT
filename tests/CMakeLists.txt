# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)
project(YukiPLTRegressions LANGUAGES CXX)
set(YUKIPLT_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
enable_testing()
foreach(mode IN ITEMS default embedded)
    add_test(NAME yukiplt_manifest_${mode}
        COMMAND "${CMAKE_COMMAND}" -S "${CMAKE_CURRENT_LIST_DIR}/manifest"
            -B "${CMAKE_CURRENT_BINARY_DIR}/manifest-${mode}"
            "-DYUKIPLT_EMBEDDED=$<STREQUAL:${mode},embedded>")
endforeach()
if(CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "Use the consumer project for cross-compilation")
endif()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Native regressions require Linux and Clang")
endif()
include(FetchContent)
set(BUILD_GMOCK OFF)
set(INSTALL_GTEST OFF)
FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.15.2
    FIND_PACKAGE_ARGS)
FetchContent_MakeAvailable(googletest)
find_package(Threads REQUIRED)
set(YUKIPLT_EMBEDDED OFF)
include("${YUKIPLT_ROOT}/cmake/YukiPLTSources.cmake")
set(src "${YUKIPLT_ROOT}/src")

function(yukiplt_add_fixture name source)
    set(target "yukiplt_${name}")
    add_executable(${target} "${source}.cpp" ${ARGN})
    target_include_directories(${target} PRIVATE "${src}" "${YUKIPLT_ROOT}/include")
    target_compile_definitions(${target} PRIVATE YUKIPLT_STATIC=1)
    target_compile_features(${target} PRIVATE cxx_std_17)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG)
    if(name MATCHES "_embedded$")
        target_compile_definitions(${target} PRIVATE YUKIPLT_EMBEDDED=1)
    endif()
    if(name MATCHES "^(maps_cache|result_boundary)_host_eh_")
        # A host may enable exceptions for the whole target. The source flags must win.
        target_compile_options(${target} PRIVATE -fexceptions)
        target_compile_definitions(${target} PRIVATE TEST_HOST_EXCEPTIONS=1)
    elseif(source STREQUAL "elf_storage" OR source STREQUAL "import_storage")
        # Exercise mixed consumers. Only the host fixture enables exceptions.
        set_property(SOURCE "${source}.cpp" APPEND PROPERTY COMPILE_OPTIONS -fexceptions)
    else()
        target_compile_options(${target} PRIVATE -fno-exceptions -fno-rtti)
    endif()
    if(ARGC GREATER 2)
        # Fixtures link only the tested functions from each implementation unit.
        target_compile_options(${target} PRIVATE -ffunction-sections -fdata-sections)
        target_link_options(${target} PRIVATE -Wl,--gc-sections)
    endif()
    add_test(NAME ${target} COMMAND ${target})
endfunction()

foreach(name IN ITEMS small_vec snapshot_text checked_index checked_string session_groups
                      checked_lock c_store_init checked_map c_session_buffers checked_shared
                      c_object_table owned_text)
    yukiplt_add_fixture(${name} ${name})
endforeach()
foreach(name IN ITEMS checked_lock c_store_init checked_shared c_object_table)
    target_link_libraries(yukiplt_${name} PRIVATE Threads::Threads)
endforeach()
target_link_options(yukiplt_checked_lock PRIVATE
    -Wl,--wrap=pthread_mutex_lock -Wl,--wrap=pthread_mutex_unlock)
set_tests_properties(yukiplt_c_object_table PROPERTIES TIMEOUT 60)
yukiplt_add_fixture(maps_snapshot maps_snapshot "${src}/maps_snapshot.cpp")
yukiplt_add_fixture(elf_storage elf_storage elf_builder.cpp "${src}/elf.cpp")
yukiplt_add_fixture(import_storage import_storage elf_builder.cpp
    "${src}/elf.cpp" "${src}/imports.cpp")

foreach(mode IN ITEMS default embedded)
    yukiplt_add_fixture(dispatcher_${mode} sdk_dispatcher)
    yukiplt_add_fixture(result_boundary_${mode} result_boundary)
    yukiplt_add_fixture(result_boundary_host_eh_${mode} result_boundary)
    yukiplt_add_fixture(c_binding_rows_${mode} c_binding_rows)
    foreach(cache IN ITEMS maps_cache_${mode} maps_cache_host_eh_${mode})
        yukiplt_add_fixture(${cache} maps_cache_sdk
            "${src}/maps_cache.cpp" "${src}/maps_snapshot.cpp")
        target_link_libraries(yukiplt_${cache} PRIVATE Threads::Threads)
        target_link_options(yukiplt_${cache} PRIVATE -Wl,--wrap=open -Wl,--wrap=open64
            -Wl,--wrap=__open_2 -Wl,--wrap=__open64_2 -Wl,--wrap=read)
    endforeach()
    yukiplt_add_fixture(registry_storage_${mode} registry_storage "${src}/registry.cpp")
    target_link_options(yukiplt_registry_storage_${mode} PRIVATE -Wl,--wrap=syscall)
    yukiplt_add_fixture(scratch_storage_${mode} scratch_storage "${src}/memory.cpp")
    yukiplt_add_fixture(session_storage_${mode} session_storage "${src}/import_results.cpp")
    yukiplt_add_fixture(import_results_${mode} import_results elf_builder.cpp
        "${src}/elf.cpp" "${src}/imports.cpp" "${src}/import_results.cpp")

    # Link the C adapters against inert SDK producers.
    yukiplt_add_fixture(c_lookup_${mode} c_lookup
        "${src}/c_store.cpp" "${src}/c_api.cpp" "${src}/c_metadata_rows.cpp")
    target_link_options(yukiplt_c_lookup_${mode} PRIVATE
        -Wl,--wrap=pthread_mutex_lock -Wl,--wrap=syscall)
    yukiplt_add_fixture(c_metadata_rows_${mode} c_metadata_rows
        "${src}/c_store.cpp" "${src}/c_metadata.cpp" "${src}/c_metadata_rows.cpp")
    yukiplt_add_fixture(c_rules_rows_${mode} c_rules_rows
        "${src}/c_store.cpp" "${src}/c_rules.cpp")
    yukiplt_add_fixture(c_session_rows_${mode} c_session_rows
        "${src}/c_store.cpp" "${src}/c_session.cpp")
    foreach(name IN ITEMS registry_storage scratch_storage c_lookup
                          c_metadata_rows c_rules_rows c_session_rows)
        target_link_libraries(yukiplt_${name}_${mode} PRIVATE Threads::Threads)
    endforeach()
endforeach()

add_library(yukiplt_regression_core STATIC
    ${YUKIPLT_SOURCES}
    "${YUKIPLT_ROOT}/tests/overrides.cpp"
)
target_compile_features(yukiplt_regression_core PUBLIC cxx_std_17)
set_target_properties(yukiplt_regression_core PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(yukiplt_regression_core PUBLIC
    "${YUKIPLT_ROOT}/include" "${YUKIPLT_ROOT}/src")
target_compile_options(yukiplt_regression_core PRIVATE -Wall -Wextra -Wpedantic -Werror -fno-exceptions)
target_compile_definitions(yukiplt_regression_core PUBLIC YUKIPLT_STATIC=1)
yukiplt_configure_target(yukiplt_regression_core)

include(GoogleTest)
add_executable(yukiplt_regressions elf_builder.cpp parser.cpp transaction.cpp lifecycle.cpp)
add_executable(yukiplt_allocation_regressions elf_builder.cpp allocation.cpp)
foreach(target IN ITEMS yukiplt_regressions yukiplt_allocation_regressions)
    target_link_libraries(${target} PRIVATE yukiplt_regression_core
        GTest::gtest_main Threads::Threads ${CMAKE_DL_LIBS})
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror -fexceptions)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    gtest_discover_tests(${target} PROPERTIES TIMEOUT 60)
endforeach()

# Fault injection wraps cross-unit runtime calls without production switches.
target_link_options(yukiplt_regression_core INTERFACE
    -Wl,--wrap=pthread_mutex_unlock
    -Wl,--wrap=pthread_key_create
    -Wl,--wrap=pthread_getspecific
    -Wl,--wrap=dl_iterate_phdr
    -Wl,--wrap=_ZN7yukiplt6detail10active_opsEv
    -Wl,--wrap=_ZN7yukiplt6detail23active_image_enumeratorEv)

target_link_options(yukiplt_regressions PRIVATE -Wl,--wrap=open -Wl,--wrap=read)
