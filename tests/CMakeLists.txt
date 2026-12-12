# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)
project(YukiPLTRegressions LANGUAGES CXX)
set(YUKIPLT_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
enable_testing()
foreach(mode IN ITEMS ON OFF)
    add_test(NAME yukiplt_manifest_${mode}
        COMMAND "${CMAKE_COMMAND}" -S "${CMAKE_CURRENT_LIST_DIR}/manifest"
            -B "${CMAKE_CURRENT_BINARY_DIR}/manifest-${mode}" "-DYUKIPLT_EMBEDDED=${mode}")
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
# The full SDK regressions include throwing host callbacks. Exercise private
# ownership separately in the paired fixtures below.
set(YUKIPLT_EMBEDDED OFF)
include("${YUKIPLT_ROOT}/cmake/YukiPLTSources.cmake")

add_executable(yukiplt_small_vec small_vec.cpp)
add_executable(yukiplt_small_vec_sdk small_vec.cpp)
add_executable(yukiplt_snapshot_text snapshot_text.cpp)
add_executable(yukiplt_maps_snapshot maps_snapshot.cpp "${YUKIPLT_ROOT}/src/maps_snapshot.cpp")
foreach(mode IN ITEMS sdk embedded)
    add_executable(yukiplt_maps_cache_${mode} maps_cache_sdk.cpp
        "${YUKIPLT_ROOT}/src/maps_cache.cpp" "${YUKIPLT_ROOT}/src/maps_snapshot.cpp")
    # The throwing allocator is confined to the fixture.
    target_compile_options(yukiplt_maps_cache_${mode} PRIVATE -fexceptions)
    target_link_libraries(yukiplt_maps_cache_${mode} PRIVATE Threads::Threads)
    target_link_options(yukiplt_maps_cache_${mode} PRIVATE -Wl,--wrap=open -Wl,--wrap=open64
        -Wl,--wrap=__open_2 -Wl,--wrap=__open64_2 -Wl,--wrap=read)
    add_executable(yukiplt_dispatcher_${mode} sdk_dispatcher.cpp)
endforeach()
foreach(fixture IN ITEMS maps_cache dispatcher)
    target_sources(yukiplt_${fixture}_sdk PRIVATE "${YUKIPLT_ROOT}/src/sdk_compat.cpp")
    target_compile_definitions(yukiplt_${fixture}_embedded PRIVATE YUKIPLT_EMBEDDED=1)
endforeach()
foreach(mode IN ITEMS sdk embedded)
    foreach(input IN ITEMS registry scratch)
        set(fixture "yukiplt_${input}_storage_${mode}")
        add_executable(${fixture} "${input}_storage.cpp")
        if(input STREQUAL "registry")
            target_sources(${fixture} PRIVATE "${YUKIPLT_ROOT}/src/registry.cpp")
            target_link_options(${fixture} PRIVATE -Wl,--wrap=syscall)
        else()
            target_sources(${fixture} PRIVATE "${YUKIPLT_ROOT}/src/memory.cpp")
        endif()
        if(mode STREQUAL "embedded")
            target_compile_definitions(${fixture} PRIVATE YUKIPLT_EMBEDDED=1)
        endif()
        target_compile_options(${fixture} PRIVATE -fno-exceptions -ffunction-sections -fdata-sections)
        target_link_libraries(${fixture} PRIVATE Threads::Threads)
        target_link_options(${fixture} PRIVATE -Wl,--gc-sections)
    endforeach()
endforeach()
add_executable(yukiplt_session_groups session_groups.cpp)
target_compile_options(yukiplt_session_groups PRIVATE -fno-exceptions)
foreach(mode IN ITEMS sdk embedded)
    set(fixture "yukiplt_session_storage_${mode}")
    add_executable(${fixture} session_storage.cpp "${YUKIPLT_ROOT}/src/import_results.cpp")
    if(mode STREQUAL "embedded")
        target_compile_definitions(${fixture} PRIVATE YUKIPLT_EMBEDDED=1 YUKIPLT_REQUIRE_NO_EXCEPTIONS=1)
        target_compile_options(${fixture} PRIVATE -fno-exceptions)
    else()
        target_compile_options(${fixture} PRIVATE -fexceptions)
    endif()
    target_compile_options(${fixture} PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(${fixture} PRIVATE -Wl,--gc-sections)
endforeach()
add_executable(yukiplt_result_boundary_sdk result_boundary.cpp)
add_executable(yukiplt_result_boundary_embedded result_boundary.cpp)
target_compile_options(yukiplt_result_boundary_sdk PRIVATE -fexceptions)
target_compile_options(yukiplt_result_boundary_embedded PRIVATE -fno-exceptions)
target_compile_definitions(yukiplt_result_boundary_embedded PRIVATE YUKIPLT_EMBEDDED=1)
add_executable(yukiplt_checked_lock checked_lock.cpp)
add_executable(yukiplt_c_store_init c_store_init.cpp)
add_executable(yukiplt_c_binding_rows c_binding_rows.cpp)
add_executable(yukiplt_c_binding_rows_embedded c_binding_rows.cpp)
target_compile_definitions(yukiplt_c_binding_rows_embedded PRIVATE YUKIPLT_EMBEDDED=1)
add_executable(yukiplt_checked_map checked_map.cpp)
add_executable(yukiplt_c_session_buffers c_session_buffers.cpp)
# Exercise C result ownership against inert SDK fixtures in both modes.
foreach(adapter IN ITEMS c_api c_metadata c_rules c_session)
    if(adapter STREQUAL "c_api")
        set(input c_lookup)
    else()
        set(input "${adapter}_rows")
    endif()
    foreach(suffix IN ITEMS "" "_embedded")
        set(fixture "yukiplt_${input}${suffix}")
        add_executable(${fixture} "${input}.cpp" "${YUKIPLT_ROOT}/src/c_store.cpp"
            "${YUKIPLT_ROOT}/src/${adapter}.cpp")
        if(adapter STREQUAL "c_metadata" OR adapter STREQUAL "c_api")
            target_sources(${fixture} PRIVATE "${YUKIPLT_ROOT}/src/c_metadata_rows.cpp")
        endif()
        if(adapter STREQUAL "c_api")
            target_link_options(${fixture} PRIVATE -Wl,--wrap=pthread_mutex_lock -Wl,--wrap=syscall)
        endif()
        if(suffix STREQUAL "_embedded")
            target_compile_options(${fixture} PRIVATE -fno-exceptions)
            target_compile_definitions(${fixture} PRIVATE
                YUKIPLT_EMBEDDED=1 YUKIPLT_REQUIRE_NO_EXCEPTIONS=1)
        else()
            target_compile_options(${fixture} PRIVATE -fexceptions)
        endif()
        target_compile_options(${fixture} PRIVATE -ffunction-sections -fdata-sections)
        target_link_libraries(${fixture} PRIVATE Threads::Threads)
        target_link_options(${fixture} PRIVATE -Wl,--gc-sections)
    endforeach()
endforeach()
target_link_libraries(yukiplt_checked_lock PRIVATE Threads::Threads)
target_link_options(yukiplt_checked_lock PRIVATE -Wl,--wrap=pthread_mutex_lock -Wl,--wrap=pthread_mutex_unlock)
target_link_libraries(yukiplt_c_store_init PRIVATE Threads::Threads)
add_executable(yukiplt_checked_shared checked_shared.cpp)
add_executable(yukiplt_checked_index checked_index.cpp)
add_executable(yukiplt_checked_string checked_string.cpp)
add_executable(yukiplt_owned_text owned_text.cpp)
add_executable(yukiplt_c_object_table c_object_table.cpp)
# Only SDK fixtures use exceptions. The manifest also enforces production
# flags on elf.cpp and imports.cpp in those fixtures.
foreach(fixture IN ITEMS import_storage import_results import_results_embedded)
    string(REGEX REPLACE "_embedded$" "" input "${fixture}")
    add_executable(yukiplt_${fixture} "${input}.cpp" elf_builder.cpp
        "${YUKIPLT_ROOT}/src/elf.cpp" "${YUKIPLT_ROOT}/src/imports.cpp")
    target_compile_options(yukiplt_${fixture} PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(yukiplt_${fixture} PRIVATE -Wl,--gc-sections)
    if(input STREQUAL "import_results")
        target_sources(yukiplt_${fixture} PRIVATE "${YUKIPLT_ROOT}/src/import_results.cpp")
    endif()
    if(fixture MATCHES "_embedded$")
        target_compile_options(yukiplt_${fixture} PRIVATE -fno-exceptions)
        target_compile_definitions(yukiplt_${fixture} PRIVATE
            YUKIPLT_EMBEDDED=1 YUKIPLT_REQUIRE_NO_EXCEPTIONS=1)
    else()
        target_compile_options(yukiplt_${fixture} PRIVATE -fexceptions)
    endif()
endforeach()
add_executable(yukiplt_elf_storage elf_storage.cpp elf_builder.cpp "${YUKIPLT_ROOT}/src/elf.cpp")
target_link_libraries(yukiplt_checked_shared PRIVATE Threads::Threads)
target_link_libraries(yukiplt_c_object_table PRIVATE Threads::Threads)
foreach(target IN ITEMS yukiplt_small_vec yukiplt_small_vec_sdk yukiplt_snapshot_text
                        yukiplt_checked_index yukiplt_checked_string yukiplt_maps_snapshot
                        yukiplt_maps_cache_sdk yukiplt_maps_cache_embedded
                        yukiplt_dispatcher_sdk yukiplt_dispatcher_embedded
                        yukiplt_registry_storage_sdk yukiplt_registry_storage_embedded
                        yukiplt_scratch_storage_sdk yukiplt_scratch_storage_embedded
                        yukiplt_session_groups yukiplt_session_storage_sdk yukiplt_session_storage_embedded
                        yukiplt_result_boundary_sdk yukiplt_result_boundary_embedded
                        yukiplt_checked_lock yukiplt_c_store_init
                        yukiplt_c_lookup yukiplt_c_lookup_embedded
                        yukiplt_c_rules_rows yukiplt_c_rules_rows_embedded
                        yukiplt_c_metadata_rows yukiplt_c_metadata_rows_embedded
                        yukiplt_c_session_rows yukiplt_c_session_rows_embedded
                        yukiplt_c_binding_rows yukiplt_c_binding_rows_embedded
                        yukiplt_checked_map yukiplt_c_session_buffers
                        yukiplt_checked_shared yukiplt_c_object_table yukiplt_elf_storage
                        yukiplt_import_storage yukiplt_import_results
                        yukiplt_import_results_embedded yukiplt_owned_text)
    target_include_directories(${target} PRIVATE "${YUKIPLT_ROOT}/src" "${YUKIPLT_ROOT}/include")
    target_compile_definitions(${target} PRIVATE YUKIPLT_STATIC=1)
    target_compile_features(${target} PRIVATE cxx_std_17)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG)
    add_test(NAME ${target} COMMAND ${target})
endforeach()
target_compile_options(yukiplt_small_vec PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_small_vec_sdk PRIVATE -fexceptions)
target_compile_options(yukiplt_snapshot_text PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_maps_snapshot PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_lock PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_c_session_buffers PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_c_binding_rows PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_c_binding_rows_embedded PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_map PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_c_store_init PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_dispatcher_sdk PRIVATE -fexceptions)
target_compile_options(yukiplt_dispatcher_embedded PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_shared PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_index PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_string PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_owned_text PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_c_object_table PRIVATE -fno-exceptions -fno-rtti)
# Only the metadata inspector is used here. Keep the SDK fixture separate
# from the exception-disabled parser and discard unused import queries.
target_compile_options(yukiplt_elf_storage PRIVATE -fexceptions -ffunction-sections -fdata-sections)
target_link_options(yukiplt_elf_storage PRIVATE -Wl,--gc-sections)
set_tests_properties(yukiplt_c_object_table PROPERTIES TIMEOUT 60)

add_library(yukiplt_regression_core STATIC
    ${YUKIPLT_SOURCES}
    "${YUKIPLT_ROOT}/tests/overrides.cpp"
)
target_compile_features(yukiplt_regression_core PUBLIC cxx_std_17)
set_target_properties(yukiplt_regression_core PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(yukiplt_regression_core PUBLIC
    "${YUKIPLT_ROOT}/include" "${YUKIPLT_ROOT}/src")
target_compile_options(yukiplt_regression_core PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_compile_definitions(yukiplt_regression_core PUBLIC YUKIPLT_STATIC=1)

include(GoogleTest)
add_executable(yukiplt_regressions elf_builder.cpp parser.cpp transaction.cpp lifecycle.cpp)
add_executable(yukiplt_allocation_regressions elf_builder.cpp allocation.cpp)
foreach(target IN ITEMS yukiplt_regressions yukiplt_allocation_regressions)
    target_link_libraries(${target} PRIVATE yukiplt_regression_core
        GTest::gtest_main Threads::Threads ${CMAKE_DL_LIBS})
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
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
