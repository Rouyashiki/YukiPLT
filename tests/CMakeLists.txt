# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)
project(YukiPLTRegressions LANGUAGES CXX)
set(YUKIPLT_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
enable_testing()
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
include("${YUKIPLT_ROOT}/cmake/YukiPLTSources.cmake")

add_executable(yukiplt_small_vec small_vec.cpp)
add_executable(yukiplt_small_vec_sdk small_vec.cpp)
add_executable(yukiplt_snapshot_text snapshot_text.cpp)
add_executable(yukiplt_maps_snapshot maps_snapshot.cpp "${YUKIPLT_ROOT}/src/maps_snapshot.cpp")
add_executable(yukiplt_maps_cache_sdk maps_cache_sdk.cpp
    "${YUKIPLT_ROOT}/src/maps_cache.cpp" "${YUKIPLT_ROOT}/src/maps_snapshot.cpp")
add_executable(yukiplt_checked_shared checked_shared.cpp)
add_executable(yukiplt_checked_index checked_index.cpp)
add_executable(yukiplt_checked_string checked_string.cpp)
add_executable(yukiplt_c_object_table c_object_table.cpp)
add_executable(yukiplt_elf_storage elf_storage.cpp elf_builder.cpp "${YUKIPLT_ROOT}/src/elf.cpp")
target_link_libraries(yukiplt_checked_shared PRIVATE Threads::Threads)
target_link_libraries(yukiplt_c_object_table PRIVATE Threads::Threads)
foreach(target IN ITEMS yukiplt_small_vec yukiplt_small_vec_sdk yukiplt_snapshot_text
                        yukiplt_checked_index yukiplt_checked_string yukiplt_maps_snapshot
                        yukiplt_maps_cache_sdk
                        yukiplt_checked_shared yukiplt_c_object_table yukiplt_elf_storage)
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
target_compile_options(yukiplt_maps_cache_sdk PRIVATE -fexceptions)
target_link_libraries(yukiplt_maps_cache_sdk PRIVATE Threads::Threads)
target_link_options(yukiplt_maps_cache_sdk PRIVATE -Wl,--wrap=open -Wl,--wrap=open64
    -Wl,--wrap=__open_2 -Wl,--wrap=__open64_2 -Wl,--wrap=read)
target_compile_options(yukiplt_checked_shared PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_index PRIVATE -fno-exceptions -fno-rtti)
target_compile_options(yukiplt_checked_string PRIVATE -fno-exceptions -fno-rtti)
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
