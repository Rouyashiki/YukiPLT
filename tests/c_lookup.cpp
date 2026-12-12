// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <pthread.h>
#include <sys/syscall.h>

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <mutex>
#if defined(__cpp_exceptions)
#include <new>
#include <stdexcept>
#endif

#include "common.hpp"
#include "registry_access.hpp"
#include "yukiplt.h"

namespace {
using yukiplt::Error;
using yukiplt::ErrorCode;
#if defined(__cpp_exceptions)
static_assert(!yukiplt::detail::kCheckedResults);
#else
static_assert(yukiplt::detail::kCheckedResults);
#endif
int lock_failure = 0;
int random_failure = EIO;
int random_calls = 0;
Error admission_failure;
Error lookup_failure;
int lookup_calls = 0;
constexpr yukiplt::NativeElfPhdr header{};
std::mutex trim_mutex;
Error trim_failure;
int trim_calls = 0;
}  // namespace

// Link the C adapters against synthetic results only.
namespace yukiplt {
Result<ImageView> image_from_soname(const char*) {
  ++lookup_calls;
#if defined(__cpp_exceptions)
  if (lookup_failure.code == ErrorCode::kOutOfMemory) throw std::bad_alloc{};
  if (lookup_failure.code == ErrorCode::kIntegerOverflow) throw std::length_error("fixture");
  if (lookup_failure.code == ErrorCode::kUnsupportedFormat) throw 7;
#endif
  if (lookup_failure) return lookup_failure;
  return ImageView{17, &header, 1, 29};
}
}  // namespace yukiplt

namespace yukiplt::detail {
OperationGuard::OperationGuard() noexcept : error_(admission_failure) {}
OperationGuard::~OperationGuard() { assert(!owns_); }
Error process_entry() noexcept { return Error::Ok(); }
std::mutex& op_mutex() noexcept { return trim_mutex; }
Error trim_registry_storage() noexcept {
  ++trim_calls;
  return trim_failure;
}
}  // namespace yukiplt::detail

extern "C" int __real_pthread_mutex_lock(pthread_mutex_t*);
extern "C" int __wrap_pthread_mutex_lock(pthread_mutex_t* mutex) {
  if (lock_failure) return lock_failure;
  return __real_pthread_mutex_lock(mutex);
}

extern "C" long __wrap_syscall(long number, ...) {
  assert(number == SYS_getrandom);
  ++random_calls;
  errno = random_failure;
  return -1;
}

namespace {
void check_guarded() {
  yukiplt_c_image output{81, nullptr, 7, 91};
  auto lookup = [&] { return yukiplt_c_image_from_soname("fixture", &output); };
  auto unchanged = [&] {
    assert(output.load_bias == 81 && !output.program_headers && output.program_header_count == 7 &&
           output.instance_token == 91);
  };
  admission_failure = Error::Make(ErrorCode::kForkInProgress);
  assert(lookup().code == YUKIPLT_C_FORK_IN_PROGRESS);
  unchanged();
  admission_failure = {};
  assert(yukiplt_c_image_from_soname("fixture", nullptr).code == YUKIPLT_C_NULL_POINTER);
  assert(!lookup_calls);

  auto reject = [&](Error error, std::uint32_t expected) {
    lookup_failure = error;
    const int before = lookup_calls;
    auto result = lookup();
    assert(result.code == expected && result.sys_errno == error.sys_errno);
    assert(lookup_calls == before + 1);
    unchanged();
  };
  reject(Error::Sys(ErrorCode::kOutOfBounds, ERANGE), YUKIPLT_C_OUT_OF_BOUNDS);
  reject(Error::Make(ErrorCode::kOutOfMemory), YUKIPLT_C_OUT_OF_MEMORY);
  reject(Error::Make(ErrorCode::kIntegerOverflow), YUKIPLT_C_INTEGER_OVERFLOW);
  reject(Error::Make(ErrorCode::kUnsupportedFormat), YUKIPLT_C_UNSUPPORTED_FORMAT);
  lookup_failure = {};
  auto result = lookup();
  assert(result.code == YUKIPLT_C_SUCCESS && !result.sys_errno);
  assert(output.load_bias == 17 && output.program_headers == &header &&
         output.program_header_count == 1 && output.instance_token == 29);
}

void check_trim() {
  lock_failure = EAGAIN;
  auto result = yukiplt_c_trim_idle_storage();
  assert(result.code == YUKIPLT_C_UNSUPPORTED_FORMAT && result.sys_errno == EAGAIN && !trim_calls);
  lock_failure = 0;
  trim_failure = Error::Sys(ErrorCode::kUnsupportedFormat, EBUSY);
  result = yukiplt_c_trim_idle_storage();
  assert(result.code == YUKIPLT_C_UNSUPPORTED_FORMAT && result.sys_errno == EBUSY &&
         trim_calls == 1);
  assert(pthread_mutex_trylock(trim_mutex.native_handle()) == 0);
  assert(pthread_mutex_unlock(trim_mutex.native_handle()) == 0);
  trim_failure = {};
  result = yukiplt_c_trim_idle_storage();
  assert(result.code == YUKIPLT_C_SUCCESS && !result.sys_errno && trim_calls == 2);
}

void check_store() {
  yukiplt_c_image_list list{1};
  auto check = [&](std::uint32_t code, int system_error) {
    size_t rows = 21;
    size_t bytes = 34;
    auto result = yukiplt_c_image_list_copy(&list, nullptr, 0, nullptr, 0, &rows, &bytes);
    assert(result.code == code && result.sys_errno == system_error);
    assert(rows == 21 && bytes == 34);
  };
  lock_failure = EAGAIN;
  check(YUKIPLT_C_UNSUPPORTED_FORMAT, EAGAIN);
  assert(!random_calls);
  lock_failure = 0;
  check(YUKIPLT_C_UNSUPPORTED_FORMAT, EIO);
  assert(random_calls == 1);
  random_failure = ENOSYS;
  check(YUKIPLT_C_INVALID_ARGUMENT, 0);
  assert(random_calls == 2);
  lock_failure = EBUSY;
  check(YUKIPLT_C_UNSUPPORTED_FORMAT, EBUSY);
  list.token = 0;
  check(YUKIPLT_C_INVALID_ARGUMENT, 0);
  list.token = 1;
  lock_failure = 0;
  check(YUKIPLT_C_INVALID_ARGUMENT, 0);
  assert(random_calls == 2);
}
}  // namespace

int main() {
  static_assert(YUKIPLT_C_ABI_VERSION == 1);
  assert(yukiplt_c_abi_version() == 1);
  check_guarded();
  check_trim();
  check_store();
}
