// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <pthread.h>
#include <sys/syscall.h>

#include <cassert>
#include <cerrno>
#include <cstdint>

#include "common.hpp"
#include "yukiplt.h"

namespace {
int lock_failure = 0;
int random_failure = EIO;
int random_calls = 0;
}  // namespace

// Only the image-list size query and C object store are linked. A synthetic
// nonzero token enters the lookup path without requiring a live image.
namespace yukiplt::detail {
OperationGuard::OperationGuard() noexcept = default;
OperationGuard::~OperationGuard() { assert(!owns_); }
Error process_entry() noexcept { return Error::Ok(); }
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

int main() {
  static_assert(YUKIPLT_C_ABI_VERSION == 1);
  assert(yukiplt_c_abi_version() == 1);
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
