// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_LOCK_HPP_
#define YUKIPLT_CHECKED_LOCK_HPP_

#if !defined(_WIN32)
#include <pthread.h>
#endif

#include <mutex>

#include "yukiplt.hpp"

namespace yukiplt::detail {

#if defined(_WIN32)
// The Windows static SDK uses an exception-enabled adapter. MSVC's STL does
// not expose a native mutex handle to exception-free translation units.
[[nodiscard]] Error lock_windows_mutex(std::mutex& mutex) noexcept;
#endif

class [[nodiscard]] CheckedLock final {
 public:
  explicit CheckedLock(std::mutex& mutex) noexcept : mutex_(mutex), error_(acquire(mutex)) {}
  CheckedLock(const CheckedLock&) = delete;
  CheckedLock& operator=(const CheckedLock&) = delete;

  ~CheckedLock() noexcept {
    if (error_) return;
#if defined(_WIN32)
    mutex_.unlock();
#else
    (void)::pthread_mutex_unlock(mutex_.native_handle());
#endif
  }

  [[nodiscard]] Error error() const noexcept { return error_; }

 private:
  static Error acquire(std::mutex& mutex) noexcept {
#if defined(_WIN32)
    return lock_windows_mutex(mutex);
#else
    const int rc = ::pthread_mutex_lock(mutex.native_handle());
    return rc == 0 ? Error::Ok() : Error::Sys(ErrorCode::kUnsupportedFormat, rc);
#endif
  }

  std::mutex& mutex_;
  const Error error_;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_LOCK_HPP_
