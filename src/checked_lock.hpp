// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_LOCK_HPP_
#define YUKIPLT_CHECKED_LOCK_HPP_

#if !defined(_WIN32)
#include <pthread.h>
#endif

#include <cerrno>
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
  explicit CheckedLock(std::mutex& mutex) noexcept
      : error_(acquire(mutex, false)), mutex_(error_ ? nullptr : &mutex) {}
  CheckedLock(std::mutex& mutex, std::try_to_lock_t) noexcept
      : error_(acquire(mutex, true)), mutex_(error_ ? nullptr : &mutex) {}
  CheckedLock(const CheckedLock&) = delete;
  CheckedLock& operator=(const CheckedLock&) = delete;

  ~CheckedLock() noexcept { unlock(); }

  void unlock() noexcept {
    if (!mutex_) return;
#if defined(_WIN32)
    mutex_->unlock();
#else
    (void)::pthread_mutex_unlock(mutex_->native_handle());
#endif
    mutex_ = nullptr;
  }

  [[nodiscard]] Error error() const noexcept { return error_; }

 private:
  static Error acquire(std::mutex& mutex, bool try_only) noexcept {
#if defined(_WIN32)
    if (!try_only) return lock_windows_mutex(mutex);
    const int rc = mutex.try_lock() ? 0 : EBUSY;
#else
    const int rc = try_only ? ::pthread_mutex_trylock(mutex.native_handle())
                            : ::pthread_mutex_lock(mutex.native_handle());
#endif
    return rc == 0 ? Error::Ok() : Error::Sys(ErrorCode::kUnsupportedFormat, rc);
  }

  const Error error_;
  std::mutex* mutex_;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_LOCK_HPP_
