// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_LOCK_HPP_
#define YUKIPLT_CHECKED_LOCK_HPP_

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#include <cerrno>
#include <mutex>

#include "yukiplt.hpp"

namespace yukiplt::detail {

#if defined(_WIN32)
// Windows SRW locks are initialized in place and never copied.
class CheckedMutex final {
 public:
  CheckedMutex() noexcept = default;
  CheckedMutex(const CheckedMutex&) = delete;
  CheckedMutex& operator=(const CheckedMutex&) = delete;

  SRWLOCK* native_handle() noexcept { return &lock_; }

 private:
  SRWLOCK lock_ = SRWLOCK_INIT;
};
#else
using CheckedMutex = std::mutex;
#endif

class [[nodiscard]] CheckedLock final {
 public:
  explicit CheckedLock(CheckedMutex& mutex) noexcept
      : error_(acquire(mutex, false)), mutex_(error_ ? nullptr : &mutex) {}
  CheckedLock(CheckedMutex& mutex, std::try_to_lock_t) noexcept
      : error_(acquire(mutex, true)), mutex_(error_ ? nullptr : &mutex) {}
  CheckedLock(const CheckedLock&) = delete;
  CheckedLock& operator=(const CheckedLock&) = delete;

  ~CheckedLock() noexcept { unlock(); }

  void unlock() noexcept {
    if (!mutex_) return;
#if defined(_WIN32)
    ::ReleaseSRWLockExclusive(mutex_->native_handle());
#else
    (void)::pthread_mutex_unlock(mutex_->native_handle());
#endif
    mutex_ = nullptr;
  }

  [[nodiscard]] Error error() const noexcept { return error_; }

 private:
  static Error acquire(CheckedMutex& mutex, bool try_only) noexcept {
#if defined(_WIN32)
    if (!try_only) {
      ::AcquireSRWLockExclusive(mutex.native_handle());
      return Error::Ok();
    }
    const int rc = ::TryAcquireSRWLockExclusive(mutex.native_handle()) ? 0 : EBUSY;
#else
    const int rc = try_only ? ::pthread_mutex_trylock(mutex.native_handle())
                            : ::pthread_mutex_lock(mutex.native_handle());
#endif
    return rc == 0 ? Error::Ok() : Error::Sys(ErrorCode::kUnsupportedFormat, rc);
  }

  const Error error_;
  CheckedMutex* mutex_;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_LOCK_HPP_
