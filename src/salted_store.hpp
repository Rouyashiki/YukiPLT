// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SALTED_STORE_HPP_
#define YUKIPLT_SALTED_STORE_HPP_

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <type_traits>
#include <utility>

#include "checked_lock.hpp"
#include "yukiplt.hpp"

namespace yukiplt::detail {

// Publish once after a successful read. Failed attempts leave the store empty
// so the next caller can retry without inheriting a partial salt.
template <typename T>
class SaltedStore {
  static_assert(std::is_nothrow_constructible_v<T, std::uint64_t&>);

 public:
  template <typename Read>
  [[nodiscard]] Result<T*> get_or_init(Read&& read) noexcept {
    static_assert(std::is_nothrow_invocable_r_v<int, Read&&, std::uint64_t&>);
    if (auto* value = published_.load(std::memory_order_acquire)) return value;
    CheckedLock lock(mutex_);
    if (Error error = lock.error()) return error;
    if (auto* value = published_.load(std::memory_order_relaxed)) return value;
    std::uint64_t salt = 0;
    if (int error = std::forward<Read>(read)(salt))
      return Error::Sys(ErrorCode::kUnsupportedFormat, error);
    auto* value = std::addressof(storage_.emplace(salt));
    published_.store(value, std::memory_order_release);
    return value;
  }

 private:
  std::mutex mutex_;
  std::optional<T> storage_;
  std::atomic<T*> published_{nullptr};
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_SALTED_STORE_HPP_
