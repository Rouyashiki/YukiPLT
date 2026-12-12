// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SMALL_VEC_HPP_
#define YUKIPLT_SMALL_VEC_HPP_

#if defined(__cpp_exceptions)
#include <cstddef>
#include <new>
#include <stdexcept>
#include <utility>
#endif

#include "yukiplt/detail/checked_array.hpp"

namespace yukiplt::detail {

#if defined(__cpp_exceptions)
struct SmallVecExceptions {
  static constexpr bool kCanThrow = true;
  static void check(SmallVecStatus status) {
    if (status == SmallVecStatus::kOutOfMemory) throw std::bad_alloc();
    if (status == SmallVecStatus::kIntegerOverflow) throw std::length_error("SmallVec capacity");
  }
};

template <typename T, std::size_t N = 8>
class SmallVec : public SmallVecStorage<T, N, SmallVecExceptions> {
 public:
  SmallVec() noexcept = default;
  SmallVec(SmallVec&&) = default;
  SmallVec& operator=(SmallVec&&) = default;
  SmallVec(const SmallVec& other) : SmallVec() {
    SmallVecExceptions::check(this->try_copy_from(other));
  }

  SmallVec& operator=(const SmallVec& other) {
    SmallVecExceptions::check(this->try_copy_from(other));
    return *this;
  }

  void reserve(std::size_t n) { SmallVecExceptions::check(this->try_reserve(n)); }
  void push_back(const T& value) { SmallVecExceptions::check(this->try_push_back(value)); }
  void push_back(T&& value) { SmallVecExceptions::check(this->try_push_back(std::move(value))); }

  template <typename... Args>
  T& emplace_back(Args&&... args) {
    SmallVecExceptions::check(this->try_emplace_back(std::forward<Args>(args)...));
    return this->data()[this->size() - 1];
  }
};
#else
template <typename T, std::size_t N = 8>
using SmallVec = SmallVecStorage<T, N, SmallVecNoExceptions>;
#endif

}  // namespace yukiplt::detail

#endif  // YUKIPLT_SMALL_VEC_HPP_
