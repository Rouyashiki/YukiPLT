// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_DETAIL_OWNED_TEXT_HPP_
#define YUKIPLT_DETAIL_OWNED_TEXT_HPP_

#include <cstddef>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <yukiplt/detail/checked_array.hpp>

namespace yukiplt::detail {

// Match the size and alignment used to charge an owning string in metadata records.
// The byte count excludes the terminator and also selects the active union member.
class alignas(std::string) OwnedText final {
  static constexpr std::size_t kInlineBytes = sizeof(std::string) - sizeof(std::size_t);
  static_assert(kInlineBytes >= sizeof(char*));
  union Storage {
    char inline_bytes[kInlineBytes]{};
    char* heap;
  };

 public:
  OwnedText() noexcept = default;
  OwnedText(const OwnedText&) = delete;
  OwnedText& operator=(const OwnedText&) = delete;
  OwnedText(OwnedText&& other) noexcept { take(other); }
  OwnedText& operator=(OwnedText&& other) noexcept {
    if (this != &other) {
      release();
      take(other);
    }
    return *this;
  }
  ~OwnedText() { release(); }

  [[nodiscard]] static constexpr std::size_t max_size() noexcept {
    return (std::numeric_limits<std::ptrdiff_t>::max)() - 1;
  }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] const char* data() const noexcept {
    return size_ < kInlineBytes ? storage_.inline_bytes : storage_.heap;
  }
  [[nodiscard]] const char* c_str() const noexcept { return data(); }
  [[nodiscard]] std::string_view view() const noexcept { return {data(), size_}; }
  operator std::string_view() const noexcept { return view(); }
  [[nodiscard]] std::size_t find(char c) const noexcept { return view().find(c); }

  [[nodiscard]] SmallVecStatus try_assign(std::string_view text) noexcept {
    const auto n = text.size();
    if (n > max_size()) return SmallVecStatus::kIntegerOverflow;
    if (n >= kInlineBytes && n <= size_) {
      std::memmove(storage_.heap, text.data(), n);
      storage_.heap[n] = '\0';
      size_ = n;
      return SmallVecStatus::kOk;
    }

    // The input may refer to the old storage, including its trailing NUL.
    Storage next{};
    if (n < kInlineBytes) {
      if (n) std::memcpy(next.inline_bytes, text.data(), n);
    } else {
      auto* p = static_cast<char*>(::operator new(n + 1, std::nothrow));
      if (!p) return SmallVecStatus::kOutOfMemory;
      std::memcpy(p, text.data(), n);
      p[n] = '\0';
      next.heap = p;
    }
    release();
    storage_ = next;
    size_ = n;
    return SmallVecStatus::kOk;
  }

  friend bool operator==(const OwnedText& a, const OwnedText& b) noexcept {
    return a.view() == b.view();
  }
  friend bool operator==(const OwnedText& a, std::string_view b) noexcept { return a.view() == b; }
  friend bool operator==(std::string_view a, const OwnedText& b) noexcept { return a == b.view(); }
  friend bool operator!=(const OwnedText& a, const OwnedText& b) noexcept { return !(a == b); }
  friend bool operator!=(const OwnedText& a, std::string_view b) noexcept { return !(a == b); }
  friend bool operator!=(std::string_view a, const OwnedText& b) noexcept { return !(a == b); }

 private:
  void release() noexcept {
    if (size_ >= kInlineBytes) {
      char* old = storage_.heap;
      storage_ = Storage{};
      size_ = 0;
      ::operator delete(old);
    }
  }
  void take(OwnedText& other) noexcept {
    storage_ = std::exchange(other.storage_, Storage{});
    size_ = std::exchange(other.size_, 0);
  }

  Storage storage_{};
  std::size_t size_ = 0;
};

static_assert(sizeof(OwnedText) == sizeof(std::string));
static_assert(alignof(OwnedText) == alignof(std::string));

}  // namespace yukiplt::detail

#endif  // YUKIPLT_DETAIL_OWNED_TEXT_HPP_
