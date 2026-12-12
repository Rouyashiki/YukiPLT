// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_STRING_HPP_
#define YUKIPLT_CHECKED_STRING_HPP_

#include <cstddef>
#include <cstring>
#include <string_view>
#include <utility>

#include "small_vec.hpp"

namespace yukiplt::detail {

// Nonempty storage includes the trailing NUL. Default and moved-from strings
// have no elements and use the empty literal until the first write.
class CheckedString final {
  using Storage = CheckedSmallVec<char, 16>;
  using Status = SmallVecStatus;

 public:
  [[nodiscard]] const char* c_str() const noexcept { return bytes_.empty() ? "" : bytes_.data(); }
  [[nodiscard]] std::size_t size() const noexcept { return bytes_.empty() ? 0 : bytes_.size() - 1; }
  [[nodiscard]] std::string_view view() const noexcept { return {c_str(), size()}; }
  [[nodiscard]] bool empty() const noexcept { return size() == 0; }

  [[nodiscard]] Status try_assign(std::string_view text) noexcept {
    if (text.size() >= Storage::max_size()) return Status::kIntegerOverflow;
    if (text.empty()) {
      bytes_.clear();
      return Status::kOk;
    }
    if (text.size() <= size()) {
      std::memmove(bytes_.data(), text.data(), text.size());
      while (bytes_.size() > text.size() + 1) bytes_.pop_back();
      bytes_[text.size()] = '\0';
      return Status::kOk;
    }
    Storage next;
    auto status = next.try_reserve(text.size() + 1);
    if (status != Status::kOk) return status;
    status = next.try_append(text.data(), text.size());
    if (status != Status::kOk) return status;
    status = next.try_push_back('\0');
    if (status == Status::kOk) bytes_ = std::move(next);
    return status;
  }

  [[nodiscard]] Status try_append(std::string_view text) noexcept {
    if (text.empty()) return Status::kOk;
    if (bytes_.empty()) return try_assign(text);
    const auto offset = size();
    // Include the old terminator in the vector's size check and keep it alive
    // until the vector has copied any aliased source, even across reallocation.
    const auto status = bytes_.try_append(text.data(), text.size());
    if (status != Status::kOk) return status;
    auto* tail = bytes_.data() + offset;
    std::memmove(tail, tail + 1, text.size());
    tail[text.size()] = '\0';
    return Status::kOk;
  }

 private:
  Storage bytes_;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_STRING_HPP_
