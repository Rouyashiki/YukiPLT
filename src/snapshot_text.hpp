// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SNAPSHOT_TEXT_HPP_
#define YUKIPLT_SNAPSHOT_TEXT_HPP_

#include <cstddef>
#include <cstring>

#include "common.hpp"

namespace yukiplt::detail {

// Use one instance per input. Stop on the first error and call finish once after successful feeds.
// The sink borrows each line only for the duration of its callback.
class SnapshotText {
 public:
  static constexpr size_t kMaxBytes = size_t{64} * 1024 * 1024;

  template <class Sink>
  Error feed(const char* text, size_t length, Sink& sink) noexcept {
    static_assert(noexcept(sink.line(text, length)));
    if (!text) return Error::Make(ErrorCode::kNullPointer);
    if (length > kMaxBytes - bytes_) return Error::Make(ErrorCode::kOutOfBounds);
    bytes_ += length;
    while (length != 0) {
      size_t size = 0;
#if defined(__arm__)
      // Short-line memchr calls are costly on ARM32 Bionic.
      while (size < length && text[size] != '\n') {
        if (text[size] == '\0') return Error::Make(ErrorCode::kVmaUnavailable);
        ++size;
      }
#else
      const auto* newline = static_cast<const char*>(std::memchr(text, '\n', length));
      size = newline ? static_cast<size_t>(newline - text) : length;
      if (std::memchr(text, '\0', size)) return Error::Make(ErrorCode::kVmaUnavailable);
#endif
      if (size == length) return append(text, size);
      if (pending_.empty()) {
        if (Error error = sink.line(text, size)) return error;
      } else {
        if (Error error = append(text, size)) return error;
        if (Error error = sink.line(pending_.data(), pending_.size())) return error;
        pending_.clear();
      }
      text += size + 1;
      length -= size + 1;
    }
    return Error::Ok();
  }

  template <class Sink>
  Error finish(Sink& sink) noexcept {
    static_assert(noexcept(sink.line(pending_.data(), pending_.size())));
    if (!bytes_) return Error::Make(ErrorCode::kVmaUnavailable);
    return pending_.empty() ? Error::Ok() : sink.line(pending_.data(), pending_.size());
  }

  void reset() noexcept {
    pending_.clear();
    bytes_ = 0;
  }

 private:
  Error append(const char* text, size_t length) noexcept {
    return small_vec_error(pending_.try_append(text, length, kMaxBytes));
  }

  CheckedSmallVec<char, 64> pending_;
  size_t bytes_ = 0;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_SNAPSHOT_TEXT_HPP_
