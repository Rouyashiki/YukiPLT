// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_C_SESSION_BUFFERS_HPP_
#define YUKIPLT_C_SESSION_BUFFERS_HPP_

#include <cstddef>
#include <cstdint>
#include <utility>

#include "common.hpp"
#include "small_vec.hpp"

namespace yukiplt::detail {

// These diagnostic buffers share a lifetime and use offsets instead of
// pointers so moving the prepared result never invalidates a page range.
struct SessionBuffers {
  struct Recovery {
    RecoveryDiagnostic diagnostic;
    size_t page_offset = 0;
  };

  CheckedSmallVec<Recovery, 0> recovery;
  CheckedSmallVec<ResidualPage, 0> pages;
  CheckedSmallVec<uint8_t, 0> attempted;

  template <typename Groups>
  [[nodiscard]] Error prepare(const Groups& groups, size_t count) noexcept {
    if (groups.size() > recovery.max_size() || count > pages.max_size())
      return Error::Make(ErrorCode::kIntegerOverflow);
    SessionBuffers next;
    if (auto e = small_vec_error(next.recovery.try_resize(groups.size()))) return e;
    if (auto e = small_vec_error(next.attempted.try_resize(groups.size()))) return e;
    if (auto e = small_vec_error(next.pages.try_resize(count))) return e;
    size_t offset = 0;
    for (size_t i = 0; i < groups.size(); ++i) {
      const size_t length = groups[i].target_indices.size();
      if (length > count - offset) return Error::Make(ErrorCode::kOutOfBounds);
      next.recovery[i].page_offset = offset;
      offset += length;
    }
    *this = std::move(next);
    return Error::Ok();
  }
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_C_SESSION_BUFFERS_HPP_
