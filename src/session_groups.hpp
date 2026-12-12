// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SESSION_GROUPS_HPP_
#define YUKIPLT_SESSION_GROUPS_HPP_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <tuple>
#include <type_traits>
#include <utility>

#include "common.hpp"
#include "yukiplt.hpp"

namespace yukiplt::detail {

inline constexpr size_t kGroupLimit = 64;

inline bool same_image(const ImageView& a, const ImageView& b) noexcept {
  return a.load_bias == b.load_bias && a.phdr_table == b.phdr_table &&
         a.phdr_count == b.phdr_count && a.instance_token == b.instance_token;
}

// Small inputs use the caller's linear scan. A failed rebuild leaves the previous
// index and its visit counts intact.
class OperationImages {
 public:
  template <typename ImageAt>
  [[nodiscard]] Error prepare(size_t count, ImageAt image_at) noexcept {
    static_assert(std::is_nothrow_invocable_r_v<ImageView, ImageAt&, size_t>);
    if (count <= kGroupLimit) {
      *this = {};
      return Error::Ok();
    }

    struct Entry {
      ImageView image;
      size_t index;
    };
    CheckedSmallVec<Entry, 0> sorted;
    if (Error e = small_vec_error(sorted.try_reserve(count))) return e;
    for (size_t i = 0; i < count; ++i) sorted.push_reserved({image_at(size_t{i}), i});
    const auto key = [](const Entry& entry) noexcept {
      const auto& image = entry.image;
      return std::make_tuple(image.load_bias, reinterpret_cast<uintptr_t>(image.phdr_table),
                             image.phdr_count, image.instance_token, entry.index);
    };
    std::sort(sorted.begin(), sorted.end(),
              [&](const Entry& a, const Entry& b) noexcept { return key(a) < key(b); });

    OperationImages draft;
    if (Error e = small_vec_error(draft.groups_.try_resize(count))) return e;
    if (Error e = small_vec_error(draft.next_.try_resize(count))) return e;
    // Each run is in input order. Temporarily store its first input index.
    size_t start = 0;
    size_t distinct = 0;
    for (size_t i = 0; i < count; ++i) {
      const auto& entry = sorted[i];
      draft.groups_[entry.index] = sorted[start].index;
      if (i + 1 < count && same_image(entry.image, sorted[i + 1].image)) {
        draft.next_[entry.index] = sorted[i + 1].index;
      } else {
        draft.next_[entry.index] = ~size_t{0};
        start = i + 1;
        ++distinct;
      }
    }

    if (Error e = small_vec_error(draft.first_.try_reserve(distinct))) return e;
    if (Error e = small_vec_error(draft.seen_.try_resize(distinct))) return e;
    // Number groups by first appearance. Every later item points to an index
    // whose group number has already been assigned in this pass.
    for (size_t i = 0; i < count; ++i) {
      const size_t first = draft.groups_[i];
      if (first == i) {
        draft.groups_[i] = draft.first_.size();
        draft.first_.push_reserved(i);
      } else {
        draft.groups_[i] = draft.groups_[first];
      }
    }
    *this = std::move(draft);
    return Error::Ok();
  }

  bool enabled() const noexcept { return !groups_.empty(); }
  size_t group(size_t index) const noexcept { return groups_[index]; }
  size_t first(size_t index) const noexcept { return first_[groups_[index]]; }
  size_t next(size_t index) const noexcept { return next_[index]; }
  size_t visit(size_t index) noexcept { return ++seen_[groups_[index]]; }

 private:
  CheckedSmallVec<size_t, 0> groups_, first_, next_, seen_;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_SESSION_GROUPS_HPP_
