// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_MAPS_CACHE_HPP_
#define YUKIPLT_MAPS_CACHE_HPP_

#include <memory>
#include <type_traits>

#include "checked_index.hpp"
#include "small_vec.hpp"
#include "snapshot_text.hpp"
#include "vma.hpp"

namespace yukiplt::detail {
struct CachedPage {
  VmaInfo vma;
  bool invalid = false;
  bool unknown = false;
};
struct MapsCacheState {
  static constexpr size_t kMaterializedBytes = size_t{64} * 1024 * 1024;
  CheckedSmallVec<VmaInfo, 0> mappings;
  static_assert(std::is_nothrow_swappable_v<decltype(mappings)>);
  CheckedIndex<CachedPage> pages;
  size_t page_size = 0;
  bool invalid = false;
  Error lookup(uintptr_t page, VmaInfo& out, bool baseline = false,
               bool allow_unknown = false) const noexcept;
  [[nodiscard]] Error remember_page(uintptr_t page, const VmaInfo& vma) noexcept;
  // next must be a distinct, unpublished snapshot and is consumed on success.
  [[nodiscard]] Error replace_from(MapsCacheState& next) noexcept;

  static constexpr bool has_page_capacity(size_t records, size_t count) noexcept {
    return records <= kMaterializedBytes / sizeof(VmaInfo) &&
           count < (kMaterializedBytes - records * sizeof(VmaInfo)) /
                       sizeof(decltype(pages)::value_type);
  }
};

class SnapshotParser {
 public:
  explicit SnapshotParser(MapsCacheState& result) noexcept : result_(result) {}
  Error feed(const char* text, size_t length) noexcept { return text_.feed(text, length, *this); }
  Error finish() noexcept { return text_.finish(*this); }
  Error line(const char* text, size_t length) noexcept;
  [[nodiscard]] bool non_monotonic() const noexcept { return non_monotonic_; }
  void reset() noexcept {
    result_.mappings.clear();
    result_.page_size = 0;
    text_.reset();
    previous_ = 0;
    non_monotonic_ = false;
  }

 private:
  MapsCacheState& result_;
  SnapshotText text_;
  uintptr_t previous_ = 0;
  bool non_monotonic_ = false;
};
struct MapsCacheAccess {
  static MapsCacheOwner get(const MapsCache& cache) noexcept;
};
Error process_entry() noexcept;
Error initialize_c_store() noexcept;
}  // namespace yukiplt::detail
#endif
