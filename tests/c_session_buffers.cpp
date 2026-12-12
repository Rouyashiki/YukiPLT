// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_session_buffers.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <new>
#include <type_traits>

namespace {
int fail_after = -1;
struct Group {
  struct {
    size_t length;
    size_t size() const noexcept { return length; }
  } target_indices;
};
}  // namespace

void* operator new(size_t size, const std::nothrow_t&) noexcept {
  if (fail_after >= 0 && fail_after-- == 0) return nullptr;
  return ::operator new(size);
}

int main() {
  using yukiplt::ErrorCode;
  using yukiplt::detail::SessionBuffers;
  static_assert(std::is_nothrow_move_assignable_v<SessionBuffers>);
  const std::array<Group, 3> groups{{{{2}}, {{0}}, {{3}}}};
  SessionBuffers records;
  assert(records.prepare(groups, 5).ok());
  records.attempted[2] = 1;
  records.pages[4].address = 123;
  records.recovery[0].diagnostic.residual_page_count = 2;
  const auto* previous = records.pages.data();
  auto unchanged = [&] {
    assert(records.pages.data() == previous && records.pages.size() == 5);
    assert(records.pages[4].address == 123 && records.attempted[2] == 1);
    assert(records.recovery[0].diagnostic.residual_page_count == 2);
  };
  fail_after = 0;
  assert(records.prepare(groups, SIZE_MAX).code == ErrorCode::kIntegerOverflow);
  assert(fail_after == 0);
  unchanged();
  for (int step = 0; step < 3; ++step) {
    fail_after = step;
    assert(records.prepare(groups, 5).code == ErrorCode::kOutOfMemory);
    assert(fail_after == -1);
    unchanged();
  }
  assert(records.prepare(groups, 4).code == ErrorCode::kOutOfBounds);
  unchanged();
  auto oversized = groups;
  oversized[2].target_indices.length = SIZE_MAX;
  assert(records.prepare(oversized, 5).code == ErrorCode::kOutOfBounds);
  unchanged();
  fail_after = 3;
  assert(records.prepare(groups, 5).ok() && fail_after == 0);
  assert(records.recovery.size() == 3 && records.attempted.size() == 3);
  assert(records.recovery[0].page_offset == 0 && records.recovery[1].page_offset == 2);
  assert(records.recovery[2].page_offset == 2);
  assert(records.recovery[0].diagnostic.residual_page_count == 0);
  for (auto byte : records.attempted) assert(byte == 0);
  for (const auto& page : records.pages) assert(page.address == 0 && page.sys_errno == 0);
  assert(records.prepare(std::array<Group, 0>{}, 0).ok());
  assert(records.recovery.empty() && records.pages.empty() && records.attempted.empty());
  assert(fail_after == 0);
}
