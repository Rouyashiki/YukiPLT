// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <new>
#include <string_view>

#include "maps_cache.hpp"

namespace {
int fail_after = -1;
size_t test_page_size = 4096;
}  // namespace

void* operator new(std::size_t bytes, const std::nothrow_t&) noexcept {
  if (fail_after == 0) return nullptr;
  if (fail_after > 0) --fail_after;
  return ::operator new(bytes);
}

namespace yukiplt::detail {
size_t page_size() noexcept { return test_page_size; }
}  // namespace yukiplt::detail

namespace {
using yukiplt::Error;
using yukiplt::ErrorCode;
using yukiplt::detail::MapsCacheState;
using yukiplt::detail::SnapshotParser;
using yukiplt::detail::VmaInfo;

constexpr size_t max_pages =
    MapsCacheState::kMaterializedBytes / sizeof(decltype(MapsCacheState::pages)::value_type);
static_assert(MapsCacheState::has_page_capacity(0, max_pages - 1));
static_assert(!MapsCacheState::has_page_capacity(0, max_pages));
static_assert(!MapsCacheState::has_page_capacity(SIZE_MAX, 0));
static_assert(!MapsCacheState::has_page_capacity(1, SIZE_MAX));

Error parse(MapsCacheState& state, std::string_view text, size_t chunk = SIZE_MAX) noexcept {
  SnapshotParser parser(state);
  while (!text.empty()) {
    const size_t length = std::min(chunk, text.size());
    if (Error e = parser.feed(text.data(), length)) return e;
    text.remove_prefix(length);
  }
  return parser.finish();
}

constexpr std::string_view sample =
    "1000-2000 r--p 00000000 00:00 0  /long-name-abcdefghijklmnopqrstuvwxyz0123456789\n"
    "2000-4000 rw-p 00000000 00:00 1\n"
    "5000-8000 r--s 00000000 00:00 2";

void check_parse() {
  for (size_t chunk = 1; chunk <= sample.size(); ++chunk) {
    MapsCacheState state;
    assert(parse(state, sample, chunk).ok());
    assert(state.page_size == 4096 && state.mappings.size() == 3);
    VmaInfo result;
    assert(state.lookup(0x3000, result).ok() && result.begin == 0x2000 && result.writable);
    assert(state.lookup(0x4000, result).code == ErrorCode::kOutOfBounds);
    assert(state.lookup(0x7000, result).ok() && result.shared);
  }
  for (const auto* input : {"", "1000-2000 r--p 0 00:00\n", "0000-1001 r--p 0 00:00 0\n",
                            "1000-4000 rw-p 0 00:00 0\n2000-5000 rw-p 0 00:00 0\n"}) {
    MapsCacheState state;
    assert(parse(state, input).code == ErrorCode::kVmaUnavailable);
  }
  test_page_size = 0;
  MapsCacheState state;
  assert(parse(state, sample).code == ErrorCode::kUnsupportedFormat);
  test_page_size = 4096;
}

void check_parse_failures() {
  for (int step = 0; step < 16; ++step) {
    MapsCacheState state;
    fail_after = step;
    const Error result = parse(state, sample, 11);
    fail_after = -1;
    if (result.ok()) {
      assert(step >= 4 && state.mappings.size() == 3);
      return;
    }
    assert(result.code == ErrorCode::kOutOfMemory && result.sys_errno == 0);
    assert(state.mappings.size() < 3);
  }
  assert(false);
}

void check_replacement() {
  MapsCacheState state;
  assert(parse(state, "1000-8000 r--p 0 00:00 0\n").ok());
  auto* original = state.mappings.data();
  for (uintptr_t page = 0x1000; page < 0x8000; page += 0x1000)
    assert(state.remember_page(page, *original).ok());
  auto saved = state.pages.find(0x2000);
  saved->second.unknown = true;
  fail_after = 0;
  assert(state.remember_page(0x2000, {}).ok() && saved->second.unknown);
  fail_after = -1;
  state.invalid = true;

  // One unrepresented page is dropped. Another entry is already present in
  // the incoming index. The five other pages must be copied before publication.
  for (int step = 0; step <= 5; ++step) {
    MapsCacheState next;
    assert(parse(next, sample).ok());
    assert(next.remember_page(0x1000, next.mappings[0]).ok());
    next.pages.begin()->second.invalid = true;
    fail_after = step;
    const Error result = state.replace_from(next);
    assert(fail_after == 0);
    fail_after = -1;
    if (step == 5) {
      assert(result.ok() && state.mappings.size() == 3 && !state.invalid);
      assert(state.pages.size() == 6 && state.pages.find(0x4000) == state.pages.end());
      VmaInfo info;
      assert(state.lookup(0x1000, info).code == ErrorCode::kInvalidArgument);
      assert(state.lookup(0x1000, info, true).ok());
      assert(state.lookup(0x2000, info).ok() && info.writable);
      assert(state.lookup(0x4000, info).code == ErrorCode::kOutOfBounds);
      return;
    }
    assert(result.code == ErrorCode::kOutOfMemory && result.sys_errno == 0);
    assert(state.invalid && state.mappings.size() == 1 && state.mappings.data() == original);
    assert(state.pages.size() == 7 && state.pages.find(0x2000) == saved);
    assert(saved->second.unknown && !saved->second.vma.writable);
    assert(next.pages.size() == static_cast<size_t>(step + 1));
  }
}
}  // namespace

int main() {
  check_parse();
  check_parse_failures();
  check_replacement();
}
