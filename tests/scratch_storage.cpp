// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <new>

#include "maps_cache.hpp"
#include "memory.hpp"
#include "registry.hpp"

#if defined(__cpp_exceptions)
#error "Scratch storage must be tested with exceptions disabled"
#endif

namespace {
using yukiplt::Error;
using yukiplt::ErrorCode;
using yukiplt::detail::MapsCoverage;
using yukiplt::detail::PlatformOps;
using yukiplt::detail::Txn;

struct Calls {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
  size_t reads = 0;
};
Calls calls;
size_t live = 0;

[[gnu::noinline]] void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(size_t size) {
  ++calls.ordinary;
  if (void* p = allocate(size)) return p;
  std::abort();
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  return ++calls.checked == calls.fail_at ? nullptr : allocate(size);
}
[[gnu::noinline]] void operator delete(void* p) noexcept {
  if (p) --live;
  std::free(p);
}
void operator delete(void* p, size_t) noexcept { ::operator delete(p); }

// The synthetic reader stops preparation before any of these dependencies are used.
namespace yukiplt::detail {
bool parse_maps_line(const char*, size_t, VmaInfo&) noexcept { std::abort(); }
Error MapsCacheState::lookup(uintptr_t, VmaInfo&, bool, bool) const noexcept { std::abort(); }
Registry& Registry::instance() noexcept { std::abort(); }
CachedPage* Registry::cached_page(uintptr_t) noexcept { std::abort(); }
}  // namespace yukiplt::detail

namespace {
// Nine distinct numbers exceed each of the five inline capacities.
constexpr uintptr_t kInput[] = {4096, 8192, 12288, 16384, 20480, 24576, 28672, 32768, 36864};
constexpr size_t kArrays = 5;
Error stop(void*, MapsCoverage&) noexcept {
  ++calls.reads;
  assert(live == kArrays);
  return Error::Make(ErrorCode::kVmaUnavailable);
}
constexpr PlatformOps kOps{nullptr, stop, nullptr, nullptr, nullptr};

void check_overflow() {
  calls = {};
  Txn scratch(kOps, 4096);
  constexpr auto too_many = std::numeric_limits<size_t>::max();
  constexpr uintptr_t unused = 1;
  for (size_t count : {size_t{1}, size_t{2}}) {
    const auto error = scratch.prepare(kInput, count, &unused, too_many);
    assert(error.code == ErrorCode::kIntegerOverflow);
    assert(!calls.checked && !calls.ordinary && !calls.reads && !live);
  }
}

void check_failure(size_t fail_at) {
  calls = {fail_at};
  {
    Txn scratch(kOps, 4096);
    if (fail_at) {
      const auto error = scratch.prepare(kInput, std::size(kInput));
      assert(error.code == ErrorCode::kOutOfMemory);
      assert(calls.checked == fail_at && !calls.ordinary && !calls.reads);
      calls = {};
    }
    // A retry on the same object may reuse scratch arrays retained after failure.
    const auto result = scratch.prepare(kInput, std::size(kInput));
    assert(result.code == ErrorCode::kVmaUnavailable && calls.reads == 1);
    if (!fail_at) assert(calls.checked == kArrays);
    assert(!calls.ordinary);
  }
  assert(!live);
}
}  // namespace

int main() {
  check_overflow();
  for (size_t fail_at = 0; fail_at <= kArrays; ++fail_at) check_failure(fail_at);
}
