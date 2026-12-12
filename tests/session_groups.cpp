// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "session_groups.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <limits>
#include <new>
#include <type_traits>

namespace {
struct Calls {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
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
void* operator new[](size_t size) { return ::operator new(size); }
void* operator new[](size_t size, const std::nothrow_t& tag) noexcept {
  return ::operator new(size, tag);
}
[[gnu::noinline]] void operator delete(void* p) noexcept {
  if (p) --live;
  std::free(p);
}
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }

namespace {
using yukiplt::ErrorCode;
using yukiplt::ImageView;
using yukiplt::detail::OperationImages;
using yukiplt::detail::same_image;

static_assert(yukiplt::detail::kGroupLimit == 64);
static_assert(std::is_nothrow_default_constructible_v<OperationImages>);
static_assert(std::is_nothrow_move_assignable_v<OperationImages>);
constexpr size_t kEnd = ~size_t{0};

// Encode labels across the four identity fields. The pointer is only a key.
constexpr yukiplt::NativeElfPhdr headers[2]{};
ImageView image(size_t label) noexcept {
  return {label >> 3, &headers[label & 1], 1 + ((label >> 1) & 1),
          uint64_t{(label >> 2) & 1} << 48};
}

template <size_t N>
void verify(OperationImages& index, const std::array<size_t, N>& labels) {
  assert(index.enabled());
  std::array<size_t, N> numbers{}, visits{};
  size_t distinct = 0;
  for (size_t i = 0; i < N; ++i) {
    size_t first = 0;
    while (labels[first] != labels[i]) ++first;
    numbers[i] = first == i ? distinct++ : numbers[first];
    size_t next = i + 1;
    while (next < N && labels[next] != labels[i]) ++next;
    assert(index.first(i) == first && index.group(i) == numbers[i]);
    assert(index.next(i) == (next == N ? kEnd : next));
    const size_t expected = ++visits[numbers[i]];
    assert(index.visit(i) == expected);
  }
  for (size_t i = N; i-- > 0;) {
    const size_t expected = ++visits[numbers[i]];
    assert(index.visit(i) == expected);
  }
}

void boundaries() {
  const size_t baseline = live;
  calls = {1};
  OperationImages index;
  size_t reads = 0;
  const auto at = [&](size_t i) noexcept {
    ++reads;
    return image(64 - i);
  };
  static_assert(noexcept(index.prepare(0, at)));
  assert(!index.enabled());
  for (size_t count : {0, 1, 63, 64}) {
    assert(index.prepare(count, at).ok() && !index.enabled());
  }
  assert(index.prepare(std::numeric_limits<size_t>::max(), at).code == ErrorCode::kIntegerOverflow);
  assert(!reads && !calls.checked && !calls.ordinary && live == baseline);

  calls = {};
  assert(index.prepare(65, at).ok());
  std::array<size_t, 65> descending{};
  for (size_t i = 0; i < descending.size(); ++i) descending[i] = 64 - i;
  verify(index, descending);
  assert(index.prepare(65, [](size_t) noexcept { return image(0); }).ok());
  verify(index, std::array<size_t, 65>{});
  calls = {1};
  assert(index.prepare(64, at).ok() && !index.enabled());
  assert(!calls.checked && !calls.ordinary && live == baseline);
}

void failures() {
  std::array<size_t, 193> labels{};
  for (size_t i = 0; i < labels.size(); ++i) labels[i] = ((i * 73) ^ (i / 3)) % 23;
  const auto at = [&](size_t i) noexcept { return image(labels[i]); };
  const auto single = [](size_t) noexcept { return image(0); };
  const size_t baseline = live;
  size_t attempts = 0;
  {
    OperationImages index;
    calls = {};
    assert(index.prepare(labels.size(), at).ok());
    attempts = calls.checked;
    assert(attempts && !calls.ordinary);
    verify(index, labels);
  }
  assert(live == baseline);
  for (size_t fail = 1; fail <= attempts; ++fail) {
    OperationImages index;
    calls = {fail};
    assert(index.prepare(labels.size(), at).code == ErrorCode::kOutOfMemory);
    assert(!index.enabled() && live == baseline && calls.checked == fail && !calls.ordinary);

    calls = {};
    assert(index.prepare(65, single).ok() && index.visit(42) == 1);
    const size_t retained = live;
    calls = {fail};
    assert(index.prepare(labels.size(), at).code == ErrorCode::kOutOfMemory);
    assert(index.enabled() && live == retained && calls.checked == fail && !calls.ordinary);
    assert(index.group(42) == 0 && index.first(42) == 0 && index.next(42) == 43);
    assert(index.visit(0) == 2);

    calls = {};
    assert(index.prepare(labels.size(), at).ok() && !calls.ordinary);
    calls = {1};
    verify(index, labels);
    assert(!calls.checked && !calls.ordinary);
  }
  assert(live == baseline);
}
}  // namespace

int main() {
  assert(same_image(image(0), image(0)));
  for (size_t label : {1, 2, 4, 8}) assert(!same_image(image(0), image(label)));
  boundaries();
  failures();
}
