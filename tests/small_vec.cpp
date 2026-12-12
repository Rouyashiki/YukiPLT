// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <new>
#include <type_traits>
#include <utility>

#include "common.hpp"

namespace {
int fail_after = -1;
bool fail_allocation() noexcept { return fail_after >= 0 && fail_after-- == 0; }
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  return fail_allocation() ? nullptr : ::operator new(n);
}

void* operator new(std::size_t n, std::align_val_t alignment, const std::nothrow_t&) noexcept {
  return fail_allocation() ? nullptr : ::operator new(n, alignment);
}

namespace {
using yukiplt::detail::CheckedSmallVec;
using yukiplt::detail::SmallVec;
using Status = yukiplt::detail::SmallVecStatus;

struct Value {
  static inline int live = 0;
  explicit Value(const int& v) noexcept : x(v) { ++live; }
  Value(const Value& other) noexcept : Value(other.x) {}
  Value(Value&& other) noexcept : Value(std::exchange(other.x, -1)) {}
  ~Value() { --live; }
  int x;
};

struct Selective {
  Selective() noexcept(false);
  explicit Selective(int n) noexcept : value(n) {}
  explicit Selective(std::nullptr_t) noexcept(false);
  Selective(const Selective&) noexcept(false);
  Selective(Selective&&) noexcept = default;
  int value;
};

template <typename Vec, template <typename> class Expr, typename = void>
constexpr bool kSupports = false;
template <typename Vec, template <typename> class Expr>
constexpr bool kSupports<Vec, Expr, std::void_t<Expr<Vec>>> = true;

template <typename Vec>
using Reserve = decltype(std::declval<Vec&>().reserve(1));
template <typename Vec>
using EmplaceNull = decltype(std::declval<Vec&>().try_emplace_back(nullptr));
template <typename Vec>
using CopyFrom = decltype(std::declval<Vec&>().try_copy_from(std::declval<const Vec&>()));
template <typename Vec>
using CopyElement = decltype(std::declval<Vec&>().try_push_back(std::declval<const Vec&>()[0]));
template <typename Vec>
using Append = decltype(std::declval<Vec&>().try_append(nullptr, 0));
template <typename Vec>
using Resize = decltype(std::declval<Vec&>().try_resize(1));

using Checked = CheckedSmallVec<Selective, 1>;
static_assert(!std::is_copy_constructible_v<Checked> && !std::is_copy_assignable_v<Checked>);
static_assert(std::is_nothrow_move_constructible_v<Checked> &&
              std::is_nothrow_move_assignable_v<Checked>);
static_assert(noexcept(std::declval<Checked&>().try_emplace_back(1)));
static_assert(noexcept(std::declval<Checked&>().try_reserve(1)));
static_assert(noexcept(std::declval<Checked&>().try_push_back(Selective(1))));
static_assert(noexcept(std::declval<CheckedSmallVec<int>&>().try_resize(1)));
static_assert(!kSupports<Checked, Resize> && !kSupports<CheckedSmallVec<Value>, Resize>);
static_assert(!kSupports<Checked, Reserve> && !kSupports<Checked, EmplaceNull>);
static_assert(!kSupports<Checked, CopyFrom> && !kSupports<Checked, CopyElement> &&
              !kSupports<Checked, Append>);
static_assert(kSupports<CheckedSmallVec<Value>, CopyFrom> &&
              kSupports<CheckedSmallVec<Value>, CopyElement> &&
              kSupports<CheckedSmallVec<Value>, Append>);
#if defined(__cpp_exceptions)
static_assert(kSupports<SmallVec<Selective>, Reserve> &&
              kSupports<SmallVec<Selective>, EmplaceNull>);
#endif

void exercise_checked_construction() {
  Checked v;
  assert(v.try_emplace_back(7) == Status::kOk);
  fail_after = 0;
  assert(v.try_emplace_back(9) == Status::kOutOfMemory);
  assert(v.size() == 1 && v[0].value == 7);
  assert(v.try_push_back(Selective(9)) == Status::kOk);
  Checked moved = std::move(v);
  assert(v.empty() && moved.size() == 2 && moved[0].value == 7 && moved[1].value == 9);
}

void exercise_heap_only_move() {
  CheckedSmallVec<Value, 0> source;
  CheckedSmallVec<Value, 0> target;
  assert(source.try_emplace_back(42) == Status::kOk);
  assert(target.try_emplace_back(7) == Status::kOk);
  const auto* storage = source.data();
  fail_after = 0;
  target = std::move(source);
  assert(target.data() == storage && target.size() == 1 && target[0].x == 42);
  assert(Value::live == 1 && source.empty() && source.capacity() == 0);
  auto empty = std::move(source);
  assert(empty.empty() && empty.capacity() == 0);
  target = std::move(empty);
  assert(target.empty() && target.capacity() == 0 && Value::live == 0);
  assert(fail_after == 0);
  fail_after = -1;
}

void exercise_resize() {
  CheckedSmallVec<unsigned, 0> words;
  fail_after = 0;
  assert(words.try_resize(0) == Status::kOk && fail_after == 0);
  assert(words.try_resize(3) == Status::kOutOfMemory && words.capacity() == 0);
  assert(words.try_resize(3) == Status::kOk && words.size() == 3);
  for (auto& word : words) {
    assert(word == 0);
    word = 42;
  }
  fail_after = 0;
  assert(words.try_resize(1) == Status::kOk && words.try_resize(3) == Status::kOk);
  assert(words[0] == 42 && words[1] == 0 && words[2] == 0 && fail_after == 0);

  struct Item : Value {
    Item() noexcept : Value(17) {}
    Item(const Item&) = delete;
    Item(Item&&) noexcept = default;
  };
  CheckedSmallVec<Item, 2> items;
  assert(items.try_resize(2) == Status::kOk && Value::live == 2);
  items[0].x = 8;
  items[1].x = 9;
  for (const auto n : {std::size_t{4}, std::size_t{9}}) {
    const auto* before = items.data();
    const auto size = items.size();
    const auto capacity = items.capacity();
    fail_after = 0;
    assert(items.try_resize(items.max_size() + 1) == Status::kIntegerOverflow);
    assert(items.try_resize(std::numeric_limits<std::size_t>::max()) == Status::kIntegerOverflow);
    assert(fail_after == 0 && items.try_resize(n) == Status::kOutOfMemory);
    assert(items.data() == before && items.size() == size && items.capacity() == capacity);
    assert(items[0].x == 8 && items[1].x == 9 && Value::live == static_cast<int>(size));
    assert(items.try_resize(n) == Status::kOk && items.size() == n);
    assert(items[0].x == 8 && items[1].x == 9 && Value::live == static_cast<int>(n));
    for (std::size_t i = 2; i < n; ++i) assert(items[i].x == 17);
  }
  const auto* heap = items.data();
  fail_after = 0;
  assert(items.try_resize(1) == Status::kOk && Value::live == 1 && items[0].x == 8);
  assert(items.try_resize(2) == Status::kOk && Value::live == 2 && items[1].x == 17);
  assert(items.try_resize(0) == Status::kOk && Value::live == 0);
  assert(items.empty() && items.data() == heap && fail_after == 0);
  fail_after = -1;
}

template <template <typename, std::size_t> class Vec>
void exercise_failures() {
  // One allocation for each of the first two grows, reserve, and copy.
  for (int step = 0; step <= 4; ++step) {
    Vec<Value, 1> v;
    Vec<Value, 1> copy;
    fail_after = step;
    assert(v.try_emplace_back(8) == Status::kOk);
    assert(copy.try_emplace_back(7) == Status::kOk);
    auto* before = v.data();
    auto status = v.try_push_back(v[0]);
    assert(status == (step == 0 ? Status::kOutOfMemory : Status::kOk));
    if (step == 0) {
      assert(v.size() == 1 && v[0].x == 8 && v.data() == before);
      continue;
    }
    assert(v.size() == 2 && v[0].x == 8 && v[1].x == 8);
    before = v.data();
    status = v.try_push_back(std::move(v[1]));
    assert(status == (step == 1 ? Status::kOutOfMemory : Status::kOk));
    if (step == 1) {
      assert(v.size() == 2 && v[1].x == 8 && v.data() == before);
      continue;
    }
    assert(v.size() == 3 && v[0].x == 8 && v[1].x == -1 && v[2].x == 8);
    assert(v.try_emplace_back(4) == Status::kOk);
    before = v.data();
    status = v.try_reserve(7);
    assert(status == (step == 2 ? Status::kOutOfMemory : Status::kOk));
    if (step == 2) {
      assert(v.size() == 4 && v.capacity() == 4 && v.data() == before);
      assert(v[0].x == 8 && v[1].x == -1 && v[2].x == 8 && v[3].x == 4);
      continue;
    }
    assert(v.try_reserve(6) == Status::kOk && v.capacity() == 7);
    before = copy.data();
    status = copy.try_copy_from(v);
    assert(status == (step == 3 ? Status::kOutOfMemory : Status::kOk));
    if (step == 3) {
      assert(copy.size() == 1 && copy.data() == before && copy[0].x == 7);
      assert(v.size() == 4 && v[3].x == 4);
      continue;
    }
    assert(step == 4 && copy.size() == 4 && copy.data() != v.data());
    assert(copy.try_copy_from(copy) == Status::kOk && copy[3].x == 4);
    copy.pop_back();
    assert(Value::live == 7);
    copy.clear();
    assert(copy.empty() && Value::live == 4);
    assert(copy.try_copy_from(v) == Status::kOk && fail_after == 0);
  }
  fail_after = -1;
  assert(Value::live == 0);
}

void exercise_member_alias() {
  struct CopyRelocated : Value {
    explicit CopyRelocated(int&& member) noexcept : Value(std::exchange(member, -1)) {}
    CopyRelocated(const CopyRelocated&) noexcept = default;
    CopyRelocated(CopyRelocated&& other) noexcept(false) : Value(std::move(other)) {}
  };
  SmallVec<CopyRelocated, 1> v;
  assert(v.try_emplace_back(31) == Status::kOk);
  fail_after = 0;
  assert(v.try_emplace_back(std::move(v[0].x)) == Status::kOutOfMemory);
  assert(v.size() == 1 && v[0].x == 31);

  // Growing and appending in place must both consume the selected member.
  assert(v.try_emplace_back(std::move(v[0].x)) == Status::kOk);
  assert(v[0].x == -1 && v[1].x == 31);
  assert(v.try_reserve(3) == Status::kOk);
  assert(v.try_emplace_back(std::move(v[1].x)) == Status::kOk);
  assert(v[1].x == -1 && v[2].x == 31);
}

template <template <typename, std::size_t> class Vec>
void exercise_append() {
  Vec<char, 4> bytes;
  fail_after = 0;
  assert(bytes.try_append(nullptr, 0) == Status::kOk);
  assert(bytes.try_append("a\0bc", 4) == Status::kOk);
  auto* before = bytes.data();
  assert(bytes.try_append(before, bytes.max_size()) == Status::kIntegerOverflow);
  assert(bytes.try_append(before, 1, 3) == Status::kIntegerOverflow);
  assert(bytes.try_append(before, 2, 5) == Status::kIntegerOverflow);
  assert(fail_after == 0 && bytes.try_append(before + 1, 2) == Status::kOutOfMemory);
  assert(bytes.data() == before && bytes.size() == 4 && std::memcmp(before, "a\0bc", 4) == 0);
  assert(bytes.try_append(before + 1, 2, 7) == Status::kOk);
  assert(bytes.capacity() == 7 && bytes.size() == 6);
  fail_after = 0;
  assert(bytes.try_append(bytes.data() + 3, 1) == Status::kOk && fail_after == 0);
  assert(std::memcmp(bytes.data(), "a\0bc\0bc", 7) == 0);
  before = bytes.data();
  assert(bytes.try_append(before, bytes.size()) == Status::kOutOfMemory);
  assert(bytes.data() == before && bytes.size() == 7);
  assert(bytes.try_append(before, bytes.size()) == Status::kOk);
  assert(bytes.size() == 14 && std::memcmp(bytes.data(), bytes.data() + 7, 7) == 0);

  const Value input[] = {Value(11), Value(12)};
  for (int step = 0; step <= 3; ++step) {
    Vec<Value, 0> values;
    fail_after = step;
    for (int i = 0; i < 3; ++i) {
      const auto size = values.size();
      const auto capacity = values.capacity();
      const auto* data = values.data();
      const auto result = values.try_append(i == 0 ? input : data, i == 0 ? 2 : size);
      if (step == i) {
        assert(result == Status::kOutOfMemory && values.size() == size);
        assert(values.capacity() == capacity && data == values.data());
        break;
      }
      assert(result == Status::kOk && values.size() == (size_t{2} << i));
    }
    assert(Value::live == 2 + static_cast<int>(values.size()));
    for (size_t i = 0; i < values.size(); ++i) assert(values[i].x == input[i % 2].x);
  }
  fail_after = -1;
}

template <template <typename, std::size_t> class Vec>
void exercise_lifetimes() {
  Vec<Value, 1> v;
  assert(v.try_emplace_back(42) == Status::kOk);
  Vec<Value, 1> moved(std::move(v));
  assert(v.empty() && moved.size() == 1 && moved[0].x == 42);
  assert(moved.try_emplace_back(moved[0].x) == Status::kOk);
  assert(moved[0].x == 42 && moved[1].x == 42);
  auto* heap = moved.data();
  v = std::move(moved);
  assert(v.data() == heap && moved.empty() && moved.capacity() == 1);
  assert(moved.try_emplace_back(7) == Status::kOk);
  v = std::move(moved);
  assert(Value::live == 1 && v.size() == 1 && v[0].x == 7);
  assert(v.try_copy_from(moved) == Status::kOk && Value::live == 0);
}

template <template <typename, std::size_t> class Vec>
void exercise_bounds() {
  struct alignas(128) Aligned : Value {
    using Value::Value;
  };
  Vec<Aligned, 1> v;
  assert(v.try_emplace_back(9) == Status::kOk);
  assert(reinterpret_cast<std::uintptr_t>(v.data()) % alignof(Aligned) == 0);
  fail_after = 0;
  assert(v.try_reserve(std::numeric_limits<std::size_t>::max()) == Status::kIntegerOverflow);
  assert(v.try_reserve(v.max_size() + 1) == Status::kIntegerOverflow);
  assert(fail_after == 0 && v.try_reserve(2) == Status::kOutOfMemory);
  assert(v.size() == 1 && v[0].x == 9);
  assert(v.try_push_back(v[0]) == Status::kOk && v[1].x == 9);
  assert(reinterpret_cast<std::uintptr_t>(v.data()) % alignof(Aligned) == 0);
  Vec<int, 0> zero;
  assert(zero.capacity() == 0 && zero.empty());
  assert(zero.try_push_back(3) == Status::kOk && zero.capacity() == 1);
  assert(zero.try_push_back(zero[0]) == Status::kOk && zero[1] == 3);
}

#if defined(__cpp_exceptions)
struct Failure {};

template <bool MoveNoexcept>
struct Throwing : Value {
  static inline int copies = -1;
  using Value::Value;
  Throwing(const Throwing& other) : Value(other) {
    if (copies >= 0 && copies-- == 0) throw Failure{};
  }
  Throwing(Throwing&& other) noexcept(MoveNoexcept) : Value(std::move(other)) {
    if constexpr (!MoveNoexcept) {
      if (copies >= 0 && copies-- == 0) throw Failure{};
    }
  }
};

template <typename Fn>
void expect_failure(Fn fn) {
  const int before = Value::live;
  try {
    fn();
    assert(false);
  } catch (const Failure&) {
    assert(Value::live == before);
  }
}

template <bool MoveNoexcept>
void exercise_append_exceptions() {
  using Item = Throwing<MoveNoexcept>;
  SmallVec<Item, 2> values;
  values.emplace_back(1);
  values.emplace_back(2);
  auto* before = values.data();
  // A throwing move requires copying the prefix as well as the new range.
  for (int step = 0; step < (MoveNoexcept ? 2 : 4); ++step) {
    Item::copies = step;
    expect_failure([&] { (void)values.try_append(before, 2); });
    assert(values.data() == before && values.size() == 2 && values.capacity() == 2);
    assert(values[0].x == 1 && values[1].x == 2);
  }
  assert(values.try_append(before, 2) == Status::kOk);
  assert(values.try_reserve(6) == Status::kOk);
  before = values.data();
  Item::copies = 1;
  expect_failure([&] { (void)values.try_append(before + 1, 2); });
  assert(values.data() == before && values.size() == 4 && values.capacity() == 6);
  assert(values.try_append(before + 1, 2) == Status::kOk);
  assert(values.size() == 6 && values[4].x == 2 && values[5].x == 1);
}

void exercise_exceptions() {
  struct ThrowingMove : Value {
    using Value::Value;
    ThrowingMove(const ThrowingMove&) noexcept = default;
    ThrowingMove(ThrowingMove&& other) : Value(std::move(other)) { throw Failure{}; }
  };
  SmallVec<ThrowingMove, 1> alias;
  alias.emplace_back(7);
  expect_failure([&] { alias.push_back(std::move(alias[0])); });
  assert(alias.size() == 1 && alias.capacity() == 1 && alias[0].x == 7);
  alias.reserve(2);
  auto* storage = alias.data();
  expect_failure([&] { alias.push_back(std::move(alias[0])); });
  // In-place construction can consume the argument before throwing.
  assert(alias.data() == storage && alias.size() == 1);

  using Fragile = Throwing<false>;
  SmallVec<Fragile, 2> src;
  src.emplace_back(1);
  src.emplace_back(2);
  SmallVec<Fragile, 2> dst;
  dst.emplace_back(5);
  auto* before = src.data();
  for (int step = 0; step <= 2; ++step) {
    Fragile::copies = step;
    expect_failure([&] { src.push_back(std::move(src[0])); });
    assert(src.data() == before && src.size() == 2 && src[0].x == 1 && src[1].x == 2);
  }
  Fragile::copies = 1;
  expect_failure([&] { src.reserve(10); });
  assert(src.data() == before && src.size() == 2);
  Fragile::copies = 1;
  expect_failure([&] { auto copy = src; });
  Fragile::copies = 1;
  expect_failure([&] { auto moved = std::move(src); });
  assert(src.data() == before && src.size() == 2 && src[0].x == 1 && src[1].x == 2);
  Fragile::copies = 1;
  expect_failure([&] { dst = src; });
  assert(dst.size() == 1 && dst[0].x == 5);
  Fragile::copies = 1;
  expect_failure([&] { dst = std::move(src); });
  assert(dst[0].x == 5 && src[0].x == 1);

  SmallVec<Fragile, 2> staged;
  staged.emplace_back(4);
  auto* inline_data = staged.data();
  staged = dst;
  assert(staged.capacity() >= 2 && staged.size() == 1 && staged[0].x == 5);
  auto* heap_data = staged.data();
  assert(heap_data != inline_data);
  Fragile::copies = 1;
  expect_failure([&] { staged = src; });
  assert(staged.data() == heap_data && staged.size() == 1 && staged[0].x == 5);
  staged = src;
  assert(staged.data() == inline_data && staged.size() == 2 && staged[1].x == 2);

  src.push_back(std::move(src[0]));
  assert(src[0].x == -1 && src[2].x == 1);
  fail_after = 0;
  try {
    dst = src;
    assert(false);
  } catch (const std::bad_alloc&) {
    assert(dst.size() == 1 && dst[0].x == 5);
  }
  try {
    dst.reserve(dst.max_size() + 1);
    assert(false);
  } catch (const std::length_error&) {
    assert(dst.capacity() == 2);
  }

  using Movable = Throwing<true>;
  SmallVec<Movable, 1> from;
  SmallVec<Movable, 1> to;
  from.emplace_back(11);
  to.emplace_back(9);
  Movable::copies = 0;
  expect_failure([&] { to = from; });
  assert(to[0].x == 9);
  Movable::copies = 0;
  expect_failure([&] { from.push_back(from[0]); });
  assert(from[0].x == 11 && from.size() == 1);
  to = from;
  assert(to[0].x == 11);
}
#endif
}  // namespace

int main() {
  exercise_checked_construction();
  exercise_heap_only_move();
  exercise_resize();
  exercise_failures<CheckedSmallVec>();
  exercise_append<CheckedSmallVec>();
  exercise_lifetimes<CheckedSmallVec>();
  exercise_bounds<CheckedSmallVec>();
  exercise_failures<SmallVec>();
  exercise_member_alias();
  exercise_append<SmallVec>();
  exercise_lifetimes<SmallVec>();
  exercise_bounds<SmallVec>();
#if defined(__cpp_exceptions)
  exercise_append_exceptions<true>();
  exercise_append_exceptions<false>();
  exercise_exceptions();
#endif
  assert(Value::live == 0);
}
