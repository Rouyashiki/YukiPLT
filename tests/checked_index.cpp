// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "checked_index.hpp"

#include <array>
#include <cassert>
#include <cstdint>
#include <iterator>
#include <limits>
#include <new>
#include <type_traits>
#include <utility>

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
using yukiplt::detail::CheckedIndex;
using Key = std::uintptr_t;
using Index = CheckedIndex<Key>;
using Entry = std::pair<const Key, Key>;
static_assert(std::is_same_v<Index::value_type, Entry>);
static_assert(std::is_same_v<decltype(*std::declval<Index&>().begin()), Entry&>);
static_assert(std::is_same_v<decltype(*std::declval<const Index&>().begin()), const Entry&>);
static_assert(std::is_convertible_v<Index::iterator, Index::const_iterator>);
static_assert(!std::is_convertible_v<Index::const_iterator, Index::iterator>);
static_assert(!std::is_copy_constructible_v<Index> && !std::is_copy_assignable_v<Index>);
static_assert(std::is_nothrow_move_constructible_v<Index> &&
              std::is_nothrow_move_assignable_v<Index>);
static_assert(noexcept(std::declval<Index&>().try_emplace(1, 2)));

void exercise_keys() {
  Index index;
  const auto& read = index;
  assert(index.empty() && index.begin() == read.end());
  assert(read.find(0) == index.end());
  constexpr Key max = std::numeric_limits<Key>::max();
  assert(index.try_emplace(max, 1));
  auto high = index.begin();
  assert(index.try_emplace(0, 2));
  auto low = index.begin();
  auto* slot = &low->second;
  assert(index.try_emplace(max / 2, *slot));
  *slot = 3;
  assert(index.try_emplace(0, 99));
  assert(index.size() == 3 && read.find(0)->second == 3);
  assert(read.find(max - 1) == read.end());
  Index::const_iterator it = low;
  assert(it == read.begin() && it++->first == 0);
  assert(it->first == max / 2 && it->second == 2);
  assert(++it == high && it->first == max && it->second == 1);
  assert(++it == read.end());
}

template <typename Order>
void exercise_order(Order order) {
  constexpr Key count = 16384;
  Index index;
  auto first_key = order(0, count);
  assert(index.try_emplace(first_key, 0));
  auto first = index.find(first_key);
  auto* entry = &*first;
  for (Key i = 1; i < count; ++i) assert(index.try_emplace(order(i, count), i));
  assert(index.size() == count && &*index.find(first_key) == entry);
  assert(first == index.find(first_key) && first->second == 0);
  const auto& read = index;
  Key expected = 0;
  for (const auto& row : read) {
    assert(row.first == expected++ && order(row.second, count) == row.first);
    const auto found = read.find(row.first);
    assert(found != read.end() && &*found == &row);
  }
  assert(expected == count && read.find(count) == read.end());
}

struct alignas(128) Value {
  static inline int live = 0;
  explicit Value(int n) noexcept : number(n) { ++live; }
  Value(const Value& other) noexcept : Value(other.number) {}
  Value(Value&&) = delete;
  Value& operator=(const Value&) = delete;
  ~Value() { --live; }
  int number;
};

void exercise_failures() {
  constexpr std::array<Key, 12> keys{8, 4, 6, 15, 10, 7, 2, 3, 1, 13, 9, 0};
  using Values = CheckedIndex<Value>;
  Values index;
  std::array<Values::iterator, keys.size()> saved{};
  for (std::size_t i = 0; i < keys.size(); ++i) {
    const Value value(static_cast<int>(i));
    fail_after = 0;
    assert(!index.try_emplace(keys[i], value) && fail_after == -1);
    assert(index.size() == i && index.find(keys[i]) == index.end());
    assert(Value::live == static_cast<int>(i) + 1);
    assert(std::distance(index.begin(), index.end()) == static_cast<std::ptrdiff_t>(i));
    for (std::size_t j = 0; j < i; ++j) {
      assert(saved[j] == index.find(keys[j]));
      assert(saved[j]->second.number == static_cast<int>(j));
    }

    fail_after = 1;
    assert(index.try_emplace(keys[i], value) && fail_after == 0);
    saved[i] = index.find(keys[i]);
    assert(saved[i] != index.end());
    assert(reinterpret_cast<Key>(&saved[i]->second) % alignof(Value) == 0);
    assert(index.try_emplace(keys[i], Value(-1)) && fail_after == 0);
    assert(saved[i]->second.number == value.number && index.size() == i + 1);
    assert(Value::live == static_cast<int>(i) + 2);
  }
}

void exercise_ownership() {
  Index a;
  Index b;
  fail_after = 0;
  assert(!a.try_emplace(3, 3) && a.empty());
  assert(a.try_emplace(3, 3) && a.try_emplace(4, 4) && b.try_emplace(5, 5));
  auto it = a.begin();
  auto* slot = &it->second;
  fail_after = 0;
  a.swap(b);
  assert(a.size() == 1 && a.find(5) == a.begin());
  assert(b.size() == 2 && it == b.begin() && &b.find(3)->second == slot);
  assert((++it)->first == 4 && ++it == b.end());
  b.swap(b);
  Index c(std::move(b));
  assert(b.empty() && b.begin() == b.end() && &c.begin()->second == slot);
  a = std::move(c);
  assert(a.size() == 2 && c.empty() && &a.begin()->second == slot);
  a.swap(b);
  assert(a.empty() && b.size() == 2 && b.find(4)->second == 4);
}
}  // namespace

int main() {
  exercise_keys();
  exercise_order([](Key i, Key) { return i; });
  exercise_order([](Key i, Key count) { return count - 1 - i; });
  exercise_order([](Key i, Key count) { return i % 2 ? count - 1 - i / 2 : i / 2; });
  exercise_order([](Key i, Key count) { return i % 2 ? i / 2 : count - 1 - i / 2; });
  exercise_failures();
  assert(Value::live == 0 && fail_after == 0);
  exercise_ownership();
  assert(fail_after == 0);
}
