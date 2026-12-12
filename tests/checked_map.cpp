// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "yukiplt/detail/checked_map.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <new>
#include <numeric>
#include <random>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace {
bool fail_next = false;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  return std::exchange(fail_next, false) ? nullptr : ::operator new(n);
}
void* operator new(std::size_t n, std::align_val_t align, const std::nothrow_t&) noexcept {
  return std::exchange(fail_next, false) ? nullptr : ::operator new(n, align);
}

namespace {
using yukiplt::detail::CheckedMap;
using Status = yukiplt::detail::SmallVecStatus;
using Word = std::size_t;
constexpr auto kMax = std::numeric_limits<Word>::max();

// Start at the last bucket so every collision chain wraps around.
struct Collide {
  Word operator()(Word) const noexcept { return kMax; }
};

template <typename K, typename V, typename H>
constexpr bool kSdkLayout = sizeof(CheckedMap<K, V, H>) == sizeof(std::unordered_map<K, V, H>) &&
                            alignof(CheckedMap<K, V, H>) == alignof(std::unordered_map<K, V, H>);

using Map = CheckedMap<Word, Word, Collide>;
static_assert(kSdkLayout<Word, Word, Collide> && kSdkLayout<int, int, std::hash<int>>);
static_assert(std::is_nothrow_default_constructible_v<Map>);
static_assert(!std::is_copy_constructible_v<Map> && !std::is_copy_assignable_v<Map>);
static_assert(std::is_nothrow_move_constructible_v<Map> && std::is_nothrow_move_assignable_v<Map>);
static_assert(std::is_same_v<decltype(*std::declval<Map&>().begin()), const Map::value_type&>);
static_assert(std::is_same_v<decltype(std::declval<const Map&>().find(0)), const Map::value_type*>);
static_assert(noexcept(std::declval<Map&>().try_insert_or_assign(1, 2)));
static_assert(noexcept(std::declval<Map&>().try_reserve(1)));
static_assert(noexcept(std::declval<Map&>().swap(std::declval<Map&>())));

void check_reserve() {
  Map map;
  fail_next = true;
  assert(map.empty() && !map.find(0) && map.begin() == map.end());
  assert(map.try_reserve(0) == Status::kOk);
  assert(map.try_reserve(kMax) == Status::kIntegerOverflow && fail_next);
  assert(map.try_reserve(100) == Status::kOutOfMemory && !fail_next);
  assert(map.empty() && map.try_reserve(100) == Status::kOk);
  assert(map.begin() == map.end());
  fail_next = true;
  for (Word i = 0; i < 100; ++i) assert(map.try_insert_or_assign(i, i + 7) == Status::kOk);
  const auto* first = map.find(0);
  assert(first && first->second == 7 && !map.find(kMax));
  assert(map.try_reserve(100) == Status::kOk && map.try_reserve(0) == Status::kOk);
  assert(map.try_reserve(kMax / 2 + 1) == Status::kIntegerOverflow && fail_next);
  assert(map.try_reserve(512) == Status::kOutOfMemory && !fail_next);
  assert(map.size() == 100 && map.find(0) == first);
  for (Word i = 0; i < 100; ++i) assert(map.find(i)->second == i + 7);
  assert(map.try_reserve(512) == Status::kOk && map.size() == 100);
  for (Word i = 0; i < 100; ++i) assert(map.find(i)->second == i + 7);
}

template <typename Hash>
void check_growth() {
  CheckedMap<Word, Word, Hash> map;
  std::array<Word, 257> order{};
  std::iota(order.begin(), order.end(), Word{0});
  std::mt19937 random(123);
  std::shuffle(order.begin(), order.end(), random);
  Word failures = 0;
  for (Word i = 0; i < order.size(); ++i) {
    const Word key = order[i];
    const auto* first = map.find(order[0]);
    fail_next = true;
    auto result = map.try_insert_or_assign(key, 0);
    if (result == Status::kOutOfMemory) {
      ++failures;
      assert(!fail_next && map.size() == i && !map.find(key) && map.find(order[0]) == first);
      for (Word j = 0; j < i; ++j) assert(map.find(order[j])->second == order[j] + 1);
      assert(map.try_insert_or_assign(key, 0) == Status::kOk);
    } else {
      assert(result == Status::kOk && fail_next);
    }
    const auto* row = map.find(key);
    assert(row && !row->second);
    fail_next = true;
    assert(map.try_insert_or_assign(key, key + 1) == Status::kOk);
    assert(map.try_insert_or_assign(row->first, row->second) == Status::kOk);
    assert(fail_next && map.size() == i + 1 && row == map.find(key) && row->second == key + 1);
    fail_next = false;
  }
  assert(failures > 1 && !map.find(kMax));
  const auto& read = map;
  std::array<bool, order.size()> seen{};
  for (const auto& entry : read) {
    const auto [key, value] = entry;
    assert(key < seen.size() && !seen[key] && value == key + 1 && read.find(key) == &entry);
    seen[key] = true;
  }
  assert(std::all_of(seen.begin(), seen.end(), [](bool value) { return value; }));
  assert(std::distance(read.begin(), read.end()) == static_cast<std::ptrdiff_t>(read.size()));
  auto it = read.begin();
  const auto first = it++;
  assert(first->first == read.begin()->first && it != read.begin());
  assert(map.try_insert_or_assign(kMax, 99) == Status::kOk && map.find(kMax)->second == 99);
}

void check_aliases() {
  Map map;
  for (Word i = 0; i < 3; ++i) assert(map.try_insert_or_assign(i, i + 10) == Status::kOk);
  const auto& key = map.find(0)->second;
  const auto& value = map.find(1)->second;
  fail_next = true;
  assert(map.try_insert_or_assign(key, value) == Status::kOutOfMemory && !fail_next);
  assert(key == 10 && value == 11 && map.size() == 3);
  assert(map.try_insert_or_assign(key, value) == Status::kOk);
  assert(map.size() == 4 && map.find(10)->second == 11);
}

struct Key {
  std::uint64_t id;
  Word part;
  bool operator==(const Key& other) const noexcept { return id == other.id && part == other.part; }
};
struct HashKey {
  Word operator()(const Key& key) const noexcept { return static_cast<Word>(key.id); }
};
struct alignas(128) Value {
  static inline int live = 0;
  explicit Value(int n) noexcept : number(n) { ++live; }
  Value(const Value& other) noexcept : Value(other.number) {}
  Value& operator=(const Value&) noexcept = default;
  ~Value() { --live; }
  int number;
};
static_assert(kSdkLayout<Key, Value, HashKey>);
using Values = CheckedMap<Key, Value, HashKey>;

void check_moved_sources(Values& constructed_from, Values& assigned_from) {
  for (auto* source : {&constructed_from, &assigned_from}) {
    assert(source->empty() && !source->find({1, 2}) && source->begin() == source->end());
    assert(source->try_insert_or_assign({1, 2}, Value(11)) == Status::kOk);
    assert(source->find({1, 2})->second.number == 11);
  }
}

void check_ownership() {
  Values a, b;
  assert(a.try_insert_or_assign({1, 2}, Value(7)) == Status::kOk);
  assert(a.try_insert_or_assign({1, 3}, Value(9)) == Status::kOk);
  assert(b.try_insert_or_assign({1, 4}, Value(10)) == Status::kOk);
  assert(Value::live == 3);
  fail_next = true;
  assert(a.try_reserve(32) == Status::kOutOfMemory && Value::live == 3);
  assert(a.try_reserve(32) == Status::kOk && Value::live == 3);
  auto* first = a.find({1, 2});
  assert(reinterpret_cast<std::uintptr_t>(&first->second) % alignof(Value) == 0);
  fail_next = true;
  a.swap(b);
  assert(a.size() == 1 && a.find({1, 4})->second.number == 10 && b.find({1, 2}) == first);
  Values moved(std::move(b));
  a = std::move(moved);
  assert(a.find({1, 2}) == first && a.size() == 2 && Value::live == 2);
  assert(a.try_insert_or_assign({1, 2}, Value(42)) == Status::kOk);
  assert(first->second.number == 42 && a.find({1, 3})->second.number == 9 && fail_next);
  fail_next = false;
  check_moved_sources(b, moved);
  assert(Value::live == 4);
}
}  // namespace

int main() {
  check_reserve();
  check_growth<Collide>();
  check_growth<std::hash<Word>>();
  check_aliases();
  check_ownership();
  assert(!Value::live && !fail_next);
}
