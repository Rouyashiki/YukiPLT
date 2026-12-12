// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "session_storage.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <type_traits>
#include <utility>

namespace {
struct Allocations {
  size_t fail_checked = 0;
  size_t fail_ordinary = 0;
  size_t checked = 0;
  size_t ordinary = 0;
};
thread_local Allocations calls;
thread_local size_t live = 0;

[[gnu::noinline]] void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(size_t size) {
  if (++calls.ordinary != calls.fail_ordinary) {
    if (void* p = allocate(size)) return p;
  }
#if defined(__cpp_exceptions)
  throw std::bad_alloc();
#else
  std::abort();
#endif
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  return ++calls.checked == calls.fail_checked ? nullptr : allocate(size);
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

namespace yukiplt {
// Group rows contain default-constructed handles only.
HookHandle::~HookHandle() { assert(!valid()); }
}  // namespace yukiplt

namespace {
using namespace yukiplt;
using namespace yukiplt::detail;

// Group order is first appearance, deliberately different from numeric order.
constexpr size_t kOrder[] = {0, 1, 0, 2, 1, 0};
constexpr size_t kFirst[] = {0, 1, 3};
constexpr uint64_t kIdentity[] = {31, 7, 19};
size_t group_of(size_t index) { return kOrder[index % 6]; }

auto label(char field, size_t index) {
  std::array<char, 97> text{};
  text.fill(field);
  text[94] = static_cast<char>('0' + index / 10);
  text[95] = static_cast<char>('0' + index % 10);
  text[96] = '\0';
  return text;
}

void check_text(const ResultText& text, char field, size_t index) {
  const auto expected = label(field, index);
  assert(text.size() + 1 == expected.size());
  assert(std::memcmp(text.c_str(), expected.data(), expected.size()) == 0);
}

template <class Target>
decltype(auto) metadata(Target& item) {
  if constexpr (std::is_same_v<std::remove_const_t<Target>, FunctionPlannedTarget>)
    return (item.selected.base);
  else
    return (item.selected);
}

template <class Target>
struct Plan {
  ResultRows<Target> targets;
  ResultRows<ResultText> paths;
};

template <class Target>
struct Rows {
  static constexpr bool kFunction = std::is_same_v<Target, FunctionPlannedTarget>;
  ResultRows<std::conditional_t<kFunction, FunctionSessionTargetResult, SessionTargetResult>>
      targets;
  ResultRows<std::conditional_t<kFunction, FunctionSessionImageResult, SessionImageResult>> images;
  ResultRows<ResultText> paths;
};

template <class Target>
Plan<Target> make_plan(size_t count) {
  Plan<Target> input;
  for (size_t i = 0; i < count; ++i) {
    Target item{};
    item.image.instance_token = kIdentity[group_of(i)];
    auto& base = metadata(item);
    assert(assign_text(base.import.symbol, label('s', i).data()).ok());
    assert(assign_text(base.version.name, label('v', i).data()).ok());
    assert(assign_text(base.version.dependency, label('d', i).data()).ok());
    base.import.symbol_index = static_cast<uint32_t>(i + 1);
    base.import.relocation_index = i;
    base.version.index = static_cast<uint16_t>(i + 2);
    base.version.source = VersionSource::kNeeded;
    base.version.table_present = true;
    base.version.hidden = i % 2 != 0;
    if constexpr (Rows<Target>::kFunction) {
      item.selected.source = RelocationSource::kRela;
      item.selected.relocation_type = static_cast<uint32_t>(17 + i);
      item.selected.symbol_type = 2;
      item.require_current = i % 2 == 0;
      item.expected_current = i + 9;
    }
    assert(append_row(input.targets, std::move(item)).ok());
    ResultText path;
    if (kFirst[group_of(i)] == i) assert(assign_text(path, label('p', i).data()).ok());
    assert(append_row(input.paths, std::move(path)).ok());
  }
  return input;
}

template <class Target>
void check_target(const Target& item, size_t i) {
  assert(item.image.instance_token == kIdentity[group_of(i)] && !item.image.phdr_table);
  assert(!item.replacement && !item.out_original);
  const auto& base = metadata(item);
  check_text(base.import.symbol, 's', i);
  check_text(base.version.name, 'v', i);
  check_text(base.version.dependency, 'd', i);
  assert(base.import.symbol_index == i + 1 && base.import.relocation_index == i);
  assert(base.version.index == i + 2 && base.version.source == VersionSource::kNeeded);
  assert(base.version.table_present && base.version.hidden == (i % 2 != 0));
  if constexpr (Rows<Target>::kFunction) {
    assert(item.selected.source == RelocationSource::kRela);
    assert(item.selected.relocation_type == 17 + i && item.selected.symbol_type == 2);
    assert(item.require_current == (i % 2 == 0) && item.expected_current == i + 9);
  }
}

template <class Target>
void check_rows(const Rows<Target>& out, size_t count) {
  const size_t groups = count == 1 ? 1 : 3;
  assert(out.targets.size() == count && out.images.size() == groups && out.paths.size() == groups);
  for (size_t i = 0; i < count; ++i) {
    check_target(out.targets[i].target, i);
    assert(!out.targets[i].original);
  }
  for (size_t g = 0; g < groups; ++g) {
    const auto& image = out.images[g];
    assert(image.image.instance_token == kIdentity[g] && !image.image.phdr_table);
    assert(!image.handle.valid() && image.state == SessionState::kPrepared);
    check_text(out.paths[g], 'p', kFirst[g]);
    size_t next = 0;
    for (size_t i = 0; i < count; ++i) {
      if (group_of(i) != g) continue;
      assert(next < image.target_indices.size() && image.target_indices[next] == i);
      ++next;
    }
    assert(image.target_indices.size() == next);
  }
}

template <class Target>
Rows<Target> exercise(size_t count) {
  const auto plan = make_plan<Target>(count);
  const auto previous = make_plan<Target>(1);
  Rows<Target> out;
  auto copy = [&](const Plan<Target>& source) {
    return copy_session_rows(source.targets, source.paths, out.targets, out.images, out.paths);
  };
  calls = {};
  assert(copy(plan).ok());
  const auto total = calls;
  if constexpr (kCheckedResults)
    assert(total.checked && !total.ordinary);
  else
    assert(total.ordinary);
  for (size_t n = 1; n <= total.checked + total.ordinary; ++n) {
    calls = {};
    assert(copy(previous).ok());
    const auto* targets = out.targets.data();
    const auto* images = out.images.data();
    const auto* paths = out.paths.data();
    const auto* symbol = metadata(targets[0].target).import.symbol.data();
    const auto* indices = images[0].target_indices.data();
    const auto* name = paths[0].data();
    const auto baseline = live;
    calls = n <= total.checked ? Allocations{n, 0} : Allocations{0, n - total.checked};
    assert(copy(plan).code == ErrorCode::kOutOfMemory);
    if (calls.fail_checked)
      assert(calls.checked == calls.fail_checked);
    else
      assert(calls.ordinary == calls.fail_ordinary);
    if constexpr (kCheckedResults) assert(!calls.ordinary);
    assert(live == baseline && targets == out.targets.data() && images == out.images.data() &&
           paths == out.paths.data());
    check_rows(out, 1);
    assert(symbol == metadata(targets[0].target).import.symbol.data());
    assert(indices == images[0].target_indices.data() && name == paths[0].data());
    calls = {};
    assert(copy(plan).ok());
    assert(calls.checked == total.checked && calls.ordinary == total.ordinary);
    check_rows(out, count);
  }
  for (size_t i = 0; i < count; ++i) {
    check_target(plan.targets[i], i);
    if (kFirst[group_of(i)] == i)
      check_text(plan.paths[i], 'p', i);
    else
      assert(plan.paths[i].empty());
  }
  return out;
}
}  // namespace

int main() {
  const auto baseline = live;
  for (size_t count : {size_t{6}, kGroupLimit + 1}) {
    // Both input plans have already been destroyed before reading each result.
    check_rows(exercise<PlannedTarget>(count), count);
    assert(live == baseline);
    check_rows(exercise<FunctionPlannedTarget>(count), count);
    assert(live == baseline);
  }
}
