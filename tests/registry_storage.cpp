// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <sys/syscall.h>

#include <array>
#include <cassert>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>

#include "registry.hpp"
#include "vma.hpp"
#include "yukiplt/detail/owned_text.hpp"

namespace {
constexpr size_t kPage = 4096;
struct Calls {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
};
thread_local Calls calls;
thread_local size_t live = 0;
size_t salt_reads = 0;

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

// Only the isolated test executable links this deterministic input.
extern "C" long synthetic_random_input(long number, ...) asm("__wrap_syscall");
extern "C" long synthetic_random_input(long number, ...) {
  assert(number == SYS_getrandom);
  va_list args;
  va_start(args, number);
  auto* bytes = va_arg(args, unsigned char*);
  const auto size = va_arg(args, size_t);
  va_end(args);
  assert(size == sizeof(uint64_t));
  ++salt_reads;
  std::memset(bytes, 0x35, size);
  return static_cast<long>(size);
}

namespace yukiplt::detail {
size_t page_size() noexcept { return kPage; }
std::mutex& op_mutex() noexcept {
  static std::mutex mutex;
  return mutex;
}
}  // namespace yukiplt::detail

namespace {
using namespace yukiplt;
using namespace yukiplt::detail;
using Prefix = std::array<uint64_t, 8>;
constexpr auto kPath = [] {
  std::array<char, 4097> path{};
  for (size_t i = 0; i + 1 < path.size(); ++i) path[i] = static_cast<char>('a' + i % 26);
  path[0] = '/';
  return path;
}();

// These are integer keys only. No backing mappings or writable targets exist.
constexpr uintptr_t key(size_t i) { return (16 + i) * kPage + 8; }

// Exercise the two reserved buffers independently of any registry transitions.
// Relocating a record must transfer its empty allocation as well as its data.
void check_reserved_buffers() {
  struct Record {
    CheckedSmallVec<SlotRecord, 2> items;
    CheckedSmallVec<PageResidueRecord, 2> extra;
  };
  constexpr size_t kCount = 17;
  std::array<SlotRecord, kCount> items{};
  std::array<PageResidueRecord, kCount> extra{};
  for (size_t i = 0; i < kCount; ++i) {
    items[i].address = key(i);
    extra[i].page = (i + 1) * kPage;
  }
  const auto baseline = live;
  calls = {};
  {
    CheckedSmallVec<Record, 8> records;
    assert(records.try_resize(8) == SmallVecStatus::kOk);
    assert(records[0].items.try_reserve(kCount) == SmallVecStatus::kOk);
    assert(records[0].extra.try_reserve(kCount) == SmallVecStatus::kOk);
    records[0].items.append_reserved(items.data(), kCount);
    auto* const first = records[0].items.data();
    auto* const second = records[0].extra.data();
    assert(records[0].extra.empty() && live == baseline + 2 && !calls.ordinary);

    calls = {1};
    assert(records.try_push_back(Record{}) == SmallVecStatus::kOutOfMemory);
    assert(records.size() == 8 && records[0].items.data() == first &&
           records[0].extra.data() == second);
    assert(calls.checked == 1 && !calls.ordinary && live == baseline + 2);
    calls = {};
    assert(records.try_push_back(Record{}) == SmallVecStatus::kOk);
    assert(records.try_reserve(records.capacity() + 1) == SmallVecStatus::kOk);
    assert(calls.checked == 2 && !calls.ordinary && live == baseline + 3);
    auto& row = records[0];
    assert(row.items.data() == first && row.items.size() == kCount &&
           row.items.capacity() >= kCount);
    assert(row.extra.data() == second && row.extra.empty() && row.extra.capacity() >= kCount);

    calls = {1};
    for (size_t i = 0; i < kCount; ++i) {
      assert(row.items[i].address == key(i));
      items[i].address = key(kCount + i);
    }
    row.items.clear();
    row.items.append_reserved(items.data(), kCount);
    row.extra.append_reserved(extra.data(), kCount);
    assert(row.items.size() == kCount && row.extra.size() == kCount);
    for (size_t i = 0; i < kCount; ++i) {
      assert(row.items[i].address == items[i].address);
      assert(row.extra[i].page == extra[i].page);
    }
    records.clear();
    assert(live == baseline + 1);
  }
  assert(live == baseline && !calls.ordinary && !calls.checked);
}

void check_prefix(const Registry& table, const Prefix& ids) {
  for (size_t i = 0; i < ids.size(); ++i) {
    assert(table.owns_slot(key(i)));
    assert(table.first_slot_of(ids[i]) == key(i));
    OwnedText path;
    assert(table.snapshot_path(ids[i], path).ok() && path.view() == "kept");
  }
}

template <size_t N>
size_t check_growth(Registry& table, size_t fail_at) {
  const auto baseline = live;
  calls = {};
  Prefix ids{};
  for (size_t i = 0; i < ids.size(); ++i) {
    const SlotRecord item{key(i)};
    auto existing = table.claim({}, &item, 1, "kept");
    assert(existing && existing.value() != Registry::kInvalidId);
    ids[i] = existing.value();
  }
  assert(table.live_count() == ids.size() && !calls.ordinary);
  std::array<SlotRecord, N> items{};
  for (size_t i = 0; i < N; ++i) items[i].address = key(ids.size() + i);
  if constexpr (N > 1) items.back().address = items.front().address + 8;
  auto input = kPath;
  auto claim = [&] { return table.claim({}, items.data(), items.size(), input.data()); };
  calls = {fail_at};
  auto result = claim();
  const auto attempts = calls.checked;
  assert(!calls.ordinary);
  if (fail_at) {
    assert(!result && result.error().code == ErrorCode::kOutOfMemory && attempts == fail_at);
    assert(table.live_count() == ids.size());
    check_prefix(table, ids);
    for (const auto& item : items) assert(!table.owns_slot(item.address));
    // Repeat without trimming, including any successfully reserved capacity.
    calls = {};
    result = claim();
  }
  assert(result && result.value() != Registry::kInvalidId && !calls.ordinary);
  const auto id = result.value();
  input.fill('!');
  assert(table.trim_idle_storage().code == ErrorCode::kInvalidArgument);
  assert(table.live_count() == ids.size() + 1);
  check_prefix(table, ids);
  for (const auto& item : items) assert(table.owns_slot(item.address));

  {
    OwnedText copy;
    static_assert(noexcept(table.snapshot_path(id, copy)));
    assert(copy.try_assign("old") == SmallVecStatus::kOk);
    const auto before_copy = live;
    calls = {1};
    assert(table.snapshot_path(id, copy).code == ErrorCode::kOutOfMemory);
    assert(calls.checked == 1 && !calls.ordinary && live == before_copy && copy.view() == "old");
    calls = {};
    assert(table.snapshot_path(id, copy).ok() && !calls.ordinary);
    assert(copy.size() == kPath.size() - 1 &&
           !std::memcmp(copy.c_str(), kPath.data(), kPath.size()));

    // Releasing all owners and discarding retained capacity must be allocation-free.
    calls = {1};
    assert(table.release(id).ok());
    assert(table.live_count() == ids.size());
    for (const auto& item : items) assert(!table.owns_slot(item.address));
    check_prefix(table, ids);
    for (auto existing : ids) assert(table.release(existing).ok());
    assert(!table.live_count() && table.trim_idle_storage().ok());
    assert(table.snapshot_path(id, copy).code == ErrorCode::kInvalidArgument);
    assert(copy.size() == kPath.size() - 1 &&
           !std::memcmp(copy.c_str(), kPath.data(), kPath.size()));
    assert(!calls.checked && !calls.ordinary);
  }
  assert(live == baseline);
  return attempts;
}

template <size_t N>
void exercise(Registry& table) {
  const size_t attempts = check_growth<N>(table, 0);
  assert(attempts >= 2);
  for (size_t i = 1; i <= attempts; ++i) check_growth<N>(table, i);
}

void check_reuse(Registry& table) {
  const auto baseline = live;
  const SlotRecord item{key(0)};
  static_assert(noexcept(table.claim({}, &item, 1)));
  calls = {};
  const auto first = table.claim({}, &item, 1, "kept");
  assert(first && table.release(first.value()).ok());
  calls = {1};
  const auto failed = table.claim({}, &item, 1, kPath.data());
  assert(!failed && failed.error().code == ErrorCode::kOutOfMemory);
  assert(calls.checked == 1 && !calls.ordinary && !table.live_count());
  assert(!table.owns_slot(item.address));
  calls = {};
  const auto second = table.claim({}, &item, 1, kPath.data());
  assert(second && second.value() != first.value() && table.owns_slot(item.address));
  calls = {1};
  const auto duplicate = table.claim({}, &item, 1, kPath.data());
  assert(!duplicate && duplicate.error().code == ErrorCode::kAlreadyHooked);
  assert(!calls.checked && !calls.ordinary);
  assert(table.release(first.value()).code == ErrorCode::kInvalidArgument);
  assert(table.live_count() == 1 && table.owns_slot(item.address));
  assert(table.release(second.value()).ok() && table.trim_idle_storage().ok());

  calls = {};
  const auto fresh = table.claim({}, &item, 1);
  assert(fresh && fresh.value() != first.value() && fresh.value() != second.value());
  OwnedText path;
  assert(path.try_assign("old") == SmallVecStatus::kOk);
  assert(table.snapshot_path(fresh.value(), path).ok() && path.empty());
  assert(table.release(fresh.value()).ok() && table.trim_idle_storage().ok());
  assert(!calls.ordinary && live == baseline);
}
}  // namespace

int main() {
  check_reserved_buffers();
  std::lock_guard<std::mutex> lock(op_mutex());
  const auto baseline = live;
  auto& table = Registry::instance();
  assert(table.salt_ready() && salt_reads == 1);
  exercise<1>(table);
  exercise<17>(table);
  check_reuse(table);
  assert(table.trim_idle_storage().ok() && live == baseline && salt_reads == 1);
}
