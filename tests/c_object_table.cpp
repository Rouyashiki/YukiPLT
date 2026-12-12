// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_object_table.hpp"

#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <limits>
#include <new>
#include <thread>
#include <utility>

namespace {
struct Allocations {
  int fail_after = -1;
  int single = 0;
  int arrays = 0;
  bool reject() noexcept {
    if (fail_after < 0) return false;
    if (!fail_after) return true;
    --fail_after;
    return false;
  }
};
thread_local Allocations allocations;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  ++allocations.single;
  return allocations.reject() ? nullptr : ::operator new(n);
}
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept {
  ++allocations.arrays;
  return allocations.reject() ? nullptr : ::operator new[](n);
}

namespace {
using yukiplt::ErrorCode;
using yukiplt::detail::CheckedShared;
using yukiplt::detail::try_make_shared;
using yukiplt::detail::c_objects::Kind;
using yukiplt::detail::c_objects::Object;
using yukiplt::detail::c_objects::ObjectTable;

constexpr auto kKind = Kind::kPlan;
constexpr uint64_t salt = 0x8a9bce5612340000ULL;

struct Dummy final : Object {
  explicit Dummy(int& count) noexcept : Object(kKind), destroyed(count) {}
  ~Dummy() override { ++destroyed; }
  bool can_destroy() const noexcept override {
    ++checks;
    return allowed;
  }

  int& destroyed;
  mutable int checks = 0;
  bool allowed = true;
};

void check_handles() {
  int destroyed = 0;
  ObjectTable table(1);
  assert(!table.acquire(0, kKind));
  uint64_t token = 0;
  assert(table.destroy(token, kKind).ok());
  auto empty = table.publish(nullptr);
  assert(!empty && empty.error().code == ErrorCode::kOutOfMemory);

  auto owner = try_make_shared<Dummy>(destroyed);
  const auto result = table.publish(owner);
  assert(result && result.value() == (2u ^ 1u));
  token = result.value();
  const auto stale = token;
  allocations = {0};
  assert(table.acquire(token, Kind::kRules).error().code == ErrorCode::kInvalidArgument);
  assert(table.destroy(token, Kind::kRules).code == ErrorCode::kInvalidArgument);
  assert(token == stale && owner->checks == 0);
  owner->allowed = false;
  assert(table.destroy(token, kKind).code == ErrorCode::kInvalidArgument);
  assert(token == stale && owner->checks == 1);
  auto lease = table.acquire(token, kKind).value();
  assert(lease.get() == owner.get());
  owner->allowed = true;
  owner.reset();
  assert(table.destroy(token, kKind).ok() && token == 0);
  assert(destroyed == 0 && lease.use_count() == 1);
  assert(table.destroy(token, kKind).ok());
  assert(!table.acquire(stale, kKind));
  uint64_t expired = stale;
  assert(table.destroy(expired, kKind).code == ErrorCode::kInvalidArgument && expired == stale);
  lease.reset();
  assert(destroyed == 1 && allocations.single == 0 && allocations.arrays == 0);
  allocations = {};
  auto fresh = table.publish(try_make_shared<Dummy>(destroyed));
  assert(fresh && fresh.value() != stale && !table.acquire(stale, kKind));
  assert(table.destroy(fresh.value(), kKind).ok() && destroyed == 2);
}

void check_exhaustion() {
  constexpr auto max = std::numeric_limits<uint64_t>::max();
  int destroyed = 0;
  auto value = try_make_shared<Dummy>(destroyed);
  ObjectTable skipped(max - 1, max - 1);
  ObjectTable last(0, max - 1);
  auto final_id = last.publish(value);
  assert(final_id && final_id.value() == max - 1);
  allocations = {0};
  for (auto* table : {&last, &skipped}) {
    for (int i = 0; i < 2; ++i) {
      auto result = table->publish(value);
      assert(!result && result.error().code == ErrorCode::kOutOfBounds);
    }
  }
  assert(allocations.single == 0 && allocations.arrays == 0);
  assert(last.destroy(final_id.value(), kKind).ok());
  allocations = {};
}

void check_failures(std::size_t existing) {
  for (int step = 0; step < 2; ++step) {
    int destroyed = 0;
    ObjectTable table(salt);
    std::array<uint64_t, 8> tokens{};
    auto saved = try_make_shared<Dummy>(destroyed);
    for (std::size_t i = 0; i < existing; ++i) {
      auto id = table.publish(saved);
      assert(id);
      tokens[i] = id.value();
    }

    auto pending = try_make_shared<Dummy>(destroyed);
    allocations = {step};
    auto failed = table.publish(pending);
    assert(!failed && failed.error().code == ErrorCode::kOutOfMemory);
    assert(pending.use_count() == 1 && saved.use_count() == existing + 1);
    assert(!table.acquire((existing + 1) ^ salt, kKind));
    for (std::size_t i = 0; i < existing; ++i)
      assert(table.acquire(tokens[i], kKind).value().get() == saved.get());

    allocations = {};
    auto retry = table.publish(pending);
    assert(retry && retry.value() == ((existing + 2) ^ salt));
    assert(table.acquire(retry.value(), kKind).value().get() == pending.get());
    for (std::size_t i = 0; i < existing; ++i) assert(table.destroy(tokens[i], kKind).ok());
    assert(table.destroy(retry.value(), kKind).ok());
    assert(pending.use_count() == 1 && saved.use_count() == 1);
  }
}

void check_collisions() {
  int destroyed = 0;
  ObjectTable table(salt);
  auto retained = try_make_shared<Dummy>(destroyed);
  auto first = table.publish(try_make_shared<Dummy>(destroyed));
  assert(first);
  // Failed allocations leave gaps. Generations 1, 9 and 17 share a bucket.
  auto next_in_bucket = [&] {
    allocations = {0};
    for (int i = 0; i < 7; ++i) {
      auto unavailable = table.publish(retained);
      assert(!unavailable && unavailable.error().code == ErrorCode::kOutOfMemory);
    }
    allocations = {};
    return table.publish(try_make_shared<Dummy>(destroyed));
  };
  auto second = next_in_bucket();
  auto third = next_in_bucket();
  assert(second && third);
  assert(table.destroy(second.value(), kKind).ok() && destroyed == 1);
  assert(table.acquire(first.value(), kKind) && table.acquire(third.value(), kKind));
  assert(table.destroy(third.value(), kKind).ok() && destroyed == 2);
  assert(table.destroy(first.value(), kKind).ok() && destroyed == 3);
}

void check_growth() {
  int destroyed = 0;
  ObjectTable table(salt);
  constexpr std::size_t count = 65;
  std::array<uint64_t, count> tokens{};
  std::array<CheckedShared<Dummy>, count> objects;
  for (auto& object : objects) object = try_make_shared<Dummy>(destroyed);

  allocations = {};
  for (std::size_t i = 0; i < count; ++i) {
    const auto result = table.publish(objects[i]);
    assert(result && result.value() == ((i + 1) ^ salt));
    tokens[i] = result.value();
  }
  assert(allocations.single == static_cast<int>(count) && allocations.arrays == 5);
  allocations = {0};
  for (std::size_t parity = 0; parity < 2; ++parity) {
    for (std::size_t i = parity; i < count; i += 2) {
      uint64_t old = tokens[i];
      assert(table.acquire(old, kKind).value().get() == objects[i].get());
      assert(table.destroy(tokens[i], kKind).ok() && tokens[i] == 0);
      assert(!table.acquire(old, kKind) && objects[i].use_count() == 1);
    }
  }
  assert(allocations.single == 0 && allocations.arrays == 0);
  allocations = {};
  auto again = table.publish(objects[0]);
  assert(again && allocations.single == 1 && allocations.arrays == 1);
  assert(table.destroy(again.value(), kKind).ok());
}

struct Probe final : Object {
  explicit Probe(std::atomic<int>& state) noexcept : Object(kKind), phase(state) {}
  ~Probe() override { checkpoint(3); }
  bool can_destroy() const noexcept override {
    checkpoint(1);
    return true;
  }

  void checkpoint(int n) const noexcept {
    phase.store(n);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (phase.load() == n) {
      assert(std::chrono::steady_clock::now() < deadline);
      std::this_thread::yield();
    }
  }
  std::atomic<int>& phase;
};

void check_unlocked_callbacks() {
  int destroyed = 0;
  std::atomic<int> phase{0};
  ObjectTable table(salt);
  auto peer = table.publish(try_make_shared<Dummy>(destroyed));
  auto probe = table.publish(try_make_shared<Probe>(phase));
  assert(peer && probe);
  // Another thread must be able to enter the same table during both callbacks.
  std::thread reader([&] {
    for (int i : {1, 3}) {
      while (phase.load() != i) std::this_thread::yield();
      assert(table.acquire(peer.value(), kKind));
      phase.store(i + 1);
    }
  });
  assert(table.destroy(probe.value(), kKind).ok());
  reader.join();
  assert(phase == 4);
  assert(table.destroy(peer.value(), kKind).ok() && destroyed == 1);
}
}  // namespace

int main() {
  check_handles();
  check_exhaustion();
  check_failures(0);
  check_failures(8);
  check_collisions();
  check_growth();
  check_unlocked_callbacks();
}
