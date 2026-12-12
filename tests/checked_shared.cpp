// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "yukiplt/detail/checked_shared.hpp"

#include <atomic>
#include <cassert>
#include <cstdint>
#include <limits>
#include <new>
#include <thread>
#include <type_traits>
#include <utility>

namespace {
thread_local int allocations = 0;
thread_local bool fail = false;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  ++allocations;
  return fail ? nullptr : ::operator new(n);
}

void* operator new(std::size_t n, std::align_val_t alignment, const std::nothrow_t&) noexcept {
  ++allocations;
  return fail ? nullptr : ::operator new(n, alignment);
}

namespace {
using yukiplt::detail::CheckedShared;
using yukiplt::detail::CheckedWeak;
using yukiplt::detail::static_pointer_cast;
using yukiplt::detail::try_make_shared;

struct Prefix {
  int pad = 4;
};
struct Base {
  int value = 42;
};
struct Object : Prefix, Base {
  explicit Object(std::atomic<int>& count) noexcept : destroyed(count) {}
  ~Object() { ++destroyed; }
  std::atomic<int>& destroyed;
};

static_assert(std::is_nothrow_constructible_v<CheckedShared<Base>, const CheckedShared<Object>&>);
static_assert(std::is_nothrow_assignable_v<CheckedShared<Base>&, CheckedShared<Object>&&>);
static_assert(!std::is_constructible_v<CheckedShared<Object>, CheckedShared<Base>>);
static_assert(!std::is_constructible_v<CheckedShared<Base>, CheckedShared<const Object>>);
static_assert(std::is_nothrow_move_assignable_v<CheckedWeak<Base>>);

void check_ownership() {
  std::atomic<int> destroyed{0};
  CheckedShared<Base> base = nullptr;
  CheckedWeak<Base> observer;
  assert(!base && !base.get() && base.use_count() == 0);
  assert(!static_pointer_cast<Object>(base) && !observer.lock() && observer.expired());

  allocations = 0;
  auto object = try_make_shared<Object>(destroyed);
  assert(object && object.use_count() == 1 && allocations == 1);
  auto* address = object.get();
  fail = true;
  base = object;
  observer = object;
  assert(base.get() == static_cast<Base*>(address) && base->value == 42);
  assert(base.use_count() == 2 && observer.use_count() == 2);
  CheckedShared<Base> moved = std::move(object);
  assert(!object && moved.get() == base.get() && moved.use_count() == 2);
  auto back = static_pointer_cast<Object>(base);
  assert(back.get() == address && (*back).pad == 4);
  CheckedShared<void> erased = std::move(back);
  assert(!back && erased.get() == address);
  assert(static_pointer_cast<Object>(erased).get() == address);
  CheckedWeak<void> weak_erased = erased;
  assert(weak_erased.lock().get() == address);
  base = nullptr;
  moved.reset();
  assert(observer.lock()->value == 42);
  assert(erased.use_count() == 1 && destroyed == 0);
  erased.reset();
  assert(allocations == 1 && destroyed == 1);
  assert(observer.expired() && !observer.lock() && !weak_erased.lock());
  CheckedWeak<Base> copy = observer;
  observer.reset();
  auto last = std::move(copy);
  weak_erased.reset();
  assert(last.expired() && !last.lock());
  last.reset();
  fail = false;

  // Replacing a sole base owner must destroy the actual derived object.
  base = try_make_shared<Object>(destroyed);
  base = try_make_shared<Object>(destroyed);
  assert(destroyed == 2 && base.use_count() == 1);
  base = nullptr;
  assert(destroyed == 3);
}

void check_allocation() {
  struct alignas(256) Aligned {
    explicit Aligned(int& live) noexcept : count(live) { ++count; }
    ~Aligned() { --count; }
    int& count;
  };

  allocations = 0;
  int live = 0;
  fail = true;
  assert(!try_make_shared<int>(123));
  assert(!try_make_shared<Aligned>(live));
  assert(live == 0 && allocations == 2);
  fail = false;
  auto aligned = try_make_shared<Aligned>(live);
  assert(live == 1 && allocations == 3);
  assert(reinterpret_cast<std::uintptr_t>(aligned.get()) % alignof(Aligned) == 0);
  CheckedWeak<Aligned> weak(aligned);
  aligned.reset();
  assert(!weak.lock() && weak.expired() && live == 0);
  weak.reset();

  constexpr auto max = std::numeric_limits<std::size_t>::max();
  std::atomic<std::size_t> count{max - 1};
  using yukiplt::detail::shared_storage::retain;
  assert(retain(count) && count == max);
  assert(!retain(count) && count == max);
  count = 0;
  assert(!retain(count) && count == 0);
}

void check_concurrent_release() {
  constexpr int workers = 6;
  for (int round = 0; round < 32; ++round) {
    std::atomic<int> destroyed{0};
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    auto object = try_make_shared<Object>(destroyed);
    CheckedWeak<Base> observer(object);
    std::thread threads[workers];
    for (auto& worker : threads) {
      worker = std::thread([held = object, weak = observer, &ready, &go, &destroyed]() mutable {
        ++ready;
        while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
        held.reset();
        for (int i = 0; i < 64; ++i) {
          auto local = weak.lock();
          if (!local) {
            assert(weak.expired());
            break;
          }
          assert(local->value == 42 && destroyed == 0);
        }
      });
    }
    while (ready != workers) std::this_thread::yield();
    object.reset();
    go.store(true, std::memory_order_release);
    for (auto& worker : threads) worker.join();
    assert(destroyed == 1 && observer.expired() && !observer.lock());
  }
}

void check_last_weak_during_destruction() {
  struct Blocking {
    Blocking(std::atomic<bool>& start, std::atomic<bool>& release) noexcept
        : entered(start), done(release) {}
    ~Blocking() {
      entered.store(true, std::memory_order_release);
      while (!done.load(std::memory_order_acquire)) std::this_thread::yield();
    }
    std::atomic<bool>& entered;
    std::atomic<bool>& done;
  };

  std::atomic<bool> entered{false};
  std::atomic<bool> done{false};
  auto owner = try_make_shared<Blocking>(entered, done);
  CheckedWeak<Blocking> weak(owner);
  std::thread worker([last = std::move(owner)]() mutable { last.reset(); });
  while (!entered.load(std::memory_order_acquire)) std::this_thread::yield();
  assert(weak.expired() && !weak.lock());
  weak.reset();
  done.store(true, std::memory_order_release);
  worker.join();
}
}  // namespace

int main() {
  check_ownership();
  check_allocation();
  check_concurrent_release();
  check_last_weak_during_destruction();
}
