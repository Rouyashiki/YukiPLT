// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "checked_lock.hpp"

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <type_traits>
#include <utility>

#include "c_object_table.hpp"

namespace {
struct Calls {
  int fail_at = 0;
  int locks = 0;
  int unlocks = 0;
  pthread_mutex_t* held = nullptr;
};
thread_local Calls calls;
}  // namespace

// Only the standalone Linux test links with --wrap for these two functions.
extern "C" int __real_pthread_mutex_lock(pthread_mutex_t*) noexcept;
extern "C" int __real_pthread_mutex_unlock(pthread_mutex_t*) noexcept;

extern "C" int __wrap_pthread_mutex_lock(pthread_mutex_t* mutex) noexcept {
  assert(!calls.held);
  if (++calls.locks == calls.fail_at) return EDEADLK;
  const int rc = __real_pthread_mutex_lock(mutex);
  if (rc == 0) calls.held = mutex;
  return rc;
}

extern "C" int __wrap_pthread_mutex_unlock(pthread_mutex_t* mutex) noexcept {
  assert(mutex == calls.held);
  ++calls.unlocks;
  const int rc = __real_pthread_mutex_unlock(mutex);
  if (rc == 0) calls.held = nullptr;
  return rc;
}

namespace {
using yukiplt::Error;
using yukiplt::ErrorCode;
using yukiplt::detail::CheckedLock;
using yukiplt::detail::try_make_shared;
using yukiplt::detail::c_objects::Kind;
using yukiplt::detail::c_objects::Object;
using yukiplt::detail::c_objects::ObjectTable;

static_assert(std::is_nothrow_constructible_v<CheckedLock, std::mutex&>);
static_assert(std::is_nothrow_constructible_v<CheckedLock, std::mutex&, std::try_to_lock_t>);
static_assert(noexcept(std::declval<CheckedLock&>().unlock()));
static_assert(std::is_nothrow_destructible_v<CheckedLock>);
static_assert(!std::is_copy_constructible_v<CheckedLock>);
static_assert(!std::is_move_constructible_v<CheckedLock>);
static_assert(noexcept(std::declval<const CheckedLock&>().error()));

void check_error(Error error) {
  assert(error.code == ErrorCode::kUnsupportedFormat && error.sys_errno == EDEADLK);
}

void check_guard() {
  std::mutex mutex;
  calls = {1};
  errno = ERANGE;
  {
    CheckedLock lock(mutex);
    check_error(lock.error());
    lock.unlock();
    check_error(lock.error());
    assert(!calls.held && errno == ERANGE);
  }
  assert(calls.locks == 1 && calls.unlocks == 0);
  {
    CheckedLock lock(mutex);
    assert(lock.error().ok() && lock.error().sys_errno == 0);
    assert(calls.held == mutex.native_handle() && calls.unlocks == 0);
  }
  assert(!calls.held && calls.locks == 2 && calls.unlocks == 1);
}

void check_early_unlock() {
  std::mutex mutex;
  calls = {};
  {
    CheckedLock lock(mutex);
    assert(lock.error().ok() && calls.held == mutex.native_handle());
    lock.unlock();
    assert(lock.error().ok() && !calls.held && calls.unlocks == 1);
    CheckedLock next(mutex);
    assert(next.error().ok());
    lock.unlock();
    assert(calls.held == mutex.native_handle() && calls.unlocks == 1);
  }
  assert(!calls.held && calls.locks == 2 && calls.unlocks == 2);
}

void check_try_lock() {
  std::mutex mutex;
  calls = {};
  {
    CheckedLock owner(mutex);
    assert(owner.error().ok());
    errno = ERANGE;
    {
      CheckedLock busy(mutex, std::try_to_lock);
      assert(busy.error().code == ErrorCode::kUnsupportedFormat && busy.error().sys_errno == EBUSY);
      busy.unlock();
      assert(busy.error().sys_errno == EBUSY && errno == ERANGE);
    }
    assert(calls.held == mutex.native_handle() && calls.locks == 1 && !calls.unlocks);
  }
  assert(!calls.held && calls.unlocks == 1);
  for (bool early : {false, true}) {
    calls = {};
    {
      CheckedLock acquired(mutex, std::try_to_lock);
      assert(acquired.error().ok() && !acquired.error().sys_errno && !calls.locks);
      // The real try-lock bypasses the blocking lock wrapper. Verify ownership
      // before tracking its release through the existing unlock wrapper.
      assert(::pthread_mutex_trylock(mutex.native_handle()) == EBUSY);
      calls.held = mutex.native_handle();
      if (early) {
        acquired.unlock();
        assert(!calls.held && calls.unlocks == 1);
      }
    }
    assert(!calls.held && calls.unlocks == 1);
  }
}

struct Item final : Object {
  Item() noexcept : Object(Kind::kImages) {}
  bool can_destroy() const noexcept override {
    assert(!calls.held);
    ++checks;
    return true;
  }
  mutable int checks = 0;
};

void check_table() {
  ObjectTable table(0);
  auto item = try_make_shared<Item>();
  assert(item);
  calls = {1};
  auto failed = table.publish(item);
  assert(!failed);
  check_error(failed.error());
  assert(calls.unlocks == 0 && item.use_count() == 1);

  calls = {};
  auto published = table.publish(item);
  assert(published && published.value() == 1 && calls.unlocks == 1);
  uint64_t token = published.value();
  calls = {1};
  auto result = table.acquire(token, item->kind);
  assert(!result);
  check_error(result.error());
  assert(calls.unlocks == 0 && item.use_count() == 2);

  // Destruction first borrows the item, then locks again to remove it.
  for (int failure = 1; failure <= 2; ++failure) {
    calls = {failure};
    check_error(table.destroy(token, item->kind));
    assert(!calls.held && calls.locks == failure && calls.unlocks == failure - 1);
    assert(item->checks == failure - 1 && token == published.value() && item.use_count() == 2);
    assert(table.acquire(token, item->kind).value().get() == item.get());
  }
  calls = {};
  assert(table.destroy(token, item->kind).ok());
  assert(!calls.held && calls.locks == 2 && calls.unlocks == 2);
  assert(item->checks == 2 && token == 0 && item.use_count() == 1);
}
}  // namespace

int main() {
  check_guard();
  check_early_unlock();
  check_try_lock();
  check_table();
}
