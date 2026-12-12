// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <thread>
#include <utility>

#include "c_object_table.hpp"
#include "random_word.hpp"
#include "salted_store.hpp"

namespace {
using yukiplt::ErrorCode;
using yukiplt::detail::SaltedStore;
using yukiplt::detail::c_objects::Kind;
using yukiplt::detail::c_objects::Object;
using yukiplt::detail::c_objects::ObjectTable;

constexpr std::uint64_t kSalt = 0xfedcba9876543210ULL;
using TableStore = SaltedStore<ObjectTable>;
static_assert(noexcept(std::declval<TableStore&>().get_or_init(yukiplt::detail::draw_salt)));

void retry_after_failure() {
  TableStore store;
  for (int code : {EIO, ENOSYS, EACCES}) {
    auto failed = store.get_or_init([code](std::uint64_t& salt) noexcept {
      assert(salt == 0);
      salt = 0x1234;
      return code;
    });
    assert(!failed && failed.error().code == ErrorCode::kUnsupportedFormat);
    assert(failed.error().sys_errno == code);
  }

  auto ready = store.get_or_init([](std::uint64_t& salt) noexcept {
    assert(salt == 0);
    salt = kSalt;
    return 0;
  });
  assert(ready);
  const auto again = store.get_or_init([](std::uint64_t&) noexcept { return EIO; });
  assert(again && again.value() == ready.value());

  auto object = yukiplt::detail::try_make_shared<Object>(Kind::kImages);
  assert(object);
  auto result = ready.value()->publish(object);
  assert(result && result.value() == (kSalt ^ 1));
  auto token = result.value();
  assert(again.value()->acquire(token, Kind::kImages).value().get() == object.get());
  assert(again.value()->destroy(token, Kind::kImages).ok() && !token);
}

void concurrent_first_use(int failures) {
  constexpr std::size_t count = 8;
  TableStore store;
  std::array<std::thread, count> threads;
  std::array<ObjectTable*, count> tables{};
  std::atomic<std::size_t> waiting{0};
  std::atomic<int> reads{0};
  std::atomic<int> rejected{0};
  const auto source = [&](std::uint64_t& salt) noexcept {
    const int call = reads++;
    assert(call <= failures);
    std::this_thread::yield();
    if (call < failures) return EAGAIN;
    salt = kSalt;
    return 0;
  };

  for (std::size_t i = 0; i < count; ++i) {
    threads[i] = std::thread([&, i] {
      ++waiting;
      while (waiting.load() != count) std::this_thread::yield();
      auto table = store.get_or_init(source);
      if (!table) {
        assert(table.error().code == ErrorCode::kUnsupportedFormat);
        assert(table.error().sys_errno == EAGAIN);
        ++rejected;
        table = store.get_or_init(source);
      }
      assert(table);
      tables[i] = table.value();
      for (int j = 0; j < 64; ++j) {
        const auto again = store.get_or_init(source);
        assert(again && again.value() == tables[i]);
      }
    });
  }
  for (auto& thread : threads) thread.join();
  assert(rejected == failures && reads == failures + 1);
  for (const auto* table : tables) assert(table && table == tables.front());
}
}  // namespace

int main() {
  retry_after_failure();
  concurrent_first_use(0);
  concurrent_first_use(1);
}
