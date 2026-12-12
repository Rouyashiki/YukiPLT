// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <type_traits>

#include "result_storage.hpp"

namespace yukiplt {
// This standalone fixture constructs only default, invalid handles.
HookHandle::~HookHandle() { assert(!valid()); }
}  // namespace yukiplt

namespace {
using namespace yukiplt;
using namespace yukiplt::detail;

template <class T>
T failure(Error error) noexcept {
  if constexpr (std::is_same_v<T, HookResult>)
    return HookResult{error, {}};
  else
    return error;
}

Error unpack(Error error) { return error; }
Error unpack(const Result<bool>& result) {
  assert(!result.has_value());
  return result.error();
}
Error unpack(const HookResult& result) {
  assert(!result.ok() && !result.handle.valid());
  return result.error;
}

template <class T>
void check_failure(Error expected, ErrorCause origin) {
  for (bool diagnosed : {true, false}) {
    CauseContext noted;
    auto* context = diagnosed ? &noted : nullptr;
    unsigned calls = 0;
    auto operation = [&]() noexcept -> T {
      ++calls;
      return failure<T>(with_cause(expected, origin, context));
    };
    static_assert(noexcept(checked_call(operation)));
    static_assert(std::is_same_v<decltype(checked_call(operation)), T>);
    const auto result = checked_call(operation);
    const Error actual = unpack(result);
    assert(calls == 1 && actual.code == expected.code && actual.sys_errno == expected.sys_errno);
    assert(noted.value == (diagnosed ? origin : ErrorCause::kNone));
  }
}

template <class T>
void check_failures() {
  check_failure<T>(Error::Sys(ErrorCode::kPermissionDenied, EACCES), ErrorCause::kNone);
  check_failure<T>(Error::Make(ErrorCode::kOutOfMemory), ErrorCause::kHostCallback);
  check_failure<T>(Error::Make(ErrorCode::kIntegerOverflow), ErrorCause::kNone);
  check_failure<T>(Error::Make(ErrorCode::kUnsupportedFormat), ErrorCause::kHostCallback);
}

#if defined(__cpp_exceptions)
struct TrackedThrowingCopy {
  static constexpr uint32_t kMagic = 0x5A5A5A5AU;
  inline static int alive = 0;
  inline static bool throw_on_copy = false;
  uint32_t magic = kMagic;
  bool valid = false;
  TrackedThrowingCopy() noexcept : valid(true) { ++alive; }
  TrackedThrowingCopy(const TrackedThrowingCopy&) : valid(true) {
    if (throw_on_copy) throw 1;
    ++alive;
  }
  TrackedThrowingCopy(TrackedThrowingCopy&& other) noexcept : valid(other.valid) {
    assert(other.magic == kMagic);
    if (valid) ++alive;
    other.valid = false;
  }
  TrackedThrowingCopy& operator=(const TrackedThrowingCopy&) = delete;
  TrackedThrowingCopy& operator=(TrackedThrowingCopy&&) = delete;
  ~TrackedThrowingCopy() noexcept {
    assert(magic == kMagic);
    magic = 0U;
    if (valid) --alive;
  }
};
#endif
}  // namespace

int main() {
  assert(checked_call([]() noexcept { return Error::Ok(); }).ok());
  const auto result = checked_call([]() noexcept -> Result<bool> { return false; });
  assert(result.has_value() && !result.value());
  check_failures<Error>();
  check_failures<Result<bool>>();
  check_failures<HookResult>();

  struct MoveOnly {
    int value = 0;
    MoveOnly() = default;
    explicit MoveOnly(int v) noexcept : value(v) {}
    MoveOnly(const MoveOnly&) = delete;
    MoveOnly& operator=(const MoveOnly&) = delete;
    MoveOnly(MoveOnly&&) noexcept = default;
    MoveOnly& operator=(MoveOnly&&) noexcept = default;
  };
  static_assert(!std::is_copy_constructible_v<Result<MoveOnly>>);
  static_assert(!std::is_copy_assignable_v<Result<MoveOnly>>);
  static_assert(std::is_nothrow_move_constructible_v<Result<MoveOnly>>);
  static_assert(std::is_nothrow_move_assignable_v<Result<MoveOnly>>);
  static_assert(!std::is_constructible_v<Result<MoveOnly>, const MoveOnly&>);
  static_assert(!std::is_copy_constructible_v<Result<HookPlan>>);
  static_assert(!std::is_copy_assignable_v<Result<HookPlan>>);
  static_assert(std::is_copy_constructible_v<Result<int>>);
  static_assert(std::is_copy_assignable_v<Result<int>>);
  Result<MoveOnly> moved(MoveOnly{7});
  assert(moved && moved.value().value == 7);

  struct MoveOnlyNoAssign {
    int value = 0;
    MoveOnlyNoAssign() noexcept = default;
    explicit MoveOnlyNoAssign(int v) noexcept : value(v) {}
    MoveOnlyNoAssign(const MoveOnlyNoAssign&) = delete;
    MoveOnlyNoAssign& operator=(const MoveOnlyNoAssign&) = delete;
    MoveOnlyNoAssign(MoveOnlyNoAssign&&) noexcept = default;
    MoveOnlyNoAssign& operator=(MoveOnlyNoAssign&&) = delete;
  };
  Expected<void, MoveOnlyNoAssign> void_a{MoveOnlyNoAssign{11}};
  Expected<void, MoveOnlyNoAssign> void_b;
  void_b = std::move(void_a);
  assert(!void_b && void_b.error().value == 11);

#if defined(__cpp_exceptions)
  {
    TrackedThrowingCopy src;
    assert(TrackedThrowingCopy::alive == 1);
    TrackedThrowingCopy::throw_on_copy = true;
    bool caught = false;
    try {
      Expected<TrackedThrowingCopy, int> constructed(src);
      (void)constructed;
    } catch (int) {
      caught = true;
    }
    assert(caught && TrackedThrowingCopy::alive == 1);

    caught = false;
    try {
      Expected<int, TrackedThrowingCopy> constructed_err(src);
      (void)constructed_err;
    } catch (int) {
      caught = true;
    }
    assert(caught && TrackedThrowingCopy::alive == 1);

    TrackedThrowingCopy::throw_on_copy = false;
    Expected<TrackedThrowingCopy, int> valid_copy(src);
    assert(TrackedThrowingCopy::alive == 2);
    TrackedThrowingCopy::throw_on_copy = true;
    caught = false;
    try {
      Expected<TrackedThrowingCopy, int> cloned(valid_copy);
      (void)cloned;
    } catch (int) {
      caught = true;
    }
    assert(caught && TrackedThrowingCopy::alive == 2);
    TrackedThrowingCopy::throw_on_copy = false;
  }
  assert(TrackedThrowingCopy::alive == 0);
#endif
}
