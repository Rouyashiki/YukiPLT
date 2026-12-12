// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cerrno>
#include <new>
#include <type_traits>

#include "result_storage.hpp"

#if !defined(YUKIPLT_EMBEDDED) || !YUKIPLT_EMBEDDED
#include <stdexcept>
#endif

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

enum class Source { kReturned, kAllocation, kLength, kUnexpected };

template <bool Host, class T>
void check_failure(Source source, Error expected, ErrorCause expected_cause) {
  CauseContext noted;
  for (bool diagnosed : {true, false}) {
    noted = {};
    auto* context = diagnosed ? &noted : nullptr;
    unsigned calls = 0;
    auto operation = [&]() noexcept(kCheckedResults) -> T {
      ++calls;
      if (source == Source::kReturned)
        return failure<T>(Error::Sys(ErrorCode::kPermissionDenied, EACCES));
#if defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED
      // Embedded producers explicitly supply the error and any attribution.
      return failure<T>(with_cause(expected, expected_cause, context));
#else
      if (source == Source::kAllocation) throw std::bad_alloc();
      if (source == Source::kLength) throw std::length_error("synthetic size");
      throw 17;
#endif
    };
    static_assert(noexcept(contain_sdk_errors<Host>(operation, context)));
    static_assert(std::is_same_v<decltype(contain_sdk_errors<Host>(operation, context)), T>);
    const auto result = contain_sdk_errors<Host>(operation, context);
    const Error actual = unpack(result);
    assert(calls == 1 && actual.code == expected.code && actual.sys_errno == expected.sys_errno);
    assert(noted.value == (diagnosed ? expected_cause : ErrorCause::kNone));
  }
}

template <bool Host, class T>
void check_failures() {
  constexpr auto origin = Host ? ErrorCause::kHostCallback : ErrorCause::kNone;
  check_failure<Host, T>(Source::kReturned, Error::Sys(ErrorCode::kPermissionDenied, EACCES),
                         ErrorCause::kNone);
  check_failure<Host, T>(Source::kAllocation, Error::Make(ErrorCode::kOutOfMemory), origin);
  check_failure<Host, T>(
      Source::kLength,
      Error::Make(Host ? ErrorCode::kUnsupportedFormat : ErrorCode::kIntegerOverflow), origin);
  check_failure<Host, T>(Source::kUnexpected, Error::Make(ErrorCode::kUnsupportedFormat),
                         Host ? ErrorCause::kHostCallback : ErrorCause::kInternalException);
}

template <bool Host>
void check_boundary() {
  assert(contain_sdk_errors<Host>([]() noexcept { return Error::Ok(); }).ok());
  CauseContext cause;
  const auto result =
      contain_sdk_errors<Host>([]() noexcept -> Result<bool> { return false; }, &cause);
  assert(result.has_value() && !result.value() && cause.value == ErrorCause::kNone);
  check_failures<Host, Error>();
  check_failures<Host, Result<bool>>();
  check_failures<Host, HookResult>();
}
}  // namespace

int main() {
  check_boundary<false>();
  check_boundary<true>();
}
