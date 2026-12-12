// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "sdk_compat.hpp"

#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED) || !defined(__cpp_exceptions)
#error "Only the standalone C++ SDK compiles its exception compatibility boundary"
#endif

#include "common.hpp"
#if defined(_WIN32)
#include <mutex>
#include <system_error>

#include "checked_lock.hpp"
#endif

namespace yukiplt::detail {
Error make_cache_owner(MapsCacheOwner& out) noexcept {
  try {
    out = std::make_shared<MapsCacheState>();
    return Error::Ok();
  } catch (...) {
    return current_exception_error();
  }
}

// Invoke the host in the same exception-enabled frame that translates its errors.
Error subscribe_dispatcher(const ForkConfig& config, const yukiplt_c_fork_callbacks& callbacks,
                           uint64_t& token) noexcept {
  try {
    return dispatcher_result(config.subscribe(config.context, &callbacks, &token));
  } catch (...) {
    return current_exception_error();
  }
}

Error unsubscribe_dispatcher(const ForkConfig& config, uint64_t token) noexcept {
  try {
    return dispatcher_result(config.unsubscribe_and_drain(config.context, token));
  } catch (...) {
    return current_exception_error();
  }
}

#if defined(_WIN32)
Error lock_windows_mutex(std::mutex& mutex) noexcept {
  try {
    mutex.lock();
    return Error::Ok();
  } catch (const std::system_error& error) {
    return Error::Sys(ErrorCode::kUnsupportedFormat, error.code().value());
  } catch (...) {
    return current_exception_error();
  }
}
#endif
}  // namespace yukiplt::detail
