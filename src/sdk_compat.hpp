// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SDK_COMPAT_HPP_
#define YUKIPLT_SDK_COMPAT_HPP_

#include "maps_cache.hpp"

namespace yukiplt::detail {
inline Error dispatcher_result(int code) noexcept {
  return code ? Error::Sys(ErrorCode::kInvalidArgument, code) : Error::Ok();
}

#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
// The private static build requires nonthrowing host callbacks.
inline Error make_cache_owner(MapsCacheOwner& out) noexcept {
  auto owner = try_make_shared<MapsCacheState>();
  if (!owner) return Error::Make(ErrorCode::kOutOfMemory);
  out = std::move(owner);
  return Error::Ok();
}

inline Error subscribe_dispatcher(const ForkConfig& config,
                                  const yukiplt_c_fork_callbacks& callbacks,
                                  uint64_t& token) noexcept {
  return dispatcher_result(config.subscribe(config.context, &callbacks, &token));
}

inline Error unsubscribe_dispatcher(const ForkConfig& config, uint64_t token) noexcept {
  return dispatcher_result(config.unsubscribe_and_drain(config.context, token));
}
#else
Error make_cache_owner(MapsCacheOwner& out) noexcept;
Error subscribe_dispatcher(const ForkConfig& config, const yukiplt_c_fork_callbacks& callbacks,
                           uint64_t& token) noexcept;
Error unsubscribe_dispatcher(const ForkConfig& config, uint64_t token) noexcept;
#endif
}  // namespace yukiplt::detail

#endif  // YUKIPLT_SDK_COMPAT_HPP_
