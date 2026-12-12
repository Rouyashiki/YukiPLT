// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_DISPATCHER_HPP_
#define YUKIPLT_DISPATCHER_HPP_

#include "yukiplt.hpp"

namespace yukiplt::detail {
inline Error dispatcher_result(int code) noexcept {
  return code ? Error::Sys(ErrorCode::kInvalidArgument, code) : Error::Ok();
}

inline Error subscribe_dispatcher(const ForkConfig& config,
                                  const yukiplt_c_fork_callbacks& callbacks,
                                  uint64_t& token) noexcept {
  return dispatcher_result(config.subscribe(config.context, &callbacks, &token));
}

inline Error unsubscribe_dispatcher(const ForkConfig& config, uint64_t token) noexcept {
  return dispatcher_result(config.unsubscribe_and_drain(config.context, token));
}
}  // namespace yukiplt::detail

#endif  // YUKIPLT_DISPATCHER_HPP_
