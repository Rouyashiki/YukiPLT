// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_REGISTRY_ACCESS_HPP_
#define YUKIPLT_REGISTRY_ACCESS_HPP_

#include <mutex>

#include "yukiplt.hpp"

namespace yukiplt::detail {
// Keep the registry's private containers out of mixed-mode callers.
std::mutex& op_mutex() noexcept;
bool registry_ready() noexcept;
bool registry_fork_clean() noexcept;
bool cache_bound(const MapsCacheState* state) noexcept;
Error prepare_cache_update(const MapsCacheState* current, MapsCacheState& next) noexcept;
}  // namespace yukiplt::detail

#endif  // YUKIPLT_REGISTRY_ACCESS_HPP_
