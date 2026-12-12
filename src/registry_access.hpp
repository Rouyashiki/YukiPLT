// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_REGISTRY_ACCESS_HPP_
#define YUKIPLT_REGISTRY_ACCESS_HPP_

#include "checked_lock.hpp"
#include "yukiplt.hpp"

namespace yukiplt {
// Internal access shared by the C++ implementation and the thin C boundary.
class detail_api {
 public:
  static HookHandle make(uint64_t id) noexcept { return HookHandle(id); }
  static uint64_t id(const HookHandle& h) noexcept { return h.id_; }
  static void set(HookHandle& h, uint64_t id) noexcept { h.id_ = id; }
  static constexpr uint64_t invalid() noexcept { return HookHandle::kInvalid; }
};
}  // namespace yukiplt

namespace yukiplt::detail {
class AdmittedOperation;
Error unhook_for_c(const AdmittedOperation&, MapsCache*, HookHandle&, SlotReport*, size_t, size_t&,
                   OperationDiagnostic*);

// Keep the registry's private containers out of mixed-mode callers.
CheckedMutex& op_mutex() noexcept;
bool registry_ready() noexcept;
// The caller holds op_mutex for the duration of the trim.
Error trim_registry_storage() noexcept;
bool registry_fork_clean() noexcept;
bool cache_bound(const MapsCacheState* state) noexcept;
Error prepare_cache_update(const MapsCacheState* current, MapsCacheState& next) noexcept;
}  // namespace yukiplt::detail

#endif  // YUKIPLT_REGISTRY_ACCESS_HPP_
