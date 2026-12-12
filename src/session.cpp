// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <new>

#include "checked_index.hpp"
#include "common.hpp"
#include "imports.hpp"
#include "maps_cache.hpp"
#include "result_storage.hpp"
#include "session_storage.hpp"
#include "system_images.hpp"
#include "yukiplt.hpp"

#if defined(__linux__) || defined(__ANDROID__)
#include <link.h>
#include <sys/auxv.h>
#endif

#include "elf.hpp"

#if defined(__cpp_exceptions)
#error "Embedded session storage must be compiled with -fno-exceptions"
#endif

namespace yukiplt {
namespace {
using detail::kGroupLimit;
using detail::OperationImages;
using detail::same_image;

Error record_unique(detail::CheckedSet& keys, uintptr_t key) noexcept {
  if (keys.contains(key)) return Error::Make(ErrorCode::kInvalidArgument);
  return keys.try_insert(key) ? Error::Ok() : Error::Make(ErrorCode::kOutOfMemory);
}

ImportSelector exact_selector(const VersionedImport& chosen) noexcept {
  ImportSelector result;
  result.symbol = chosen.import.symbol.c_str();
  result.version_match =
      chosen.version.index >= 2 ? VersionMatch::kExact : VersionMatch::kUnversioned;
  result.version = chosen.version.index >= 2 ? chosen.version.name.c_str() : nullptr;
  result.dependency =
      chosen.version.dependency.empty() ? nullptr : chosen.version.dependency.c_str();
  result.hidden = chosen.version.hidden ? HiddenMatch::kHidden : HiddenMatch::kNonHidden;
  result.relocation_index = chosen.import.relocation_index;
  return result;
}
}  // namespace

Result<detail::ResultRows<NamedImage>> v2::find_images(const ImageSelector& selector) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  if (Error e = detail::process_entry()) return e;
  if (Error invalid = detail::validate_image_selector(selector)) return invalid;
#if defined(__linux__) || defined(__ANDROID__)
  struct Context {
    const ImageSelector& selector;
    detail::ResultRows<NamedImage> images;
    uintptr_t main_phdr;
    Error error;
  };
  return detail::checked_call([&]() noexcept -> Result<detail::ResultRows<NamedImage>> {
    Context ctx{selector, {}, getauxval(AT_PHDR), {}};
    detail::iterate_system_phdr(
        [](dl_phdr_info* info, size_t, void* opaque) -> int {
          auto& c = *static_cast<Context*>(opaque);
          const char* path = info->dlpi_name == nullptr ? "" : info->dlpi_name;
          bool match = false;
          switch (c.selector.match) {
            case ImageMatch::kMainExecutable:
              match = reinterpret_cast<uintptr_t>(info->dlpi_phdr) == c.main_phdr;
              break;
            case ImageMatch::kLoadBias:
              match = info->dlpi_addr == c.selector.load_bias;
              break;
            case ImageMatch::kExactPath:
              match = std::strcmp(path, c.selector.name) == 0;
              break;
            case ImageMatch::kBasename: {
              const char* slash = std::strrchr(path, '/');
              match = std::strcmp(slash ? slash + 1 : path, c.selector.name) == 0;
              break;
            }
          }
          if (!match) return 0;
          c.error = detail::checked_call([&]() noexcept -> Error {
            auto owned = detail::own_image(
                {static_cast<uintptr_t>(info->dlpi_addr), info->dlpi_phdr, info->dlpi_phnum, 0},
                path);
            return owned ? detail::append_row(c.images, std::move(owned.value())) : owned.error();
          });
          return c.error ? 1 : 0;
        },
        &ctx);
    if (ctx.error) return ctx.error;
    if (ctx.images.empty()) return Error::Make(ErrorCode::kImageNotFound);
    return std::move(ctx.images);
  });
#else
  return Error::Make(ErrorCode::kUnsupportedFormat);
#endif
}

Result<NamedImage> v2::find_image_containing(const void* address) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  if (Error e = detail::process_entry()) return e;
  uintptr_t query_address = reinterpret_cast<uintptr_t>(address);
#if defined(__ANDROID__) && defined(__aarch64__)
  // Android ARM64 data pointers can carry a TBI/HWASan tag. Compare the virtual
  // address to ELF intervals without dereferencing or validating that tag.
  query_address &= UINT64_C(0x00ffffffffffffff);
#endif
  if (query_address == 0) return Error::Make(ErrorCode::kInvalidArgument);
#if defined(__linux__) || defined(__ANDROID__)
  struct Context {
    uintptr_t address;
    size_t matches = 0;
    NamedImage found;
    Error error;
  };
  Context ctx{query_address, 0, {}, {}};
  detail::iterate_system_phdr(
      [](dl_phdr_info* info, size_t, void* opaque) -> int {
        auto& c = *static_cast<Context*>(opaque);
        c.error = detail::checked_call([&]() noexcept -> Error {
          ImageView view{static_cast<uintptr_t>(info->dlpi_addr), info->dlpi_phdr, info->dlpi_phnum,
                         0};
          auto contains = detail::image_contains_address(view, c.address);
          if (!contains) return contains.error();
          if (!contains.value()) return Error::Ok();
          ++c.matches;
          if (c.matches != 1) return Error::Ok();
          auto owned = detail::own_image(view, info->dlpi_name ? info->dlpi_name : "");
          if (!owned) return owned.error();
          c.found = std::move(owned.value());
          return Error::Ok();
        });
        return c.error ? 1 : 0;
      },
      &ctx);
  if (ctx.error) return ctx.error;
  if (ctx.matches == 0) return Error::Make(ErrorCode::kImageNotFound);
  if (ctx.matches != 1) return Error::Make(ErrorCode::kAmbiguousImage);
  return std::move(ctx.found);
#else
  return Error::Make(ErrorCode::kUnsupportedFormat);
#endif
}

}  // namespace yukiplt

namespace yukiplt::detail {
Result<bool> image_contains_address(const ImageView& image, uintptr_t address) {
  // Some Android enumerators include an empty bookkeeping entry. It has no
  // LOAD intervals and cannot contain an address; keep enumerating real images.
  if (image.phdr_count == 0) return false;
  if (!image.phdr_table ||
      reinterpret_cast<uintptr_t>(image.phdr_table) % alignof(NativeElfPhdr) != 0)
    return Error::Make(ErrorCode::kInvalidArgument);
  uintptr_t phdr_bytes, phdr_end;
  if (!safe_mul(image.phdr_count, sizeof(NativeElfPhdr), phdr_bytes) ||
      !safe_add(reinterpret_cast<uintptr_t>(image.phdr_table), phdr_bytes, phdr_end))
    return Error::Make(ErrorCode::kIntegerOverflow);

  const auto anchor =
      compute_load_bias_anchor(image.load_bias, image.phdr_table, image.phdr_count, phdr_end);
  bool found = false;
  for (size_t i = 0; i < image.phdr_count; ++i) {
    const auto& ph = image.phdr_table[i];
    if (ph.p_type != PT_LOAD) continue;
    if (ph.p_filesz > ph.p_memsz) return Error::Make(ErrorCode::kCorruptedElf);
    if (ph.p_memsz == 0) continue;
    const auto seg_vaddr = static_cast<uintptr_t>(ph.p_vaddr);
    const auto seg_memsz = static_cast<uintptr_t>(ph.p_memsz);
    uintptr_t vaddr_end, begin, end;
    if (!safe_add(seg_vaddr, seg_memsz, vaddr_end) || !anchor.resolve(seg_vaddr, begin) ||
        !safe_add(begin, seg_memsz, end))
      return Error::Make(ErrorCode::kIntegerOverflow);
    if (address >= begin && address < end) found = true;
  }
  return found;
}

Error validate_image_selector(const ImageSelector& selector) noexcept {
  if (selector.match == ImageMatch::kExactPath || selector.match == ImageMatch::kBasename) {
    if (selector.name == nullptr || *selector.name == '\0' ||
        ((std::strchr(selector.name, '/') != nullptr) !=
         (selector.match == ImageMatch::kExactPath)))
      return Error::Make(ErrorCode::kInvalidArgument);
  } else if (selector.match != ImageMatch::kMainExecutable &&
             selector.match != ImageMatch::kLoadBias) {
    return Error::Make(ErrorCode::kInvalidArgument);
  }
  return Error::Ok();
}

}  // namespace yukiplt::detail

namespace yukiplt {

Result<HookPlan> v2::build_hook_plan(const HookTarget* targets, size_t count,
                                     size_t* failed_target) {
  if (failed_target) *failed_target = ~size_t{0};
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  if (Error e = detail::process_entry()) return e;
  if (targets == nullptr || count == 0) return Error::Make(ErrorCode::kInvalidArgument);
  return detail::checked_call([&]() noexcept -> Result<HookPlan> {
    auto fail_global = [&](Error e) noexcept -> Error {
      if (failed_target) *failed_target = ~size_t{0};
      return e;
    };
    auto fail_on_oom = [&](Error e) noexcept -> Error {
      if (e.code == ErrorCode::kOutOfMemory && failed_target) *failed_target = ~size_t{0};
      return e;
    };
    OperationImages images;
    if (Error e = images.prepare(count, [&](size_t i) noexcept { return targets[i].image; }))
      return e;
    detail::CheckedSet outputs, slots;
    HookPlan plan;
    if (Error e = detail::reserve_rows(plan.targets_, count)) return e;
    struct CachedSnapshot {
      ImageView image;
      detail::ResultRows<Result<VersionedImport>> selected;
      size_t consumed = 0;
    };
    detail::CheckedSmallVec<CachedSnapshot, 0> snapshots;
    for (size_t i = 0; i < count; ++i) {
      if (failed_target) *failed_target = i;
      const auto& target = targets[i];
      auto invalid = detail::validate_selector(target.import);
      if (invalid) return invalid;
      if (!target.replacement ||
          reinterpret_cast<uintptr_t>(target.out_original) % alignof(void*) != 0)
        return Error::Make(ErrorCode::kInvalidArgument);
      size_t group_size = 1;
      if (images.enabled()) {
        if (target.out_original) {
          if (Error e = record_unique(outputs, reinterpret_cast<uintptr_t>(target.out_original)))
            return fail_on_oom(e);
        }
        group_size = images.visit(i);
      } else {
        for (size_t j = 0; j < i; ++j) {
          if (target.out_original && target.out_original == targets[j].out_original)
            return Error::Make(ErrorCode::kInvalidArgument);
          if (same_image(target.image, targets[j].image)) ++group_size;
        }
      }
      if (group_size > kGroupLimit) return Error::Make(ErrorCode::kInvalidArgument);
      if (count == 1) {
        auto found = find_import(target.image, target.import);
        if (!found) return fail_on_oom(found.error());
        if (Error e = detail::append_row(plan.targets_, {target.image, std::move(found.value()),
                                                         target.replacement, target.out_original}))
          return fail_global(e);
        continue;
      }
      size_t cached = images.enabled() ? images.group(i) : 0;
      if (!images.enabled())
        for (; cached < snapshots.size(); ++cached)
          if (same_image(snapshots[cached].image, target.image)) break;
      if (cached == snapshots.size()) {
        ImportSelector selectors[kGroupLimit];
        size_t n = 0;
        for (size_t j = i; j < count && n < kGroupLimit;
             j = images.enabled() ? images.next(j) : j + 1)
          if (images.enabled() || same_image(target.image, targets[j].image))
            selectors[n++] = targets[j].import;
        auto selected = detail::inspect_selected_imports(target.image, selectors, n);
        if (!selected) return fail_on_oom(selected.error());
        if (Error e = detail::small_vec_error(
                snapshots.try_push_back({target.image, std::move(selected.value()), 0})))
          return fail_global(e);
      }
      auto& entry = snapshots[cached];
      auto& selected = entry.selected[entry.consumed++];
      if (!selected) return fail_on_oom(selected.error());
      auto& found = selected.value();
      if (images.enabled()) {
        if (Error e = record_unique(slots, found.import.slot_address)) return fail_on_oom(e);
      } else {
        for (const auto& previous : plan.targets_)
          if (previous.selected.import.slot_address == found.import.slot_address)
            return Error::Make(ErrorCode::kInvalidArgument);
      }
      if (Error e = detail::append_row(plan.targets_, {target.image, std::move(found),
                                                       target.replacement, target.out_original}))
        return fail_global(e);
    }
    for (size_t i = 0; i < plan.targets_.size(); ++i) {
      const auto output = reinterpret_cast<uintptr_t>(plan.targets_[i].out_original);
      if (!output) continue;
      bool overlaps = images.enabled() && slots.contains(output);
      if (!images.enabled())
        for (const auto& target : plan.targets_)
          overlaps |= output == target.selected.import.slot_address;
      if (overlaps) {
        if (failed_target) *failed_target = i;
        return Error::Make(ErrorCode::kInvalidArgument);
      }
    }
    if (failed_target) *failed_target = ~size_t{0};
    if (Error e = detail::reserve_rows(plan.paths_, plan.targets_.size())) return e;
    for (size_t i = 0; i < plan.targets_.size(); ++i) {
      size_t previous = images.enabled() ? images.first(i) : 0;
      if (!images.enabled())
        while (previous < i && !same_image(plan.targets_[previous].image, plan.targets_[i].image))
          ++previous;
      if (previous < i) {
        if (Error e = detail::append_row(plan.paths_, {})) return fail_global(e);
        continue;
      }
      if (failed_target) *failed_target = i;
      auto path = detail::system_image_path(plan.targets_[i].image);
      if (!path) return fail_on_oom(path.error());
      if (Error e = detail::append_row(plan.paths_, std::move(path.value()))) return fail_global(e);
    }
    if (failed_target) *failed_target = ~size_t{0};
    return plan;
  });
}

Result<HookSession> v2::prepare_session(const HookPlan& plan) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  if (Error e = detail::process_entry()) return e;
  if (plan.targets().empty()) return Error::Make(ErrorCode::kInvalidArgument);
  HookSession session;
  if (Error e = detail::copy_session_rows(plan.targets_, plan.paths_, session.targets_,
                                          session.images_, session.paths_))
    return e;
  return session;
}

SessionSummary HookSession::install_impl(MapsCache* cache) {
  if (detail::process_entry()) return {0, 0, 1, 0};
  SessionSummary summary;
  for (size_t g = 0; g < images_.size(); ++g) {
    auto& group = images_[g];
    if (group.state == SessionState::kIndeterminate ||
        group.state == SessionState::kRestoreFailed) {
      ++summary.failed;
    } else if (group.state == SessionState::kPrepared ||
               group.state == SessionState::kInstallFailed) {
      ++summary.attempted;
      SelectedHookRequest requests[kGroupLimit];
      SlotReport reports[kGroupLimit];
      size_t n = 0;
      for (size_t index : group.target_indices) {
        auto& target = targets_[index].target;
        requests[n++] = {exact_selector(target.selected), target.replacement, target.out_original};
      }
      // A system image must still carry the path it had when planned.
      const char* path =
          group.image.instance_token == 0 && g < paths_.size() ? paths_[g].c_str() : nullptr;
      auto result = detail::hook_imports_at(group.image, path, requests, n, reports, cache);
      group.install_error = result.error;
      group.handle = std::move(result.handle);
      group.state = result.ok()            ? SessionState::kInstalled
                    : group.handle.valid() ? SessionState::kIndeterminate
                    : result.error.code == ErrorCode::kImageInvalidated
                        ? SessionState::kInvalidated
                        : SessionState::kInstallFailed;
      if (result.ok())
        ++summary.succeeded;
      else
        ++summary.failed;
      for (size_t i = 0; i < n; ++i) {
        auto& target = targets_[group.target_indices[i]];
        target.install_report = reports[i];
        if (reports[i].address != 0)
          target.original = reinterpret_cast<void*>(reports[i].value_before);
      }
    }
    if (group.handle.valid()) ++summary.retained;
  }
  return summary;
}
SessionSummary HookSession::install() {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return install_impl(nullptr);
}
SessionSummary HookSession::install_cached(MapsCache& cache) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return install_impl(&cache);
}

SessionSummary HookSession::unhook_impl(MapsCache* cache) {
  if (detail::process_entry()) return {0, 0, 1, 0};
  SessionSummary summary;
  for (auto it = images_.rbegin(); it != images_.rend(); ++it) {
    auto& group = *it;
    if (!group.handle.valid()) continue;
    ++summary.attempted;
    SlotReport reports[kGroupLimit];
    group.restore_error =
        cache ? yukiplt::unhook_cached(*cache, group.handle, reports, group.target_indices.size())
              : yukiplt::unhook(group.handle, reports, group.target_indices.size());
    if (!group.restore_error) {
      group.state = SessionState::kReleased;
      ++summary.succeeded;
    } else {
      group.state = group.restore_error.code == ErrorCode::kImageInvalidated
                        ? SessionState::kInvalidated
                        : SessionState::kRestoreFailed;
      ++summary.failed;
    }
    for (size_t i = 0; i < group.target_indices.size(); ++i)
      targets_[group.target_indices[i]].restore_report = reports[i];
    if (group.handle.valid()) ++summary.retained;
  }
  return summary;
}
SessionSummary HookSession::unhook() {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return unhook_impl(nullptr);
}
SessionSummary HookSession::unhook_cached(MapsCache& cache) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return unhook_impl(&cache);
}

SessionSummary HookSession::abandon() {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};

  if (detail::process_entry()) return {0, 0, 1, 0};
  SessionSummary summary;
  for (auto& group : images_) {
    if (!group.handle.valid()) continue;
    ++summary.attempted;
    group.restore_error = yukiplt::abandon(group.handle);
    if (!group.restore_error) {
      group.state = SessionState::kAbandoned;
      ++summary.succeeded;
    } else
      ++summary.failed;
    if (group.handle.valid()) ++summary.retained;
  }
  return summary;
}

FunctionImportSelector exact_function_selector(const FunctionImport& chosen) noexcept {
  FunctionImportSelector result;
  result.base.symbol = chosen.base.import.symbol.c_str();
  result.base.version_match =
      chosen.base.version.index >= 2 ? VersionMatch::kExact : VersionMatch::kUnversioned;
  result.base.version = chosen.base.version.index >= 2 ? chosen.base.version.name.c_str() : nullptr;
  result.base.dependency =
      chosen.base.version.dependency.empty() ? nullptr : chosen.base.version.dependency.c_str();
  result.base.hidden = chosen.base.version.hidden ? HiddenMatch::kHidden : HiddenMatch::kNonHidden;
  result.base.relocation_index = chosen.base.import.relocation_index;
  switch (chosen.source) {
    case RelocationSource::kJmprel:
      result.sources = kSourceJmprel;
      break;
    case RelocationSource::kRela:
      result.sources = kSourceRela;
      break;
    case RelocationSource::kAndroidRela:
      result.sources = kSourceAndroidRela;
      break;
    case RelocationSource::kRel:
      result.sources = kSourceRel;
      break;
    case RelocationSource::kAndroidRel:
      result.sources = kSourceAndroidRel;
      break;
  }
  result.index_source = chosen.source;
  result.types = detail::function_type_bit(chosen.relocation_type);
  return result;
}
Result<FunctionHookPlan> v2::build_function_hook_plan(const FunctionHookTarget* targets,
                                                      size_t count, size_t* failed_target) {
  if (failed_target) *failed_target = ~size_t{0};
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  if (Error e = detail::process_entry()) return e;
  if (!targets || count == 0) return Error::Make(ErrorCode::kInvalidArgument);
  return detail::checked_call([&]() noexcept -> Result<FunctionHookPlan> {
    auto fail_global = [&](Error e) noexcept -> Error {
      if (failed_target) *failed_target = ~size_t{0};
      return e;
    };
    auto fail_on_oom = [&](Error e) noexcept -> Error {
      if (e.code == ErrorCode::kOutOfMemory && failed_target) *failed_target = ~size_t{0};
      return e;
    };
    struct Cached {
      ImageView image;
      detail::FunctionScanSources sources;
      size_t count = 0;
      bool loaded = false;
      detail::ResultRows<Result<FunctionImport>> selected;
      size_t consumed = 0;
    };
    detail::CheckedSmallVec<Cached, 0> cache;
    OperationImages images;
    if (Error e = images.prepare(count, [&](size_t i) noexcept { return targets[i].image; }))
      return e;
    detail::CheckedSet outputs, slots;
    FunctionHookPlan plan;
    if (Error e = detail::reserve_rows(plan.targets_, count)) return e;
    // Validate requests before scanning each group's union of explicit sources.
    for (size_t i = 0; i < count; ++i) {
      if (failed_target) *failed_target = i;
      const auto& request = targets[i].request;
      if (Error e = detail::validate_function_selector(request.target)) return e;
      if (!request.replacement ||
          reinterpret_cast<uintptr_t>(request.out_original) % alignof(void*) != 0)
        return Error::Make(ErrorCode::kInvalidArgument);
      if (images.enabled()) {
        if (request.out_original) {
          if (Error e = record_unique(outputs, reinterpret_cast<uintptr_t>(request.out_original)))
            return fail_on_oom(e);
        }
      } else {
        for (size_t j = 0; j < i; ++j)
          if (request.out_original && request.out_original == targets[j].request.out_original)
            return Error::Make(ErrorCode::kInvalidArgument);
      }
      size_t group = images.enabled() ? images.group(i) : 0;
      if (!images.enabled())
        for (; group < cache.size(); ++group)
          if (same_image(cache[group].image, targets[i].image)) break;
      if (group == cache.size()) {
        if (Error e = detail::small_vec_error(
                cache.try_push_back({targets[i].image, {}, 0, false, {}, 0})))
          return fail_global(e);
      }
      if (++cache[group].count > kGroupLimit) return Error::Make(ErrorCode::kInvalidArgument);
      cache[group].sources.include(request.target);
    }
    for (size_t i = 0; i < count; ++i) {
      if (failed_target) *failed_target = i;
      const auto& target = targets[i];
      const auto& request = target.request;
      size_t group = images.enabled() ? images.group(i) : 0;
      if (!images.enabled())
        while (!same_image(cache[group].image, target.image)) ++group;
      auto& cached = cache[group];
      if (!cached.loaded) {
        FunctionImportSelector selectors[kGroupLimit];
        size_t n = 0;
        for (size_t j = i; j < count; j = images.enabled() ? images.next(j) : j + 1)
          if (images.enabled() || same_image(cached.image, targets[j].image))
            selectors[n++] = targets[j].request.target;
        auto selected =
            detail::inspect_selected_functions(cached.image, cached.sources, selectors, n);
        if (!selected) return fail_on_oom(selected.error());
        cached.selected = std::move(selected.value());
        cached.loaded = true;
      }
      auto& selected = cached.selected[cached.consumed++];
      if (!selected) return fail_on_oom(selected.error());
      auto& found = selected.value();
      if (images.enabled()) {
        if (Error e = record_unique(slots, found.base.import.slot_address)) return fail_on_oom(e);
      } else {
        for (const auto& prior : plan.targets_)
          if (prior.selected.base.import.slot_address == found.base.import.slot_address)
            return Error::Make(ErrorCode::kInvalidArgument);
      }
      if (Error e = detail::append_row(
              plan.targets_,
              {target.image, std::move(found), request.replacement, request.out_original,
               request.require_current, request.expected_current}))
        return fail_global(e);
    }
    for (size_t i = 0; i < plan.targets_.size(); ++i) {
      const auto output = reinterpret_cast<uintptr_t>(plan.targets_[i].out_original);
      if (!output) continue;
      bool overlaps = images.enabled() && slots.contains(output);
      if (!images.enabled())
        for (const auto& target : plan.targets_)
          overlaps |= output == target.selected.base.import.slot_address;
      if (overlaps) {
        if (failed_target) *failed_target = i;
        return Error::Make(ErrorCode::kInvalidArgument);
      }
    }
    if (failed_target) *failed_target = ~size_t{0};
    if (Error e = detail::reserve_rows(plan.paths_, plan.targets_.size())) return e;
    for (size_t i = 0; i < plan.targets_.size(); ++i) {
      size_t previous = images.enabled() ? images.first(i) : 0;
      if (!images.enabled())
        while (previous < i && !same_image(plan.targets_[previous].image, plan.targets_[i].image))
          ++previous;
      if (previous < i) {
        if (Error e = detail::append_row(plan.paths_, {})) return fail_global(e);
        continue;
      }
      if (failed_target) *failed_target = i;
      auto path = detail::system_image_path(plan.targets_[i].image);
      if (!path) return fail_on_oom(path.error());
      if (Error e = detail::append_row(plan.paths_, std::move(path.value()))) return fail_global(e);
    }
    if (failed_target) *failed_target = ~size_t{0};
    return plan;
  });
}
Result<FunctionHookSession> v2::prepare_function_session(const FunctionHookPlan& plan) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  if (Error e = detail::process_entry()) return e;
  if (plan.targets().empty()) return Error::Make(ErrorCode::kInvalidArgument);
  FunctionHookSession session;
  if (Error e = detail::copy_session_rows(plan.targets_, plan.paths_, session.targets_,
                                          session.images_, session.paths_))
    return e;
  return session;
}

SessionSummary FunctionHookSession::install_impl(MapsCache* cache) {
  if (detail::process_entry()) return {0, 0, 1, 0};
  SessionSummary summary;
  for (size_t g = 0; g < images_.size(); ++g) {
    auto& group = images_[g];
    if (group.state == SessionState::kIndeterminate ||
        group.state == SessionState::kRestoreFailed) {
      ++summary.failed;
    } else if (group.state == SessionState::kPrepared ||
               group.state == SessionState::kInstallFailed) {
      ++summary.attempted;
      FunctionHookRequestEx requests[kGroupLimit];
      SlotReport reports[kGroupLimit];
      size_t n = 0;
      for (size_t index : group.target_indices) {
        auto& target = targets_[index].target;
        requests[n++] = {exact_function_selector(target.selected), target.replacement,
                         target.out_original, target.require_current, target.expected_current};
      }
      // A system image must still carry the path it had when planned.
      const char* path =
          group.image.instance_token == 0 && g < paths_.size() ? paths_[g].c_str() : nullptr;
      auto result = detail::hook_function_imports_ex_at(group.image, path, requests, n, reports,
                                                        &group.operation, cache);
      group.install_error = result.error;
      group.handle = std::move(result.handle);
      group.state = result.ok()            ? SessionState::kInstalled
                    : group.handle.valid() ? SessionState::kIndeterminate
                    : result.error.code == ErrorCode::kImageInvalidated
                        ? SessionState::kInvalidated
                        : SessionState::kInstallFailed;
      if (result.ok())
        ++summary.succeeded;
      else
        ++summary.failed;
      for (size_t i = 0; i < n; ++i) {
        auto& target = targets_[group.target_indices[i]];
        target.install_report = reports[i];
        if (reports[i].address != 0)
          target.original = reinterpret_cast<void*>(reports[i].value_before);
      }
    }
    if (group.handle.valid()) ++summary.retained;
  }
  return summary;
}
SessionSummary FunctionHookSession::install() {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return install_impl(nullptr);
}
SessionSummary FunctionHookSession::install_cached(MapsCache& cache) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};

  return install_impl(&cache);
}

SessionSummary FunctionHookSession::unhook_impl(MapsCache* cache) {
  if (detail::process_entry()) return {0, 0, 1, 0};
  SessionSummary summary;
  for (auto it = images_.rbegin(); it != images_.rend(); ++it) {
    auto& group = *it;
    if (!group.handle.valid()) continue;
    ++summary.attempted;
    SlotReport reports[kGroupLimit];
    group.restore_error =
        cache ? yukiplt::unhook_cached(*cache, group.handle, reports, group.target_indices.size())
              : yukiplt::unhook(group.handle, reports, group.target_indices.size());
    group.operation = {};
    group.operation.error = group.restore_error;
    group.operation.stage =
        group.restore_error ? OperationStage::kPrepare : OperationStage::kComplete;
    group.operation.image_invalidated = group.restore_error.code == ErrorCode::kImageInvalidated;
    if (group.handle.valid()) {
      if (Error e = query_recovery(group.handle, &group.operation)) group.operation.error = e;
    }
    if (!group.restore_error) {
      group.state = SessionState::kReleased;
      ++summary.succeeded;
    } else {
      group.state = group.restore_error.code == ErrorCode::kImageInvalidated
                        ? SessionState::kInvalidated
                        : SessionState::kRestoreFailed;
      ++summary.failed;
    }
    for (size_t i = 0; i < group.target_indices.size(); ++i)
      targets_[group.target_indices[i]].restore_report = reports[i];
    if (group.handle.valid()) ++summary.retained;
  }
  return summary;
}
SessionSummary FunctionHookSession::unhook() {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return unhook_impl(nullptr);
}
SessionSummary FunctionHookSession::unhook_cached(MapsCache& cache) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};
  return unhook_impl(&cache);
}

SessionSummary FunctionHookSession::abandon() {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return {0, 0, 1, 0};

  if (detail::process_entry()) return {0, 0, 1, 0};
  SessionSummary summary;
  for (auto& group : images_) {
    if (!group.handle.valid()) continue;
    ++summary.attempted;
    RecoveryDiagnostic recovery;
    group.restore_error = query_recovery(group.handle, &recovery);
    if (!group.restore_error) {
      // The registry will be discarded, while residual slots/pages stay as
      // they are. Preserve their last known state independently of the result
      // of relinquishing ownership.
      group.operation = recovery;
      group.restore_error = yukiplt::abandon(group.handle);
    }
    if (!group.restore_error) {
      group.state = SessionState::kAbandoned;
      ++summary.succeeded;
    } else
      ++summary.failed;
    if (group.handle.valid()) ++summary.retained;
  }
  return summary;
}

}  // namespace yukiplt

namespace yukiplt::detail {
ImageEnumerator active_image_enumerator() noexcept { return &find_images; }
}  // namespace yukiplt::detail

namespace yukiplt {
SessionSummary HookSession::unhook_cached(MapsCache& cache, Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return unhook_cached(cache);
}
SessionSummary HookSession::install_cached(MapsCache& cache, Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return install_cached(cache);
}
SessionSummary HookSession::abandon(Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return abandon();
}
SessionSummary HookSession::unhook(Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return unhook();
}
SessionSummary HookSession::install(Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return install();
}
SessionSummary FunctionHookSession::unhook_cached(MapsCache& cache, Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return unhook_cached(cache);
}
SessionSummary FunctionHookSession::install_cached(MapsCache& cache, Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return install_cached(cache);
}
SessionSummary FunctionHookSession::abandon(Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return abandon();
}
SessionSummary FunctionHookSession::unhook(Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return unhook();
}
SessionSummary FunctionHookSession::install(Error& admission_error) {
  detail::OperationGuard admission;
  admission_error = admission.error();
  if (!admission_error) admission_error = detail::process_entry();
  if (admission_error) return {0, 0, 1, 0};
  return install();
}
}  // namespace yukiplt
