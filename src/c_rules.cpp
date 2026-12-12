// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_api.hpp"
#include "c_metadata_rows.hpp"
#include "result_storage.hpp"
#include "yukiplt.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "Embedded C rule reports must be compiled with -fno-exceptions"
#endif

namespace {
using namespace yukiplt;
using namespace yukiplt::detail::c_objects;
using namespace yukiplt::detail::c_copy;
static_assert(YUKIPLT_C_FEATURE_RULES == 14);
static_assert(YUKIPLT_C_NO_ORIGINAL_INDEX == kNoOriginalIndex);
static_assert(YUKIPLT_C_RULE_PENDING == 0 && static_cast<uint32_t>(RuleState::kPending) == 0);
static_assert(YUKIPLT_C_RULE_INSTALLED == 1 && static_cast<uint32_t>(RuleState::kInstalled) == 1);
static_assert(YUKIPLT_C_RULE_INSTALL_FAILED == 2 &&
              static_cast<uint32_t>(RuleState::kInstallFailed) == 2);
static_assert(YUKIPLT_C_RULE_INDETERMINATE == 3 &&
              static_cast<uint32_t>(RuleState::kIndeterminate) == 3);
static_assert(YUKIPLT_C_RULE_RELEASED == 4 && static_cast<uint32_t>(RuleState::kReleased) == 4);
static_assert(YUKIPLT_C_RULE_INVALIDATED == 5 &&
              static_cast<uint32_t>(RuleState::kInvalidated) == 5);
static_assert(YUKIPLT_C_RULE_RESTORE_FAILED == 6 &&
              static_cast<uint32_t>(RuleState::kRestoreFailed) == 6);
static_assert(YUKIPLT_C_RULE_ABANDONED == 7 && static_cast<uint32_t>(RuleState::kAbandoned) == 7);
static_assert(YUKIPLT_C_RULE_CAPACITY_EXHAUSTED == 8 &&
              static_cast<uint32_t>(RuleState::kCapacityExhausted) == 8);
static_assert(YUKIPLT_C_RULE_VALIDATE == 0 &&
              static_cast<uint32_t>(RuleOperationStage::kValidate) == 0);
static_assert(YUKIPLT_C_RULE_ENUMERATE == 1 &&
              static_cast<uint32_t>(RuleOperationStage::kEnumerate) == 1);
static_assert(YUKIPLT_C_RULE_BINDING_PREPARE == 2 &&
              static_cast<uint32_t>(RuleOperationStage::kBindingPrepare) == 2);
static_assert(YUKIPLT_C_RULE_CAPACITY == 3 &&
              static_cast<uint32_t>(RuleOperationStage::kCapacity) == 3);
static_assert(YUKIPLT_C_RULE_INSTALL == 4 &&
              static_cast<uint32_t>(RuleOperationStage::kInstall) == 4);
static_assert(YUKIPLT_C_RULE_RESTORE == 5 &&
              static_cast<uint32_t>(RuleOperationStage::kRestore) == 5);
static_assert(YUKIPLT_C_RULE_ABANDON == 6 &&
              static_cast<uint32_t>(RuleOperationStage::kAbandon) == 6);
static_assert(YUKIPLT_C_RULE_VERIFY == 7 &&
              static_cast<uint32_t>(RuleOperationStage::kVerify) == 7);
struct Rules final : TypedObject<Kind::kRules> {
  RuleSet value;
  bool can_destroy() const noexcept override { return value.statistics().active_handles == 0; }
};
struct Report final : TypedObject<Kind::kRuleReport> {
  RuleOperationReport value;
  yukiplt_c_rule_report_info info{};
};
bool valid_filter(const yukiplt_c_image_selector& f) noexcept {
  return f.struct_size == sizeof(f) && f.match <= YUKIPLT_C_IMAGE_BIAS;
}
ImageSelector filter(const yukiplt_c_image_selector& f) noexcept {
  return {static_cast<ImageMatch>(f.match), f.name, f.load_bias};
}
yukiplt_c_recovery_diagnostic diagnostic(const RecoveryDiagnostic& d) noexcept {
  return {static_cast<uint32_t>(d.stage),
          converted(d.error),
          d.raise_errno,
          d.restore_errno,
          d.rollback_failed,
          d.image_invalidated,
          d.residual_page_count};
}
Error first_failure(const RuleSummary& summary, const RuleOperationReport& report) noexcept {
  if (report.preparation_error) return report.preparation_error;
  if (!summary.failed) return Error::Ok();
  for (const auto& event : report.events) {
    if (!event.error) continue;
    if (!event.attempted && event.stage != RuleOperationStage::kCapacity &&
        event.stage != RuleOperationStage::kEnumerate)
      continue;
    if (event.stage == RuleOperationStage::kEnumerate &&
        event.error.code == ErrorCode::kImageNotFound)
      continue;
    if (event.stage == RuleOperationStage::kRestore && event.state == RuleState::kInvalidated &&
        event.error.code == ErrorCode::kImageInvalidated)
      continue;
    return event.error;
  }
  return Error::Make(ErrorCode::kIndeterminate);
}
template <typename F>
yukiplt_c_error run(yukiplt_c_rules* h, yukiplt_c_rule_report* out, F&& f) noexcept {
  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token) return invalid();
    auto rules_result = get<Rules>(h, Kind::kRules);
    if (!rules_result) return rules_result.error();
    auto& rules = rules_result.value();
    auto report = detail::try_make_shared<Report>();
    if (!report) return Error::Make(ErrorCode::kOutOfMemory);
    auto token = publish(report);
    if (!token) return token.error();
    // The report remains readable even when the operation fails.
    out->token = token.value();
    auto result = detail::contain_sdk_errors(
        [&]() -> Result<RuleSummary> { return f(rules->value, report->value); });
    Error error;
    if (result) {
      const auto& summary = result.value();
      report->info.summary = {summary.attempted, summary.succeeded, summary.failed,
                              summary.retained};
      report->info.preparation_error = converted(report->value.preparation_error);
      error = first_failure(summary, report->value);
    } else {
      error = result.error();
      report->info.summary.failed = 1;
    }
    report->info.operation_error = converted(error);
    return error;
  });
}
template <typename S>
yukiplt_c_error add(yukiplt_c_rules* h, const yukiplt_c_image_selector* f, const S* selected,
                    void* replacement, void** originals, size_t capacity, uint64_t* id) noexcept {
  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !f || !selected || !id) return Error::Make(ErrorCode::kNullPointer);
    if (!valid_filter(*f) || !valid(*selected)) return invalid();
    auto rules_result = get<Rules>(h, Kind::kRules);
    if (!rules_result) return rules_result.error();
    auto& rules = rules_result.value();
    auto result =
        rules->value.add_rule(filter(*f), selector(*selected), replacement, originals, capacity);
    if (!result) return result.error();
    *id = result.value();
    return Error::Ok();
  });
}
}  // namespace

extern "C" {
yukiplt_c_error yukiplt_c_rules_create(yukiplt_c_rules* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token) return invalid();
    auto token = publish(detail::try_make_shared<Rules>());
    if (!token) return token.error();
    out->token = token.value();
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_rules_destroy(yukiplt_c_rules* h) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return h ? destroy(h->token, Kind::kRules) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_rules_add(yukiplt_c_rules* h, const yukiplt_c_image_selector* f,
                                    const yukiplt_c_selector* s, void* replacement,
                                    void** originals, size_t capacity, uint64_t* id) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return add(h, f, s, replacement, originals, capacity, id);
}
yukiplt_c_error yukiplt_c_rules_add_function(yukiplt_c_rules* h, const yukiplt_c_image_selector* f,
                                             const yukiplt_c_function_selector* s,
                                             void* replacement, void** originals, size_t capacity,
                                             uint64_t* id) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return add(h, f, s, replacement, originals, capacity, id);
}
yukiplt_c_error yukiplt_c_rules_refresh(yukiplt_c_rules* h, yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return run(h, out, [](RuleSet& r, RuleOperationReport& p) { return r.refresh(p); });
}
yukiplt_c_error yukiplt_c_rules_release_image(yukiplt_c_rules* h, const yukiplt_c_image* v,
                                              yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  if (!v) return converted(Error::Make(ErrorCode::kNullPointer));
  return run(h, out,
             [&](RuleSet& r, RuleOperationReport& p) { return r.release_image(image(*v), p); });
}
yukiplt_c_error yukiplt_c_rules_notify_loaded(yukiplt_c_rules* h, const yukiplt_c_image* v,
                                              const char* path,
                                              yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  if (!v || !path) return converted(Error::Make(ErrorCode::kNullPointer));
  return run(h, out, [&](RuleSet& r, RuleOperationReport& p) {
    return r.notify_loaded(image(*v), path, p);
  });
}
yukiplt_c_error yukiplt_c_rules_notify_unloading(yukiplt_c_rules* h, const yukiplt_c_image* v,
                                                 yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  if (!v) return converted(Error::Make(ErrorCode::kNullPointer));
  return run(h, out,
             [&](RuleSet& r, RuleOperationReport& p) { return r.notify_unloading(image(*v), p); });
}
yukiplt_c_error yukiplt_c_rules_remove(yukiplt_c_rules* h, uint64_t id,
                                       yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return run(h, out, [&](RuleSet& r, RuleOperationReport& p) { return r.remove_rule(id, p); });
}
yukiplt_c_error yukiplt_c_rules_unhook(yukiplt_c_rules* h, yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return run(h, out, [](RuleSet& r, RuleOperationReport& p) { return r.unhook(p); });
}
yukiplt_c_error yukiplt_c_rules_abandon(yukiplt_c_rules* h, yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return run(h, out, [](RuleSet& r, RuleOperationReport& p) { return r.abandon(p); });
}
yukiplt_c_error yukiplt_c_rules_prune_history(yukiplt_c_rules* h, size_t* removed) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !removed) return Error::Make(ErrorCode::kNullPointer);
    auto rules_result = get<Rules>(h, Kind::kRules);
    if (!rules_result) return rules_result.error();
    auto& rules = rules_result.value();
    auto result = rules->value.prune_history();
    if (!result) return result.error();
    *removed = result.value();
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_rules_get_statistics(const yukiplt_c_rules* h,
                                               yukiplt_c_rules_statistics* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !out) return Error::Make(ErrorCode::kNullPointer);
    auto rules_result = get<Rules>(h, Kind::kRules);
    if (!rules_result) return rules_result.error();
    auto& rules = rules_result.value();
    auto s = rules->value.statistics();
    *out = {s.registered_rules, s.active_rules, s.bindings, s.active_handles};
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_rules_get_rule_statistics(const yukiplt_c_rules* h, uint64_t id,
                                                    yukiplt_c_rule_statistics* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !out) return Error::Make(ErrorCode::kNullPointer);
    auto rules_result = get<Rules>(h, Kind::kRules);
    if (!rules_result) return rules_result.error();
    auto& rules = rules_result.value();
    auto result = rules->value.statistics(id);
    if (!result) return result.error();
    const auto& s = result.value();
    *out = {s.rule_id,           s.removed,       s.original_storage_enabled,
            s.original_capacity, s.original_used, s.original_remaining,
            s.bindings,          s.active_handles};
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_rules_snapshot_bindings(const yukiplt_c_rules* h,
                                                  yukiplt_c_bindings* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token) return invalid();
    auto rules_result = get<Rules>(h, Kind::kRules);
    if (!rules_result) return rules_result.error();
    auto& rules = rules_result.value();
    return save_rows(rules->value.bindings(), out);
  });
}
yukiplt_c_error yukiplt_c_rule_report_destroy(yukiplt_c_rule_report* h) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return h ? destroy(h->token, Kind::kRuleReport) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_rule_report_get_info(const yukiplt_c_rule_report* h,
                                               yukiplt_c_rule_report_info* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h || !out) return Error::Make(ErrorCode::kNullPointer);
    auto report_result = get<Report>(h, Kind::kRuleReport);
    if (!report_result) return report_result.error();
    auto& report = report_result.value();
    *out = report->info;
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_rule_report_copy(const yukiplt_c_rule_report* h,
                                           yukiplt_c_rule_event* rows, size_t capacity, char* text,
                                           size_t text_capacity, size_t* required_count,
                                           size_t* required_text) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto report_result = get<Report>(h, Kind::kRuleReport);
    if (!report_result) return report_result.error();
    auto& report = report_result.value();
    size_t bytes = 0;
    for (const auto& e : report->value.events)
      if (!append_size(bytes, e.path)) return Error::Make(ErrorCode::kIntegerOverflow);
    bool sizes_only = false;
    if (auto e = buffers(report->value.events.size(), bytes, rows, capacity, text, text_capacity,
                         required_count, required_text, sizes_only))
      return e;
    if (sizes_only) return Error::Ok();
    size_t offset = 0, index = 0;
    for (const auto& e : report->value.events)
      rows[index++] = {e.rule_id,
                       image(e.image),
                       copy_text(e.path, text, offset),
                       static_cast<uint32_t>(e.stage),
                       converted(e.error),
                       e.attempted,
                       static_cast<uint32_t>(e.state),
                       e.binding_index,
                       diagnostic(e.recovery)};
    return Error::Ok();
  });
}
}  // extern "C"

extern "C" {
yukiplt_c_error yukiplt_c_rules_refresh_cached(const yukiplt_c_maps_cache* cache,
                                               yukiplt_c_rules* h,
                                               yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    auto result = run(h, out, [&](RuleSet& r, RuleOperationReport& report) {
      return r.refresh_cached(lease.value()->value, report);
    });
    return Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
  });
}
yukiplt_c_error yukiplt_c_rules_unhook_cached(const yukiplt_c_maps_cache* cache, yukiplt_c_rules* h,
                                              yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    auto result = run(h, out, [&](RuleSet& r, RuleOperationReport& report) {
      return r.unhook_cached(lease.value()->value, report);
    });
    return Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
  });
}
yukiplt_c_error yukiplt_c_rules_release_image_cached(const yukiplt_c_maps_cache* cache,
                                                     yukiplt_c_rules* h, const yukiplt_c_image* v,
                                                     yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  if (!v) return converted(Error::Make(ErrorCode::kNullPointer));
  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    auto result = run(h, out, [&](RuleSet& r, RuleOperationReport& report) {
      return r.release_image_cached(lease.value()->value, image(*v), report);
    });
    return Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
  });
}
yukiplt_c_error yukiplt_c_rules_notify_loaded_cached(const yukiplt_c_maps_cache* cache,
                                                     yukiplt_c_rules* h, const yukiplt_c_image* v,
                                                     const char* path,
                                                     yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  if (!v) return converted(Error::Make(ErrorCode::kNullPointer));
  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    auto result = run(h, out, [&](RuleSet& r, RuleOperationReport& report) {
      return r.notify_loaded_cached(lease.value()->value, image(*v), path, report);
    });
    return Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
  });
}
yukiplt_c_error yukiplt_c_rules_notify_unloading_cached(const yukiplt_c_maps_cache* cache,
                                                        yukiplt_c_rules* h,
                                                        const yukiplt_c_image* v,
                                                        yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  if (!v) return converted(Error::Make(ErrorCode::kNullPointer));
  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    auto result = run(h, out, [&](RuleSet& r, RuleOperationReport& report) {
      return r.notify_unloading_cached(lease.value()->value, image(*v), report);
    });
    return Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
  });
}
yukiplt_c_error yukiplt_c_rules_remove_cached(const yukiplt_c_maps_cache* cache, yukiplt_c_rules* h,
                                              uint64_t id, yukiplt_c_rule_report* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    auto result = run(h, out, [&](RuleSet& r, RuleOperationReport& report) {
      return r.remove_rule_cached(lease.value()->value, id, report);
    });
    return Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
  });
}
}
