// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <array>
#include <variant>

#include "c_api.hpp"
#include "c_session_buffers.hpp"
#include "yukiplt.hpp"

#if defined(__cpp_exceptions)
#error "Embedded C session storage must be compiled with -fno-exceptions"
#endif

namespace {
using namespace yukiplt;
using namespace yukiplt::detail::c_objects;
using namespace yukiplt::detail::c_copy;
static_assert(YUKIPLT_C_FEATURE_PLANS == 12 && YUKIPLT_C_FEATURE_SESSIONS == 13);
static_assert(YUKIPLT_C_SESSION_PREPARED == 0 &&
              static_cast<uint32_t>(SessionState::kPrepared) == 0);
static_assert(YUKIPLT_C_SESSION_INSTALLED == 1 &&
              static_cast<uint32_t>(SessionState::kInstalled) == 1);
static_assert(YUKIPLT_C_SESSION_INSTALL_FAILED == 2 &&
              static_cast<uint32_t>(SessionState::kInstallFailed) == 2);
static_assert(YUKIPLT_C_SESSION_INDETERMINATE == 3 &&
              static_cast<uint32_t>(SessionState::kIndeterminate) == 3);
static_assert(YUKIPLT_C_SESSION_RESTORE_FAILED == 4 &&
              static_cast<uint32_t>(SessionState::kRestoreFailed) == 4);
static_assert(YUKIPLT_C_SESSION_RELEASED == 5 &&
              static_cast<uint32_t>(SessionState::kReleased) == 5);
static_assert(YUKIPLT_C_SESSION_INVALIDATED == 6 &&
              static_cast<uint32_t>(SessionState::kInvalidated) == 6);
static_assert(YUKIPLT_C_SESSION_ABANDONED == 7 &&
              static_cast<uint32_t>(SessionState::kAbandoned) == 7);
// Both alternatives are default-constructed or moved into the owner.
// Dispatch through pointers so no error path needs bad_variant_access.
template <typename F, typename A, typename B>
Error visit_value(F&& visit, std::variant<A, B>& value) {
  static_assert(std::is_nothrow_move_constructible_v<A> && std::is_nothrow_move_constructible_v<B>);
  if (auto* first = std::get_if<A>(&value)) return visit(*first);
  if (auto* second = std::get_if<B>(&value)) return visit(*second);
  return Error::Make(ErrorCode::kUnsupportedFormat);
}

struct Plan final : TypedObject<Kind::kPlan> {
  template <class T>
  explicit Plan(T&& plan) noexcept : value(std::in_place_type<T>, std::forward<T>(plan)) {
    static_assert(std::is_nothrow_move_constructible_v<T>);
  }
  std::variant<HookPlan, FunctionHookPlan> value;
};
struct Session final : TypedObject<Kind::kSession> {
  template <class T>
  explicit Session(std::in_place_type_t<T> tag) noexcept : value(tag) {
    static_assert(std::is_nothrow_default_constructible_v<T>);
    static_assert(std::is_nothrow_move_assignable_v<T>);
  }
  std::variant<HookSession, FunctionHookSession> value;
  detail::SessionBuffers buffers;
  bool can_destroy() const noexcept override {
    const auto ready = [](const auto* session) noexcept {
      if (!session) return false;
      for (const auto& group : session->images())
        if (group.handle.valid()) return false;
      return true;
    };
    return ready(std::get_if<HookSession>(&value)) ||
           ready(std::get_if<FunctionHookSession>(&value));
  }
};
template <typename F>
yukiplt_c_error with_session(const yukiplt_c_session* h, F&& f) noexcept {
  return checked_boundary([&]() noexcept -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto value_result = get<Session>(h, Kind::kSession);
    if (!value_result) return value_result.error();
    auto& value = value_result.value();
    return f(*value);
  });
}
yukiplt_c_slot_report report(const SlotReport& r) noexcept {
  return {r.address, r.value_before, r.value_observed, static_cast<uint32_t>(r.status)};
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
template <typename Row>
constexpr bool is_session_row =
    std::is_same_v<Row, SessionTargetResult> || std::is_same_v<Row, FunctionSessionTargetResult>;
template <typename Row>
const auto& planned(const Row& row) noexcept {
  if constexpr (is_session_row<Row>)
    return row.target;
  else
    return row;
}
template <typename Row>
yukiplt_c_target_record write_target(const Row& row, char* text, size_t& offset) noexcept {
  const auto& target = planned(row);
  yukiplt_c_target_record result{};
  result.image = image(target.image);
  result.selected = copy_import(record(target.selected), text, offset);
  result.replacement = target.replacement;
  result.out_original = target.out_original;
  if constexpr (std::is_same_v<std::decay_t<decltype(target)>, FunctionPlannedTarget>) {
    result.require_current = target.require_current;
    result.expected_current = target.expected_current;
  }
  if constexpr (is_session_row<Row>) {
    result.original = row.original;
    result.install_report = report(row.install_report);
    result.restore_report = report(row.restore_report);
  }
  return result;
}
template <typename Row>
Error targets_copy(const Row* source, size_t count, yukiplt_c_target_record* rows, size_t capacity,
                   char* text, size_t text_capacity, size_t* required_count,
                   size_t* required_text) {
  size_t bytes = 0;
  const auto& empty = empty_text();
  for (size_t i = 0; i < count; ++i) {
    const auto selected = record(planned(source[i]).selected);
    if (!append_size(bytes, selected.import.symbol) ||
        !append_size(bytes, selected.version ? selected.version->name : empty) ||
        !append_size(bytes, selected.version ? selected.version->dependency : empty))
      return Error::Make(ErrorCode::kIntegerOverflow);
  }
  bool sizes_only = false;
  if (auto e = buffers(count, bytes, rows, capacity, text, text_capacity, required_count,
                       required_text, sizes_only))
    return e;
  if (sizes_only) return Error::Ok();
  size_t offset = 0;
  for (size_t i = 0; i < count; ++i) rows[i] = write_target(source[i], text, offset);
  return Error::Ok();
}
enum class Action { kInstall, kUnhook, kAbandon };
Error operate(Session& owned, Action action, yukiplt_c_summary* out, MapsCache* cache = nullptr) {
  if (!out) return Error::Make(ErrorCode::kNullPointer);
  return visit_value(
      [&](auto& session) -> Error {
        const auto& groups = session.images();
        for (size_t i = 0; i < groups.size(); ++i) {
          const auto& g = groups[i];
          owned.buffers.attempted[i] = action == Action::kInstall
                                           ? (g.state == SessionState::kPrepared ||
                                              g.state == SessionState::kInstallFailed ||
                                              g.state == SessionState::kIndeterminate ||
                                              g.state == SessionState::kRestoreFailed)
                                           : g.handle.valid();
        }
        // All snapshot storage was allocated by prepare. A failed read precedes
        // every abandonment, so the owning object still exposes all live handles.
        if (action == Action::kAbandon) {
          for (size_t i = 0; i < groups.size(); ++i) {
            if (!groups[i].handle.valid()) continue;
            auto& r = owned.buffers.recovery[i];
            const size_t capacity = groups[i].target_indices.size();
            if (auto e = query_recovery(groups[i].handle, &r.diagnostic,
                                        owned.buffers.pages.data() + r.page_offset, capacity))
              return e;
            if (r.diagnostic.residual_page_count > capacity)
              return Error::Make(ErrorCode::kOutOfBounds);
          }
        }
        Error admission_error = Error::Ok();
        const auto result =
            action == Action::kInstall  ? (cache ? session.install_cached(*cache, admission_error)
                                                 : session.install(admission_error))
            : action == Action::kUnhook ? (cache ? session.unhook_cached(*cache, admission_error)
                                                 : session.unhook(admission_error))
                                        : session.abandon(admission_error);
        if (admission_error) return admission_error;
        *out = {result.attempted, result.succeeded, result.failed, result.retained};
        if (!result.failed) return Error::Ok();
        for (size_t n = 0; n < groups.size(); ++n) {
          const size_t i = action == Action::kUnhook ? groups.size() - n - 1 : n;
          if (!owned.buffers.attempted[i]) continue;
          const auto& g = groups[i];
          auto error = action == Action::kInstall && g.state != SessionState::kRestoreFailed
                           ? g.install_error
                           : g.restore_error;
          if (error) return error;
        }
        return Error::Make(ErrorCode::kIndeterminate);
      },
      owned.value);
}
template <typename Input, typename Target, typename Builder>
Error build(const Input* input, size_t count, yukiplt_c_plan* out, size_t* failed,
            Builder&& builder) {
  if (failed) *failed = SIZE_MAX;
  if (!input || !out) return Error::Make(ErrorCode::kNullPointer);
  if (out->token || !count) return invalid();
  detail::CheckedSmallVec<Target, 0> targets;
  if (auto e = detail::small_vec_error(targets.try_reserve(count))) return e;
  for (size_t i = 0; i < count; ++i) {
    if (failed) *failed = i;
    if (input[i].struct_size != sizeof(Input)) return invalid();
    const auto& r = input[i].request;
    if constexpr (std::is_same_v<Target, HookTarget>) {
      if (!valid(r.target)) return invalid();
      if (auto e = detail::small_vec_error(targets.try_push_back(
              {image(input[i].image), selector(r.target), r.replacement, r.out_original}))) {
        if (failed) *failed = SIZE_MAX;
        return e;
      }
    } else {
      if (r.struct_size != sizeof(r) || r.require_current > 1 || !valid(r.base.target))
        return invalid();
      if (auto e = detail::small_vec_error(targets.try_push_back(
              {image(input[i].image),
               {selector(r.base.target), r.base.replacement, r.base.out_original,
                r.require_current != 0, r.expected_current}}))) {
        if (failed) *failed = SIZE_MAX;
        return e;
      }
    }
  }
  auto result = builder(targets.data(), targets.size(), failed);
  if (!result) return result.error();
  if (failed) *failed = SIZE_MAX;
  auto value = detail::try_make_shared<Plan>(std::move(result.value()));
  if (!value) return Error::Make(ErrorCode::kOutOfMemory);
  auto token = publish(value);
  if (!token) return token.error();
  out->token = token.value();
  return Error::Ok();
}
}  // namespace

extern "C" {
yukiplt_c_error yukiplt_c_build_plan(const yukiplt_c_hook_target* input, size_t count,
                                     yukiplt_c_plan* out, size_t* failed) noexcept {
  if (failed) *failed = SIZE_MAX;
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return build<yukiplt_c_hook_target, HookTarget>(input, count, out, failed, build_hook_plan);
  });
}
yukiplt_c_error yukiplt_c_build_function_plan(const yukiplt_c_function_target* input, size_t count,
                                              yukiplt_c_plan* out, size_t* failed) noexcept {
  if (failed) *failed = SIZE_MAX;
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return build<yukiplt_c_function_target, FunctionHookTarget>(input, count, out, failed,
                                                                build_function_hook_plan);
  });
}
yukiplt_c_error yukiplt_c_plan_destroy(yukiplt_c_plan* h) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return h ? destroy(h->token, Kind::kPlan) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_plan_size(const yukiplt_c_plan* h, size_t* size) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!h || !size) return Error::Make(ErrorCode::kNullPointer);
    auto p_result = get<Plan>(h, Kind::kPlan);
    if (!p_result) return p_result.error();
    auto& p = p_result.value();
    return visit_value(
        [&](const auto& v) {
          *size = v.targets().size();
          return Error::Ok();
        },
        p->value);
  });
}
yukiplt_c_error yukiplt_c_plan_targets_copy(const yukiplt_c_plan* h, yukiplt_c_target_record* rows,
                                            size_t capacity, char* text, size_t text_capacity,
                                            size_t* required_count,
                                            size_t* required_text) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return converted(admission.error());
  return checked_boundary([&]() noexcept -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto owned_result = get<Plan>(h, Kind::kPlan);
    if (!owned_result) return owned_result.error();
    auto& owned = owned_result.value();
    return visit_value(
        [&](const auto& value) {
          const auto& targets = value.targets();
          return targets_copy(targets.data(), targets.size(), rows, capacity, text, text_capacity,
                              required_count, required_text);
        },
        owned->value);
  });
}
yukiplt_c_error yukiplt_c_plan_target(const yukiplt_c_plan* h, size_t index,
                                      yukiplt_c_target_record* out, char* text, size_t capacity,
                                      size_t* required) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto p_result = get<Plan>(h, Kind::kPlan);
    if (!p_result) return p_result.error();
    auto& p = p_result.value();
    return visit_value(
        [&](const auto& v) -> Error {
          if (index >= v.targets().size()) return Error::Make(ErrorCode::kOutOfBounds);
          size_t count;
          return targets_copy(&v.targets()[index], 1, out, out ? 1 : 0, text, capacity, &count,
                              required);
        },
        p->value);
  });
}
yukiplt_c_error yukiplt_c_prepare_session(const yukiplt_c_plan* h,
                                          yukiplt_c_session* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!h || !out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token) return invalid();
    auto p_result = get<Plan>(h, Kind::kPlan);
    if (!p_result) return p_result.error();
    auto& p = p_result.value();
    detail::CheckedShared<Session> owned;
    auto error = visit_value(
        [&](const auto& plan) -> Error {
          constexpr bool legacy = std::is_same_v<std::decay_t<decltype(plan)>, HookPlan>;
          using T = std::conditional_t<legacy, HookSession, FunctionHookSession>;
          owned = detail::try_make_shared<Session>(std::in_place_type<T>);
          if (!owned) return Error::Make(ErrorCode::kOutOfMemory);
          auto result = [&] {
            if constexpr (legacy)
              return prepare_session(plan);
            else
              return prepare_function_session(plan);
          }();
          if (!result) return result.error();
          if (auto e =
                  owned->buffers.prepare(result.value().images(), result.value().targets().size()))
            return e;
          auto* destination = std::get_if<T>(&owned->value);
          if (!destination) return Error::Make(ErrorCode::kUnsupportedFormat);
          *destination = std::move(result.value());
          return Error::Ok();
        },
        p->value);
    if (error) return error;
    auto token = publish(owned);
    if (!token) return token.error();
    out->token = token.value();
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_session_destroy(yukiplt_c_session* h) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return h ? destroy(h->token, Kind::kSession) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_session_install(yukiplt_c_session* h, yukiplt_c_summary* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) { return operate(s, Action::kInstall, out); });
}
yukiplt_c_error yukiplt_c_session_unhook(yukiplt_c_session* h, yukiplt_c_summary* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) { return operate(s, Action::kUnhook, out); });
}
yukiplt_c_error yukiplt_c_session_abandon(yukiplt_c_session* h, yukiplt_c_summary* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) { return operate(s, Action::kAbandon, out); });
}
yukiplt_c_error yukiplt_c_session_size(const yukiplt_c_session* h, size_t* targets,
                                       size_t* groups) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) -> Error {
    if (!targets || !groups) return Error::Make(ErrorCode::kNullPointer);
    return visit_value(
        [&](const auto& v) {
          *targets = v.targets().size();
          *groups = v.images().size();
          return Error::Ok();
        },
        s.value);
  });
}
yukiplt_c_error yukiplt_c_session_targets_copy(const yukiplt_c_session* h,
                                               yukiplt_c_target_record* rows, size_t capacity,
                                               char* text, size_t text_capacity,
                                               size_t* required_count,
                                               size_t* required_text) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return converted(admission.error());
  return checked_boundary([&]() noexcept -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto owned_result = get<Session>(h, Kind::kSession);
    if (!owned_result) return owned_result.error();
    auto& owned = owned_result.value();
    return visit_value(
        [&](const auto& value) {
          const auto& targets = value.targets();
          return targets_copy(targets.data(), targets.size(), rows, capacity, text, text_capacity,
                              required_count, required_text);
        },
        owned->value);
  });
}
yukiplt_c_error yukiplt_c_session_target(const yukiplt_c_session* h, size_t index,
                                         yukiplt_c_target_record* out, char* text, size_t capacity,
                                         size_t* required) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) -> Error {
    return visit_value(
        [&](const auto& v) -> Error {
          if (index >= v.targets().size()) return Error::Make(ErrorCode::kOutOfBounds);
          size_t count;
          return targets_copy(&v.targets()[index], 1, out, out ? 1 : 0, text, capacity, &count,
                              required);
        },
        s.value);
  });
}
yukiplt_c_error yukiplt_c_session_group_copy(const yukiplt_c_session* h, size_t index,
                                             yukiplt_c_session_group* out, size_t* indices,
                                             size_t capacity, size_t* required) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) -> Error {
    if (!out || !required) return Error::Make(ErrorCode::kNullPointer);
    if (!indices && capacity) return invalid();
    return visit_value(
        [&](const auto& v) -> Error {
          if (index >= v.images().size()) return Error::Make(ErrorCode::kOutOfBounds);
          const auto& g = v.images()[index];
          *required = g.target_indices.size();
          if (indices && capacity < *required) return Error::Make(ErrorCode::kOutOfBounds);
          if (indices) std::copy(g.target_indices.begin(), g.target_indices.end(), indices);
          *out = {image(g.image), static_cast<uint32_t>(g.state), g.handle.valid(),
                  converted(g.install_error), converted(g.restore_error)};
          return Error::Ok();
        },
        s.value);
  });
}
yukiplt_c_error yukiplt_c_session_recovery(const yukiplt_c_session* h, size_t index,
                                           yukiplt_c_recovery_diagnostic* out,
                                           yukiplt_c_residual_page* pages, size_t capacity,
                                           size_t* required) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& s) -> Error {
    if (!out || !required) return Error::Make(ErrorCode::kNullPointer);
    if (!pages && capacity) return invalid();
    return visit_value(
        [&](const auto& v) -> Error {
          if (index >= v.images().size()) return Error::Make(ErrorCode::kOutOfBounds);
          const auto& g = v.images()[index];
          std::array<ResidualPage, 64> live_pages{};
          RecoveryDiagnostic d{};
          const ResidualPage* source = live_pages.data();
          if (g.handle.valid()) {
            if (auto e = query_recovery(g.handle, &d, live_pages.data(), live_pages.size()))
              return e;
            if (d.residual_page_count > live_pages.size())
              return Error::Make(ErrorCode::kOutOfBounds);
          } else if (g.state == SessionState::kAbandoned) {
            d = s.buffers.recovery[index].diagnostic;
            source = s.buffers.pages.data() + s.buffers.recovery[index].page_offset;
          } else {
            if constexpr (std::is_same_v<std::decay_t<decltype(v)>, FunctionHookSession>)
              d = g.operation;
            else {
              d.error = g.state == SessionState::kReleased ? g.restore_error
                        : g.state == SessionState::kInvalidated && g.restore_error
                            ? g.restore_error
                            : g.install_error;
              d.image_invalidated = g.state == SessionState::kInvalidated;
            }
            d.residual_page_count = 0;
          }
          *required = d.residual_page_count;
          if (pages && capacity < *required) return Error::Make(ErrorCode::kOutOfBounds);
          if (pages)
            for (size_t i = 0; i < *required; ++i) {
              const auto& p = source[i];
              pages[i] = {p.address, static_cast<uint32_t>(p.original_protection),
                          static_cast<uint32_t>(p.raised_protection), p.sys_errno};
            }
          *out = diagnostic(d);
          return Error::Ok();
        },
        s.value);
  });
}
}  // extern "C"

extern "C" {
yukiplt_c_error yukiplt_c_session_install_cached(const yukiplt_c_maps_cache* cache,
                                                 yukiplt_c_session* h,
                                                 yukiplt_c_summary* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& session) {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    return operate(session, Action::kInstall, out, &lease.value()->value);
  });
}
yukiplt_c_error yukiplt_c_session_unhook_cached(const yukiplt_c_maps_cache* cache,
                                                yukiplt_c_session* h,
                                                yukiplt_c_summary* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return with_session(h, [&](Session& session) {
    auto lease = get_cache(cache);
    if (!lease) return lease.error();
    return operate(session, Action::kUnhook, out, &lease.value()->value);
  });
}
}
