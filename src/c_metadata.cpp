// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cstring>

#include "c_api.hpp"
#include "c_metadata_rows.hpp"
#include "common.hpp"
#include "imports.hpp"
#include "result_storage.hpp"
#include "yukiplt.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "Embedded C metadata must be compiled with -fno-exceptions"
#endif

namespace {
using namespace yukiplt;
using namespace yukiplt::detail::c_objects;
using namespace yukiplt::detail::c_copy;
static_assert(YUKIPLT_C_FEATURE_OWNED_IMAGES == 10);
static_assert(YUKIPLT_C_FEATURE_IMPORT_SNAPSHOTS == 11);
static_assert(YUKIPLT_C_SNAPSHOT_IMPORTS == 0 && YUKIPLT_C_SNAPSHOT_VERSIONED == 1 &&
              YUKIPLT_C_SNAPSHOT_FUNCTIONS == 2);
static_assert(YUKIPLT_C_IMAGE_MAIN == 0 &&
              static_cast<uint32_t>(ImageMatch::kMainExecutable) == YUKIPLT_C_IMAGE_MAIN);
static_assert(YUKIPLT_C_IMAGE_PATH == 1 &&
              static_cast<uint32_t>(ImageMatch::kExactPath) == YUKIPLT_C_IMAGE_PATH);
static_assert(YUKIPLT_C_IMAGE_BASENAME == 2 &&
              static_cast<uint32_t>(ImageMatch::kBasename) == YUKIPLT_C_IMAGE_BASENAME);
static_assert(YUKIPLT_C_IMAGE_BIAS == 3 &&
              static_cast<uint32_t>(ImageMatch::kLoadBias) == YUKIPLT_C_IMAGE_BIAS);
static_assert(YUKIPLT_C_VERSION_SOURCE_NONE == 0 &&
              static_cast<uint32_t>(VersionSource::kNone) == YUKIPLT_C_VERSION_SOURCE_NONE);
static_assert(YUKIPLT_C_VERSION_SOURCE_NEEDED == 1 &&
              static_cast<uint32_t>(VersionSource::kNeeded) == YUKIPLT_C_VERSION_SOURCE_NEEDED);
static_assert(YUKIPLT_C_VERSION_SOURCE_DEFINED == 2 &&
              static_cast<uint32_t>(VersionSource::kDefined) == YUKIPLT_C_VERSION_SOURCE_DEFINED);
template <typename View, typename Request, typename Call>
Error select_batch(const View* view, const Request* requests, size_t count,
                   yukiplt_c_import_snapshot* out, size_t* failed_index, Call call) {
  if (!view || !requests || !out) return Error::Make(ErrorCode::kNullPointer);
  if (out->token || count == 0 || count > 64) return invalid();
  if constexpr (std::is_same_v<View, yukiplt_c_named_image>) {
    if (view->struct_size != sizeof(*view) || view->image.instance_token) return invalid();
    if (!view->path) return Error::Make(ErrorCode::kNullPointer);
  }
  decltype(selector(requests[0])) converted[64];
  size_t prefix = 0;
  for (; prefix < count && valid(requests[prefix]); ++prefix)
    converted[prefix] = selector(requests[prefix]);
  if (prefix > 0) {
    auto selected = [&] {
      if constexpr (std::is_same_v<View, yukiplt_c_named_image>)
        return call(image(view->image), view->path, converted, prefix, failed_index);
      else
        return call(image(*view), converted, prefix, failed_index);
    }();
    if (!selected) return selected.error();
    if (prefix == count) return save(std::move(selected), out);
  }
  if (failed_index) *failed_index = prefix;
  return invalid();
}
Error inspect_snapshot(const ImageView& view, const NamedImage* named, uint32_t kind,
                       uint32_t sources, yukiplt_c_import_snapshot* out) {
  if (!out) return Error::Make(ErrorCode::kNullPointer);
  if (out->token) return invalid();
  if (kind > YUKIPLT_C_SNAPSHOT_FUNCTIONS || (kind != YUKIPLT_C_SNAPSHOT_FUNCTIONS && sources))
    return invalid();
  if (kind == YUKIPLT_C_SNAPSHOT_IMPORTS)
    return save(named ? inspect_imports_named(*named) : inspect_imports(view), out);
  if (kind == YUKIPLT_C_SNAPSHOT_VERSIONED)
    return save(named ? inspect_versioned_imports_named(*named) : inspect_versioned_imports(view),
                out);
  return save(named ? inspect_function_imports_named(*named, sources)
                    : inspect_function_imports(view, sources),
              out);
}
}  // namespace

extern "C" {
yukiplt_c_error yukiplt_c_find_images(const yukiplt_c_image_selector* selected,
                                      yukiplt_c_image_list* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!selected || !out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token || selected->struct_size != sizeof(*selected) ||
        selected->match > YUKIPLT_C_IMAGE_BIAS)
      return invalid();
    return save(find_images({static_cast<ImageMatch>(selected->match), selected->name,
                             selected->load_bias}),
                out);
  });
}
yukiplt_c_error yukiplt_c_find_image_containing(const void* address,
                                                yukiplt_c_image_list* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token) return invalid();
    return save(find_image_containing(address), out);
  });
}
yukiplt_c_error yukiplt_c_inspect_imports(const yukiplt_c_image* view, uint32_t kind,
                                          uint32_t sources,
                                          yukiplt_c_import_snapshot* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return view ? inspect_snapshot(image(*view), nullptr, kind, sources, out)
                : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_inspect_imports_named(const yukiplt_c_named_image* view, uint32_t kind,
                                                uint32_t sources,
                                                yukiplt_c_import_snapshot* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!view || !out || !view->path) return Error::Make(ErrorCode::kNullPointer);
    if (out->token || view->struct_size != sizeof(*view) || view->image.instance_token != 0)
      return invalid();
    auto named = detail::own_image(image(view->image), view->path);
    if (!named) return named.error();
    return inspect_snapshot(named.value().image, &named.value(), kind, sources, out);
  });
}
yukiplt_c_error yukiplt_c_select_import(const yukiplt_c_image* view,
                                        const yukiplt_c_selector* selected,
                                        yukiplt_c_import_snapshot* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!view || !selected || !out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token || !valid(*selected)) return invalid();
    return save(find_import(image(*view), selector(*selected)), out);
  });
}
yukiplt_c_error yukiplt_c_select_function_import(const yukiplt_c_image* view,
                                                 const yukiplt_c_function_selector* selected,
                                                 yukiplt_c_import_snapshot* out) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return result_boundary([&]() noexcept(detail::kCheckedResults) -> Error {
    if (!view || !selected || !out) return Error::Make(ErrorCode::kNullPointer);
    if (out->token || !valid(*selected)) return invalid();
    return save(find_function_import(image(*view), selector(*selected)), out);
  });
}
yukiplt_c_error yukiplt_c_select_imports(const yukiplt_c_image* view,
                                         const yukiplt_c_selector* requests, size_t count,
                                         yukiplt_c_import_snapshot* out,
                                         size_t* failed_index) noexcept {
  if (failed_index) *failed_index = SIZE_MAX;
  detail::OperationGuard guard;
  if (guard.error()) return converted(guard.error());
  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return select_batch(view, requests, count, out, failed_index, &find_imports);
  });
}

yukiplt_c_error yukiplt_c_select_imports_named(const yukiplt_c_named_image* view,
                                               const yukiplt_c_selector* requests, size_t count,
                                               yukiplt_c_import_snapshot* out,
                                               size_t* failed_index) noexcept {
  if (failed_index) *failed_index = SIZE_MAX;
  detail::OperationGuard guard;
  if (guard.error()) return converted(guard.error());
  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return select_batch(view, requests, count, out, failed_index, &detail::find_imports_at_path);
  });
}

yukiplt_c_error yukiplt_c_select_function_imports(const yukiplt_c_image* view,
                                                  const yukiplt_c_function_selector* requests,
                                                  size_t count, yukiplt_c_import_snapshot* out,
                                                  size_t* failed_index) noexcept {
  if (failed_index) *failed_index = SIZE_MAX;
  detail::OperationGuard guard;
  if (guard.error()) return converted(guard.error());
  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return select_batch(view, requests, count, out, failed_index, &find_function_imports);
  });
}

yukiplt_c_error yukiplt_c_select_function_imports_named(const yukiplt_c_named_image* view,
                                                        const yukiplt_c_function_selector* requests,
                                                        size_t count,
                                                        yukiplt_c_import_snapshot* out,
                                                        size_t* failed_index) noexcept {
  if (failed_index) *failed_index = SIZE_MAX;
  detail::OperationGuard guard;
  if (guard.error()) return converted(guard.error());
  return result_boundary([&]() noexcept(detail::kCheckedResults) {
    return select_batch(view, requests, count, out, failed_index,
                        &detail::find_function_imports_at_path);
  });
}

}  // extern "C"

namespace {
using namespace yukiplt;
using namespace yukiplt::detail::c_objects;
using namespace yukiplt::detail::c_copy;
static_assert(YUKIPLT_C_FEATURE_CANDIDATES == 15);
static_assert(YUKIPLT_C_TEXT_ANY == 0 && static_cast<uint32_t>(TextMatchKind::kAny) == 0);
static_assert(YUKIPLT_C_TEXT_EXACT == 1 && static_cast<uint32_t>(TextMatchKind::kExact) == 1);
static_assert(YUKIPLT_C_TEXT_PREFIX == 2 && static_cast<uint32_t>(TextMatchKind::kPrefix) == 2);
static_assert(YUKIPLT_C_TEXT_SUFFIX == 3 && static_cast<uint32_t>(TextMatchKind::kSuffix) == 3);
static_assert(YUKIPLT_C_TEXT_SUBSTRING == 4 &&
              static_cast<uint32_t>(TextMatchKind::kSubstring) == 4);
bool valid_text(const yukiplt_c_text_match& text) noexcept {
  return text.kind <= YUKIPLT_C_TEXT_SUBSTRING && (text.text || !text.length) &&
         (text.kind != YUKIPLT_C_TEXT_ANY || !text.length);
}
bool valid_pattern(const yukiplt_c_candidate_pattern& p) noexcept {
  return valid_text(p.path) && valid_text(p.symbol);
}
TextMatch match(const yukiplt_c_text_match& text) noexcept {
  return {static_cast<TextMatchKind>(text.kind), {text.text ? text.text : "", text.length}};
}
CandidatePattern pattern(const yukiplt_c_candidate_pattern& p) noexcept {
  return {match(p.path), match(p.symbol)};
}
struct Predicate {
  yukiplt_c_candidate_predicate call;
  void* context;
  Error failure;
};
Result<bool> predicate(const FunctionCandidate& candidate,
                       void* context) noexcept(detail::kCheckedResults) {
  auto& host = *static_cast<Predicate*>(context);
  const auto exact = candidate.selector();
  const auto& i = candidate.selected;
  yukiplt_c_candidate_view view{};
  view.image = image(candidate.image);
  view.path = candidate.path.c_str();
  view.selector = {sizeof(view.selector),
                   exact.sources,
                   exact.types,
                   static_cast<uint32_t>(exact.index_source),
                   {exact.base.symbol, static_cast<uint32_t>(exact.base.version_match),
                    exact.base.version, exact.base.dependency,
                    static_cast<uint32_t>(exact.base.hidden), exact.base.relocation_index}};
  view.slot_address = i.base.import.slot_address;
  view.symbol_index = i.base.import.symbol_index;
  view.version_index = i.base.version.index;
  view.version_table_present = i.base.version.table_present;
  view.version_source = static_cast<uint32_t>(i.base.version.source);
  view.relocation_type = i.relocation_type;
  view.symbol_type = i.symbol_type;
  uint32_t accept = 2;
  const auto result = host.call(&view, host.context, &accept);
  if (result.code > YUKIPLT_C_FORK_CHILD_UNAVAILABLE || (!result.code && accept > 1)) {
    host.failure = invalid();
    return detail::with_cause(host.failure, ErrorCause::kHostCallback);
  }
  if (result.code) {
    host.failure = Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno);
    return detail::with_cause(host.failure, ErrorCause::kHostCallback);
  }
  return accept != 0;
}
}  // namespace

extern "C" {
yukiplt_c_error yukiplt_c_expand_candidates(const yukiplt_c_candidate_image* input, size_t count,
                                            const yukiplt_c_candidate_selection* options,
                                            yukiplt_c_candidates* out,
                                            yukiplt_c_operation_diagnostic* diagnostic) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) {
    yukiplt::detail::admission_diagnostic(diagnostic, admission.error());
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};
  }

  if (diagnostic && diagnostic->struct_size != sizeof(*diagnostic)) return converted(invalid());
  detail::CauseContext context;
  OperationDiagnostic detail_result;
  auto result = result_boundary(
      [&]() noexcept(detail::kCheckedResults) -> Error {
        if (!options || !out || (!input && count)) return Error::Make(ErrorCode::kNullPointer);
        if (out->token || options->struct_size != sizeof(*options) ||
            !valid_pattern(options->include) || (!options->exclude && options->exclude_count))
          return invalid();
        detail::ScanBudget budget;
        budget.cause = &context;
        if (auto e = budget.take_objects<NamedImage>(count)) return e;
        detail::CheckedSmallVec<NamedImage, 0> images;
        if (auto e = detail::small_vec_error(images.try_reserve(count))) return e;
        for (size_t i = 0; i < count; ++i) {
          if (input[i].struct_size != sizeof(input[i]) || !input[i].path) return invalid();
          const auto length = std::strlen(input[i].path);
          size_t bytes;
          if (!detail::safe_add(length, size_t{1}, bytes))
            return Error::Make(ErrorCode::kIntegerOverflow);
          if (auto e = budget.take_bytes(bytes)) return e;
          auto owned = detail::own_image(image(input[i].image), {input[i].path, length});
          if (!owned) return owned.error();
          if (auto e = detail::small_vec_error(images.try_push_back(std::move(owned.value()))))
            return e;
        }
        if (auto e = budget.take_objects<CandidatePattern>(options->exclude_count)) return e;
        detail::CheckedSmallVec<CandidatePattern, 0> exclusions;
        if (auto e = detail::small_vec_error(exclusions.try_reserve(options->exclude_count)))
          return e;
        for (size_t i = 0; i < options->exclude_count; ++i) {
          if (!valid_pattern(options->exclude[i])) return invalid();
          if (auto e =
                  detail::small_vec_error(exclusions.try_push_back(pattern(options->exclude[i]))))
            return e;
        }
        Predicate host{options->predicate, options->context, {}};
        CandidateSelection selection{options->sources,
                                     options->types,
                                     pattern(options->include),
                                     exclusions.data(),
                                     exclusions.size(),
                                     options->predicate ? &predicate : nullptr,
                                     &host,
                                     {options->text_bytes, options->candidates}};
        auto expanded = detail::expand_candidates_budgeted(images.data(), images.size(), selection,
                                                           budget, &detail_result);
        if (!expanded) {
          if (host.failure && host.failure.code == expanded.error().code &&
              host.failure.sys_errno == expanded.error().sys_errno)
            detail_result.cause = ErrorCause::kHostCallback;
          return expanded.error();
        }
        return save_rows(std::move(expanded.value()), out);
      },
      &context);
  if (diagnostic) {
    const bool from_core = static_cast<uint32_t>(detail_result.error.code) == result.code &&
                           detail_result.error.sys_errno == result.sys_errno;
    yukiplt_c_operation_diagnostic d{};
    d.struct_size = sizeof(d);
    d.stage = static_cast<uint32_t>(from_core ? detail_result.stage : OperationStage::kPrepare);
    d.cause = static_cast<uint32_t>(
        from_core ? detail_result.cause
                  : detail::resolve_cause(
                        Error::Sys(static_cast<ErrorCode>(result.code), result.sys_errno),
                        context.value));
    d.error = result;
    *diagnostic = d;
  }
  return result;
}
}  // extern "C"
