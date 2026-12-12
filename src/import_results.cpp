// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

#include "checked_string.hpp"
#include "common.hpp"
#include "imports.hpp"
#include "result_storage.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "Embedded result storage must be compiled with -fno-exceptions"
#endif

namespace yukiplt::detail {
static Result<ImportInfo> own_import(const ImportView& entry) noexcept(kCheckedResults) {
  ImportInfo result{{}, entry.symbol_index, entry.relocation_index, entry.slot_address};
  if (Error e = assign_text(result.symbol, entry.symbol)) return e;
  return result;
}

Result<VersionedImport> own_import(const VersionedImportView& entry) noexcept(kCheckedResults) {
  auto named = own_import(entry.import);
  if (!named) return named.error();
  const auto& v = entry.version;
  VersionedImport result{std::move(named.value()),
                         {{}, {}, v.index, v.table_present, v.hidden, v.source}};
  if (Error e = assign_text(result.version.name, v.name)) return e;
  if (Error e = assign_text(result.version.dependency, v.dependency)) return e;
  return result;
}
Result<FunctionImport> own_import(const FunctionImportView& entry) noexcept(kCheckedResults) {
  auto base = own_import(entry.base);
  if (!base) return base.error();
  return FunctionImport{std::move(base.value()), entry.source, entry.relocation_type,
                        entry.symbol_type};
}

template <typename T, typename View>
static Error copy_row(ResultRows<T>& rows, const View& view) noexcept(kCheckedResults) {
  auto row = own_import(view);
  if (!row) return row.error();
  return append_row(rows, std::move(row.value()));
}

// Materialize owned results only after the shared parser has validated
// all metadata. The caller still owns the image until copying is complete.
Result<ImportSnapshot> snapshot_imports(const InspectedImage& image) {
  auto scan = scan_import_views(image);
  if (!scan) return scan.error();
  ImportSnapshot result;
  result.skipped_relocations = scan.value().skipped_relocations;
  if (Error e = reserve_rows(result.imports, scan.value().imports.size())) return e;
  for (const auto& record : scan.value().imports)
    if (Error e = copy_row(result.imports, record)) return e;
  return result;
}

Result<VersionedImportSnapshot> snapshot_versioned_imports(const InspectedImage& image,
                                                           CauseContext* cause) {
  auto scan = scan_versioned_views(image, cause);
  if (!scan) return scan.error();
  VersionedImportSnapshot result;
  result.skipped_relocations = scan.value().skipped_relocations;
  if (Error e = reserve_rows(result.imports, scan.value().imports.size())) return e;
  for (const auto& record : scan.value().imports)
    if (Error e = copy_row(result.imports, record)) return e;
  return result;
}

Result<RawFunctionSnapshot> scan_function_imports(const InspectedImage& image,
                                                  FunctionScanSources sources, ScanBudget* budget) {
  auto scan = scan_function_views(image, sources, budget);
  if (!scan) return scan.error();
  RawFunctionSnapshot result;
  result.skipped_relocations = scan.value().skipped_relocations;
  if (Error e = small_vec_error(result.records.try_reserve(scan.value().records.size()))) return e;
  for (const auto& record : scan.value().records) {
    auto entry = own_import(record.entry);
    if (!entry) return entry.error();
    if (Error e = small_vec_error(
            result.records.try_push_back({std::move(entry.value()), record.addend,
                                          record.symbol_undefined, record.slot_eligible})))
      return e;
  }
  return result;
}

Result<FunctionImportSnapshot> snapshot_function_imports(const InspectedImage& image,
                                                         uint32_t sources) {
  ScanBudget budget;
  auto scan = scan_function_views(image, {sources}, &budget);
  if (!scan) return scan.error();
  FunctionImportSnapshot result;
  result.skipped_relocations = scan.value().skipped_relocations;
  if (Error e = budget.take_objects<FunctionImport>(scan.value().records.size())) return e;
  if (Error e = reserve_rows(result.imports, scan.value().records.size())) return e;
  for (const auto& record : scan.value().records)
    if (Error e = copy_row(result.imports, record.entry)) return e;
  return result;
}

}  // namespace yukiplt::detail

namespace yukiplt {
namespace {
bool same_image(const ImageView& a, const ImageView& b) noexcept {
  return a.load_bias == b.load_bias && a.phdr_table == b.phdr_table &&
         a.phdr_count == b.phdr_count && a.instance_token == b.instance_token;
}
// Retain the SDK's logical charges independently of private storage layout.
struct MatchCharge {
  TextMatchKind kind;
  std::string text;
};
struct SnapshotCharge {
  ImageView image;
  std::string path;
  std::vector<detail::FunctionReloc> records;
  size_t skipped_relocations;
};

struct OwnedMatch {
  TextMatchKind kind;
  detail::CheckedString storage;
  bool matches(std::string_view value) const noexcept {
    const auto text = storage.view();
    switch (kind) {
      case TextMatchKind::kAny:
        return true;
      case TextMatchKind::kExact:
        return value == text;
      case TextMatchKind::kPrefix:
        return value.size() >= text.size() && std::equal(text.begin(), text.end(), value.begin());
      case TextMatchKind::kSuffix:
        return value.size() >= text.size() &&
               std::equal(text.rbegin(), text.rend(), value.rbegin());
      case TextMatchKind::kSubstring:
        return value.find(text) != std::string_view::npos;
    }
    return false;
  }
};
struct OwnedPattern {
  OwnedMatch path;
  OwnedMatch symbol;
  bool matches(std::string_view image_path, std::string_view symbol_name) const noexcept {
    return path.matches(image_path) && symbol.matches(symbol_name);
  }
};
bool valid(const TextMatch& match) noexcept {
  return match.kind <= TextMatchKind::kSubstring &&
         (match.kind != TextMatchKind::kAny || match.text.empty()) &&
         (match.text.empty() || match.text.data() != nullptr);
}
Result<OwnedPattern> copy_pattern(const CandidatePattern& pattern,
                                  detail::ScanBudget& budget) noexcept {
  if (!valid(pattern.path) || !valid(pattern.symbol))
    return Error::Make(ErrorCode::kInvalidArgument);
  if (Error e = budget.take_bytes(pattern.path.text.size())) return e;
  if (Error e = budget.take_bytes(pattern.symbol.text.size())) return e;
  OwnedPattern copy{{pattern.path.kind, {}}, {pattern.symbol.kind, {}}};
  if (Error e = detail::small_vec_error(copy.path.storage.try_assign(pattern.path.text))) return e;
  if (Error e = detail::small_vec_error(copy.symbol.storage.try_assign(pattern.symbol.text)))
    return e;
  return copy;
}
}  // namespace

static Result<detail::ResultRows<FunctionCandidate>> expand_impl(
    const NamedImage* images, size_t count, const CandidateSelection& selection,
    detail::ScanBudget& budget) {
  if (Error e = detail::process_entry()) return e;
  if ((!images && count != 0) || (!selection.exclude && selection.exclude_count != 0))
    return Error::Make(ErrorCode::kNullPointer);
  const FunctionImportSelector validation{{"candidate"}, selection.sources, selection.types};
  if (Error e = detail::validate_function_selector(validation)) return e;
  const CandidateLimits limits = selection.limits;
  if (limits.text_bytes > CandidateLimits{}.text_bytes ||
      limits.candidates > CandidateLimits{}.candidates)
    return Error::Make(ErrorCode::kInvalidArgument);
  const auto predicate = selection.predicate;
  void* const context = selection.context;
  detail::FunctionScanSources sources;
  sources.include(validation);
  const uint32_t types = selection.types;
  return detail::contain_sdk_errors(
      [&]() -> Result<detail::ResultRows<FunctionCandidate>> {
        auto include = copy_pattern(selection.include, budget);
        if (!include) return include.error();
        detail::CheckedSmallVec<OwnedPattern, 0> exclusions;
        if (Error e = budget.take_objects<MatchCharge[2]>(selection.exclude_count)) return e;
        if (Error e = detail::small_vec_error(exclusions.try_reserve(selection.exclude_count)))
          return e;
        for (size_t i = 0; i < selection.exclude_count; ++i) {
          auto pattern = copy_pattern(selection.exclude[i], budget);
          if (!pattern) return pattern.error();
          if (Error e =
                  detail::small_vec_error(exclusions.try_push_back(std::move(pattern.value()))))
            return e;
        }
        struct Snapshot {
          ImageView image;
          detail::CheckedString path;
          detail::RawFunctionSnapshot imports;
        };
        detail::CheckedSmallVec<Snapshot, 0> snapshots;
        if (Error e = budget.take_objects<SnapshotCharge>(count)) return e;
        if (Error e = detail::small_vec_error(snapshots.try_reserve(count))) return e;
        for (size_t i = 0; i < count; ++i) {
          if (images[i].image.instance_token == 0 && images[i].path.find('\0') != std::string::npos)
            return Error::Make(ErrorCode::kImageInvalidated);
          for (size_t j = 0; j < i; ++j)
            if (same_image(images[i].image, images[j].image))
              return Error::Make(ErrorCode::kInvalidArgument);
          if (Error e = budget.take_bytes(images[i].path.size() + 1)) return e;
          auto snapshot = detail::inspect_function_relocs(images[i].image, sources, &budget,
                                                          images[i].path.c_str());
          if (!snapshot) return snapshot.error();
          detail::CheckedString path;
          if (Error e = detail::small_vec_error(path.try_assign(images[i].path))) return e;
          if (Error e = detail::small_vec_error(snapshots.try_push_back(
                  {images[i].image, std::move(path), std::move(snapshot.value())})))
            return e;
        }
        // Every snapshot call has returned: neither the linker nor the op lock is
        // held below. No user callback runs during snapshot acquisition.
        detail::ResultRows<FunctionCandidate> result;
        size_t text_remaining = limits.text_bytes;
        for (auto& snapshot : snapshots) {
          for (auto& record : snapshot.imports.records) {
            const auto exact = exact_function_selector(record.entry);
            if ((exact.types & types) == 0) continue;
            const auto& symbol = record.entry.base.import.symbol;
            if (snapshot.path.size() > text_remaining)
              return detail::with_cause(Error::Make(ErrorCode::kOutOfBounds),
                                        ErrorCause::kScanBudget, budget.cause);
            text_remaining -= snapshot.path.size();
            if (symbol.size() > text_remaining)
              return detail::with_cause(Error::Make(ErrorCode::kOutOfBounds),
                                        ErrorCause::kScanBudget, budget.cause);
            text_remaining -= symbol.size();
            if (!include.value().matches(snapshot.path.view(), symbol)) continue;
            bool excluded = false;
            for (const auto& pattern : exclusions)
              if (pattern.matches(snapshot.path.view(), symbol)) {
                excluded = true;
                break;
              }
            if (excluded) continue;
            if (!detail::function_reloc_acceptable(record))
              return Error::Make(ErrorCode::kUnsupportedRelocation);
            if (Error e = budget.take_objects<FunctionCandidate>(1)) return e;
            if (Error e = budget.take_bytes(snapshot.path.size() + 1)) return e;
            FunctionCandidate candidate{snapshot.image, {}, std::move(record.entry)};
            if (Error e = detail::assign_text(candidate.path, snapshot.path.view())) return e;
            if (predicate) {
              auto keep = detail::contain_sdk_errors<true>(
                  [&]() { return predicate(candidate, context); }, budget.cause);
              if (!keep)
                return keep.error().ok()
                           ? detail::with_cause(Error::Make(ErrorCode::kInvalidArgument),
                                                ErrorCause::kHostCallback, budget.cause)
                           : keep.error();
              if (!keep.value()) continue;
            }
            if (result.size() == limits.candidates)
              return detail::with_cause(Error::Make(ErrorCode::kOutOfBounds),
                                        ErrorCause::kScanBudget, budget.cause);
            if (Error e = detail::append_row(result, std::move(candidate))) return e;
          }
        }
        detail::CheckedSmallVec<uintptr_t, 0> addresses;
        if (Error e = budget.take_objects<uintptr_t>(result.size())) return e;
        if (Error e = detail::small_vec_error(addresses.try_resize(result.size()))) return e;
        for (size_t i = 0; i < result.size(); ++i)
          addresses[i] = result[i].selected.base.import.slot_address;
        std::sort(addresses.begin(), addresses.end());
        if (std::adjacent_find(addresses.begin(), addresses.end()) != addresses.end())
          return detail::with_cause(Error::Make(ErrorCode::kInvalidArgument),
                                    ErrorCause::kDuplicateTarget, budget.cause);
        return result;
      },
      budget.cause);
}

Result<detail::ResultRows<FunctionCandidate>> detail::expand_candidates_budgeted(
    const NamedImage* images, size_t count, const CandidateSelection& selection, ScanBudget& budget,
    OperationDiagnostic* diagnostic) {
  detail::CauseContext context;
  auto local_budget = budget;
  local_budget.cause = &context;
  auto result = expand_impl(images, count, selection, local_budget);
  budget.bytes = local_budget.bytes;
  budget.relocations = local_budget.relocations;
  if (diagnostic) {
    *diagnostic = {};
    diagnostic->error = result ? Error::Ok() : result.error();
    diagnostic->stage = result ? OperationStage::kComplete : OperationStage::kPrepare;
    diagnostic->cause = detail::resolve_cause(diagnostic->error, context.value);
  }
  return result;
}
Result<detail::ResultRows<FunctionCandidate>> expand_function_candidates(
    const NamedImage* images, size_t count, const CandidateSelection& selection) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  detail::ScanBudget budget;
  return expand_impl(images, count, selection, budget);
}
Result<detail::ResultRows<FunctionCandidate>> expand_function_candidates_diagnosed(
    const NamedImage* images, size_t count, const CandidateSelection& selection,
    OperationDiagnostic* diagnostic) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) {
    yukiplt::detail::admission_diagnostic(diagnostic, admission.error());
    return admission.error();
  }

  detail::ScanBudget budget;
  return detail::expand_candidates_budgeted(images, count, selection, budget, diagnostic);
}
}  // namespace yukiplt
