// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_IMPORTS_HPP_
#define YUKIPLT_IMPORTS_HPP_

#include <algorithm>
#include <functional>
#include <vector>

#include "common.hpp"
#include "elf.hpp"
#include "yukiplt.hpp"

namespace yukiplt::detail {

// Fixed request metadata, separate from decoded-record materialization.
struct SelectedRequests {
  static constexpr size_t kShortNameBytes = 64;
  size_t lengths[64]{};
  size_t heads[128]{};
  size_t next[64]{};
  size_t selected[64]{};
  ErrorCode errors[64]{};

  static size_t hash(std::string_view name) noexcept {
    size_t value = 2166136261u;
    for (unsigned char c : name) value = (value ^ c) * 16777619u;
    return value & 127;
  }
  static size_t initial_bucket(std::string_view key) noexcept {
    return key.size() < sizeof(uint32_t) ? hash(key) : std::hash<std::string_view>{}(key) & 127;
  }
  template <typename Name>
  size_t bucket_for(std::string_view key, Name name) const noexcept {
    size_t bucket = initial_bucket(key);
    while (heads[bucket]) {
      const size_t i = heads[bucket] - 1;
      if (lengths[i] == key.size() &&
          (key.empty() || std::memcmp(key.data(), name(i), key.size()) == 0))
        break;
      bucket = (bucket + 1) & 127;
    }
    return bucket;
  }
  template <typename Name>
  void prepare(size_t count, Name name) noexcept {
    for (size_t i = 0; i < count; ++i) {
      const std::string_view key = name(i);
      lengths[i] = key.size();
      selected[i] = ~size_t{0};
      const size_t bucket = bucket_for(key, name);
      next[i] = heads[bucket];
      heads[bucket] = i + 1;
    }
  }
  template <typename Name, typename Match>
  void visit(std::string_view key, size_t count, Name name, Match match) const {
    // Many offsets can name suffixes of a single string. Hash a long suffix
    // only if at least one selector can match its exact length.
    if (key.size() > kShortNameBytes &&
        std::find(lengths, lengths + count, key.size()) == lengths + count)
      return;
    for (size_t link = heads[bucket_for(key, name)]; link; link = next[link - 1]) match(link - 1);
  }
  void choose(size_t request, size_t record, bool acceptable = true) noexcept {
    if (!acceptable || errors[request] == ErrorCode::kUnsupportedRelocation) {
      errors[request] = ErrorCode::kUnsupportedRelocation;
      return;
    }
    if (selected[request] != ~size_t{0}) errors[request] = ErrorCode::kAmbiguousSymbol;
    selected[request] = record;
  }
  Result<size_t> result(size_t request) const {
    if (errors[request] != ErrorCode::kSuccess) return Error::Make(errors[request]);
    if (selected[request] == ~size_t{0}) return Error::Make(ErrorCode::kSymbolNotFound);
    return selected[request];
  }
};

// Pure parsing over an inspected image whose metadata remains readable.
// Checked scratch storage owns the records. Text views borrow the validated image.
struct ImportView {
  std::string_view symbol;
  uint32_t symbol_index;
  size_t relocation_index;
  uintptr_t slot_address;
};
struct ImportScanView {
  CheckedSmallVec<ImportView, 0> imports;
  size_t skipped_relocations = 0;
};
struct SymbolVersionView {
  std::string_view name;
  std::string_view dependency;
  uint16_t index = 1;
  bool table_present = false;
  bool hidden = false;
  VersionSource source = VersionSource::kNone;
};
struct VersionedImportView {
  ImportView import;
  SymbolVersionView version;
};
struct VersionedScanView {
  CheckedSmallVec<VersionedImportView, 0> imports;
  size_t skipped_relocations = 0;
};
struct FunctionImportView {
  VersionedImportView base;
  RelocationSource source = RelocationSource::kJmprel;
  uint32_t relocation_type = 0;
  uint8_t symbol_type = 0;
};
struct FunctionRelocView {
  FunctionImportView entry;
  int64_t addend = 0;
  bool symbol_undefined = false;
  bool slot_eligible = true;
};
struct FunctionScanView {
  CheckedSmallVec<FunctionRelocView, 0> records;
  size_t skipped_relocations = 0;
};
Result<VersionedImport> own_import(const VersionedImportView&) noexcept(kCheckedResults);
Result<FunctionImport> own_import(const FunctionImportView&) noexcept(kCheckedResults);
inline VersionedImportView borrow_import(const VersionedImport& entry) noexcept {
  const auto& i = entry.import;
  const auto& v = entry.version;
  return {{i.symbol, i.symbol_index, i.relocation_index, i.slot_address},
          {v.name, v.dependency, v.index, v.table_present, v.hidden, v.source}};
}
inline FunctionImportView borrow_import(const FunctionImport& entry) noexcept {
  return {borrow_import(entry.base), entry.source, entry.relocation_type, entry.symbol_type};
}
Result<VersionedScanView> scan_versioned_views(const InspectedImage&,
                                               CauseContext* = nullptr) noexcept;
// Batch scratch records may be grouped by name after validating them in relocation order.
Result<VersionedScanView> scan_batch_versioned_views(const InspectedImage&, ScanBudget&) noexcept;
struct FunctionScanSources {
  uint32_t tables = 0;
  uint32_t address_tables = 0;

  void include(const FunctionImportSelector& selector) noexcept {
    tables |= selector.sources;
    if (kNativeHasRiscv64FunctionAddress && (selector.types & kTypeRiscv64FunctionAddress))
      address_tables |= selector.sources;
  }
};
Result<FunctionScanView> scan_function_views(const InspectedImage&, FunctionScanSources,
                                             ScanBudget* = nullptr) noexcept;
bool import_matches(const VersionedImportView&, const ImportSelector&) noexcept;
bool import_qualifiers_match(const VersionedImportView&, const ImportSelector&) noexcept;
Result<size_t> select_import(const VersionedScanView&, const ImportSelector&);
bool function_reloc_acceptable(const FunctionRelocView&) noexcept;
bool function_reloc_matches(const FunctionRelocView&, const FunctionImportSelector&) noexcept;
Result<size_t> select_function_reloc(const FunctionScanView&, const FunctionImportSelector&);

// Borrow the non-null, NUL-terminated system path for this synchronous inspection.
Result<VersionedImportSnapshot> find_imports_at_path(const ImageView&, const char*,
                                                     const ImportSelector*, size_t, size_t*);
Result<FunctionImportSnapshot> find_function_imports_at_path(const ImageView&, const char*,
                                                             const FunctionImportSelector*, size_t,
                                                             size_t*);

// Selection and owning copies finish before the inspection window closes.
Result<ResultRows<Result<VersionedImport>>> inspect_selected_imports(const ImageView&,
                                                                     const ImportSelector*, size_t);
Result<ResultRows<Result<FunctionImport>>> inspect_selected_functions(const ImageView&,
                                                                      FunctionScanSources,
                                                                      const FunctionImportSelector*,
                                                                      size_t);
// The caller keeps the image stable until all borrowed text has been consumed.
// Visitors return errors directly. A successful walk validates the entire table.
using ImportVisitor = Error (*)(void*, const ImportView&) noexcept;
Error walk_imports(const InspectedImage&, ImportVisitor, void*, size_t& skipped) noexcept;
Result<ImportScanView> scan_import_views(const InspectedImage&) noexcept;
Result<ImportSnapshot> snapshot_imports(const InspectedImage& image);

Result<VersionedImportSnapshot> snapshot_versioned_imports(const InspectedImage& image,
                                                           CauseContext* cause = nullptr);
Error validate_selector(const ImportSelector& selector) noexcept;
bool import_matches(const VersionedImport&, const ImportSelector&) noexcept;
Result<size_t> select_import(const VersionedImportSnapshot& snapshot,
                             const ImportSelector& selector);

/// Internal per-record form carrying the acceptance inputs the public
/// FunctionImport does not expose (addend and whether the symbol is undefined).
struct FunctionReloc {
  FunctionImport entry;
  int64_t addend = 0;
  bool symbol_undefined = false;
  bool slot_eligible = true;
};

/// All scanned function relocations with full acceptance metadata, in scan
/// order (JMPREL, then native dynamic, then APS2). Records outside the scanned
/// types or with symbol index zero are counted as skipped.
struct RawFunctionSnapshot {
  CheckedSmallVec<FunctionReloc, 0> records;
  size_t skipped_relocations = 0;
};

// Owning acceptance metadata acquired through the normal lifetime-protected
// inspection path. No GOT read and no retained image pointer is dereferenced.
Result<RawFunctionSnapshot> inspect_function_relocs(const ImageView&, FunctionScanSources sources,
                                                    ScanBudget* budget = nullptr,
                                                    const char* expected_path = nullptr);
bool function_reloc_acceptable(const FunctionReloc&) noexcept;
bool function_reloc_matches(const FunctionReloc&, const FunctionImportSelector&) noexcept;

// `sources` is a non-zero subset of RelocationSourceBit.  Validates RELA/APS2
// metadata lazily (inspect() never fails on it).
Result<RawFunctionSnapshot> scan_function_imports(const InspectedImage& image,
                                                  FunctionScanSources sources,
                                                  ScanBudget* budget = nullptr);

// Build the public, owning snapshot from a scan.
Result<FunctionImportSnapshot> snapshot_function_imports(const InspectedImage& image,
                                                         uint32_t sources);

// Validate a function selector (base selector rules plus non-zero masks).
Error validate_function_sources(uint32_t) noexcept;
Error validate_function_types(uint32_t) noexcept;
Error validate_function_selector(const FunctionImportSelector& selector) noexcept;

// Select one eligible record from the requested sources/types. Any matched
// non-function, defined symbol or nonzero addend rejects the whole selection.
Result<size_t> select_function_reloc(const RawFunctionSnapshot& scan,
                                     const FunctionImportSelector& selector);

// Adapters debit their temporary metadata before entering the same scanner.
Result<ResultRows<FunctionCandidate>> expand_candidates_budgeted(const NamedImage*, size_t,
                                                                 const CandidateSelection&,
                                                                 ScanBudget&, OperationDiagnostic*);
}  // namespace yukiplt::detail

#endif  // YUKIPLT_IMPORTS_HPP_
