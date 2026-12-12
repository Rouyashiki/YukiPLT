// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "elf_builder.hpp"
#include "imports.hpp"
#include "result_storage.hpp"
#include "versioned_elf.hpp"

#if !defined(__cpp_exceptions) && !(defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
#error "The SDK fixture must catch exceptions from the owning result builders"
#endif

namespace {
struct Allocations {
  size_t fail_checked = 0;
  size_t fail_ordinary = 0;
  size_t checked = 0;
  size_t ordinary = 0;
};
thread_local Allocations calls;
thread_local size_t live = 0;

// Keep GCC from folding the replacements into STL new/delete expressions
// and diagnosing matched allocation pairs as mismatched deallocation.
[[gnu::noinline]] void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(size_t size) {
  if (++calls.ordinary != calls.fail_ordinary) {
    if (void* p = allocate(size)) return p;
  }
#if defined(__cpp_exceptions)
  throw std::bad_alloc();
#else
  std::abort();
#endif
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  return ++calls.checked == calls.fail_checked ? nullptr : allocate(size);
}
void* operator new[](size_t size) { return ::operator new(size); }
void* operator new[](size_t size, const std::nothrow_t& tag) noexcept {
  return ::operator new(size, tag);
}
[[gnu::noinline]] void operator delete(void* p) noexcept {
  if (p) --live;
  std::free(p);
}
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }

// Synthetic input only. A caller hands the SDK an already owned record, so
// the fixture does not link any system-image enumeration or loader code.
namespace {
yukiplt::detail::RawFunctionSnapshot prepared;
}

namespace yukiplt::detail {
Error process_entry() noexcept { return Error::Ok(); }
ErrorCause resolve_cause(const Error&, ErrorCause cause) noexcept { return cause; }
Result<RawFunctionSnapshot> inspect_function_relocs(const ImageView&, FunctionScanSources,
                                                    ScanBudget*, const char*) {
  return std::move(prepared);
}
}  // namespace yukiplt::detail
namespace yukiplt {
FunctionImportSelector exact_function_selector(const FunctionImport& item) noexcept {
  return {{item.base.import.symbol.c_str()}, kSourceJmprel, kTypeJumpSlot};
}
}  // namespace yukiplt

namespace {
using namespace yukiplt;
using namespace yukiplt::detail;
#if defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED
template <typename T>
using ExpectedRows = CheckedSmallVec<T, 0>;
static_assert(std::is_nothrow_invocable_v<CandidatePredicate, const FunctionCandidate&, void*>);
static_assert(sizeof(ResultText) == sizeof(std::string) &&
              alignof(ResultText) == alignof(std::string));
void set_fixture_text(ResultText& target, std::string_view text) {
  assert(target.try_assign(text) == SmallVecStatus::kOk);
}
#else
template <typename T>
using ExpectedRows = std::vector<T>;
static_assert(std::is_same_v<ResultText, std::string>);
void set_fixture_text(ResultText& target, std::string_view text) { target.assign(text); }
#endif
static_assert(std::is_same_v<decltype(ImportSnapshot::imports), ExpectedRows<ImportInfo>>);
static_assert(
    std::is_same_v<decltype(VersionedImportSnapshot::imports), ExpectedRows<VersionedImport>>);
static_assert(
    std::is_same_v<decltype(FunctionImportSnapshot::imports), ExpectedRows<FunctionImport>>);
static_assert(std::is_same_v<decltype(NamedImage::path), ResultText>);

void check_text(const ResultText& actual, std::string_view expected) {
  const std::string_view view = actual;
  assert(view == expected && actual.c_str()[actual.size()] == '\0');
}

constexpr size_t kRows = 17;
constexpr char kSymbol[] = "synthetic_symbol_too_long_for_inline_storage_0123456789";
constexpr char kDependency[] = "synthetic_dependency_with_an_owned_long_name.so";
constexpr const char* kVersions[] = {"SYNTHETIC_FIRST_LONG_VERSION_0123456789",
                                     "SYNTHETIC_SECOND_LONG_VERSION_0123456789"};

// Keep the fixture's symbol names and extend the string table so copying both
// version fields exercises heap allocation independently of the result vector.
void extend_versions(test::VersionedElf& elf) {
  auto& bytes = elf.image.buffer;
  std::string strings(reinterpret_cast<const char*>(bytes.data() + elf.strings),
                      elf.versym - elf.strings);
  auto append = [&](const char* text) {
    const auto offset = static_cast<uint32_t>(strings.size());
    strings.append(text);
    strings.push_back('\0');
    return offset;
  };
  auto need = elf.get<NativeElfVerneed>(elf.need);
  need.vn_file = append(kDependency);
  elf.put(elf.need, need);
  size_t offset = elf.need + need.vn_aux;
  for (const char* version : kVersions) {
    auto aux = elf.get<NativeElfVernaux>(offset);
    aux.vna_name = append(version);
    aux.vna_hash = elf_hash_value(version);
    elf.put(offset, aux);
    offset += aux.vna_next;
  }
  elf.change_tag(DT_STRTAB, DT_STRTAB, bytes.size());
  elf.change_tag(DT_STRSZ, DT_STRSZ, strings.size());
  bytes.insert(bytes.end(), strings.begin(), strings.end());
  auto load = elf.get<NativeElfPhdr>(0);
  load.p_filesz = load.p_memsz = bytes.size();
  elf.put(0, load);
}

test::ElfBuilder::BuiltImage make_image(VersionSource source) {
  if (source == VersionSource::kNone) {
    test::ElfBuilder builder;
    builder.add_symbol(kSymbol, 1).set_symbol_undefined(1);
    for (size_t i = 0; i < kRows; ++i) builder.add_jump_slot(1, static_cast<int64_t>(i + 1));
    builder.add_custom_rela(0, 0);
    return builder.build();
  }
  test::VersionedElf file(source == VersionSource::kDefined);
  if (source == VersionSource::kNeeded) extend_versions(file);
  return std::move(file.image);
}

struct Expected {
  VersionSource source;
  uintptr_t first_slot;
  bool versioned() const { return source != VersionSource::kNone; }
};

void check_row(const ImportInfo& value, const Expected& expected, size_t i) {
  check_text(value.symbol, expected.versioned() ? "versioned" : kSymbol);
  assert(value.symbol_index == (expected.versioned() ? i + 1 : 1));
  assert(value.relocation_index == i);
  assert(value.slot_address == expected.first_slot + i * kNativeSlotSize);
}

void check_row(const VersionedImport& value, const Expected& expected, size_t i) {
  check_row(value.import, expected, i);
  const auto& v = value.version;
  assert(v.source == expected.source && v.table_present == expected.versioned());
  assert(v.index == (expected.versioned() ? i + 2 : 1));
  assert(v.hidden == (expected.versioned() && i == 0));
  if (expected.source == VersionSource::kNeeded) {
    check_text(v.name, kVersions[i]);
    check_text(v.dependency, kDependency);
  } else if (expected.source == VersionSource::kDefined) {
    check_text(v.name, i == 0 ? "VERSION_1" : "VERSION_2");
    check_text(v.dependency, {});
  } else {
    check_text(v.name, {});
    check_text(v.dependency, {});
  }
}

void check_row(const FunctionImport& value, const Expected& expected, size_t i) {
  check_row(value.base, expected, i);
  assert(value.source == RelocationSource::kJmprel && value.relocation_type == kNativeJumpSlot);
  assert(value.symbol_type == STT_FUNC);
}

void check_row(const FunctionReloc& value, const Expected& expected, size_t i) {
  check_row(value.entry, expected, i);
  const auto addend = !expected.versioned() && kNativeUsesRela ? static_cast<int64_t>(i + 1) : 0;
  assert(value.addend == addend && value.slot_eligible);
  assert(value.symbol_undefined == (expected.source != VersionSource::kDefined));
}

template <class Snapshot>
const auto& rows(const Snapshot& result) {
  return result.imports;
}
const auto& rows(const RawFunctionSnapshot& result) { return result.records; }

template <class Snapshot>
void check(const Snapshot& result, const Expected& expected) {
  assert(result.skipped_relocations == (expected.versioned() ? 0U : 1U));
  const auto& records = rows(result);
  assert(records.size() == (expected.versioned() ? 2U : kRows));
  for (size_t i = 0; i < records.size(); ++i) check_row(records[i], expected, i);
}

template <class Build>
auto exercise(Build build, const Expected& expected) {
  const size_t before = live;
  calls = {};
  auto owned = build();
  assert(owned);
  const auto total = calls;
  assert(total.checked);
  using Snapshot = std::decay_t<decltype(owned.value())>;
  if constexpr (kCheckedResults) {
    assert(total.ordinary == 0);
    // One row buffer, plus a separate allocation for each long owned field.
    size_t fields = expected.versioned() ? 0 : kRows;
    if (expected.source == VersionSource::kNeeded && !std::is_same_v<Snapshot, ImportSnapshot>)
      fields = 2 * 2;
    assert(live >= before + 1 + fields);
  } else {
    // The private snapshot uses checked record storage even in the SDK.
    if (!std::is_same_v<Snapshot, RawFunctionSnapshot> || !expected.versioned())
      assert(total.ordinary);
  }
  const size_t baseline = live;
  for (size_t i = 1; i <= total.checked + total.ordinary; ++i) {
    if (i <= total.checked) {
      calls = {i, 0};
      auto failed = build();
      assert(!failed && failed.error().code == ErrorCode::kOutOfMemory);
      assert(calls.checked == i);
      if constexpr (kCheckedResults) assert(calls.ordinary == 0);
    }
#if !defined(YUKIPLT_EMBEDDED) || !YUKIPLT_EMBEDDED
    else {
      calls = {0, i - total.checked};
      // Only this SDK caller handles failures thrown by vector/string allocation.
      try {
        (void)build();
        assert(false);
      } catch (const std::bad_alloc&) {
        assert(calls.ordinary == calls.fail_ordinary);
      }
    }
#endif
    assert(live == baseline);
    calls = {};
    {
      auto retry = build();
      assert(retry);
      assert(calls.checked == total.checked && calls.ordinary == total.ordinary);
      check(retry.value(), expected);
    }
    assert(live == baseline);
  }
  return std::move(owned).value();
}

struct Results {
  Expected expected;
  ImportSnapshot plain;
  VersionedImportSnapshot versioned;
  RawFunctionSnapshot raw;
  FunctionImportSnapshot functions;
};

// Both result layouts charge the original SDK record sizes. The two version
// names are charged once while reading the table and once for each result.
void check_budget(const InspectedImage& image, const Expected& expected) {
  struct LegacyName {
    uint16_t index;
    VersionSource source;
    std::string name, dependency;
  };
  const size_t count = expected.versioned() ? 2 : kRows;
  const size_t symbol = expected.versioned() ? sizeof("versioned") : sizeof(kSymbol);
  size_t exact = count * (5 * sizeof(uintptr_t) + sizeof(FunctionReloc) + symbol +
                          sizeof(ImportInfo) + sizeof(VersionedImport));
  if (expected.versioned()) {
    const bool defined = expected.source == VersionSource::kDefined;
    const size_t ranges = (defined ? 4 : 3) * 6 * sizeof(uintptr_t);
    const size_t dependencies = defined ? 2 : 5 * sizeof(kDependency);
    const size_t names = defined ? 4 * sizeof("VERSION_1")
                                 : 2 * (std::string_view(kVersions[0]).size() +
                                        std::string_view(kVersions[1]).size() + 2);
    exact += ranges + dependencies + names + 2 * sizeof(LegacyName);
  }
  const size_t baseline = live;
  for (size_t missing : {size_t{1}, size_t{0}}) {
    CauseContext cause;
    ScanBudget budget{count + (expected.versioned() ? 0 : 1), exact - missing, &cause};
    calls = {};
    auto result = scan_function_imports(image, {kSourceJmprel}, &budget);
    assert(budget.relocations == 0);
    if constexpr (kCheckedResults) assert(calls.ordinary == 0);
    if (missing) {
      assert(!result && result.error().code == ErrorCode::kOutOfBounds);
      assert(cause.value == ErrorCause::kScanBudget && live == baseline);
    } else {
      assert(result && budget.bytes == 0 && cause.value == ErrorCause::kNone);
      check(result.value(), expected);
    }
  }
  assert(live == baseline);
}

Results collect(VersionSource source) {
  auto file = make_image(source);
  const auto parsed = inspect(file.load_bias(), file.phdr_table(), file.phdr_count);
  assert(parsed);
  const auto& image = parsed.value();
  const Expected expected{source, file.got_slot_addr(0)};
  check_budget(image, expected);
  Results result{
      expected, exercise([&] { return snapshot_imports(image); }, expected),
      exercise([&] { return snapshot_versioned_imports(image); }, expected),
      exercise([&] { return scan_function_imports(image, {kSourceJmprel}); }, expected),
      exercise([&] { return snapshot_function_imports(image, kSourceJmprel); }, expected)};
  std::fill(file.buffer.begin(), file.buffer.end(), 0);
  return result;
}

void check_batch_errors() {
  const size_t baseline = live;
  const auto request_error = Error::Make(ErrorCode::kInvalidArgument);
  auto run = [&](size_t fail_at) {
    calls = {fail_at};
    ResultBatch<VersionedImport> batch;
    if (auto error = batch.reserve(3)) {
      assert(fail_at == 1 && error.code == ErrorCode::kOutOfMemory);
      return;
    }
    const VersionedImportView view{{kSymbol, 1, 2, 3}, {}};
    for (size_t i = 0; i < 2; ++i) {
      if (auto error = batch.append(own_import(view))) {
        assert(fail_at == i + 2 && error.code == ErrorCode::kOutOfMemory);
        auto result = std::move(batch).finish(request_error);
        assert(!result && result.error().code == ErrorCode::kOutOfMemory);
        return;
      }
    }
    auto result = std::move(batch).finish(request_error);
    assert(!fail_at && result && result.value().size() == 3);
    assert(result.value()[0] && result.value()[1]);
    assert(!result.value()[2] && result.value()[2].error().code == request_error.code);
    if constexpr (kCheckedResults) assert(!calls.ordinary && calls.checked == 3);
  };
  run(0);
  if constexpr (kCheckedResults) {
    for (size_t i = 1; i <= 3; ++i) {
      run(i);
      assert(live == baseline && !calls.ordinary);
      run(0);
    }
  }
  assert(live == baseline);
  calls = {};
}

void check_temporaries() {
  NamedImage input{{0, nullptr, 0, 1}, {}};
  set_fixture_text(input.path, std::string(128, 'p'));
  const std::string excluded(128, 'x');
  const CandidatePattern exclude{{TextMatchKind::kExact, excluded}, {}};
  CandidateSelection selection{};
  selection.sources = kSourceJmprel;
  selection.types = kTypeJumpSlot;
  selection.include.path = {TextMatchKind::kExact, input.path};
  selection.include.symbol = {TextMatchKind::kExact, kSymbol};
  selection.exclude = &exclude;
  selection.exclude_count = 1;
  const auto baseline = live;
  // Charge the original SDK layouts, including the nested snapshot alignment.
  struct LegacyMatch {
    TextMatchKind kind;
    std::string text;
  };
  struct LegacySnapshot {
    ImageView image;
    std::string path;
    struct {
      std::vector<FunctionReloc> records;
      size_t skipped;
    } data;
  };
  const auto exact = input.path.size() + sizeof(kSymbol) - 1 + 2 * sizeof(LegacyMatch) +
                     excluded.size() + sizeof(LegacySnapshot) + 2 * (input.path.size() + 1) +
                     sizeof(FunctionCandidate) + sizeof(uintptr_t);
  auto run = [&](Allocations fail, ErrorCode expected, size_t bytes = ScanBudget{}.bytes) {
    calls = {};
    FunctionReloc item{};
    set_fixture_text(item.entry.base.import.symbol, kSymbol);
    auto& version = item.entry.base.version;
    set_fixture_text(version.name, kVersions[0]);
    set_fixture_text(version.dependency, kDependency);
    version.source = VersionSource::kNeeded;
    version.index = 2;
    version.table_present = true;
    item.entry.symbol_type = STT_FUNC;
    item.symbol_undefined = true;
    assert(prepared.records.try_push_back(std::move(item)) == SmallVecStatus::kOk);
    calls = fail;
    ScanBudget budget;
    budget.bytes = bytes;
    OperationDiagnostic diagnostic{};
    {
      auto result = expand_candidates_budgeted(&input, 1, selection, budget, &diagnostic);
      static_assert(std::is_same_v<decltype(result), Result<ExpectedRows<FunctionCandidate>>>);
      assert(diagnostic.error.code == expected);
      if (expected == ErrorCode::kSuccess) {
        assert(result && result.value().size() == 1);
        const auto& candidate = result.value()[0];
        check_text(candidate.path, input.path);
        assert(candidate.path.data() != input.path.data());
        const auto& base = candidate.selected.base;
        check_text(base.import.symbol, kSymbol);
        check_text(base.version.name, kVersions[0]);
        check_text(base.version.dependency, kDependency);
        assert(base.version.source == VersionSource::kNeeded && base.version.index == 2 &&
               base.version.table_present);
        assert(diagnostic.stage == OperationStage::kComplete);
        assert(budget.bytes == bytes - exact);
      } else {
        assert(!result && result.error().code == expected);
        assert(diagnostic.stage == OperationStage::kPrepare);
        if (!kCheckedResults && selection.predicate)
          assert(diagnostic.cause == ErrorCause::kHostCallback);
        if (expected == ErrorCode::kOutOfBounds) {
          assert(diagnostic.cause == ErrorCause::kScanBudget);
          assert(budget.bytes == sizeof(uintptr_t) - 1);
        }
      }
    }
    prepared = {};
    if constexpr (kCheckedResults) assert(calls.ordinary == 0);
    assert(live == baseline);
    return calls;
  };
  run({}, ErrorCode::kOutOfBounds, exact - 1);
  const auto total = run({}, ErrorCode::kSuccess, exact);
  assert(total.checked >= 6);
  for (size_t i = 1; i <= total.checked; ++i) {
    auto failed = run({i, 0}, ErrorCode::kOutOfMemory);
    assert(failed.checked == i);
    run({}, ErrorCode::kSuccess);
  }
#if defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED
  bool visited = false;
  selection.context = &visited;
  selection.predicate = [](const FunctionCandidate&, void* context) noexcept -> Result<bool> {
    *static_cast<bool*>(context) = true;
    return Error::Make(ErrorCode::kOutOfMemory);
  };
  run({}, ErrorCode::kOutOfMemory);
  assert(visited);
#else
  assert(total.ordinary);
  for (size_t i = 1; i <= total.ordinary; ++i) {
    auto failed = run({0, i}, ErrorCode::kOutOfMemory);
    assert(failed.ordinary == i);
    run({}, ErrorCode::kSuccess);
  }
  selection.predicate = [](const FunctionCandidate&, void*) -> Result<bool> {
    throw std::bad_alloc();
  };
  run({}, ErrorCode::kOutOfMemory);
  selection.predicate = [](const FunctionCandidate&, void*) -> Result<bool> { throw 7; };
  run({}, ErrorCode::kUnsupportedFormat);
#endif
  selection.predicate = nullptr;
  run({}, ErrorCode::kSuccess, exact);
  calls = {};
}
}  // namespace

int main() {
  check_batch_errors();
  check_temporaries();
  const size_t baseline = live;
  for (auto source : {VersionSource::kNone, VersionSource::kNeeded, VersionSource::kDefined}) {
    // Both the original bytes and the parser's borrowed records are gone.
    const auto result = collect(source);
    check(result.plain, result.expected);
    check(result.versioned, result.expected);
    check(result.raw, result.expected);
    check(result.functions, result.expected);
  }
  assert(live == baseline);
}
