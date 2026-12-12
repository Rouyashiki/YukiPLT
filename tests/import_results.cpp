// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <string>
#include <type_traits>
#include <utility>

#include "elf_builder.hpp"
#include "imports.hpp"
#include "versioned_elf.hpp"

#if !defined(__cpp_exceptions)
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

void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(size_t size) {
  if (++calls.ordinary == calls.fail_ordinary) throw std::bad_alloc();
  if (void* p = allocate(size)) return p;
  throw std::bad_alloc();
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  return ++calls.checked == calls.fail_checked ? nullptr : allocate(size);
}
void* operator new[](size_t size) { return ::operator new(size); }
void* operator new[](size_t size, const std::nothrow_t& tag) noexcept {
  return ::operator new(size, tag);
}
// Keep GCC from folding this replacement into STL delete expressions and
// diagnosing their matching call to free as a mismatched deallocation.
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
  assert(value.symbol == (expected.versioned() ? "versioned" : kSymbol));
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
    assert(v.name == kVersions[i] && v.dependency == kDependency);
  } else if (expected.source == VersionSource::kDefined) {
    assert(v.name == (i == 0 ? "VERSION_1" : "VERSION_2") && v.dependency.empty());
  } else {
    assert(v.name.empty() && v.dependency.empty());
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
  calls = {};
  auto owned = build();
  assert(owned);
  const auto total = calls;
  assert(total.checked);
  // The private snapshot uses checked record storage. Its short names may
  // fit inline, while public vectors and longer names still allocate.
  if constexpr (!std::is_same_v<std::decay_t<decltype(owned.value())>, RawFunctionSnapshot>)
    assert(total.ordinary);
  if (!expected.versioned()) assert(total.ordinary);
  const size_t baseline = live;
  for (size_t i = 1; i <= total.checked + total.ordinary; ++i) {
    const bool checked = i <= total.checked;
    calls = checked ? Allocations{i, 0} : Allocations{0, i - total.checked};
    // Only this SDK caller handles failures thrown by vector/string allocation.
    try {
      auto failed = build();
      assert(checked && !failed && failed.error().code == ErrorCode::kOutOfMemory);
      assert(calls.checked == calls.fail_checked);
    } catch (const std::bad_alloc&) {
      assert(!checked && calls.ordinary == calls.fail_ordinary);
    }
    assert(live == baseline);
    calls = {};
    {
      auto retry = build();
      assert(retry);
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

Results collect(VersionSource source) {
  auto file = make_image(source);
  const auto parsed = inspect(file.load_bias(), file.phdr_table(), file.phdr_count);
  assert(parsed);
  const auto& image = parsed.value();
  const Expected expected{source, file.got_slot_addr(0)};
  Results result{
      expected, exercise([&] { return snapshot_imports(image); }, expected),
      exercise([&] { return snapshot_versioned_imports(image); }, expected),
      exercise([&] { return scan_function_imports(image, {kSourceJmprel}); }, expected),
      exercise([&] { return snapshot_function_imports(image, kSourceJmprel); }, expected)};
  std::fill(file.buffer.begin(), file.buffer.end(), 0);
  return result;
}

void check_temporaries() {
  const NamedImage input{{0, nullptr, 0, 1}, std::string(128, 'p')};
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
    item.entry.base.import.symbol = kSymbol;
    item.entry.symbol_type = STT_FUNC;
    item.symbol_undefined = true;
    assert(prepared.records.try_push_back(std::move(item)) == SmallVecStatus::kOk);
    calls = fail;
    ScanBudget budget;
    budget.bytes = bytes;
    OperationDiagnostic diagnostic{};
    {
      auto result = expand_candidates_budgeted(&input, 1, selection, budget, &diagnostic);
      assert(diagnostic.error.code == expected);
      if (expected == ErrorCode::kSuccess) {
        assert(result && result.value().size() == 1);
        assert(result.value()[0].path == input.path);
        assert(result.value()[0].selected.base.import.symbol == kSymbol);
        assert(diagnostic.stage == OperationStage::kComplete);
        assert(budget.bytes == bytes - exact);
      } else {
        assert(!result && result.error().code == expected);
        assert(diagnostic.stage == OperationStage::kPrepare);
        if (selection.predicate) assert(diagnostic.cause == ErrorCause::kHostCallback);
        if (expected == ErrorCode::kOutOfBounds) {
          assert(diagnostic.cause == ErrorCause::kScanBudget);
          assert(budget.bytes == sizeof(uintptr_t) - 1);
        }
      }
    }
    prepared = {};
    assert(live == baseline);
    return calls;
  };
  run({}, ErrorCode::kOutOfBounds, exact - 1);
  const auto total = run({}, ErrorCode::kSuccess, exact);
  assert(total.checked >= 6 && total.ordinary);
  for (size_t i = 1; i <= total.checked; ++i) {
    auto failed = run({i, 0}, ErrorCode::kOutOfMemory);
    assert(failed.checked == i);
    run({}, ErrorCode::kSuccess);
  }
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
  calls = {};
}
}  // namespace

int main() {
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
