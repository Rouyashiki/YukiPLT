// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <string>
#include <string_view>

#include "elf_builder.hpp"
#include "imports.hpp"
#include "versioned_elf.hpp"

#if !defined(__cpp_exceptions)
#error "Build the fixture with exceptions enabled and the view parser with -fno-exceptions"
#endif

namespace {
struct Allocations {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
};
thread_local Allocations calls;
thread_local size_t live = 0;

void* allocate(size_t bytes) noexcept {
  void* p = std::malloc(bytes ? bytes : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(size_t bytes) {
  ++calls.ordinary;
  if (void* p = allocate(bytes)) return p;
  throw std::bad_alloc();
}
void* operator new(size_t bytes, const std::nothrow_t&) noexcept {
  return ++calls.checked == calls.fail_at ? nullptr : allocate(bytes);
}
void* operator new[](size_t bytes) { return ::operator new(bytes); }
void* operator new[](size_t bytes, const std::nothrow_t& tag) noexcept {
  return ::operator new(bytes, tag);
}
void operator delete(void* p) noexcept {
  if (p) --live;
  std::free(p);
}
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }

namespace {
using namespace yukiplt;
using namespace yukiplt::detail;

constexpr size_t kMany = 129;
constexpr char kFirst[] = "first_long_synthetic_name_0123456789_0123456789_0123456789_0123456789";
constexpr char kSecond[] = "second_long_synthetic_name_0123456789_0123456789_0123456789_0123456789";

struct Expected {
  size_t count;
  size_t skipped;
  VersionSource version = VersionSource::kNone;
};

void check_text(const InspectedImage& image, std::string_view actual, std::string_view expected) {
  assert(actual == expected);
  if (expected.empty()) return;
  const auto address = reinterpret_cast<uintptr_t>(actual.data());
  assert(address >= image.strtab && address - image.strtab < image.strsz);
  assert(actual.size() < image.strsz - (address - image.strtab));
  assert(actual.data()[actual.size()] == '\0');
}

const VersionedImportView& base(const VersionedImportView& item) { return item; }

const VersionedImportView& base(const FunctionRelocView& item) {
  assert(item.entry.source == RelocationSource::kJmprel);
  assert(item.entry.relocation_type == kNativeJumpSlot && item.entry.symbol_type == STT_FUNC);
  return item.entry.base;
}

template <class Rows>
void check_rows(const InspectedImage& image, const Rows& rows, Expected expected) {
  assert(rows.size() == expected.count);
  // Batch scans may group long names. Check identity by the input row index.
  std::array<bool, kMany> seen{};
  for (const auto& row : rows) {
    const auto& value = base(row);
    const size_t index = value.import.relocation_index;
    assert(index < expected.count && !seen[index]);
    seen[index] = true;
    const auto& version = value.version;
    assert(version.source == expected.version);
    if (expected.version == VersionSource::kNone) {
      const bool first = index % 2 != 0;
      assert(value.import.symbol_index == (first ? 1U : 2U));
      check_text(image, value.import.symbol, first ? kFirst : kSecond);
      assert(!version.table_present && !version.hidden && version.index == 1);
      assert(version.name.empty() && version.dependency.empty());
    } else {
      assert(value.import.symbol_index == index + 1);
      check_text(image, value.import.symbol, "versioned");
      assert(version.table_present && version.index == index + 2 && version.hidden == (index == 0));
      check_text(image, version.name, index == 0 ? "VERSION_1" : "VERSION_2");
      check_text(image, version.dependency,
                 expected.version == VersionSource::kNeeded ? "libversions.so" : "");
    }
  }
}

void check_rows(const InspectedImage& image, const CheckedSmallVec<ImportView, 0>& rows,
                Expected expected) {
  assert(rows.size() == expected.count);
  for (size_t i = 0; i < rows.size(); ++i) {
    assert(rows[i].relocation_index == i);
    check_text(image, rows[i].symbol,
               expected.version == VersionSource::kNone ? (i % 2 ? kFirst : kSecond) : "versioned");
  }
}

const auto& entries(const ImportScanView& view) { return view.imports; }
const auto& entries(const VersionedScanView& view) { return view.imports; }
const auto& entries(const FunctionScanView& view) { return view.records; }

template <class Scan>
void check_allocations(const InspectedImage& image, Expected expected, Scan scan) {
  const auto baseline = live;
  auto run = [&](size_t fail_at) {
    calls = {fail_at};
    {
      auto result = scan();
      if (fail_at) {
        assert(calls.checked == fail_at);
        assert(!result && result.error().code == ErrorCode::kOutOfMemory);
      } else {
        assert(result && result.value().skipped_relocations == expected.skipped);
        check_rows(image, entries(result.value()), expected);
      }
    }
    assert(calls.ordinary == 0 && live == baseline);
  };
  run(0);
  const size_t attempts = calls.checked;
  if (expected.count == kMany) assert(attempts != 0);
  for (size_t i = 1; i <= attempts; ++i) {
    run(i);
    run(0);
  }
}

void check_image(const test::ElfBuilder::BuiltImage& file, Expected expected) {
  const auto original = file.buffer;
  auto parsed = inspect(file.load_bias(), file.phdr_table(), file.phdr_count);
  assert(parsed);
  const auto& image = parsed.value();
  check_allocations(image, expected, [&] { return scan_import_views(image); });
  check_allocations(image, expected, [&] { return scan_versioned_views(image); });
  check_allocations(image, expected, [&] {
    ScanBudget budget;
    return scan_batch_versioned_views(image, budget);
  });
  check_allocations(image, expected, [&] {
    ScanBudget budget;
    return scan_function_views(image, {kSourceJmprel}, &budget);
  });
  assert(file.buffer == original);
}

void check_budget(const test::VersionedElf& file, bool defined) {
  auto parsed = inspect(file.image.load_bias(), file.image.phdr_table(), file.image.phdr_count);
  assert(parsed);
  const auto& image = parsed.value();
  // The old budget charged owning names even on view-only paths. Count the
  // actual fixture records independently of the parser's container sizes.
  struct NameCharge {
    uint16_t index;
    VersionSource source;
    std::string name;
    std::string dependency;
  };
  const size_t ranges = (defined ? 4 : 3) * 6 * sizeof(uintptr_t);
  const size_t dependencies = defined ? 2 : 5 * sizeof("libversions.so");
  const size_t versions = ranges + dependencies + 4 * sizeof("VERSION_1") +
                          2 * (sizeof(NameCharge) + sizeof(VersionedImport));
  const size_t batch = versions + 2 * (sizeof(VersionedImportView) + sizeof(uintptr_t));
  const size_t functions = versions + 2 * (5 * sizeof(uintptr_t) + sizeof(FunctionReloc) +
                                           sizeof("versioned") + sizeof(ImportInfo));
  for (size_t missing : {size_t{0}, size_t{1}}) {
    CauseContext cause;
    ScanBudget budget{2, batch - missing, &cause};
    auto versioned = scan_batch_versioned_views(image, budget);
    assert(bool(versioned) == !missing && budget.relocations == 2);
    if (missing) {
      assert(versioned.error().code == ErrorCode::kOutOfBounds);
      assert(cause.value == ErrorCause::kScanBudget);
    } else {
      assert(budget.bytes == 0 && cause.value == ErrorCause::kNone);
    }
    cause = {};
    budget = {2, functions - missing, &cause};
    auto view = scan_function_views(image, {kSourceJmprel}, &budget);
    assert(bool(view) == !missing && budget.relocations == 0);
    if (missing) {
      assert(view.error().code == ErrorCode::kOutOfBounds);
      assert(cause.value == ErrorCause::kScanBudget);
    } else {
      assert(budget.bytes == 0 && cause.value == ErrorCause::kNone);
    }
  }
}

void check_first_error() {
  auto file = test::ElfBuilder{}.add_symbol("a", 1).add_jump_slot(1).alias_jump_slot(1, 0).build();
  auto parsed = inspect(file.load_bias(), file.phdr_table(), file.phdr_count);
  assert(parsed);
  const auto& image = parsed.value();
  size_t skipped = SIZE_MAX;
  size_t seen = 0;
  auto reject = [](void* context, const ImportView&) noexcept {
    ++*static_cast<size_t*>(context);
    return Error::Make(ErrorCode::kOutOfMemory);
  };
  assert(walk_imports(image, reject, &seen, skipped).code == ErrorCode::kOutOfMemory);
  assert(seen == 1 && skipped == SIZE_MAX);
  auto raw = scan_import_views(image);
  assert(!raw && raw.error().code == ErrorCode::kCorruptedElf);

  // The duplicate must win before the second budget charge or node allocation.
  CauseContext cause;
  ScanBudget budget{2, 5 * sizeof(uintptr_t) + sizeof(FunctionReloc) + sizeof("a"), &cause};
  auto duplicate = scan_function_views(image, {kSourceJmprel}, &budget);
  assert(!duplicate && duplicate.error().code == ErrorCode::kCorruptedElf);
  assert(budget.bytes == 0 && cause.value == ErrorCause::kNone);
  calls = {1};
  budget = {2, 0, &cause};
  auto limited = scan_function_views(image, {kSourceJmprel}, &budget);
  assert(!limited && limited.error().code == ErrorCode::kOutOfBounds);
  assert(cause.value == ErrorCause::kScanBudget && calls.checked == 0);
  calls = {};
}
}  // namespace

int main() {
  check_first_error();
  check_image(test::ElfBuilder{}.build(), {0, 0});

  test::ElfBuilder many;
  many.add_symbol(kFirst, 1).add_symbol(kSecond, 2);
  for (size_t i = 0; i < kMany; ++i) many.add_jump_slot(i % 2 ? 1 : 2);
  many.add_custom_rela(0, 0);
  check_image(many.build(), {kMany, 1});

  const test::VersionedElf needed;
  check_image(needed.image, {2, 0, VersionSource::kNeeded});
  const test::VersionedElf defined(true);
  check_image(defined.image, {2, 0, VersionSource::kDefined});
  check_budget(needed, false);
  check_budget(defined, true);
}
