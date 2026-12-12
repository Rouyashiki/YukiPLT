// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_metadata_rows.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <utility>

#include "c_api.hpp"
#include "common.hpp"
#include "imports.hpp"
#include "yukiplt.h"

namespace {
struct Allocations {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
  bool reject_ordinary = false;
};
thread_local Allocations calls;
}  // namespace

// Count throwing new separately from the fallible owner and table allocations.
void* operator new(size_t size) {
  ++calls.ordinary;
  if (calls.reject_ordinary) throw std::bad_alloc();
  if (void* p = std::malloc(size ? size : 1)) return p;
  throw std::bad_alloc();
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  if (++calls.checked == calls.fail_at) return nullptr;
  return std::malloc(size ? size : 1);
}
void* operator new[](size_t size) { return ::operator new(size); }
void* operator new[](size_t size, const std::nothrow_t& tag) noexcept {
  return ::operator new(size, tag);
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }

namespace {
using namespace yukiplt;
constexpr char kPath[] = "/synthetic/fixture/with/a/long/owned/path.o";
constexpr char kSymbol[] = "synthetic_symbol_exceeding_inline_string_capacity";
constexpr char kVersion[] = "SYNTHETIC_METADATA_VERSION_1234567890";
constexpr char kDependency[] = "synthetic_dependency_with_a_long_name.o";
constexpr NativeElfPhdr kHeader{};
constexpr yukiplt_c_image kView{128, &kHeader, 1, 77};
constexpr yukiplt_c_selector kSelector = YUKIPLT_C_SELECTOR(kSymbol);

// Prepare all strings and vectors outside the measured call. These SDK stubs
// only transfer synthetic records, without inspecting an image or loading code.
NamedImage prepared_image;
VersionedImport prepared_import;
FunctionImport prepared_function;
VersionedImportSnapshot prepared_batch;

VersionedImport make_import(uint32_t index = 7) {
  return {{kSymbol, index, 17, 64}, {kVersion, kDependency, 3, true, true, VersionSource::kNeeded}};
}
}  // namespace

namespace yukiplt::detail {
OperationGuard::OperationGuard() noexcept = default;
OperationGuard::~OperationGuard() { assert(!owns_); }
Error process_entry() noexcept { return Error::Ok(); }
ErrorCause resolve_cause(const Error&, ErrorCause noted) noexcept { return noted; }
Result<std::vector<FunctionCandidate>> expand_candidates_budgeted(
    const NamedImage* images, size_t count, const CandidateSelection& selection, ScanBudget&,
    OperationDiagnostic*) {
  assert(count == 1 && images[0].path.empty());
  assert(selection.exclude_count == 1 && selection.exclude[0].symbol.text == "name");
  return std::vector<FunctionCandidate>{};
}
}  // namespace yukiplt::detail

namespace yukiplt {
FunctionImportSelector exact_function_selector(const FunctionImport&) noexcept {
  assert(false && "the metadata fixture never invokes a predicate");
  return {};
}
Result<NamedImage> find_image_containing(const void* address) {
  assert(address == &kHeader);
  return std::move(prepared_image);
}
Result<VersionedImport> find_import(const ImageView& view, const ImportSelector& selector) {
  assert(view.instance_token == kView.instance_token && selector.symbol == kSymbol);
  return std::move(prepared_import);
}
Result<FunctionImport> find_function_import(const ImageView& view,
                                            const FunctionImportSelector& selector) {
  assert(view.instance_token == kView.instance_token && selector.base.symbol == kSymbol);
  return std::move(prepared_function);
}
Result<VersionedImportSnapshot> find_imports(const ImageView& view, const ImportSelector* selectors,
                                             size_t count, size_t* failed_index) {
  assert(view.instance_token == kView.instance_token && count == 2 &&
         selectors[1].symbol == kSymbol);
  assert(failed_index && *failed_index == SIZE_MAX);
  return std::move(prepared_batch);
}
}  // namespace yukiplt

namespace {
template <size_t N>
void check_text(yukiplt_c_text_ref ref, const char* text, size_t offset,
                const char (&expected)[N]) {
  assert(ref.offset == offset && ref.length == N - 1);
  assert(std::memcmp(text + offset, expected, N) == 0);
}

template <class Row, size_t Count, size_t Bytes, class Copy, class Verify>
void check_copy(Copy copy, Verify verify) {
  size_t count, bytes;
  auto call = [&](Row* rows, size_t capacity, char* text, size_t space, uint32_t expected) {
    count = bytes = SIZE_MAX;
    auto error = copy(rows, capacity, text, space, &count, &bytes);
    assert(error.code == expected && error.sys_errno == 0);
    assert(count == Count && bytes == Bytes);
  };
  call(nullptr, 0, nullptr, 0, YUKIPLT_C_SUCCESS);
  Row rows[Count]{};
  char text[Bytes + 1];
  std::memset(rows, 0x55, sizeof(rows));
  std::memset(text, '!', sizeof(text));
  for (bool short_text : {false, true}) {
    call(rows, short_text ? Count : Count - 1, text, short_text ? Bytes - 1 : Bytes,
         YUKIPLT_C_OUT_OF_BOUNDS);
    for (size_t i = 0; i < sizeof(rows); ++i)
      assert(reinterpret_cast<const unsigned char*>(rows)[i] == 0x55);
    for (char c : text) assert(c == '!');
  }
  call(rows, Count, text, Bytes, YUKIPLT_C_SUCCESS);
  assert(text[Bytes] == '!');
  verify(rows, text);
}

void check_image(const yukiplt_c_image_list& handle) {
  auto copy = [&](auto... args) { return yukiplt_c_image_list_copy(&handle, args...); };
  check_copy<yukiplt_c_image_record, 1, sizeof(kPath)>(
      copy, [](const yukiplt_c_image_record* rows, const char* text) {
        const auto& view = rows[0].image;
        assert(view.load_bias == kView.load_bias && view.instance_token == kView.instance_token);
        assert(view.program_headers == &kHeader && view.program_header_count == 1);
        check_text(rows[0].path, text, 0, kPath);
      });
}

template <size_t Count, bool Function = false>
void check_imports(const yukiplt_c_import_snapshot& handle) {
  constexpr auto kKind = Function ? YUKIPLT_C_SNAPSHOT_FUNCTIONS : YUKIPLT_C_SNAPSHOT_VERSIONED;
  constexpr size_t kBytes = sizeof(kSymbol) + sizeof(kVersion) + sizeof(kDependency);
  auto copy = [&](auto... args) {
    uint32_t kind = UINT32_MAX;
    size_t skipped = SIZE_MAX;
    auto error = yukiplt_c_import_snapshot_copy(&handle, args..., &kind, &skipped);
    if (error.code == YUKIPLT_C_SUCCESS) {
      assert(kind == kKind && skipped == (Count == 1 ? 0 : 9));
    } else {
      assert(kind == UINT32_MAX && skipped == SIZE_MAX);
    }
    return error;
  };
  check_copy<yukiplt_c_import_record, Count, Count * kBytes>(
      copy, [](const yukiplt_c_import_record* rows, const char* text) {
        for (size_t i = 0; i < Count; ++i) {
          const auto& row = rows[i];
          check_text(row.symbol, text, i * kBytes, kSymbol);
          check_text(row.version, text, i * kBytes + sizeof(kSymbol), kVersion);
          check_text(row.dependency, text, i * kBytes + sizeof(kSymbol) + sizeof(kVersion),
                     kDependency);
          assert(row.symbol_index == 7 + i && row.relocation_index == 17 && row.slot_address == 64);
          assert(row.version_index == 3 && row.version_table_present && row.version_hidden);
          assert(row.version_source == YUKIPLT_C_VERSION_SOURCE_NEEDED);
          assert(row.relocation_source ==
                 (Function ? YUKIPLT_C_RELOC_SOURCE_RELA : YUKIPLT_C_RELOC_SOURCE_JMPREL));
          assert(row.relocation_type ==
                 (Function ? YUKIPLT_RELOC_GLOB_DAT : YUKIPLT_RELOC_JUMP_SLOT));
          assert(row.symbol_type == (Function ? 2 : 0));
        }
      });
}

template <class Prepare, class Create, class Verify, class Handle>
void exercise(Prepare prepare, Create create, Verify verify,
              yukiplt_c_error (*destroy)(Handle*) noexcept) {
  Handle handle{};
  auto run = [&](size_t fail_at) {
    prepare();
    calls = {fail_at};
    const auto result = create(&handle);
    assert(calls.ordinary == 0 && result.sys_errno == 0);
    if (fail_at) {
      assert(result.code == YUKIPLT_C_OUT_OF_MEMORY && handle.token == 0);
      assert(calls.checked == fail_at);
      return;
    }
    assert(result.code == YUKIPLT_C_SUCCESS && handle.token != 0);
    const size_t allocated = calls.checked;
    verify(handle);
    assert(destroy(&handle).code == YUKIPLT_C_SUCCESS && handle.token == 0);
    assert(calls.ordinary == 0 && calls.checked == allocated);
  };
  run(0);
  const size_t attempts = calls.checked;
  assert(attempts != 0);
  for (size_t i = 1; i <= attempts; ++i) {
    run(i);
    run(0);
  }
}
}  // namespace

// The SDK may also return empty batches. Their kind and skip counts survive
// publication, and a data copy must leave both destination buffers untouched.
template <typename T>
void check_empty(uint32_t type) {
  yukiplt_c_import_snapshot handle{};
  calls = {};
  assert(detail::c_objects::save_rows(T{{}, 8}, &handle).ok());
  size_t count = SIZE_MAX, bytes = SIZE_MAX, skipped = SIZE_MAX;
  uint32_t kind = UINT32_MAX;
  yukiplt_c_import_record row{};
  row.symbol_index = 93;
  char text = '!';
  assert(
      !yukiplt_c_import_snapshot_copy(&handle, &row, 1, &text, 1, &count, &bytes, &kind, &skipped)
           .code);
  assert(!count && !bytes && skipped == 8 && kind == type && row.symbol_index == 93 && text == '!');
  assert(!yukiplt_c_import_snapshot_destroy(&handle).code && !handle.token);
  assert(!calls.ordinary);
}

void check_input_arrays() {
  const yukiplt_c_candidate_image input{sizeof(input), kView, ""};
  yukiplt_c_candidate_pattern exclude{};
  exclude.symbol = {YUKIPLT_C_TEXT_EXACT, "name", 4};
  yukiplt_c_candidate_selection options{};
  options.struct_size = sizeof(options);
  options.exclude = &exclude;
  options.exclude_count = 1;
  exercise([] {},
           [&](auto* out) {
             yukiplt_c_operation_diagnostic diag{};
             diag.struct_size = sizeof(diag);
             auto result = yukiplt_c_expand_candidates(&input, 1, &options, out, &diag);
             assert(diag.error.code == result.code);
             if (result.code) assert(diag.stage == YUKIPLT_C_STAGE_PREPARE);
             return result;
           },
           [](const auto&) {}, yukiplt_c_candidates_destroy);
  calls = {};
  yukiplt_c_candidates handle{};
  yukiplt_c_operation_diagnostic diag{};
  diag.struct_size = sizeof(diag);
  const auto error = yukiplt_c_expand_candidates(&input, SIZE_MAX, &options, &handle, &diag);
  assert(error.code == YUKIPLT_C_OUT_OF_BOUNDS && diag.error.code == error.code);
  assert(diag.cause == YUKIPLT_C_CAUSE_SCAN_BUDGET && diag.stage == YUKIPLT_C_STAGE_PREPARE);
  assert(!handle.token && !calls.checked && !calls.ordinary);

  // The public SDK still owns a std::string path. A failing SDK copy must
  // unwind only within the adapter and leave the C output available for retry.
  const yukiplt_c_candidate_image long_input{sizeof(input), kView, kPath};
  calls.reject_ordinary = true;
  const auto oom = yukiplt_c_expand_candidates(&long_input, 1, &options, &handle, &diag);
  calls.reject_ordinary = false;
  assert(oom.code == YUKIPLT_C_OUT_OF_MEMORY && diag.error.code == oom.code);
  assert(diag.stage == YUKIPLT_C_STAGE_PREPARE && !handle.token && calls.ordinary == 1);
  assert(!yukiplt_c_expand_candidates(&input, 1, &options, &handle, &diag).code);
  assert(!yukiplt_c_candidates_destroy(&handle).code && !handle.token);
}

int main() {
  check_input_arrays();
  check_empty<ImportSnapshot>(YUKIPLT_C_SNAPSHOT_IMPORTS);
  check_empty<VersionedImportSnapshot>(YUKIPLT_C_SNAPSHOT_VERSIONED);
  check_empty<FunctionImportSnapshot>(YUKIPLT_C_SNAPSHOT_FUNCTIONS);
  std::vector<RuleBinding> bindings(1);
  exercise([&] { bindings[0].path = kPath; },
           [&](auto* out) {
             const auto error = detail::c_objects::save_rows(bindings, out);
             bindings[0].path.clear();
             return detail::c_objects::converted(error);
           },
           [](const yukiplt_c_bindings& handle) {
             auto copy = [&](auto... args) { return yukiplt_c_bindings_copy(&handle, args...); };
             check_copy<yukiplt_c_binding_record, 1, sizeof(kPath)>(
                 copy, [](const auto* rows, const char* text) {
                   check_text(rows[0].path, text, 0, kPath);
                 });
           },
           yukiplt_c_bindings_destroy);
  std::vector<NamedImage> images;
  exercise(
      [&] { images = {{{128, &kHeader, 1, 77}, kPath}}; },
      [&](auto* out) {
        return detail::c_objects::converted(detail::c_objects::save_rows(std::move(images), out));
      },
      check_image, yukiplt_c_image_list_destroy);
  std::vector<FunctionCandidate> candidates;
  exercise([&] { candidates = {{{128, &kHeader, 1, 77}, kPath, {make_import()}}}; },
           [&](auto* out) {
             return detail::c_objects::converted(
                 detail::c_objects::save_rows(std::move(candidates), out));
           },
           [](const yukiplt_c_candidates& handle) {
             auto copy = [&](auto... args) { return yukiplt_c_candidates_copy(&handle, args...); };
             check_copy<yukiplt_c_candidate_record, 1,
                        sizeof(kPath) + sizeof(kSymbol) + sizeof(kVersion) + sizeof(kDependency)>(
                 copy, [](const auto* rows, const char* text) {
                   assert(rows[0].image.instance_token == 77);
                   check_text(rows[0].path, text, 0, kPath);
                   assert(std::memcmp(text + sizeof(kPath), kSymbol, sizeof(kSymbol)) == 0);
                 });
           },
           yukiplt_c_candidates_destroy);
  exercise([] { prepared_image = {{128, &kHeader, 1, 77}, kPath}; },
           [](auto* out) { return yukiplt_c_find_image_containing(&kHeader, out); }, check_image,
           yukiplt_c_image_list_destroy);
  exercise([] { prepared_import = make_import(); },
           [](auto* out) { return yukiplt_c_select_import(&kView, &kSelector, out); },
           check_imports<1>, yukiplt_c_import_snapshot_destroy);
  exercise(
      [] {
        prepared_function = {make_import(), RelocationSource::kRela, YUKIPLT_RELOC_GLOB_DAT, 2};
      },
      [](auto* out) {
        constexpr yukiplt_c_function_selector selector = YUKIPLT_C_FUNCTION_SELECTOR(kSymbol);
        return yukiplt_c_select_function_import(&kView, &selector, out);
      },
      check_imports<1, true>, yukiplt_c_import_snapshot_destroy);
  exercise([] { prepared_batch = {{make_import(), make_import(8)}, 9}; },
           [](auto* out) {
             constexpr yukiplt_c_selector selectors[] = {kSelector, kSelector};
             size_t failed = 0;
             auto error = yukiplt_c_select_imports(&kView, selectors, 2, out, &failed);
             assert(failed == SIZE_MAX);
             return error;
           },
           check_imports<2>, yukiplt_c_import_snapshot_destroy);
}
