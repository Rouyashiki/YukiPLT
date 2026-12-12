// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_metadata_rows.hpp"

#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string_view>
#include <utility>
#include <vector>

#include "c_api.hpp"
#include "common.hpp"
#include "imports.hpp"
#include "result_storage.hpp"
#include "yukiplt.h"

#if !(defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED) && !defined(__cpp_exceptions)
#error "The standalone SDK fixture tests the C exception boundary"
#endif

namespace {
struct Allocations {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
  bool reject_ordinary = false;
};
thread_local Allocations calls;
thread_local size_t live = 0;

// Avoid GCC inlining malloc/free across the matching new/delete replacements.
[[gnu::noinline]] void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

// Count throwing new separately from the fallible owner and table allocations.
void* operator new(size_t size) {
  ++calls.ordinary;
  if (!calls.reject_ordinary) {
    if (void* p = allocate(size)) return p;
  }
#if defined(__cpp_exceptions)
  throw std::bad_alloc();
#else
  std::abort();
#endif
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  if (++calls.checked == calls.fail_at) return nullptr;
  return allocate(size);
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

namespace {
using namespace yukiplt;
constexpr char kPath[] = "/synthetic/fixture/with/a/long/owned/path.o";
constexpr char kOtherPath[] = "/synthetic/fixture/with/a/different/owned/path.o";
constexpr char kSymbol[] = "synthetic_symbol_exceeding_inline_string_capacity";
constexpr char kVersion[] = "SYNTHETIC_METADATA_VERSION_1234567890";
constexpr char kDependency[] = "synthetic_dependency_with_a_long_name.o";
constexpr NativeElfPhdr kHeader{};
constexpr yukiplt_c_image kView{128, &kHeader, 1, 77};
constexpr yukiplt_c_selector kSelector = YUKIPLT_C_SELECTOR(kSymbol);

// Prepare all strings and vectors outside the measured call. These SDK stubs
// only transfer synthetic records, without inspecting an image or loading code.
NamedImage prepared_image;
detail::ResultRows<NamedImage> prepared_images;
detail::ResultRows<FunctionCandidate> prepared_candidates;
VersionedImport prepared_import;
FunctionImport prepared_function;
VersionedImportSnapshot prepared_batch;
const char* expected_path = "";

detail::ResultText make_text(std::string_view text) {
  detail::ResultText result;
  assert(detail::assign_text(result, text).ok());
  return result;
}

NamedImage make_image(uint64_t index = 0) {
  return {{kView.load_bias, &kHeader, 1, kView.instance_token + index},
          make_text(index ? kOtherPath : kPath)};
}

VersionedImport make_import(uint32_t index = 7) {
  return {{make_text(kSymbol), index, 17, 64},
          {make_text(kVersion), make_text(kDependency), 3, true, true, VersionSource::kNeeded}};
}

detail::ResultRows<FunctionCandidate> make_candidates() {
  detail::ResultRows<FunctionCandidate> rows;
  auto named = make_image();
  assert(detail::append_row(rows, {named.image, std::move(named.path), {make_import()}}).ok());
  return rows;
}

void check_input_path(const NamedImage& image) {
  assert(image.image.phdr_table == &kHeader);
  assert(std::string_view(image.path) == expected_path);
  assert(std::strcmp(image.path.c_str(), expected_path) == 0);
  if (*expected_path) assert(image.path.data() != expected_path);
}
}  // namespace

namespace yukiplt::detail {
OperationGuard::OperationGuard() noexcept = default;
OperationGuard::~OperationGuard() { assert(!owns_); }
Error process_entry() noexcept { return Error::Ok(); }
ErrorCause resolve_cause(const Error&, ErrorCause noted) noexcept { return noted; }
Result<ResultRows<FunctionCandidate>> expand_candidates_budgeted(
    const NamedImage* images, size_t count, const CandidateSelection& selection, ScanBudget&,
    OperationDiagnostic* diagnostic) {
  assert(count == 1 && images[0].image.instance_token == kView.instance_token);
  check_input_path(images[0]);
  assert(selection.exclude_count == 1 && selection.exclude[0].symbol.text == "name");
  *diagnostic = {};
  diagnostic->stage = OperationStage::kComplete;
  if (!selection.predicate) return ResultRows<FunctionCandidate>{};
  auto rows = std::move(prepared_candidates);
  assert(rows.size() == 1);
  const auto accepted = selection.predicate(rows[0], selection.context);
  if (!accepted) {
    // Leave the cause unset. Only the C adapter can attribute the callback.
    diagnostic->stage = OperationStage::kPrepare;
    diagnostic->error = accepted.error();
    return accepted.error();
  }
  if (!accepted.value()) rows.clear();
  return rows;
}
}  // namespace yukiplt::detail

namespace yukiplt {
FunctionImportSelector exact_function_selector(const FunctionImport& item) noexcept {
  const auto& base = item.base;
  return {{base.import.symbol.c_str(), VersionMatch::kExact, base.version.name.c_str(),
           base.version.dependency.c_str(), HiddenMatch::kHidden, base.import.relocation_index},
          kSourceJmprel,
          kTypeJumpSlot};
}
Result<NamedImage> find_image_containing(const void* address) {
  assert(address == &kHeader);
  return std::move(prepared_image);
}
Result<detail::ResultRows<NamedImage>> find_images(const ImageSelector& selector) {
  assert(selector.match == ImageMatch::kLoadBias && selector.load_bias == kView.load_bias);
  return std::move(prepared_images);
}
Result<ImportSnapshot> inspect_imports_named(const NamedImage& image) {
  assert(image.image.instance_token == 0);
  check_input_path(image);
  return ImportSnapshot{};
}
// The adapter's shared dispatch references the other snapshot overloads too.
Result<ImportSnapshot> inspect_imports(const ImageView&) { std::abort(); }
Result<VersionedImportSnapshot> inspect_versioned_imports(const ImageView&) { std::abort(); }
Result<VersionedImportSnapshot> inspect_versioned_imports_named(const NamedImage&) { std::abort(); }
Result<FunctionImportSnapshot> inspect_function_imports(const ImageView&, uint32_t) {
  std::abort();
}
Result<FunctionImportSnapshot> inspect_function_imports_named(const NamedImage&, uint32_t) {
  std::abort();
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

template <size_t Count>
void check_image(const yukiplt_c_image_list& handle) {
  static_assert(Count == 1 || Count == 2);
  constexpr size_t kBytes = sizeof(kPath) + (Count == 2 ? sizeof(kOtherPath) : 0);
  auto copy = [&](auto... args) { return yukiplt_c_image_list_copy(&handle, args...); };
  check_copy<yukiplt_c_image_record, Count, kBytes>(copy, [](const yukiplt_c_image_record* rows,
                                                             const char* text) {
    for (size_t i = 0; i < Count; ++i) {
      const auto& view = rows[i].image;
      assert(view.load_bias == kView.load_bias && view.instance_token == kView.instance_token + i);
      assert(view.program_headers == &kHeader && view.program_header_count == 1);
    }
    check_text(rows[0].path, text, 0, kPath);
    if constexpr (Count == 2) check_text(rows[1].path, text, sizeof(kPath), kOtherPath);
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
size_t exercise(Prepare prepare, Create create, Verify verify,
                yukiplt_c_error (*destroy)(Handle*) noexcept) {
  Handle handle{};
  auto run = [&](size_t fail_at) {
    calls = {};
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
  const auto baseline = live;
  assert(attempts != 0);
  for (size_t i = 1; i <= attempts; ++i) {
    run(i);
    run(0);
    assert(calls.checked == attempts && live == baseline);
  }
  return attempts;
}

// Empty and long paths use the same C entry point. A checked path copy adds
// one failure site before the SDK stub, and must be retried with the same path.
template <class Create, class Handle>
void check_path_input(Create create, yukiplt_c_error (*destroy)(Handle*) noexcept) {
  const auto baseline = live;
  auto measure = [&](const char* path) {
    expected_path = path;
    return exercise([] {}, create, [](const Handle&) {}, destroy);
  };
  const auto empty = measure("");
  if constexpr (detail::kCheckedResults) {
    assert(measure(kPath) == empty + 1);
  } else {
    // A throwing std::string copy must be caught by the C adapter.
    expected_path = kPath;
    Handle handle{};
    calls = {};
    calls.reject_ordinary = true;
    const auto oom = create(&handle);
    assert(oom.code == YUKIPLT_C_OUT_OF_MEMORY && !oom.sys_errno);
    assert(!handle.token && calls.ordinary == 1 && live == baseline);
    calls = {};
    assert(!create(&handle).code && handle.token && calls.ordinary == 1);
    assert(!destroy(&handle).code && !handle.token);
  }
  assert(live == baseline);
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

void check_candidates(const yukiplt_c_candidates& handle) {
  auto copy = [&](auto... args) { return yukiplt_c_candidates_copy(&handle, args...); };
  check_copy<yukiplt_c_candidate_record, 1,
             sizeof(kPath) + sizeof(kSymbol) + sizeof(kVersion) + sizeof(kDependency)>(
      copy, [](const auto* rows, const char* text) {
        assert(rows[0].image.instance_token == 77);
        check_text(rows[0].path, text, 0, kPath);
        const auto& selected = rows[0].selected;
        check_text(selected.symbol, text, sizeof(kPath), kSymbol);
        check_text(selected.version, text, sizeof(kPath) + sizeof(kSymbol), kVersion);
        check_text(selected.dependency, text, sizeof(kPath) + sizeof(kSymbol) + sizeof(kVersion),
                   kDependency);
      });
}

void check_predicate(yukiplt_c_candidate_selection options) {
  struct Reply {
    yukiplt_c_error error{};
    uint32_t accept = 1;
    size_t visits = 0;
  } reply;
  options.sources = YUKIPLT_C_SOURCE_JMPREL;
  options.types = YUKIPLT_C_TYPE_JUMP_SLOT;
  options.text_bytes = sizeof(kPath) + sizeof(kSymbol);
  options.candidates = 1;
  options.context = &reply;
  options.predicate = [](const yukiplt_c_candidate_view* view, void* context,
                         uint32_t* accept) noexcept -> yukiplt_c_error {
    auto& response = *static_cast<Reply*>(context);
    ++response.visits;
    assert(view->image.instance_token == kView.instance_token && view->symbol_index == 7);
    assert(std::strcmp(view->path, kPath) == 0 && view->version_index == 3);
    const auto& selector = view->selector.base;
    assert(std::strcmp(selector.symbol, kSymbol) == 0);
    assert(std::strcmp(selector.version, kVersion) == 0);
    assert(std::strcmp(selector.dependency, kDependency) == 0);
    *accept = response.accept;
    return response.error;
  };
  const auto baseline = live;
  expected_path = kPath;
  const yukiplt_c_candidate_image input{sizeof(input), kView, expected_path};
  yukiplt_c_candidates handle{};
  yukiplt_c_operation_diagnostic diag{};
  diag.struct_size = sizeof(diag);
  auto run = [&](uint32_t expected) {
    reply = {};
    if (expected == YUKIPLT_C_OUT_OF_MEMORY) reply.error = {YUKIPLT_C_OUT_OF_MEMORY, ENOMEM};
    if (expected == YUKIPLT_C_INVALID_ARGUMENT) reply.accept = 2;
    prepared_candidates = make_candidates();
    calls = {};
    const auto result = yukiplt_c_expand_candidates(&input, 1, &options, &handle, &diag);
    assert(reply.visits == 1 && result.code == expected &&
           result.sys_errno == reply.error.sys_errno);
    assert(diag.error.code == result.code && diag.error.sys_errno == result.sys_errno);
    if (expected) {
      assert(!handle.token && diag.stage == YUKIPLT_C_STAGE_PREPARE);
      assert(diag.cause == YUKIPLT_C_CAUSE_HOST_CALLBACK);
    } else {
      assert(handle.token && diag.stage == YUKIPLT_C_STAGE_COMPLETE);
      assert(diag.cause == YUKIPLT_C_CAUSE_NONE);
      check_candidates(handle);
      assert(!yukiplt_c_candidates_destroy(&handle).code && !handle.token);
    }
    assert(live == baseline);
    if constexpr (detail::kCheckedResults) assert(!calls.ordinary);
  };
  for (auto error : {YUKIPLT_C_OUT_OF_MEMORY, YUKIPLT_C_INVALID_ARGUMENT}) {
    run(error);
    run(YUKIPLT_C_SUCCESS);
  }
}

void check_input_arrays() {
  yukiplt_c_candidate_pattern exclude{};
  exclude.symbol = {YUKIPLT_C_TEXT_EXACT, "name", 4};
  yukiplt_c_candidate_selection options{};
  options.struct_size = sizeof(options);
  options.exclude = &exclude;
  options.exclude_count = 1;
  check_predicate(options);
  check_path_input(
      [&](auto* out) {
        const yukiplt_c_candidate_image input{sizeof(input), kView, expected_path};
        yukiplt_c_operation_diagnostic diag{};
        diag.struct_size = sizeof(diag);
        auto result = yukiplt_c_expand_candidates(&input, 1, &options, out, &diag);
        assert(diag.error.code == result.code);
        if (result.code) assert(diag.stage == YUKIPLT_C_STAGE_PREPARE);
        return result;
      },
      yukiplt_c_candidates_destroy);
  check_path_input(
      [](auto* out) {
        yukiplt_c_named_image named{sizeof(named), kView, expected_path};
        named.image.instance_token = 0;
        return yukiplt_c_inspect_imports_named(&named, YUKIPLT_C_SNAPSHOT_IMPORTS, 0, out);
      },
      yukiplt_c_import_snapshot_destroy);
  calls = {};
  const yukiplt_c_candidate_image input{sizeof(input), kView, ""};
  yukiplt_c_candidates handle{};
  yukiplt_c_operation_diagnostic diag{};
  diag.struct_size = sizeof(diag);
  const auto error = yukiplt_c_expand_candidates(&input, SIZE_MAX, &options, &handle, &diag);
  assert(error.code == YUKIPLT_C_OUT_OF_BOUNDS && diag.error.code == error.code);
  assert(diag.cause == YUKIPLT_C_CAUSE_SCAN_BUDGET && diag.stage == YUKIPLT_C_STAGE_PREPARE);
  assert(!handle.token && !calls.checked && !calls.ordinary);
}

void check_rows() {
  check_input_arrays();
  check_empty<ImportSnapshot>(YUKIPLT_C_SNAPSHOT_IMPORTS);
  check_empty<VersionedImportSnapshot>(YUKIPLT_C_SNAPSHOT_VERSIONED);
  check_empty<FunctionImportSnapshot>(YUKIPLT_C_SNAPSHOT_FUNCTIONS);
  detail::ResultRows<RuleBinding> bindings;
  assert(detail::append_row(bindings, {}).ok());
  exercise([&] { assert(detail::assign_text(bindings[0].path, kPath).ok()); },
           [&](auto* out) {
             const auto error = detail::c_objects::save_rows(bindings, out);
             bindings[0].path = {};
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
  detail::ResultRows<NamedImage> images;
  exercise(
      [&] {
        images = {};
        assert(detail::append_row(images, make_image()).ok());
      },
      [&](auto* out) {
        return detail::c_objects::converted(detail::c_objects::save_rows(std::move(images), out));
      },
      check_image<1>, yukiplt_c_image_list_destroy);
  exercise(
      [] {
        prepared_images = {};
        assert(detail::append_row(prepared_images, make_image()).ok());
        assert(detail::append_row(prepared_images, make_image(1)).ok());
      },
      [](auto* out) {
        constexpr yukiplt_c_image_selector selector{sizeof(selector), YUKIPLT_C_IMAGE_BIAS, nullptr,
                                                    kView.load_bias};
        return yukiplt_c_find_images(&selector, out);
      },
      check_image<2>, yukiplt_c_image_list_destroy);
  detail::ResultRows<FunctionCandidate> candidates;
  exercise([&] { candidates = make_candidates(); },
           [&](auto* out) {
             return detail::c_objects::converted(
                 detail::c_objects::save_rows(std::move(candidates), out));
           },
           check_candidates, yukiplt_c_candidates_destroy);
  exercise([] { prepared_image = make_image(); },
           [](auto* out) { return yukiplt_c_find_image_containing(&kHeader, out); }, check_image<1>,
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
  exercise(
      [] {
        prepared_batch = {};
        prepared_batch.skipped_relocations = 9;
        assert(detail::append_row(prepared_batch.imports, make_import()).ok());
        assert(detail::append_row(prepared_batch.imports, make_import(8)).ok());
      },
      [](auto* out) {
        constexpr yukiplt_c_selector selectors[] = {kSelector, kSelector};
        size_t failed = 0;
        auto error = yukiplt_c_select_imports(&kView, selectors, 2, out, &failed);
        assert(failed == SIZE_MAX);
        return error;
      },
      check_imports<2>, yukiplt_c_import_snapshot_destroy);
}

int main() {
  const auto baseline = live;
  check_rows();
  assert(live == baseline);
}
