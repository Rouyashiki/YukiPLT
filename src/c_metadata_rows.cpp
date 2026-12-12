// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_metadata_rows.hpp"

#include <atomic>

#include "c_api.hpp"
#include "c_binding_rows.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "C metadata storage must be compiled with -fno-exceptions"
#endif

namespace {
using namespace yukiplt;
using namespace yukiplt::detail::c_objects;
using namespace yukiplt::detail::c_copy;

// Size queries and copies may race on an immutable handle. Concurrent first
// readers can independently compute the same total from the owned records.
struct TextBytes {
  std::atomic<size_t> cached{SIZE_MAX};

  template <typename Range, typename Add>
  Result<size_t> get(const Range& values, Add add) noexcept {
    size_t bytes = cached.load(std::memory_order_relaxed);
    if (bytes != SIZE_MAX) return bytes;
    bytes = 0;
    for (const auto& value : values)
      if (!add(bytes, value)) return Error::Make(ErrorCode::kIntegerOverflow);
    cached.store(bytes, std::memory_order_relaxed);
    return bytes;
  }
};

template <Kind K, typename T>
struct StoredRows final : TypedObject<K> {
  static_assert(std::is_nothrow_move_constructible_v<T>);
  explicit StoredRows(T&& rows) noexcept : value(std::move(rows)) {}
  TextBytes text_bytes;
  const T value;
};
using Images = StoredRows<Kind::kImages, ImageRows>;
using Imports = StoredRows<Kind::kImports, ImportRows>;
using Bindings = StoredRows<Kind::kBindings, BindingRows>;
using Candidates = StoredRows<Kind::kCandidates, yukiplt::detail::ResultRows<FunctionCandidate>>;

template <typename Owner, typename T, typename H>
Error publish_rows(T&& rows, H* out) noexcept {
  auto owner = detail::try_make_shared<Owner>(std::forward<T>(rows));
  if (!owner) return Error::Make(ErrorCode::kOutOfMemory);
  auto token = publish(std::move(owner));
  if (!token) return token.error();
  out->token = token.value();
  return Error::Ok();
}

// A borrowed view is only used while the caller holds a strong lease.
template <typename T>
struct RowView {
  explicit RowView(const std::vector<T>& rows) noexcept : first(rows.data()), count(rows.size()) {}
  explicit RowView(const detail::CheckedSmallVec<T, 0>& rows) noexcept
      : first(rows.data()), count(rows.size()) {}
  explicit RowView(const T& row) noexcept : first(&row), count(1) {}
  const T* begin() const noexcept { return first; }
  const T* end() const noexcept { return count ? first + count : first; }
  size_t size() const noexcept { return count; }
  const T& operator[](size_t i) const noexcept { return first[i]; }
  const T* first;
  size_t count;
};
}  // namespace

namespace yukiplt::detail::c_objects {
Error save_rows(ImageRows&& rows, yukiplt_c_image_list* out) noexcept {
  return publish_rows<Images>(std::move(rows), out);
}
Error save_rows(ImportRows&& rows, yukiplt_c_import_snapshot* out) noexcept {
  return publish_rows<Imports>(std::move(rows), out);
}
Error save_rows(ResultRows<FunctionCandidate>&& rows, yukiplt_c_candidates* out) noexcept {
  return publish_rows<Candidates>(std::move(rows), out);
}
Error save_rows(const ResultRows<RuleBinding>& rows, yukiplt_c_bindings* out) noexcept {
  c_copy::BindingRows snapshot;
  if (Error error = snapshot.assign(rows)) return error;
  return publish_rows<Bindings>(std::move(snapshot), out);
}
}  // namespace yukiplt::detail::c_objects

extern "C" {
yukiplt_c_error yukiplt_c_image_list_destroy(yukiplt_c_image_list* value) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return value ? destroy(value->token, Kind::kImages) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_image_list_copy(const yukiplt_c_image_list* handle,
                                          yukiplt_c_image_record* rows, size_t capacity, char* text,
                                          size_t text_capacity, size_t* required_count,
                                          size_t* required_text) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!handle) return Error::Make(ErrorCode::kNullPointer);
    auto owned_result = acquire(handle->token, Kind::kImages);
    if (!owned_result) return owned_result.error();
    auto& owned = owned_result.value();
    auto& images = static_cast<Images&>(*owned);
    const auto copy = [&](RowView<NamedImage> values) noexcept -> Error {
      auto bytes = images.text_bytes.get(values, [](size_t& size, const NamedImage& image) {
        return append_size(size, image.path);
      });
      if (!bytes) return bytes.error();
      bool sizes_only = false;
      if (auto e = buffers(values.size(), bytes.value(), rows, capacity, text, text_capacity,
                           required_count, required_text, sizes_only))
        return e;
      if (sizes_only) return Error::Ok();
      size_t offset = 0;
      for (size_t i = 0; i < values.size(); ++i)
        rows[i] = {image(values[i].image), copy_text(values[i].path, text, offset)};
      return Error::Ok();
    };
    if (auto* item = std::get_if<NamedImage>(&images.value)) return copy(RowView{*item});
    if (auto* items = std::get_if<detail::ResultRows<NamedImage>>(&images.value))
      return copy(RowView{*items});
    return Error::Make(ErrorCode::kUnsupportedFormat);
  });
}
yukiplt_c_error yukiplt_c_import_snapshot_destroy(yukiplt_c_import_snapshot* value) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return value ? destroy(value->token, Kind::kImports) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_import_snapshot_copy(const yukiplt_c_import_snapshot* handle,
                                               yukiplt_c_import_record* rows, size_t capacity,
                                               char* text, size_t text_capacity,
                                               size_t* required_count, size_t* required_text,
                                               uint32_t* kind, size_t* skipped) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!handle || !kind || !skipped) return Error::Make(ErrorCode::kNullPointer);
    auto owned_result = acquire(handle->token, Kind::kImports);
    if (!owned_result) return owned_result.error();
    auto& owned = owned_result.value();
    auto& imports = static_cast<Imports&>(*owned);
    auto& value = imports.value;
    const auto copy = [&](const auto& items, uint32_t type, size_t skip) noexcept -> Error {
      const auto empty = empty_text();
      auto bytes = imports.text_bytes.get(items, [empty](size_t& size, const auto& item) {
        auto v = record(item);
        return append_size(size, v.import.symbol) &&
               append_size(size, v.version ? v.version->name : empty) &&
               append_size(size, v.version ? v.version->dependency : empty);
      });
      if (!bytes) return bytes.error();
      bool sizes_only = false;
      if (auto e = buffers(items.size(), bytes.value(), rows, capacity, text, text_capacity,
                           required_count, required_text, sizes_only))
        return e;
      if (!sizes_only) {
        size_t offset = 0, index = 0;
        for (const auto& item : items) {
          auto v = record(item);
          auto r = copy_import(v, text, offset);
          rows[index++] = r;
        }
      }
      *kind = type;
      *skipped = skip;
      return Error::Ok();
    };
    if (auto* batch = std::get_if<ImportSnapshot>(&value))
      return copy(RowView{batch->imports}, YUKIPLT_C_SNAPSHOT_IMPORTS, batch->skipped_relocations);
    if (auto* batch = std::get_if<VersionedImportSnapshot>(&value))
      return copy(RowView{batch->imports}, YUKIPLT_C_SNAPSHOT_VERSIONED,
                  batch->skipped_relocations);
    if (auto* batch = std::get_if<FunctionImportSnapshot>(&value))
      return copy(RowView{batch->imports}, YUKIPLT_C_SNAPSHOT_FUNCTIONS,
                  batch->skipped_relocations);
    if (auto* item = std::get_if<VersionedImport>(&value))
      return copy(RowView{*item}, YUKIPLT_C_SNAPSHOT_VERSIONED, 0);
    if (auto* item = std::get_if<FunctionImport>(&value))
      return copy(RowView{*item}, YUKIPLT_C_SNAPSHOT_FUNCTIONS, 0);
    return Error::Make(ErrorCode::kUnsupportedFormat);
  });
}
yukiplt_c_error yukiplt_c_candidates_destroy(yukiplt_c_candidates* h) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return h ? destroy(h->token, Kind::kCandidates) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_candidates_copy(const yukiplt_c_candidates* h,
                                          yukiplt_c_candidate_record* rows, size_t capacity,
                                          char* text, size_t text_capacity, size_t* required_count,
                                          size_t* required_text) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto base_result = acquire(h->token, Kind::kCandidates);
    if (!base_result) return base_result.error();
    auto& base = base_result.value();
    auto& candidates = static_cast<Candidates&>(*base);
    auto& values = candidates.value;
    auto bytes = candidates.text_bytes.get(values, [](size_t& size, const FunctionCandidate& c) {
      return append_size(size, c.path) && append_size(size, c.selected.base.import.symbol) &&
             append_size(size, c.selected.base.version.name) &&
             append_size(size, c.selected.base.version.dependency);
    });
    if (!bytes) return bytes.error();
    bool sizes_only = false;
    if (auto e = buffers(values.size(), bytes.value(), rows, capacity, text, text_capacity,
                         required_count, required_text, sizes_only))
      return e;
    if (sizes_only) return Error::Ok();
    size_t offset = 0, index = 0;
    for (const auto& c : values) {
      auto path = copy_text(c.path, text, offset);
      rows[index++] = {image(c.image), path, copy_import(record(c.selected), text, offset)};
    }
    return Error::Ok();
  });
}
yukiplt_c_error yukiplt_c_bindings_destroy(yukiplt_c_bindings* h) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept {
    return h ? destroy(h->token, Kind::kBindings) : Error::Make(ErrorCode::kNullPointer);
  });
}
yukiplt_c_error yukiplt_c_bindings_copy(const yukiplt_c_bindings* h, yukiplt_c_binding_record* rows,
                                        size_t capacity, char* text, size_t text_capacity,
                                        size_t* required_count, size_t* required_text) noexcept {
  yukiplt::detail::OperationGuard admission;
  if (admission.error())
    return {static_cast<uint32_t>(admission.error().code), admission.error().sys_errno};

  return checked_boundary([&]() noexcept -> Error {
    if (!h) return Error::Make(ErrorCode::kNullPointer);
    auto bindings_result = get<Bindings>(h, Kind::kBindings);
    if (!bindings_result) return bindings_result.error();
    auto& bindings = bindings_result.value();
    return bindings->value.copy(rows, capacity, text, text_capacity, required_count, required_text);
  });
}
}  // extern "C"
