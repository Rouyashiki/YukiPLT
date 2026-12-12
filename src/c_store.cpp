// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_object_table.hpp"
#include "common.hpp"
#include "maps_cache.hpp"
#include "random_word.hpp"
#include "salted_store.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "The C object store must be compiled with -fno-exceptions"
#endif

namespace yukiplt::detail::c_objects {
namespace {
Result<ObjectTable*> store() noexcept {
  static NoDestructor<SaltedStore<ObjectTable>> value;
  return value.get().get_or_init(draw_salt);
}
}  // namespace
Result<uint64_t> publish(CheckedShared<Object> object) noexcept {
  if (!object) return Error::Make(ErrorCode::kOutOfMemory);
  auto table = store();
  if (!table) return table.error();
  return table.value()->publish(std::move(object));
}
Result<CheckedShared<Object>> acquire(uint64_t token, Kind kind) noexcept {
  if (!token) return Error::Make(ErrorCode::kInvalidArgument);
  auto table = store();
  if (!table) return table.error();
  return table.value()->acquire(token, kind);
}
Error destroy(uint64_t& token, Kind kind) noexcept {
  if (!token) return Error::Ok();
  auto table = store();
  if (!table) return table.error();
  return table.value()->destroy(token, kind);
}
}  // namespace yukiplt::detail::c_objects

namespace yukiplt::detail {
Error initialize_c_store() noexcept {
  auto table = c_objects::store();
  return table ? Error::Ok() : table.error();
}
}  // namespace yukiplt::detail
