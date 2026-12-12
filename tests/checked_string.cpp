// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "checked_string.hpp"

#include <cassert>
#include <cstddef>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {
std::size_t allocations = 0;
bool fail = false;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  ++allocations;
  return fail ? nullptr : ::operator new(n);
}

namespace {
using yukiplt::detail::CheckedString;
using Status = yukiplt::detail::SmallVecStatus;
using namespace std::string_view_literals;

static_assert(std::is_nothrow_default_constructible_v<CheckedString>);
static_assert(std::is_nothrow_move_constructible_v<CheckedString>);
static_assert(std::is_nothrow_move_assignable_v<CheckedString>);
static_assert(!std::is_copy_constructible_v<CheckedString>);
static_assert(!std::is_copy_assignable_v<CheckedString>);
static_assert(noexcept(std::declval<CheckedString&>().try_assign({})));
static_assert(noexcept(std::declval<CheckedString&>().try_append({})));

void expect(const CheckedString& value, std::string_view expected) {
  assert(value.empty() == expected.empty() && value.size() == expected.size());
  assert(value.c_str() && value.c_str()[value.size()] == '\0');
  assert(value.view().data() == value.c_str() && value.view() == expected);
}

void check_inline() {
  allocations = 0;
  fail = true;
  CheckedString value;
  expect(value, {});
  assert(value.try_append({}) == Status::kOk);
  char input[] = "a\0bc";
  assert(value.try_assign({input, sizeof(input) - 1}) == Status::kOk);
  input[0] = 'x';
  expect(value, "a\0bc"sv);
  assert(value.try_append(value.view().substr(1)) == Status::kOk);
  expect(value, "a\0bc\0bc"sv);
  // The source can include the current trailing NUL as an ordinary byte.
  assert(value.try_append({value.c_str() + value.size() - 1, 2}) == Status::kOk);
  expect(value, "a\0bc\0bcc\0"sv);
  assert(value.try_assign(value.view().substr(2, 5)) == Status::kOk);
  expect(value, "bc\0bc"sv);
  CheckedString moved(std::move(value));
  expect(value, {});
  expect(moved, "bc\0bc"sv);
  assert(value.try_append("again") == Status::kOk);
  expect(value, "again");
  assert(moved.try_assign({}) == Status::kOk);
  expect(moved, {});
  assert(allocations == 0);
  fail = false;
}

void check_boundary() {
  CheckedString value;
  constexpr auto full = "123456789012345"sv;
  allocations = 0;
  fail = true;
  assert(value.try_assign(full) == Status::kOk && allocations == 0);
  const auto* before = value.c_str();
  assert(value.try_append("6") == Status::kOutOfMemory);
  assert(value.c_str() == before);
  expect(value, full);
  assert(value.try_assign("1234567890123456") == Status::kOutOfMemory);
  assert(value.c_str() == before && allocations == 2);
  expect(value, full);
  fail = false;
  assert(value.try_append({before, full.size() + 1}) == Status::kOk);
  expect(value, "123456789012345123456789012345\0"sv);
}

void check_heap() {
  constexpr auto text = "0123456789abcdef\0xyz"sv;
  constexpr auto twice = "0123456789abcdef\0xyz0123456789abcdef\0xyz"sv;
  CheckedString value;
  CheckedString destination;
  assert(value.try_append(text) == Status::kOk);
  assert(destination.try_assign(text) == Status::kOk);
  const auto* before = value.c_str();
  allocations = 0;
  fail = true;
  assert(value.try_assign(twice) == Status::kOutOfMemory);
  assert(value.try_append(value.view()) == Status::kOutOfMemory);
  assert(value.c_str() == before && allocations == 2);
  expect(value, text);
  fail = false;
  assert(value.try_append(value.view()) == Status::kOk);
  expect(value, twice);
  before = value.c_str();
  allocations = 0;
  fail = true;
  CheckedString moved(std::move(value));
  expect(value, {});
  assert(moved.c_str() == before);
  destination = std::move(moved);
  expect(moved, {});
  expect(destination, twice);
  assert(destination.c_str() == before);
  assert(destination.try_assign(destination.view()) == Status::kOk);
  assert(destination.try_assign(destination.view().substr(text.size())) == Status::kOk);
  expect(destination, text);
  assert(moved.try_assign("reused") == Status::kOk);
  expect(moved, "reused");
  assert(allocations == 0);
  fail = false;
}
}  // namespace

int main() {
  check_inline();
  check_boundary();
  check_heap();
}
