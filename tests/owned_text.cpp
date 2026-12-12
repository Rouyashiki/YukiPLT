// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <array>
#include <cassert>
#include <cstddef>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <yukiplt/detail/owned_text.hpp>

namespace {
std::size_t attempts = 0;
bool fail = false;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  ++attempts;
  return fail ? nullptr : ::operator new(n);
}

namespace {
using yukiplt::detail::OwnedText;
using Status = yukiplt::detail::SmallVecStatus;
using namespace std::string_view_literals;

constexpr auto kInlineBytes = sizeof(std::string) - sizeof(std::size_t);
constexpr auto kLong = "abcdefghijklmnopqrstuvwxyz\0ABCDEFGHIJKLMNOPQRSTUVWXYZ"sv;
static_assert(sizeof(OwnedText) == sizeof(std::string));
static_assert(alignof(OwnedText) == alignof(std::string));
static_assert(OwnedText::max_size() == std::numeric_limits<std::ptrdiff_t>::max() - 1);
static_assert(std::is_nothrow_default_constructible_v<OwnedText>);
static_assert(std::is_nothrow_move_constructible_v<OwnedText>);
static_assert(std::is_nothrow_move_assignable_v<OwnedText>);
static_assert(std::is_nothrow_destructible_v<OwnedText>);
static_assert(!std::is_copy_constructible_v<OwnedText>);
static_assert(!std::is_copy_assignable_v<OwnedText>);
static_assert(std::is_convertible_v<const OwnedText&, std::string_view>);
static_assert(noexcept(static_cast<std::string_view>(std::declval<const OwnedText&>())));
static_assert(noexcept(std::declval<OwnedText&>().try_assign({})));

void check(const OwnedText& value, std::string_view expected) {
  assert(value.size() == expected.size() && value.empty() == expected.empty());
  assert(value.data() && value.data() == value.c_str());
  assert(value.c_str()[value.size()] == '\0');
  const std::string_view borrowed = value;
  assert(borrowed.data() == value.data() && borrowed == expected);
  assert(value.view() == expected && value == expected && expected == value);
  assert(!(value != expected) && !(expected != value));
  assert(value.find('\0') == expected.find('\0'));
}

void self_move(OwnedText& value) {
  auto& alias = value;
  value = std::move(alias);
}

void check_inline() {
  OwnedText a, b;
  fail = true;
  attempts = 0;
  check(a, {});
  assert(a == b && !(a != b));
  assert(a.try_assign({}) == Status::kOk);
  char source[] = "a\0bcd";
  assert(a.try_assign({source, sizeof(source) - 1}) == Status::kOk);
  source[0] = 'q';
  check(a, "a\0bcd"sv);
  assert(a != b && !(a == b));
  assert(a != "a" && "a" != a);
  assert(a.find('d') == 4 && a.find('e') == std::string_view::npos);
  assert(a.try_assign(a.view().substr(2)) == Status::kOk);
  assert(a == "bcd" && "bcd" == a);
  self_move(a);
  OwnedText moved(std::move(a));
  check(a, {});
  check(moved, "bcd");
  b = std::move(moved);
  check(moved, {});
  check(b, "bcd");
  assert(a.try_assign(b) == Status::kOk && a == b);
  assert(a.try_assign({}) == Status::kOk);
  check(a, {});
  assert(attempts == 0);
  fail = false;
}

void check_boundary() {
  std::array<char, kInlineBytes> bytes{};
  bytes.fill('x');
  bytes.back() = '\0';
  const std::string_view full(bytes.data(), bytes.size() - 1);
  OwnedText value;
  attempts = 0;
  fail = true;
  assert(value.try_assign(full) == Status::kOk && attempts == 0);
  const auto* original = value.data();
  const std::string_view grow(original, value.size() + 1);
  assert(value.try_assign(grow) == Status::kOutOfMemory && attempts == 1);
  assert(value.data() == original);
  check(value, full);
  fail = false;
  assert(value.try_assign(grow) == Status::kOk && attempts == 2);
  check(value, {bytes.data(), bytes.size()});
  fail = true;
  assert(value.try_assign(value.view().substr(0, full.size())) == Status::kOk);
  check(value, full);
  assert(value.data() == original && attempts == 2);
  fail = false;
}

void check_heap() {
  OwnedText value, other;
  {
    const std::string source(kLong);
    assert(value.try_assign(source) == Status::kOk);
    assert(value == source && source == value);
  }
  check(value, kLong);
  assert(other.try_assign(kLong) == Status::kOk);
  const auto* original = value.data();
  const std::string_view grow(original, value.size() + 1);
  fail = true;
  attempts = 0;
  assert(value.try_assign(grow) == Status::kOutOfMemory && attempts == 1);
  assert(value.data() == original && value == other);
  check(value, kLong);
  fail = false;
  assert(value.try_assign(grow) == Status::kOk && attempts == 2);
  check(value, {kLong.data(), kLong.size() + 1});
  const auto* grown = value.data();
  fail = true;
  attempts = 0;
  assert(value.try_assign(value.view()) == Status::kOk);
  assert(value.try_assign(value.view().substr(1, kLong.size() - 1)) == Status::kOk);
  check(value, kLong.substr(1));
  self_move(value);
  assert(value.data() == grown);
  OwnedText moved(std::move(value));
  check(value, {});
  other = std::move(moved);
  check(moved, {});
  assert(other.data() == grown);
  check(other, kLong.substr(1));
  assert(value.try_assign("reuse") == Status::kOk);
  other = std::move(value);
  check(value, {});
  check(other, "reuse");
  assert(attempts == 0);
  fail = false;
}
}  // namespace

int main() {
  check_inline();
  check_boundary();
  check_heap();
}
