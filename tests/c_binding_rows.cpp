// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "c_binding_rows.hpp"

#include <array>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {
int fail_after = -1;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  if (fail_after >= 0) {
    const auto previous = fail_after--;
    if (previous == 0) return nullptr;
  }
  return ::operator new(n);
}

namespace {
using yukiplt::ErrorCode;
using yukiplt::RuleBinding;
using yukiplt::detail::c_copy::BindingRows;
using Bindings = yukiplt::detail::ResultRows<RuleBinding>;

static_assert(std::is_same_v<decltype(RuleBinding::path), yukiplt::detail::ResultText>);
static_assert(std::is_nothrow_move_assignable_v<BindingRows>);
static_assert(noexcept(std::declval<BindingRows&>().assign(std::declval<const Bindings&>())));
static_assert(noexcept(std::declval<const BindingRows&>().copy(nullptr, 0, nullptr, 0, nullptr,
                                                               nullptr)));

constexpr yukiplt::NativeElfPhdr headers[2]{};
constexpr char paths[] = "alpha\0\0x\0y";
constexpr std::size_t count = 3;

#if defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED
Bindings make_bindings(std::size_t size) {
  Bindings rows;
  assert(rows.try_resize(size) == yukiplt::detail::SmallVecStatus::kOk);
  return rows;
}
void set_path(RuleBinding& row, std::string_view path) {
  assert(row.path.try_assign(path) == yukiplt::detail::SmallVecStatus::kOk);
}
#else
Bindings make_bindings(std::size_t size) { return Bindings(size); }
void set_path(RuleBinding& row, std::string_view path) { row.path.assign(path); }
#endif

Bindings records() {
  auto result = make_bindings(count);
  auto& first = result[0];
  first.rule_id = 0x123456789abcdef0ULL;
  first.image = {0x1234, headers, 2, 0x123456789ULL};
  set_path(first, "alpha");
  first.original_index = 7;
  first.state = yukiplt::RuleState::kRestoreFailed;
  first.error = yukiplt::Error::Sys(ErrorCode::kPermissionDenied, EACCES);
  first.install_report = {11, 12, 13, yukiplt::SlotStatus::kInstalled};
  first.restore_report = {21, 22, 23, yukiplt::SlotStatus::kConflict};
  result[1].rule_id = 10;
  result[2].rule_id = 20;
  set_path(result[2], {"x\0y", 3});
  return result;
}

void check_contents(const BindingRows& snapshot) {
  std::size_t rows_needed = 0;
  std::size_t bytes = 0;
  assert(snapshot.copy(nullptr, 0, nullptr, 0, &rows_needed, &bytes).ok());
  assert(rows_needed == count && bytes == sizeof(paths));
  std::array<yukiplt_c_binding_record, count + 1> rows{};
  std::array<char, sizeof(paths) + 1> text{};
  rows.back().rule_id = 99;
  text.back() = '!';
  assert(snapshot.copy(rows.data(), rows_needed, text.data(), bytes, &rows_needed, &bytes).ok());
  assert(rows_needed == count && bytes == sizeof(paths));
  assert(rows.back().rule_id == 99 && text.back() == '!');
  assert(std::memcmp(text.data(), paths, sizeof(paths)) == 0);

  const auto& r = rows[0];
  assert(r.rule_id == 0x123456789abcdef0ULL && r.original_index == 7);
  assert(r.image.load_bias == 0x1234 && r.image.instance_token == 0x123456789ULL);
  assert(r.image.program_headers == headers && r.image.program_header_count == 2);
  assert(r.path.offset == 0 && r.path.length == 5 && r.state == YUKIPLT_C_RULE_RESTORE_FAILED);
  assert(r.error.code == YUKIPLT_C_PERMISSION_DENIED && r.error.sys_errno == EACCES);
  assert(r.install_report.address == 11 && r.install_report.value_before == 12 &&
         r.install_report.value_observed == 13 && r.install_report.status == YUKIPLT_C_INSTALLED);
  assert(r.restore_report.address == 21 && r.restore_report.value_before == 22 &&
         r.restore_report.value_observed == 23 && r.restore_report.status == YUKIPLT_C_CONFLICT);
  assert(rows[1].rule_id == 10 && rows[1].path.offset == 6 && rows[1].path.length == 0);
  assert(rows[1].original_index == yukiplt::kNoOriginalIndex &&
         rows[1].state == YUKIPLT_C_RULE_PENDING);
  assert(rows[2].rule_id == 20 && rows[2].path.offset == 7 && rows[2].path.length == 3);
}

void check_buffers(const BindingRows& snapshot) {
  std::array<yukiplt_c_binding_record, count> rows{};
  std::array<char, sizeof(paths)> text{};
  rows[0].rule_id = 99;
  text.fill('!');
  std::size_t n = 11;
  std::size_t bytes = 22;
  assert(snapshot.copy(nullptr, 0, nullptr, 0, nullptr, &bytes).code == ErrorCode::kNullPointer);
  assert(snapshot.copy(nullptr, 0, nullptr, 0, &n, nullptr).code == ErrorCode::kNullPointer);
  assert(snapshot.copy(nullptr, 1, nullptr, 0, &n, &bytes).code == ErrorCode::kInvalidArgument);
  assert(snapshot.copy(nullptr, 0, nullptr, 1, &n, &bytes).code == ErrorCode::kInvalidArgument);
  assert(n == 11 && bytes == 22);
  assert(snapshot.copy(rows.data(), count - 1, text.data(), text.size(), &n, &bytes).code ==
         ErrorCode::kOutOfBounds);
  assert(n == count && bytes == text.size());
  n = bytes = 0;
  assert(snapshot.copy(rows.data(), count, text.data(), text.size() - 1, &n, &bytes).code ==
         ErrorCode::kOutOfBounds);
  assert(n == count && bytes == text.size());
  assert(snapshot.copy(rows.data(), count, nullptr, 0, &n, &bytes).code == ErrorCode::kOutOfBounds);
  assert(snapshot.copy(nullptr, 0, text.data(), text.size(), &n, &bytes).code ==
         ErrorCode::kOutOfBounds);
  assert(rows[0].rule_id == 99 && rows[1].rule_id == 0 && rows[2].rule_id == 0);
  for (char byte : text) assert(byte == '!');
}

void check_retry(BindingRows& snapshot) {
  auto replacement = make_bindings(1);
  replacement[0].rule_id = 700;
  std::array<char, 8192> path;
  path.fill('a');
  set_path(replacement[0], {path.data(), path.size()});
  path.fill('!');
  for (int step = 0; step < 2; ++step) {
    fail_after = step;
    assert(snapshot.assign(replacement).code == ErrorCode::kOutOfMemory);
    assert(fail_after == -1);
    fail_after = 0;
    check_contents(snapshot);
    assert(fail_after == 0);
  }
  fail_after = 2;
  assert(snapshot.assign(replacement).ok() && fail_after == 0);
  replacement.clear();
  yukiplt_c_binding_record row{};
  std::array<char, 8193> text{};
  text.back() = '!';
  std::size_t n = 0;
  std::size_t bytes = 0;
  assert(snapshot.copy(&row, 1, text.data(), text.size(), &n, &bytes).ok());
  assert(n == 1 && bytes == text.size() && row.rule_id == 700);
  assert(row.path.offset == 0 && row.path.length == 8192 && text.back() == '\0');
  for (std::size_t i = 0; i < row.path.length; ++i) assert(text[i] == 'a');
  assert(snapshot.assign({}).ok());
  assert(snapshot.copy(nullptr, 0, nullptr, 0, &n, &bytes).ok());
  assert(n == 0 && bytes == 0 && fail_after == 0);
  fail_after = -1;
}
}  // namespace

int main() {
  BindingRows snapshot;
  assert(snapshot.assign(records()).ok());
  check_contents(snapshot);
  check_buffers(snapshot);
  check_retry(snapshot);
}
