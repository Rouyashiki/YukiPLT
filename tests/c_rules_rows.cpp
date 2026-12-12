// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string_view>
#include <utility>

#include "common.hpp"
#include "result_storage.hpp"
#include "yukiplt.h"
#include "yukiplt.hpp"

namespace {
enum class Outcome { kEmpty, kEvents, kPreparationError };
struct Calls {
  size_t fail_at = 0;
  size_t checked = 0;
  size_t ordinary = 0;
  size_t reports = 0;
};
thread_local Calls calls;
thread_local size_t live = 0;
bool fail_statistics = false;
Outcome outcome = Outcome::kEmpty;
const yukiplt_c_rule_report* output = nullptr;
yukiplt::RuleOperationReport prepared;
constexpr char kShortPath[] = "/fixture";
constexpr size_t kLongLength = 4096;

constexpr char path_byte(size_t i) { return i == 0 ? '/' : static_cast<char>('a' + i % 26); }

// Prepare the synthetic source before measuring the C adapter.
void prepare_event(yukiplt::detail::ResultRows<yukiplt::RuleOperationEvent>& rows, uint64_t id,
                   std::string_view path) {
  yukiplt::RuleOperationEvent event{};
  event.rule_id = id;
  event.image.instance_token = id + 10;
  assert(yukiplt::detail::assign_text(event.path, path).ok());
  assert(yukiplt::detail::append_row(rows, std::move(event)).ok());
}

void prepare_events() {
  char path[kLongLength];
  for (size_t i = 0; i < kLongLength; ++i) path[i] = path_byte(i);
  prepare_event(prepared.events, 7, kShortPath);
  prepare_event(prepared.events, 9, {path, sizeof(path)});
}

[[gnu::noinline]] void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(size_t size) {
  ++calls.ordinary;
  if (void* p = allocate(size)) return p;
  std::abort();
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
  return ++calls.checked == calls.fail_at ? nullptr : allocate(size);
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

namespace yukiplt::detail {
OperationGuard::OperationGuard() noexcept = default;
OperationGuard::~OperationGuard() { assert(!owns_); }
Error process_entry() noexcept { return Error::Ok(); }
}  // namespace yukiplt::detail

namespace yukiplt {
// The fixture links only the C owner adapters and table. No rules or bindings
// are registered. An element destructor would mean the set was not empty.
HookHandle::~HookHandle() { std::abort(); }
RuleSet::~RuleSet() = default;
RuleSetStatistics RuleSet::statistics(Error& admission_error) const noexcept {
  if (fail_statistics) {
    admission_error = Error::Make(ErrorCode::kForkInProgress);
    return {};
  }
  admission_error = Error::Ok();
  return {};
}
RuleSummary RuleSet::notify_loaded_cached(MapsCache&, const ImageView&, const char*,
                                          RuleOperationReport&) {
  return {};
}

RuleSummary RuleSet::refresh(RuleOperationReport& report) {
  assert(output && output->token);
  assert(report.events.empty() && report.preparation_error.ok());
  ++calls.reports;
  if (outcome == Outcome::kEvents) {
    report = std::move(prepared);
    return {};
  }
  if (outcome == Outcome::kPreparationError) {
    report.preparation_error = Error::Sys(ErrorCode::kOutOfMemory, ENOMEM);
    return {0, 0, 1, 0};
  }
  return {};
}
}  // namespace yukiplt

namespace {
void check_events(const yukiplt_c_rule_report& report) {
  constexpr size_t kBytes = sizeof(kShortPath) + kLongLength + 1;
  yukiplt_c_rule_event rows[2]{};
  char text[kBytes + 1];
  auto copy = [&](yukiplt_c_rule_event* records, size_t capacity, char* buffer, size_t space,
                  uint32_t expected) {
    size_t count = SIZE_MAX, bytes = SIZE_MAX;
    auto result =
        yukiplt_c_rule_report_copy(&report, records, capacity, buffer, space, &count, &bytes);
    assert(result.code == expected && !result.sys_errno);
    assert(count == 2 && bytes == kBytes);
  };
  copy(nullptr, 0, nullptr, 0, YUKIPLT_C_SUCCESS);
  std::memset(rows, 0x55, sizeof(rows));
  std::memset(text, '!', sizeof(text));
  for (bool short_text : {false, true}) {
    copy(rows, short_text ? 2 : 1, text, short_text ? kBytes - 1 : kBytes, YUKIPLT_C_OUT_OF_BOUNDS);
    for (size_t i = 0; i < sizeof(rows); ++i)
      assert(reinterpret_cast<const unsigned char*>(rows)[i] == 0x55);
    for (char c : text) assert(c == '!');
  }
  copy(rows, 2, text, kBytes, YUKIPLT_C_SUCCESS);
  assert(rows[0].rule_id == 7 && rows[0].image.instance_token == 17);
  assert(rows[0].path.offset == 0 && rows[0].path.length == sizeof(kShortPath) - 1);
  assert(std::memcmp(text, kShortPath, sizeof(kShortPath)) == 0);
  assert(rows[1].rule_id == 9 && rows[1].image.instance_token == 19);
  assert(rows[1].path.offset == sizeof(kShortPath) && rows[1].path.length == kLongLength);
  for (size_t i = 0; i < kLongLength; ++i) assert(text[rows[1].path.offset + i] == path_byte(i));
  assert(text[kBytes - 1] == '\0' && text[kBytes] == '!');
}

void check_report(const yukiplt_c_rule_report& report, yukiplt_c_error result) {
  yukiplt_c_rule_report_info info{};
  info.summary = {9, 9, 9, 9};
  info.preparation_error = info.operation_error = {YUKIPLT_C_INVALID_ARGUMENT, EINVAL};
  assert(!yukiplt_c_rule_report_get_info(&report, &info).code);
  assert(!info.summary.attempted && !info.summary.succeeded && !info.summary.retained);
  assert(info.summary.failed == (result.code ? 1U : 0U));
  assert(info.operation_error.code == result.code &&
         info.operation_error.sys_errno == result.sys_errno);
  if (outcome == Outcome::kPreparationError) {
    assert(info.preparation_error.code == YUKIPLT_C_OUT_OF_MEMORY);
    assert(info.preparation_error.sys_errno == ENOMEM);
  } else {
    assert(!info.preparation_error.code && !info.preparation_error.sys_errno);
  }

  if (outcome == Outcome::kEvents) return check_events(report);
  size_t count = SIZE_MAX, bytes = SIZE_MAX;
  assert(!yukiplt_c_rule_report_copy(&report, nullptr, 0, nullptr, 0, &count, &bytes).code);
  assert(count == 0 && bytes == 0);
  yukiplt_c_rule_event row{};
  row.rule_id = 73;
  char text = '!';
  count = bytes = SIZE_MAX;
  assert(!yukiplt_c_rule_report_copy(&report, &row, 1, &text, 1, &count, &bytes).code);
  assert(count == 0 && bytes == 0 && row.rule_id == 73 && text == '!');
}

void check_create(yukiplt_c_rules& rules) {
  const auto baseline = live;
  calls = {};
  assert(!yukiplt_c_rules_create(&rules).code && rules.token);
  const auto attempts = calls.checked;
  assert(attempts && !calls.ordinary);
  for (size_t i = 1; i <= attempts; ++i) {
    assert(!yukiplt_c_rules_destroy(&rules).code && !rules.token && live == baseline);
    calls = {i};
    const auto error = yukiplt_c_rules_create(&rules);
    assert(error.code == YUKIPLT_C_OUT_OF_MEMORY && !error.sys_errno && !rules.token);
    assert(!calls.ordinary && calls.checked == i && live == baseline);
    calls = {};
    assert(!yukiplt_c_rules_create(&rules).code && rules.token);
    assert(!calls.ordinary && calls.checked == attempts);
  }
}
}  // namespace

int main() {
  const auto baseline = live;
  yukiplt_c_rules rules{};
  check_create(rules);
  const auto with_rules = live;
  yukiplt_c_rule_report report{};
  auto run = [&](Outcome expected, size_t fail_at = 0, bool release_rules = false) {
    outcome = expected;
    calls = {fail_at};
    output = &report;
    const auto result = yukiplt_c_rules_refresh(&rules, &report);
    output = nullptr;
    assert(!calls.ordinary);
    if (fail_at) {
      // A failure before publication cannot enter the synthetic producer.
      assert(result.code == YUKIPLT_C_OUT_OF_MEMORY && !result.sys_errno);
      assert(!report.token && !calls.reports && calls.checked == fail_at && live == with_rules);
      return;
    }
    assert(calls.reports == 1 && report.token && report.token != rules.token);
    const bool success = expected == Outcome::kEmpty || expected == Outcome::kEvents;
    assert(result.code == (success ? YUKIPLT_C_SUCCESS : YUKIPLT_C_OUT_OF_MEMORY));
    assert(result.sys_errno == (expected == Outcome::kPreparationError ? ENOMEM : 0));
    const auto allocated = calls.checked;
    const auto token = report.token;
    assert(yukiplt_c_rules_refresh(&rules, &report).code == YUKIPLT_C_INVALID_ARGUMENT);
    assert(report.token == token && calls.reports == 1);
    if (release_rules) assert(!yukiplt_c_rules_destroy(&rules).code && !rules.token);
    check_report(report, result);
    assert(!yukiplt_c_rule_report_destroy(&report).code && !report.token);
    assert(!yukiplt_c_rule_report_destroy(&report).code && !report.token);
    assert(!calls.ordinary && calls.checked == allocated);
    assert(live == (release_rules ? baseline : with_rules));
  };

  run(Outcome::kEmpty);
  const auto attempts = calls.checked;
  assert(attempts >= 2);
  for (size_t i = 1; i <= attempts; ++i) {
    run(Outcome::kEmpty, i);
    run(Outcome::kEmpty);
  }
  run(Outcome::kPreparationError);
  run(Outcome::kEmpty);
  // The error and its empty event list must outlive the originating set.
  run(Outcome::kPreparationError, 0, true);
  assert(!yukiplt_c_rules_create(&rules).code && rules.token);
  prepare_events();
  // run resets the allocation counters and destroys the set before copying.
  run(Outcome::kEvents, 0, true);

  assert(!yukiplt_c_rules_create(&rules).code && rules.token);
  const yukiplt_c_maps_cache bad_cache{0};
  const yukiplt_c_image img{};
  assert(yukiplt_c_rules_notify_loaded_cached(&bad_cache, &rules, &img, nullptr, &report).code ==
         YUKIPLT_C_NULL_POINTER);
  assert(!report.token);
  fail_statistics = true;
  yukiplt_c_rules_statistics stats{};
  assert(yukiplt_c_rules_get_statistics(&rules, &stats).code == YUKIPLT_C_FORK_IN_PROGRESS);
  assert(yukiplt_c_rules_destroy(&rules).code != YUKIPLT_C_SUCCESS && rules.token);
  fail_statistics = false;
  assert(!yukiplt_c_rules_get_statistics(&rules, &stats).code);
  assert(!yukiplt_c_rules_destroy(&rules).code && !rules.token && live == baseline);
}
