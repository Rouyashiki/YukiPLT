// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>

#include "common.hpp"
#include "yukiplt.h"
#include "yukiplt.hpp"

namespace {
struct Calls {
  size_t fail_at = 0;
  bool fail_result = false;
  size_t checked = 0;
  size_t ordinary = 0;
  size_t results = 0;
};
thread_local Calls calls;
thread_local size_t live = 0;
bool function_rows = false;

[[gnu::noinline]] void* allocate(size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}

// The two SDK alternatives produce empty owners. They never inspect the
// placeholder input or create a group, a replacement, or a live handle.
template <class T>
yukiplt::Result<T> empty_result(bool function) {
  assert(function_rows == function);
  ++calls.results;
  if (calls.fail_result) {
#if defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED
    return yukiplt::Error::Make(yukiplt::ErrorCode::kOutOfMemory);
#else
    throw std::bad_alloc();
#endif
  }
  return T{};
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
// The vector destructor references this symbol even when its size is zero.
HookHandle::~HookHandle() { std::abort(); }

Result<HookPlan> build_hook_plan(const HookTarget*, size_t count, size_t* failed) {
  assert(count == 1 && failed);
  *failed = SIZE_MAX;
  return empty_result<HookPlan>(false);
}
Result<FunctionHookPlan> build_function_hook_plan(const FunctionHookTarget*, size_t count,
                                                  size_t* failed) {
  assert(count == 1 && failed);
  *failed = SIZE_MAX;
  return empty_result<FunctionHookPlan>(true);
}
Result<HookSession> prepare_session(const HookPlan& plan) {
  assert(plan.targets().empty());
  return empty_result<HookSession>(false);
}
Result<FunctionHookSession> prepare_function_session(const FunctionHookPlan& plan) {
  assert(plan.targets().empty());
  return empty_result<FunctionHookSession>(true);
}
}  // namespace yukiplt

namespace {
template <class Handle, class Copy, class One>
void check_empty(const Handle& handle, Copy copy, One one) {
  size_t count = SIZE_MAX, bytes = SIZE_MAX;
  assert(!copy(&handle, nullptr, 0, nullptr, 0, &count, &bytes).code);
  assert(count == 0 && bytes == 0);

  yukiplt_c_target_record row{};
  row.selected.symbol_index = 73;
  char text = '!';
  count = bytes = SIZE_MAX;
  assert(!copy(&handle, &row, 1, &text, 1, &count, &bytes).code);
  assert(count == 0 && bytes == 0 && row.selected.symbol_index == 73 && text == '!');
  bytes = SIZE_MAX;
  assert(one(&handle, 0, &row, &text, 1, &bytes).code == YUKIPLT_C_OUT_OF_BOUNDS);
  assert(bytes == SIZE_MAX && row.selected.symbol_index == 73 && text == '!');
}

void check_plan(const yukiplt_c_plan& plan) {
  size_t count = SIZE_MAX;
  assert(!yukiplt_c_plan_size(&plan, &count).code && count == 0);
  check_empty(plan, yukiplt_c_plan_targets_copy, yukiplt_c_plan_target);
}

void check_session(const yukiplt_c_session& session) {
  size_t count = SIZE_MAX, groups = SIZE_MAX;
  assert(!yukiplt_c_session_size(&session, &count, &groups).code && count == 0 && groups == 0);
  check_empty(session, yukiplt_c_session_targets_copy, yukiplt_c_session_target);
  yukiplt_c_session_group group{};
  group.state = 91;
  size_t index = 71, required = SIZE_MAX;
  const auto error = yukiplt_c_session_group_copy(&session, 0, &group, &index, 1, &required);
  assert(error.code == YUKIPLT_C_OUT_OF_BOUNDS && group.state == 91);
  assert(index == 71 && required == SIZE_MAX);
}

// Retry on the same zero output after every failed allocation. Leave one
// successful result alive so the caller can test independent owner lifetimes.
template <class Create, class Check, class Handle>
void exercise(Handle& handle, Create create, Check check,
              yukiplt_c_error (*destroy)(Handle*) noexcept) {
  const auto baseline = live;
  auto run = [&](Calls fault) {
    calls = fault;
    const auto error = create(&handle);
    assert(!calls.ordinary && !error.sys_errno);
    if (fault.fail_at || fault.fail_result) {
      assert(error.code == YUKIPLT_C_OUT_OF_MEMORY && !handle.token && live == baseline);
      if (fault.fail_at) assert(calls.checked == fault.fail_at);
      if (fault.fail_result) assert(calls.results == 1);
      return;
    }
    assert(!error.code && handle.token && calls.results == 1);
    const auto allocations = calls.checked;
    check(handle);
    assert(!destroy(&handle).code && !handle.token);
    assert(!destroy(&handle).code && !handle.token);
    assert(calls.checked == allocations && !calls.ordinary && live == baseline);
  };
  run({});
  const auto attempts = calls.checked;
  assert(attempts >= 2);
  for (size_t i = 1; i <= attempts; ++i) {
    run({i});
    run({});
  }
  run({0, true});
  calls = {};
  assert(!create(&handle).code && handle.token && calls.results == 1);
  assert(calls.checked == attempts && !calls.ordinary);
}

yukiplt_c_error create_plan(yukiplt_c_plan* out) {
  // Only layout fields are needed to pass the C wrapper's shape checks.
  size_t failed = 31;
  yukiplt_c_error error{};
  if (function_rows) {
    yukiplt_c_function_target input{};
    input.struct_size = sizeof(input);
    input.request.struct_size = sizeof(input.request);
    input.request.base.target.struct_size = sizeof(input.request.base.target);
    error = yukiplt_c_build_function_plan(&input, 1, out, &failed);
  } else {
    yukiplt_c_hook_target input{};
    input.struct_size = sizeof(input);
    error = yukiplt_c_build_plan(&input, 1, out, &failed);
  }
  assert(failed == SIZE_MAX);
  return error;
}
}  // namespace

int main() {
  const auto baseline = live;
  for (bool function : {false, true}) {
    function_rows = function;
    yukiplt_c_plan plan{};
    exercise(plan, create_plan, check_plan, yukiplt_c_plan_destroy);
    yukiplt_c_session session{};
    exercise(
        session, [&](auto* out) { return yukiplt_c_prepare_session(&plan, out); }, check_session,
        yukiplt_c_session_destroy);
    assert(plan.token != session.token);
    assert(!yukiplt_c_plan_destroy(&plan).code && !plan.token);
    check_session(session);
    assert(!yukiplt_c_session_destroy(&session).code && !session.token);
    assert(!calls.ordinary && live == baseline);
  }
}
