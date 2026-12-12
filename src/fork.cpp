// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <atomic>
#include <cerrno>
#include <climits>

#include "checked_lock.hpp"
#include "common.hpp"
#include "maps_cache.hpp"
#include "registry_access.hpp"
#include "sdk_compat.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "Fork coordination must be compiled with -fno-exceptions"
#endif

#if defined(__linux__)
#include <linux/futex.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#else
#include <thread>
#endif

namespace yukiplt::detail {
namespace {
static_assert(std::atomic<unsigned>::is_always_lock_free);
static_assert(std::atomic<bool>::is_always_lock_free);
std::atomic<unsigned> owner{0}, phase{0}, reason{0}, mode{0}, generation{0}, active{0};
std::atomic<bool> manual{false};
std::atomic<unsigned> timeout_ms{5000};
std::atomic<bool> configuring{false}, tokens_enabled{false};
std::atomic<unsigned> token_readers{0};
#if defined(__linux__)
pthread_key_t token_key;
#endif
OperationGuard* thread_token() noexcept {
  if (!tokens_enabled.load()) return nullptr;
  token_readers.fetch_add(1);
  OperationGuard* token = nullptr;
#if defined(__linux__)
  if (tokens_enabled.load()) token = static_cast<OperationGuard*>(pthread_getspecific(token_key));
#endif
  token_readers.fetch_sub(1);
  return token;
}

std::atomic_flag list_lock = ATOMIC_FLAG_INIT;
std::atomic_flag control_lock = ATOMIC_FLAG_INIT;
OperationGuard* operations = nullptr;
ForkConfig configuration{};
uint64_t subscription = 0;
unsigned in_flight_forks = 0;
bool native_registered = false;
std::atomic<unsigned> cycle_backend{0};
std::atomic<bool> rejected_before_cycle{false};
std::atomic<bool> cycle_ready{false};
std::atomic<unsigned> cycle_reason{0};
unsigned current_pid() noexcept {
#if defined(__linux__)
  return static_cast<unsigned>(getpid());
#else
  return 1;
#endif
}
unsigned current_thread() noexcept {
#if defined(__linux__)
  return static_cast<unsigned>(syscall(SYS_gettid));
#else
  return static_cast<unsigned>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
#endif
}
uint64_t now_ns() noexcept;
struct ListLock {
  bool held = false;
  explicit ListLock(uint64_t deadline = 0) noexcept {
    while (list_lock.test_and_set(std::memory_order_acquire)) {
      if (deadline) {
        const auto now = now_ns();
        if (!now || now >= deadline) return;
      }
    }
    held = true;
  }
  ~ListLock() {
    if (held) list_lock.clear(std::memory_order_release);
  }
};
bool admitted(unsigned thread) noexcept {
  for (auto* it = operations; it; it = it->next)
    if (it->thread == thread) return true;
  return false;
}
Error process_check() noexcept {
  const unsigned pid = current_pid();
  if (owner.load() == 0) {
    unsigned empty = 0;
    owner.compare_exchange_strong(empty, pid);
  }
  if (owner.load() != pid || phase.load() == YUKIPLT_C_FORK_REJECTED)
    return Error::Make(ErrorCode::kForkChildUnavailable);
  if (manual.load()) return Error::Make(ErrorCode::kInvalidArgument);
  return Error::Ok();
}
void wake() noexcept {
#if defined(__linux__)
  syscall(SYS_futex, &active, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
#endif
}
uint64_t now_ns() noexcept {
#if defined(__linux__)
  timespec t{};
  if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
  return static_cast<uint64_t>(t.tv_sec) * 1000000000 + static_cast<unsigned long>(t.tv_nsec);
#else
  return 1;
#endif
}
void prepare(void* backend) noexcept {
  const int saved = errno;
  const unsigned requested = static_cast<unsigned>(reinterpret_cast<uintptr_t>(backend));
  if (mode.load() != requested) return;
  const uint64_t start = now_ns();
  const uint64_t deadline = start + static_cast<uint64_t>(timeout_ms.load()) * 1000000;
  {
    ListLock lock(deadline);
    if (mode.load() != requested) {
      errno = saved;
      return;
    }
    unsigned local_reason = 0;
    if (!lock.held) {
      const unsigned previous = phase.exchange(YUKIPLT_C_FORK_DRAINING);
      unsigned zero = 0;
      if (cycle_backend.compare_exchange_strong(zero, requested)) {
        rejected_before_cycle.store(previous == YUKIPLT_C_FORK_REJECTED);
      }
      cycle_ready.store(false);
      local_reason = YUKIPLT_C_FORK_REASON_TIMEOUT;
    } else {
      ++in_flight_forks;
      if (in_flight_forks == 1) {
        const unsigned previous = phase.exchange(YUKIPLT_C_FORK_DRAINING);
        cycle_backend.store(requested);
        rejected_before_cycle.store(previous == YUKIPLT_C_FORK_REJECTED);
        cycle_reason.store(0);
        cycle_ready.store(false);
      } else {
        cycle_ready.store(false);
        local_reason = YUKIPLT_C_FORK_REASON_PROTOCOL;
      }
      const unsigned recorded_owner = owner.load();
      if (local_reason == 0) {
        if (recorded_owner != 0 && recorded_owner != current_pid()) {
          local_reason = YUKIPLT_C_FORK_REASON_PROTOCOL;
        } else if (configuring.load()) {
          local_reason = YUKIPLT_C_FORK_REASON_PROTOCOL;
        } else if (!start) {
          local_reason = YUKIPLT_C_FORK_REASON_TIMEOUT;
        } else if (rejected_before_cycle.load()) {
          local_reason = reason.load();
        } else if (admitted(current_thread())) {
          local_reason = YUKIPLT_C_FORK_REASON_REENTRY;
        }
      }
    }
    if (local_reason) cycle_reason.store(local_reason);
  }
#if defined(__linux__)
  while (!cycle_reason.load()) {
    unsigned count = active.load(std::memory_order_acquire);
    if (!count) break;
    const uint64_t now = now_ns();
    if (!now || now >= deadline) {
      cycle_reason.store(YUKIPLT_C_FORK_REASON_TIMEOUT);
      break;
    }
    const uint64_t remaining = deadline - now;
    timespec timeout{static_cast<time_t>(remaining / 1000000000),
                     static_cast<long>(remaining % 1000000000)};
    syscall(SYS_futex, &active, FUTEX_WAIT_PRIVATE, count, &timeout, nullptr, 0);
  }
#endif
  if (!cycle_reason.load() && !registry_fork_clean())
    cycle_reason.store(YUKIPLT_C_FORK_REASON_RECOVERY);
  {
    ListLock lock;
    if (cycle_backend.load() == requested && in_flight_forks == 1 && !cycle_reason.load()) {
      cycle_ready.store(true);
    } else {
      cycle_ready.store(false);
    }
    reason.store(cycle_reason.load());
  }
  errno = saved;
}
void parent(void* backend) noexcept {
  const int saved = errno;
  const unsigned requested = static_cast<unsigned>(reinterpret_cast<uintptr_t>(backend));
  {
    ListLock lock;
    if (cycle_backend.load() == requested) {
      if (in_flight_forks > 0) --in_flight_forks;
      if (in_flight_forks == 0) {
        cycle_ready.store(false);
        const bool was_rejected = rejected_before_cycle.load();
        if (!was_rejected) reason.store(0);
        // A rejected child stays rejected even if it attempts another fork.
        phase.store(was_rejected ? YUKIPLT_C_FORK_REJECTED : YUKIPLT_C_FORK_READY);
        cycle_backend.store(0);
      }
    }
  }
  errno = saved;
}
void child(void* backend) noexcept {
  const int saved = errno;
  const unsigned requested = static_cast<unsigned>(reinterpret_cast<uintptr_t>(backend));
  if (cycle_backend.load() == requested) {
    // Only fixed control storage is accessed, including on a failed drain.
    list_lock.clear(std::memory_order_release);
    control_lock.clear(std::memory_order_release);
    configuring.store(false);
    operations = nullptr;
    active.store(0);
    token_readers.store(0);
    in_flight_forks = 0;
    const bool ready = cycle_ready.load();
    cycle_ready.store(false);
    owner.store(current_pid());
    unsigned next = generation.load() + 1;
    unsigned child_reason = cycle_reason.load();
    if (!ready && !child_reason) child_reason = YUKIPLT_C_FORK_REASON_PROTOCOL;
    if (!next) child_reason = YUKIPLT_C_FORK_REASON_PROTOCOL;
    cycle_reason.store(child_reason);
    generation.store(next);
    reason.store(child_reason);
    phase.store(child_reason ? YUKIPLT_C_FORK_REJECTED : YUKIPLT_C_FORK_READY);
    cycle_backend.store(0);
  }
  errno = saved;
}
#if defined(__linux__)
void native_prepare() noexcept { prepare(reinterpret_cast<void*>(YUKIPLT_C_FORK_NATIVE)); }
void native_parent() noexcept { parent(reinterpret_cast<void*>(YUKIPLT_C_FORK_NATIVE)); }
void native_child() noexcept { child(reinterpret_cast<void*>(YUKIPLT_C_FORK_NATIVE)); }
#endif
struct Control {
  bool held = !control_lock.test_and_set(std::memory_order_acquire);
  ~Control() {
    if (held) control_lock.clear(std::memory_order_release);
  }
};
// Control changes close admission before inspecting the active set. Fast token
// readers have a separate barrier so deletion cannot race pthread_getspecific.
struct ConfigurationWindow {
  bool held = false;
  ConfigurationWindow() noexcept {
    ListLock lock;
    if (active.load() || phase.load() == YUKIPLT_C_FORK_DRAINING) return;
    configuring.store(true);
    held = true;
  }
  ~ConfigurationWindow() {
    if (held) configuring.store(false);
  }
};
Error pause_tokens() noexcept {
  tokens_enabled.store(false);
  const uint64_t deadline = now_ns() + static_cast<uint64_t>(timeout_ms.load()) * 1000000;
  while (token_readers.load()) {
    const auto now = now_ns();
    if (!now || now >= deadline) {
      tokens_enabled.store(true);
      return Error::Make(ErrorCode::kForkInProgress);
    }
  }
  return Error::Ok();
}
}  // namespace
OperationGuard::OperationGuard() noexcept {
  error_ = process_check();
  if (error_) return;
  if (thread_token()) return;
  if (phase.load() == YUKIPLT_C_FORK_DRAINING || configuring.load()) {
    error_ = Error::Make(ErrorCode::kForkInProgress);
    return;
  }
  thread = current_thread();
  ListLock lock;
  if (manual.load(std::memory_order_acquire)) {
    error_ = Error::Make(ErrorCode::kInvalidArgument);
    return;
  }
  if (admitted(thread)) return;
  if (phase.load() == YUKIPLT_C_FORK_DRAINING || configuring.load()) {
    error_ = Error::Make(ErrorCode::kForkInProgress);
    return;
  }
  if (active.load() == UINT_MAX) {
    error_ = Error::Make(ErrorCode::kOutOfBounds);
    return;
  }
#if defined(__linux__)
  if (tokens_enabled.load()) {
    int error = pthread_setspecific(token_key, this);
    if (error) {
      error_ = Error::Sys(ErrorCode::kOutOfMemory, error);
      return;
    }
  }
#endif
  next = operations;
  operations = this;
  owns_ = true;
  active.fetch_add(1, std::memory_order_release);
}
OperationGuard::~OperationGuard() {
  if (!owns_ || owner.load() != current_pid()) return;
  bool notify = false;
  {
    ListLock lock;
    auto** link = &operations;
    while (*link && *link != this) link = &(*link)->next;
    if (!*link) return;
#if defined(__linux__)
    if (tokens_enabled.load()) (void)pthread_setspecific(token_key, nullptr);
#endif
    *link = next;
    const unsigned previous = active.fetch_sub(1, std::memory_order_release);
    // prepare either observes zero after taking this lock or receives the final wake.
    notify = previous == 1 && phase.load() == YUKIPLT_C_FORK_DRAINING;
  }
  if (notify) wake();
}
Error process_entry() noexcept {
  if (auto e = process_check()) return e;
  if ((phase.load() == YUKIPLT_C_FORK_DRAINING || configuring.load()) && !thread_token())
    return Error::Make(ErrorCode::kForkInProgress);
  return Error::Ok();
}
}  // namespace yukiplt::detail

namespace yukiplt {
Error enable_atfork(const ForkConfig& input) noexcept {
  using namespace detail;
  Control control;
  if (!control.held) return Error::Make(ErrorCode::kForkInProgress);
  if (auto e = process_entry()) return e;
  if (input.struct_size != sizeof(input) ||
      (input.mode != YUKIPLT_C_FORK_NATIVE && input.mode != YUKIPLT_C_FORK_HOST_DISPATCHER) ||
      (input.mode == YUKIPLT_C_FORK_HOST_DISPATCHER &&
       (!input.subscribe || !input.unsubscribe_and_drain)))
    return Error::Make(ErrorCode::kInvalidArgument);
  ForkConfig next = input;
  if (!next.timeout_ms) next.timeout_ms = 5000;
  if (mode.load()) {
    return configuration.mode == next.mode && configuration.timeout_ms == next.timeout_ms &&
                   configuration.context == next.context &&
                   configuration.subscribe == next.subscribe &&
                   configuration.unsubscribe_and_drain == next.unsubscribe_and_drain
               ? Error::Ok()
               : Error::Make(ErrorCode::kInvalidArgument);
  }
  ConfigurationWindow window;
  if (!window.held) return Error::Make(ErrorCode::kForkInProgress);
  if (auto e = initialize_c_store()) return e;
  (void)op_mutex();
  const bool ready = registry_ready();
  if (!page_size() || !ready) return Error::Make(ErrorCode::kUnsupportedFormat);
  configuration = next;
  timeout_ms.store(next.timeout_ms);
  int error = 0;
#if defined(__linux__)
  error = pthread_key_create(&token_key, nullptr);
  if (error) return Error::Sys(ErrorCode::kOutOfMemory, error);
#endif
  struct RegistrationRollback {
    bool committed = false;
    ~RegistrationRollback() {
      if (committed) return;
      mode.store(0);
#if defined(__linux__)
      (void)pthread_key_delete(token_key);
#endif
    }
  } registration;
  // A selected callback must repair child control state even before enable returns.
  mode.store(next.mode);
  if (next.mode == YUKIPLT_C_FORK_NATIVE) {
#if defined(__linux__)
    if (!native_registered) {
      error = pthread_atfork(native_prepare, native_parent, native_child);
      if (!error) native_registered = true;
    }
#else
    return Error::Make(ErrorCode::kUnsupportedFormat);
#endif
  } else {
    yukiplt_c_fork_callbacks callbacks{prepare, parent, child,
                                       reinterpret_cast<void*>(YUKIPLT_C_FORK_HOST_DISPATCHER)};
    if (Error e = subscribe_dispatcher(next, callbacks, subscription)) return e;
  }
  if (error) return Error::Sys(ErrorCode::kInvalidArgument, error);
#if defined(__linux__)
  tokens_enabled.store(true);
#endif
  registration.committed = true;
  return Error::Ok();
}
Error disable_atfork() noexcept {
  using namespace detail;
  Control control;
  if (!control.held || phase.load() == YUKIPLT_C_FORK_DRAINING)
    return Error::Make(ErrorCode::kForkInProgress);
  const unsigned pid = current_pid();
  if (owner.load() == 0) {
    unsigned empty = 0;
    owner.compare_exchange_strong(empty, pid);
  }
  if (owner.load() != pid) return Error::Make(ErrorCode::kForkChildUnavailable);
  if (manual.load()) return Error::Make(ErrorCode::kInvalidArgument);
  if (!mode.load()) return Error::Ok();
  ConfigurationWindow window;
  if (!window.held) return Error::Make(ErrorCode::kForkInProgress);
  if (auto e = pause_tokens()) return e;
  struct ResumeTokens {
    bool removed = false;
    ~ResumeTokens() {
      if (!removed) tokens_enabled.store(true);
    }
  } resume;
  {
    ListLock lock;
    if (phase.load() == YUKIPLT_C_FORK_DRAINING) return Error::Make(ErrorCode::kForkInProgress);
  }
  if (mode.load() == YUKIPLT_C_FORK_HOST_DISPATCHER) {
    if (Error e = unsubscribe_dispatcher(configuration, subscription)) return e;
    subscription = 0;
  }
  {
    ListLock lock;
    mode.store(0);
  }
#if defined(__linux__)
  (void)pthread_key_delete(token_key);
#endif
  resume.removed = true;
  return Error::Ok();
}
Error fork_status(ForkStatus& out) noexcept {
  if (out.struct_size != sizeof(out)) return Error::Make(ErrorCode::kInvalidArgument);
  out.mode = detail::mode.load();
  out.phase = detail::phase.load();
  out.reason = detail::reason.load();
  out.pid = detail::current_pid();
  out.generation = detail::generation.load();
  if (detail::owner.load() && detail::owner.load() != out.pid) {
    out.phase = YUKIPLT_C_FORK_REJECTED;
    out.reason = YUKIPLT_C_FORK_REASON_PROTOCOL;
  }
  return Error::Ok();
}
Error prepare_fork() noexcept {
  using namespace detail;
  Control control;
  if (!control.held) return Error::Make(ErrorCode::kForkInProgress);
  if (mode.load()) return Error::Make(ErrorCode::kInvalidArgument);
  if (auto e = process_entry()) return e;
  ConfigurationWindow window;
  if (!window.held) return Error::Make(ErrorCode::kForkInProgress);
  if (auto e = initialize_c_store()) return e;
  CheckedLock lock(op_mutex());
  if (Error e = lock.error()) return e;
  const bool ready = registry_ready();
  if (!page_size() || !ready) return Error::Make(ErrorCode::kUnsupportedFormat);
  if (!registry_fork_clean()) return Error::Make(ErrorCode::kIndeterminate);
  manual.store(true, std::memory_order_release);
  return Error::Ok();
}
Error after_fork_parent() noexcept {
  using namespace detail;
  Control control;
  if (!control.held) return Error::Make(ErrorCode::kForkInProgress);
  ListLock lock;
  if (mode.load() || !manual.load() || owner.load() != current_pid())
    return Error::Make(ErrorCode::kInvalidArgument);
  manual.store(false, std::memory_order_release);
  return Error::Ok();
}
Error after_fork_child() noexcept {
  using namespace detail;
  if (mode.load() || !manual.load() || owner.load() == current_pid())
    return Error::Make(ErrorCode::kInvalidArgument);
  list_lock.clear(std::memory_order_release);
  control_lock.clear(std::memory_order_release);
  configuring.store(false);
  operations = nullptr;
  active.store(0);
  owner.store(current_pid());
  manual.store(false, std::memory_order_release);
  return Error::Ok();
}
}  // namespace yukiplt
extern "C" {
yukiplt_c_error yukiplt_c_enable_atfork(const yukiplt_c_fork_config* config) noexcept {
  const auto e = config ? yukiplt::enable_atfork(*config)
                        : yukiplt::Error::Make(yukiplt::ErrorCode::kNullPointer);
  return {static_cast<uint32_t>(e.code), e.sys_errno};
}
yukiplt_c_error yukiplt_c_disable_atfork() noexcept {
  const auto e = yukiplt::disable_atfork();
  return {static_cast<uint32_t>(e.code), e.sys_errno};
}
yukiplt_c_error yukiplt_c_get_fork_status(yukiplt_c_fork_status* status) noexcept {
  const auto e = status ? yukiplt::fork_status(*status)
                        : yukiplt::Error::Make(yukiplt::ErrorCode::kNullPointer);
  return {static_cast<uint32_t>(e.code), e.sys_errno};
}
}
