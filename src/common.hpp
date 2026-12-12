// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_COMMON_HPP_
#define YUKIPLT_COMMON_HPP_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#if defined(__cpp_exceptions)
#include <stdexcept>
#endif
#include <type_traits>
#include <utility>

#include "small_vec.hpp"
#include "yukiplt.hpp"

namespace yukiplt::detail {
inline Error small_vec_error(SmallVecStatus status) noexcept {
  if (status == SmallVecStatus::kOk) return Error::Ok();
  return Error::Make(status == SmallVecStatus::kOutOfMemory ? ErrorCode::kOutOfMemory
                                                            : ErrorCode::kIntegerOverflow);
}

Error process_entry() noexcept;
// Stack-owned admission. A nested operation borrows the active thread's lease.
class AdmittedOperation;
class OperationGuard {
 public:
  OperationGuard() noexcept;
  ~OperationGuard();
  OperationGuard(const OperationGuard&) = delete;
  OperationGuard& operator=(const OperationGuard&) = delete;
  Error error() const noexcept { return error_; }
  AdmittedOperation context() const noexcept;
  OperationGuard* next = nullptr;
  unsigned thread = 0;

 private:
  Error error_;
  bool owns_ = false;
};

// A borrowed lexical proof for direct internal calls; never retain it or pass
// it across a host callback or process transition.
class AdmittedOperation {
 public:
  Error error() const noexcept { return guard_.error(); }

 private:
  friend class OperationGuard;
  explicit AdmittedOperation(const OperationGuard& guard) noexcept : guard_(guard) {}
  const OperationGuard& guard_;
};
inline AdmittedOperation OperationGuard::context() const noexcept {
  return AdmittedOperation(*this);
}
Error query_recovery_admitted(const AdmittedOperation&, const HookHandle&, RecoveryDiagnostic*,
                              ResidualPage*, size_t);

// Admission failure diagnostics use only caller-owned scalar storage.
inline void admission_diagnostic(OperationDiagnostic* out, Error error) noexcept {
  if (!out) return;
  *out = {};
  out->stage = OperationStage::kPrepare;
  out->cause = ErrorCause::kForkProtocol;
  out->error = error;
}
inline void admission_diagnostic(RecoveryDiagnostic* out, Error error) noexcept {
  if (!out) return;
  *out = {};
  out->stage = OperationStage::kPrepare;
  out->error = error;
}
inline void admission_diagnostic(yukiplt_c_operation_diagnostic* out, Error error) noexcept {
  if (!out || out->struct_size != sizeof(*out)) return;
  *out = {};
  out->struct_size = sizeof(*out);
  out->stage = YUKIPLT_C_STAGE_PREPARE;
  out->cause = YUKIPLT_C_CAUSE_FORK_PROTOCOL;
  out->error = {static_cast<uint32_t>(error.code), error.sys_errno};
}
inline void admission_diagnostic(yukiplt_c_recovery_diagnostic* out, Error error) noexcept {
  if (!out) return;
  *out = {};
  out->stage = YUKIPLT_C_STAGE_PREPARE;
  out->error = {static_cast<uint32_t>(error.code), error.sys_errno};
}

/// Unsigned addition with overflow detection.
/// Returns false on overflow; result is undefined on overflow.
inline bool safe_add(uintptr_t a, uintptr_t b, uintptr_t& result) noexcept {
  result = a + b;
  return result >= a;
}

inline bool safe_mul(uintptr_t a, uintptr_t b, uintptr_t& result) noexcept {
  if (b != 0 && a > std::numeric_limits<uintptr_t>::max() / b) return false;
  result = a * b;
  return true;
}

inline bool narrow_address(uint64_t value, uintptr_t& result) noexcept {
  if (value > std::numeric_limits<uintptr_t>::max()) return false;
  result = static_cast<uintptr_t>(value);
  return true;
}

/// Read an unsigned dynamic-tag value without sign-extending Linux/Bionic's
/// signed Elf32_Sword `Elf32_Dyn::d_un.d_val` into `uint64_t`.
inline uint64_t dyn_uval(const NativeElfDyn& entry) noexcept {
  return static_cast<uint64_t>(
      static_cast<std::make_unsigned_t<decltype(entry.d_un.d_val)>>(entry.d_un.d_val));
}

/// Resolve an ELF link-time virtual address against `load_bias` anchored at
/// `min_vaddr`, rejecting true underflow below 0 or overflow above UINTPTR_MAX.
inline bool resolve_vaddr(uintptr_t load_bias, uintptr_t min_vaddr, uintptr_t vaddr,
                          uintptr_t& result) noexcept {
  const uintptr_t base0 = load_bias + min_vaddr;
  if (vaddr >= min_vaddr) return safe_add(base0, vaddr - min_vaddr, result);
  const uintptr_t below = min_vaddr - vaddr;
  if (below > base0) return false;
  result = base0 - below;
  return true;
}

// Inline process state without exit-time destruction; late handles and threads
// must not access a destroyed Registry or operation mutex.
template <typename T>
class NoDestructor {
 public:
  template <typename... Args>
  explicit NoDestructor(Args&&... args) {
    new (storage_) T(std::forward<Args>(args)...);
  }

  NoDestructor(const NoDestructor&) = delete;
  NoDestructor& operator=(const NoDestructor&) = delete;

  [[nodiscard]] T& get() noexcept { return *std::launder(reinterpret_cast<T*>(storage_)); }

 private:
  alignas(T) unsigned char storage_[sizeof(T)];
};

struct CauseContext {
  ErrorCause value = ErrorCause::kNone;
};

inline void note_cause(ErrorCause value, CauseContext* cause = nullptr) noexcept {
  if (cause != nullptr) cause->value = value;
}

inline Error with_cause(Error error, ErrorCause value, CauseContext* cause = nullptr) noexcept {
  note_cause(value, cause);
  return error;
}

/// The cause to report for a final `error`: the noted cause when it is one of
/// the causes `error.code` can have, otherwise the code's default cause.
ErrorCause resolve_cause(const Error& error, ErrorCause noted) noexcept;

#if defined(__cpp_exceptions)
// Map contained exceptions: bad_alloc to OutOfMemory, length_error to
// IntegerOverflow, others to UnsupportedFormat with InternalException.
// Host callbacks use OutOfMemory or UnsupportedFormat with HostCallback.

enum class ExceptionOrigin { kInternal, kHostCallback };

/// Map the exception currently being handled.  Call only inside a catch block.
inline Error current_exception_error(ExceptionOrigin origin = ExceptionOrigin::kInternal,
                                     CauseContext* cause = nullptr) noexcept {
  try {
    throw;
  } catch (const std::bad_alloc&) {
    const auto error = Error::Make(ErrorCode::kOutOfMemory);
    return origin == ExceptionOrigin::kHostCallback
               ? with_cause(error, ErrorCause::kHostCallback, cause)
               : error;
  } catch (const std::length_error&) {
    if (origin == ExceptionOrigin::kHostCallback)
      return with_cause(Error::Make(ErrorCode::kUnsupportedFormat), ErrorCause::kHostCallback,
                        cause);
    return Error::Make(ErrorCode::kIntegerOverflow);
  } catch (...) {
    return with_cause(Error::Make(ErrorCode::kUnsupportedFormat),
                      origin == ExceptionOrigin::kHostCallback ? ErrorCause::kHostCallback
                                                               : ErrorCause::kInternalException,
                      cause);
  }
}

#endif  // defined(__cpp_exceptions)

// Per-operation work limits, shared across selected sources and candidate images.
// Bytes count cumulative logical records/index payloads/text copied, including
// temporaries. Container slack, allocator overhead and host callbacks are not an
// RSS limit. No refund: a released temporary must not grant unlimited new work.
struct ScanBudget {
  size_t relocations = size_t{1} << 22;
  size_t bytes = size_t{64} << 20;
  CauseContext* cause = nullptr;

  Error take_records(size_t count) noexcept {
    if (count > relocations)
      return with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget, cause);
    relocations -= count;
    return Error::Ok();
  }
  Error take_bytes(size_t count) noexcept {
    if (count > bytes)
      return with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget, cause);
    bytes -= count;
    return Error::Ok();
  }
  template <typename T>
  Error take_objects(size_t count) noexcept {
    if (count > bytes / sizeof(T))
      return with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget, cause);
    return take_bytes(count * sizeof(T));
  }
};
}  // namespace yukiplt::detail

#endif  // YUKIPLT_COMMON_HPP_
