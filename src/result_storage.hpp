// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_RESULT_STORAGE_HPP_
#define YUKIPLT_RESULT_STORAGE_HPP_

#include <string_view>
#include <type_traits>
#include <utility>

#include "common.hpp"

namespace yukiplt::detail {
// Standalone SDK results keep their STL owners. The SDK boundary contains
// exceptions from those operations. Embedded callers receive errors directly.
inline Error assign_text(ResultText& output, std::string_view text) noexcept(kCheckedResults) {
#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
  return small_vec_error(output.try_assign(text));
#else
  output.assign(text);
  return {};
#endif
}

inline Result<NamedImage> own_image(const ImageView& image,
                                    std::string_view path) noexcept(kCheckedResults) {
  NamedImage result{image, {}};
  if (Error e = assign_text(result.path, path)) return e;
  return result;
}

template <typename T>
Error reserve_rows(ResultRows<T>& rows, size_t count) noexcept(kCheckedResults) {
  if constexpr (kCheckedResults) {
    return small_vec_error(rows.try_reserve(count));
  } else {
    rows.reserve(count);
    return {};
  }
}

template <typename T>
Error append_row(ResultRows<T>& rows,
                 typename ResultRows<T>::value_type&& row) noexcept(kCheckedResults) {
  if constexpr (kCheckedResults) {
    return small_vec_error(rows.try_push_back(std::move(row)));
  } else {
    rows.push_back(std::move(row));
    return {};
  }
}

// Per-request errors are consumed in caller order. Storage failures abort
// the entire batch immediately, even if earlier rows are already available.
template <typename T>
class ResultBatch {
 public:
  [[nodiscard]] Error reserve(size_t count) noexcept(kCheckedResults) {
    return reserve_rows(rows_, count);
  }

  [[nodiscard]] Error append(Result<T>&& row) noexcept(kCheckedResults) {
    if (!failure_) failure_ = row ? append_row(rows_, std::move(row)) : row.error();
    return failure_;
  }

  Result<ResultRows<Result<T>>> finish(Error request_error) && noexcept(kCheckedResults) {
    if (failure_) return failure_;
    if (request_error) {
      if (auto e = append_row(rows_, Result<T>(request_error))) return e;
    }
    return std::move(rows_);
  }

 private:
  ResultRows<Result<T>> rows_;
  Error failure_{};
};

template <bool HostCallback = false, typename F>
auto contain_sdk_errors(F&& operation, CauseContext* cause = nullptr) noexcept
    -> decltype(operation()) {
#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
  (void)cause;
  return operation();
#else
  try {
    return operation();
  } catch (...) {
    constexpr auto origin =
        HostCallback ? ExceptionOrigin::kHostCallback : ExceptionOrigin::kInternal;
    const Error error = current_exception_error(origin, cause);
    if constexpr (std::is_same_v<decltype(operation()), HookResult>) {
      return HookResult{error, {}};
    } else {
      return error;
    }
  }
#endif
}
}  // namespace yukiplt::detail

#endif  // YUKIPLT_RESULT_STORAGE_HPP_
