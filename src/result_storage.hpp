// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_RESULT_STORAGE_HPP_
#define YUKIPLT_RESULT_STORAGE_HPP_

#include <string_view>
#include <type_traits>
#include <utility>

#include "common.hpp"

namespace yukiplt::detail {
inline Error assign_text(ResultText& output, std::string_view text) noexcept {
  return small_vec_error(output.try_assign(text));
}

inline Result<NamedImage> own_image(const ImageView& image, std::string_view path) noexcept {
  NamedImage result{image, {}};
  if (Error e = assign_text(result.path, path)) return e;
  return result;
}

template <typename T>
Error reserve_rows(ResultRows<T>& rows, size_t count) noexcept {
  return small_vec_error(rows.try_reserve(count));
}

template <typename T>
Error append_row(ResultRows<T>& rows, typename ResultRows<T>::value_type&& row) noexcept {
  return small_vec_error(rows.try_push_back(std::move(row)));
}

// Per-request errors are consumed in caller order. Storage failures abort
// the entire batch immediately, even if earlier rows are already available.
template <typename T>
class ResultBatch {
 public:
  [[nodiscard]] Error reserve(size_t count) noexcept { return reserve_rows(rows_, count); }

  [[nodiscard]] Error append(Result<T>&& row) noexcept {
    if (!failure_) failure_ = row ? append_row(rows_, std::move(row)) : row.error();
    return failure_;
  }

  Result<ResultRows<Result<T>>> finish(Error request_error) && noexcept {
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

template <typename F>
auto checked_call(F&& operation) noexcept -> decltype(operation()) {
  static_assert(std::is_nothrow_invocable_v<F&>);
  return operation();
}
}  // namespace yukiplt::detail

#endif  // YUKIPLT_RESULT_STORAGE_HPP_
