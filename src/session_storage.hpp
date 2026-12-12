// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SESSION_STORAGE_HPP_
#define YUKIPLT_SESSION_STORAGE_HPP_

#include <type_traits>
#include <utility>

#include "imports.hpp"
#include "result_storage.hpp"
#include "session_groups.hpp"

namespace yukiplt::detail {

// Plans retain their own strings. Assemble a separate set of rows so a failed
// copy leaves both the plan and the caller's existing outputs untouched.
template <typename Target, typename Row, typename Group>
[[nodiscard]] Error copy_session_rows(const ResultRows<Target>& input,
                                      const ResultRows<ResultText>& paths, ResultRows<Row>& rows,
                                      ResultRows<Group>& groups,
                                      ResultRows<ResultText>& names) noexcept {
  return contain_sdk_errors([&]() noexcept(kCheckedResults) -> Error {
    ResultRows<Row> pending;
    ResultRows<Group> images;
    ResultRows<ResultText> copies;
    if (Error e = reserve_rows(pending, input.size())) return e;
    OperationImages order;
    if (Error e = order.prepare(input.size(), [&](size_t i) noexcept { return input[i].image; }))
      return e;
    for (const auto& target : input) {
      const size_t index = pending.size();
      size_t group = order.enabled() ? order.group(index) : 0;
      if (!order.enabled())
        for (; group < images.size(); ++group)
          if (same_image(images[group].image, target.image)) break;
      if (group == images.size()) {
        Group result;
        result.image = target.image;
        if (Error e = append_row(images, std::move(result))) return e;
        ResultText path;
        if (index < paths.size()) {
          if (Error e = assign_text(path, paths[index])) return e;
        }
        if (Error e = append_row(copies, std::move(path))) return e;
      }
      if (Error e = append_row(images[group].target_indices, pending.size())) return e;
      auto selected = own_import(borrow_import(target.selected));
      if (!selected) return selected.error();
      Row row{};
      row.target.image = target.image;
      row.target.selected = std::move(selected.value());
      row.target.replacement = target.replacement;
      row.target.out_original = target.out_original;
      if constexpr (std::is_same_v<Target, FunctionPlannedTarget>) {
        row.target.require_current = target.require_current;
        row.target.expected_current = target.expected_current;
      }
      if (Error e = append_row(pending, std::move(row))) return e;
    }
    rows = std::move(pending);
    groups = std::move(images);
    names = std::move(copies);
    return Error::Ok();
  });
}

}  // namespace yukiplt::detail
#endif  // YUKIPLT_SESSION_STORAGE_HPP_
