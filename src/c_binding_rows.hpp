// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_C_BINDING_ROWS_HPP_
#define YUKIPLT_C_BINDING_ROWS_HPP_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include "c_api.hpp"
#include "small_vec.hpp"

namespace yukiplt::detail::c_copy {

class BindingRows {
 public:
  [[nodiscard]] Error assign(const ResultRows<RuleBinding>& bindings) noexcept {
    size_t bytes = 0;
    for (const auto& binding : bindings) {
      if (!append_size(bytes, binding.path)) return Error::Make(ErrorCode::kIntegerOverflow);
    }
    if (bytes > text_.max_size()) return Error::Make(ErrorCode::kIntegerOverflow);

    // Offsets refer to this snapshot's own text pool. Commit both buffers together.
    BindingRows next;
    if (auto e = small_vec_error(next.rows_.try_resize(bindings.size()))) return e;
    if (auto e = small_vec_error(next.text_.try_resize(bytes))) return e;
    size_t offset = 0;
    size_t index = 0;
    for (const auto& b : bindings) {
      next.rows_[index++] = {b.rule_id,
                             c_objects::image(b.image),
                             copy_text(b.path, next.text_.data(), offset),
                             b.original_index,
                             static_cast<uint32_t>(b.state),
                             c_objects::converted(b.error),
                             slot_report(b.install_report),
                             slot_report(b.restore_report)};
    }
    *this = std::move(next);
    return Error::Ok();
  }

  [[nodiscard]] Error copy(yukiplt_c_binding_record* rows, size_t capacity, char* text,
                           size_t text_capacity, size_t* required_count,
                           size_t* required_text) const noexcept {
    bool sizes_only = false;
    if (auto e = buffers(rows_.size(), text_.size(), rows, capacity, text, text_capacity,
                         required_count, required_text, sizes_only))
      return e;
    if (sizes_only || rows_.empty()) return Error::Ok();
    if (!rows || !text) return Error::Make(ErrorCode::kOutOfBounds);
    std::memcpy(rows, rows_.data(), rows_.size() * sizeof(*rows));
    std::memcpy(text, text_.data(), text_.size());
    return Error::Ok();
  }

 private:
  static yukiplt_c_slot_report slot_report(const SlotReport& r) noexcept {
    return {r.address, r.value_before, r.value_observed, static_cast<uint32_t>(r.status)};
  }

  CheckedSmallVec<yukiplt_c_binding_record, 0> rows_;
  CheckedSmallVec<char, 0> text_;
};

}  // namespace yukiplt::detail::c_copy

#endif  // YUKIPLT_C_BINDING_ROWS_HPP_
