// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_C_METADATA_ROWS_HPP_
#define YUKIPLT_C_METADATA_ROWS_HPP_

#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include "yukiplt.h"
#include "yukiplt.hpp"

namespace yukiplt::detail::c_objects {

// Own single results inline and transfer batch storage with its allocation.
using ImageRows = std::variant<NamedImage, std::vector<NamedImage>>;
using ImportRows = std::variant<ImportSnapshot, VersionedImportSnapshot, FunctionImportSnapshot,
                                VersionedImport, FunctionImport>;
Error save_rows(const std::vector<RuleBinding>&, yukiplt_c_bindings*) noexcept;
Error save_rows(ImageRows&&, yukiplt_c_image_list*) noexcept;
Error save_rows(ImportRows&&, yukiplt_c_import_snapshot*) noexcept;
Error save_rows(std::vector<FunctionCandidate>&&, yukiplt_c_candidates*) noexcept;

template <typename T, typename Handle>
Error save(Result<T>&& result, Handle* out) noexcept {
  static_assert(std::is_nothrow_move_constructible_v<T>);
  static_assert(noexcept(save_rows(std::declval<T&&>(), out)));
  if (!result) return result.error();
  return save_rows(std::move(result.value()), out);
}

}  // namespace yukiplt::detail::c_objects

#endif  // YUKIPLT_C_METADATA_ROWS_HPP_
