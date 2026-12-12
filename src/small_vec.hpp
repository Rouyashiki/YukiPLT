// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_SMALL_VEC_HPP_
#define YUKIPLT_SMALL_VEC_HPP_

#include "yukiplt/detail/checked_array.hpp"

namespace yukiplt::detail {

template <typename T, std::size_t N = 8>
using SmallVec = SmallVecStorage<T, N, SmallVecNoExceptions>;

}  // namespace yukiplt::detail

#endif  // YUKIPLT_SMALL_VEC_HPP_
