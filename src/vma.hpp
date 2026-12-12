// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_VMA_HPP_
#define YUKIPLT_VMA_HPP_

#include <cstddef>
#include <cstdint>

namespace yukiplt::detail {
/// One virtual memory area, as reported by /proc/self/maps.
struct VmaInfo {
  uintptr_t begin = 0;
  uintptr_t end = 0;        ///< Exclusive.
  bool readable = false;    ///< 'r'
  bool writable = false;    ///< 'w'
  bool executable = false;  ///< 'x'
  bool shared = false;      ///< 's' (true) vs private 'p' (false).
};

/// Parse a single /proc/self/maps line, reading only the address range and
/// permission field.  `line` need not be NUL-terminated; `len` bounds it.
///
/// Returns false if the line does not begin with a well-formed
/// "begin-end rwxp" prefix.  This parser performs no I/O.
bool parse_maps_line(const char* line, size_t len, VmaInfo& out) noexcept;

/// Get the runtime page size (cached after first call).  Returns 0 if the
/// system reports a value that is not a non-zero power of two.
size_t page_size() noexcept;
}  // namespace yukiplt::detail

#endif  // YUKIPLT_VMA_HPP_
