// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "maps_cache.hpp"

#if defined(__cpp_exceptions)
#error "The maps snapshot parser must be compiled with -fno-exceptions"
#endif

#include <algorithm>
#include <charconv>
#include <utility>

namespace yukiplt::detail {
namespace {

/// Parse a lowercase hex run starting at s[i] (bounded by len) into `out`.
/// Advances i.  Returns false if no hex digit is present or the value would
/// overflow uintptr_t.
bool parse_hex(const char* s, size_t len, size_t& i, uintptr_t& out) noexcept {
  if (i >= len) return false;
  uintptr_t value = 0;
  size_t digits = 0;
  for (; i < len; ++i) {
    char c = s[i];
    unsigned d;
    if (c >= '0' && c <= '9') {
      d = static_cast<unsigned>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      d = static_cast<unsigned>(c - 'a' + 10);
    } else {
      break;
    }
    // value = value * 16 + d, with overflow check.
    if (digits == sizeof(uintptr_t) * 2 || value > (~uintptr_t(0) >> 4)) return false;
    value <<= 4;
    value |= d;
    ++digits;
  }
  if (digits == 0) return false;
  out = value;
  return true;
}

}  // namespace

bool parse_maps_line(const char* line, size_t len, VmaInfo& out) noexcept {
  // Expected prefix: "<begin>-<end> <perms> ..." e.g.
  //   7f8a1c00000-7f8a1c01000 r--p 00000000 00:00 0  [stack]
  size_t i = 0;
  VmaInfo info;

  if (!parse_hex(line, len, i, info.begin)) return false;
  if (i >= len || line[i] != '-') return false;
  ++i;  // skip '-'
  if (!parse_hex(line, len, i, info.end)) return false;
  if (i >= len || line[i] != ' ') return false;
  ++i;  // skip ' '

  // Permission field is exactly four characters: r/w/x/- then p/s.
  if (i + 4 > len) return false;
  char r = line[i + 0];
  char w = line[i + 1];
  char x = line[i + 2];
  char p = line[i + 3];
  if (r != 'r' && r != '-') return false;
  if (w != 'w' && w != '-') return false;
  if (x != 'x' && x != '-') return false;
  if (p != 'p' && p != 's') return false;

  if (info.end <= info.begin) return false;

  info.readable = (r == 'r');
  info.writable = (w == 'w');
  info.executable = (x == 'x');
  info.shared = (p == 's');
  out = info;
  return true;
}

Error MapsCacheState::remember_page(uintptr_t page, const VmaInfo& vma) noexcept {
  if (pages.find(page) != pages.end()) return Error::Ok();
  if (!has_page_capacity(mappings.size(), pages.size()))
    return Error::Make(ErrorCode::kOutOfBounds);
  if (!pages.try_emplace(page, CachedPage{vma, false, false}))
    return Error::Make(ErrorCode::kOutOfMemory);
  return Error::Ok();
}
Error MapsCacheState::lookup(uintptr_t page, VmaInfo& out, bool baseline,
                             bool allow_unknown) const noexcept {
  if (invalid || page_size == 0) return Error::Make(ErrorCode::kInvalidArgument);
  if (!baseline) {
    auto found = pages.find(page);
    if (found != pages.end()) {
      if (found->second.invalid || (found->second.unknown && !allow_unknown))
        return Error::Make(ErrorCode::kInvalidArgument);
      out = found->second.vma;
      return Error::Ok();
    }
  }
  auto it = std::upper_bound(mappings.begin(), mappings.end(), page,
                             [](uintptr_t p, const VmaInfo& v) { return p < v.begin; });
  if (it == mappings.begin()) return Error::Make(ErrorCode::kOutOfBounds);
  --it;
  uintptr_t end;
  if (!safe_add(page, page_size, end)) return Error::Make(ErrorCode::kIntegerOverflow);
  if (end > it->end) return Error::Make(ErrorCode::kOutOfBounds);
  out = *it;
  return Error::Ok();
}

Error MapsCacheState::replace_from(MapsCacheState& next) noexcept {
  // Existing handles retain this stable state object. Prepare the new index
  // entirely in the unpublished snapshot before swapping either container.
  for (const auto& entry : pages) {
    VmaInfo vma;
    if (!next.lookup(entry.first, vma)) {
      if (Error e = next.remember_page(entry.first, vma)) return e;
    }
  }
  std::swap(mappings, next.mappings);
  pages.swap(next.pages);
  page_size = next.page_size;
  invalid = false;
  return Error::Ok();
}

namespace {
constexpr size_t kMapsRecords = 1u << 20;
bool parse_number(const char*& cursor, const char* end, int base, char separator) noexcept {
  uint64_t value = 0;
  auto result = std::from_chars(cursor, end, value, base);
  if (result.ec != std::errc{}) return false;
  cursor = result.ptr;
  if (cursor == end) return separator == '\0';
  if (*cursor != (separator == '\0' ? ' ' : separator)) return false;
  ++cursor;
  if (separator == ' ') {
    while (cursor != end && *cursor == ' ') ++cursor;
  }
  return true;
}
bool valid_maps_suffix(const char* cursor, const char* end) noexcept {
  if (cursor == end || *cursor != ' ') return false;
  ++cursor;
  return parse_number(cursor, end, 16, ' ') && parse_number(cursor, end, 16, ':') &&
         parse_number(cursor, end, 16, ' ') && parse_number(cursor, end, 10, '\0');
}
}  // namespace

Error SnapshotParser::line(const char* text, size_t length) noexcept {
  if (!result_.page_size) {
    result_.page_size = page_size();
    if (!result_.page_size) return Error::Make(ErrorCode::kUnsupportedFormat);
  }
  VmaInfo vma;
  size_t permission = 0;
  while (permission < length && text[permission] != ' ') ++permission;
  if (permission + 5 >= length || !valid_maps_suffix(text + permission + 5, text + length))
    return Error::Make(ErrorCode::kVmaUnavailable);
  if (!parse_maps_line(text, length, vma) || ((vma.begin | vma.end) & (result_.page_size - 1)) != 0)
    return Error::Make(ErrorCode::kVmaUnavailable);
  if (vma.begin < previous_) {
    non_monotonic_ = true;
    return Error::Make(ErrorCode::kVmaUnavailable);
  }
  if (result_.mappings.size() >= kMapsRecords ||
      result_.mappings.size() >= SnapshotText::kMaxBytes / sizeof(VmaInfo))
    return Error::Make(ErrorCode::kOutOfBounds);
  if (Error e = small_vec_error(result_.mappings.try_push_back(vma))) return e;
  previous_ = vma.end;
  return Error::Ok();
}
}  // namespace yukiplt::detail
