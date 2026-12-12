// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "snapshot_text.hpp"

#include <algorithm>
#include <cassert>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <utility>

#include "maps_cache.hpp"

namespace {
int fail_after = -1;
}  // namespace

void* operator new(std::size_t n, const std::nothrow_t&) noexcept {
  if (fail_after == 0) return nullptr;
  if (fail_after > 0) --fail_after;
  return ::operator new(n);
}

namespace {
using yukiplt::Error;
using yukiplt::ErrorCode;
using yukiplt::detail::small_vec_error;
using yukiplt::detail::SnapshotText;
using Records = decltype(yukiplt::detail::MapsCacheState::mappings);

// Compare complete lines without retaining borrowed fragments. Store synthetic
// ordinals and lengths, so these tests need no live mappings or runtime services.
struct Lines {
  std::string_view remaining;
  Records records;

  Error line(const char* text, size_t length) noexcept {
    auto end = remaining.find('\n');
    assert(std::string_view(text, length) == remaining.substr(0, end));
    yukiplt::detail::VmaInfo record{};
    record.begin = records.size();
    record.end = length;
    if (Error error = small_vec_error(records.try_push_back(record))) return error;
    remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
    return Error::Ok();
  }
};

Error split(std::string_view input, size_t chunk, Lines& out) {
  SnapshotText parser;
  while (!input.empty()) {
    const auto size = std::min(input.size(), chunk);
    if (Error e = parser.feed(input.data(), size, out)) return e;
    input.remove_prefix(size);
  }
  return parser.finish(out);
}

void check_chunks() {
  const std::string input = "one\n\n" + std::string(511, 'x') + "\nlast";
  for (size_t chunk = 1; chunk <= input.size(); ++chunk) {
    Lines out{input, {}};
    assert(split(input, chunk, out).ok());
    assert(out.remaining.empty() && out.records.size() == 4);
    assert(out.records[0].end == 3 && out.records[1].end == 0 && out.records[2].end == 511 &&
           out.records[3].end == 4);
  }
  std::string one_line(4096, 'w');
  one_line += '\n';
  Lines out{one_line, {}};
  assert(small_vec_error(out.records.try_reserve(1)).ok());
  fail_after = 0;
  assert(split(one_line, one_line.size(), out).ok() && out.records.size() == 1);
  fail_after = -1;
}

void check_errors() {
  Lines out{};
  assert(SnapshotText{}.feed(nullptr, 0, out).code == ErrorCode::kNullPointer);
  SnapshotText empty;
  assert(empty.feed("", 0, out).ok());
  assert(empty.finish(out).code == ErrorCode::kVmaUnavailable);
  SnapshotText invalid;
  assert(invalid.feed("abc", 3, out).ok());
  assert(invalid.feed("d\0e\n", 4, out).code == ErrorCode::kVmaUnavailable);
  assert(out.records.empty());
  const auto status = out.records.try_reserve(std::numeric_limits<size_t>::max());
  assert(small_vec_error(status).code == ErrorCode::kIntegerOverflow);
}

void check_byte_limit() {
  struct Counter {
    size_t lines = 0;
    size_t bytes = 0;
    Error line(const char* text, size_t length) noexcept {
      assert(length != 0 && text[0] == 'x' && text[length - 1] == 'x');
      ++lines;
      bytes += length;
      return Error::Ok();
    }
  };
  constexpr size_t limit = size_t{64} * 1024 * 1024;
  static_assert(SnapshotText::kMaxBytes == limit);
  std::string chunk(64 * 1024, 'x');
  {
    SnapshotText exact;
    Counter out;
    for (size_t i = 0; i < limit; i += chunk.size())
      assert(exact.feed(chunk.data(), chunk.size(), out).ok());
    assert(exact.feed("", 0, out).ok() && out.lines == 0);
    assert(exact.finish(out).ok() && out.lines == 1 && out.bytes == limit);
  }

  chunk.back() = '\n';
  SnapshotText extra;
  Counter out;
  for (size_t i = 0; i < limit; i += chunk.size())
    assert(extra.feed(chunk.data(), chunk.size(), out).ok());
  assert(out.lines == limit / chunk.size() && out.bytes + out.lines == limit);
  const auto error = extra.feed("x", 1, out);
  assert(error.code == ErrorCode::kOutOfBounds && error.sys_errno == 0);
  assert(out.bytes + out.lines == limit);
}

void check_allocation_failures() {
  const std::string input = "first\n" + std::string(513, 'x') + "\nthird\nfourth\nlast";
  for (int step = 0;; ++step) {
    Lines out{input, {}};
    fail_after = step;
    const auto result = split(input, 17, out);
    fail_after = -1;
    for (size_t i = 0; i < out.records.size(); ++i) assert(out.records[i].begin == i);
    if (result.ok()) {
      assert(step > 4 && out.records.size() == 5 && out.remaining.empty());
      Records saved;
      auto* data = out.records.data();
      fail_after = 0;
      std::swap(saved, out.records);
      fail_after = -1;
      assert(saved.data() == data && saved.size() == 5 && out.records.empty());
      break;
    }
    assert(result.code == ErrorCode::kOutOfMemory && result.sys_errno == 0);
    assert(out.records.size() < 5 && !out.remaining.empty());
  }
}
}  // namespace

int main() {
  check_chunks();
  check_errors();
  check_byte_limit();
  check_allocation_failures();
}
