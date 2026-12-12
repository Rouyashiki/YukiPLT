// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <array>
#include <cassert>
#include <new>
#include <type_traits>

#include "elf_builder.hpp"

#if !defined(__cpp_exceptions)
#error "Exercise the SDK consumer with exceptions enabled"
#endif

namespace {
int fail_after = -1;
}

void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  if (fail_after >= 0 && fail_after-- == 0) return nullptr;
  return ::operator new(size);
}

int main() {
  using namespace yukiplt;
  static_assert(std::is_nothrow_move_constructible_v<detail::InspectedImage>);
  static_assert(!std::is_copy_constructible_v<detail::InspectedImage>);
  test::ElfBuilder builder;
  const auto file = builder.build();
  auto valid = detail::inspect(file.load_bias(), file.phdr_table(), file.phdr_count);
  assert(valid && !valid.value().load_segments.empty());

  // Force growth twice before the parser diagnoses a missing dynamic section.
  // These records describe bytes of the fixture itself and are never executed.
  std::array<NativeElfPhdr, 17> headers{};
  for (auto& header : headers) {
    header.p_type = PT_LOAD;
    header.p_flags = PF_R;
    header.p_memsz = sizeof(headers);
  }
  const auto read = [&] {
    return detail::inspect(reinterpret_cast<uintptr_t>(headers.data()), headers.data(),
                           headers.size());
  };
  for (int failure = 0; failure != 2; ++failure) {
    fail_after = failure;
    auto partial = read();
    assert(!partial && partial.error().code == ErrorCode::kOutOfMemory && fail_after == -1);
    auto retry = read();
    assert(!retry && retry.error().code == ErrorCode::kInvalidImage);
  }
  auto moved = std::move(valid.value());
  assert(moved.load_bias == file.load_bias() && !moved.load_segments.empty());
}
