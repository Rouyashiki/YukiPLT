// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <fcntl.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <string_view>
#include <type_traits>

#include "maps_cache.hpp"
#include "registry_access.hpp"

#if !defined(__cpp_exceptions)
#error "Exercise the public SDK with exceptions enabled"
#endif

namespace {
constexpr std::string_view original = "1000-5000 r--p 0 00:00 0\n";
constexpr std::string_view replacement = "1000-5000 rw-p 0 00:00 0\n";
int reader = -1;
int fail_after = -1;
bool reject_sdk_allocation = false;
bool reject_update = false;
bool capturing = false;
int read_error = 0;
}  // namespace

// Only the SDK control block exercises throwing allocation. The parser and
// index receive a null pointer directly, even in this mixed-mode executable.
void* operator new(std::size_t size) {
  if (!reject_sdk_allocation) {
    if (void* result = std::malloc(size ? size : 1)) return result;
  }
  throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  if (fail_after >= 0 && fail_after-- == 0) return nullptr;
  return std::malloc(size ? size : 1);
}

// A static C runtime may also open files during startup. Substitute only the
// requested snapshot and forward other calls to the original implementation.
extern "C" int __real_open(const char*, int, ...);
extern "C" ssize_t __real_read(int, void*, size_t);
extern "C" int __wrap_open(const char* path, int flags, ...) {
  if (!capturing || std::strcmp(path, "/proc/self/maps") != 0) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
      va_list args;
      va_start(args, flags);
      // ARM32 Bionic promotes its 16-bit mode_t to int in a variadic call.
      mode = static_cast<mode_t>(va_arg(args, decltype(+mode_t{})));
      va_end(args);
    }
    return __real_open(path, flags, mode);
  }
  assert(flags == (O_RDONLY | O_CLOEXEC));
  int fds[2];
  assert(pipe(fds) == 0);
  assert(write(fds[1], replacement.data(), replacement.size()) ==
         static_cast<ssize_t>(replacement.size()));
  assert(close(fds[1]) == 0);
  reader = fds[0];
  return reader;
}
extern "C" int __wrap_open64(const char*, int, ...) __attribute__((alias("__wrap_open")));
extern "C" int __wrap___open_2(const char* path, int flags) { return __wrap_open(path, flags); }
extern "C" int __wrap___open64_2(const char* path, int flags) { return __wrap_open(path, flags); }
extern "C" ssize_t __wrap_read(int fd, void* buffer, size_t size) {
  if (capturing && reader == fd && read_error) {
    errno = read_error;
    read_error = 0;
    return -1;
  }
  return __real_read(fd, buffer, size);
}

// No active operations or bindings in this isolated SDK fixture.
namespace yukiplt::detail {
size_t page_size() noexcept { return 4096; }
std::mutex& op_mutex() noexcept {
  static std::mutex mutex;
  return mutex;
}
OperationGuard::OperationGuard() noexcept = default;
OperationGuard::~OperationGuard() { assert(!owns_); }
Error process_entry() noexcept { return Error::Ok(); }
bool cache_bound(const MapsCacheState*) noexcept { return false; }
Error prepare_cache_update(const MapsCacheState*, MapsCacheState&) noexcept {
  return reject_update ? Error::Make(ErrorCode::kPermissionDenied) : Error::Ok();
}
}  // namespace yukiplt::detail

namespace {
void check_sdk(bool capture) {
  using namespace yukiplt;
  using detail::MapsCacheAccess;
  static_assert(sizeof(MapsCache) == sizeof(std::shared_ptr<detail::MapsCacheState>));
  static_assert(alignof(MapsCache) == alignof(std::shared_ptr<detail::MapsCacheState>));
  static_assert(std::is_nothrow_move_constructible_v<MapsCache>);
  static_assert(!std::is_copy_constructible_v<MapsCache>);
#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
  static_assert(
      std::is_same_v<detail::MapsCacheOwner, detail::CheckedShared<detail::MapsCacheState>>);
#else
  static_assert(std::is_same_v<detail::MapsCacheOwner, std::shared_ptr<detail::MapsCacheState>>);
#endif
  MapsCache cache;
  auto refresh = [&] {
    if (!capture) return cache.import_text(replacement.data(), replacement.size());
    reader = -1;
    capturing = true;
    const Error result = cache.capture();
    capturing = false;
    assert(reader >= 0 && fcntl(reader, F_GETFD) == -1 && errno == EBADF);
    return result;
  };
  reject_sdk_allocation = true;
#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
  // Fail the private control block, then allow it but fail the first mapping.
  fail_after = 0;
  assert(refresh().code == ErrorCode::kOutOfMemory && !MapsCacheAccess::get(cache));
  assert(fail_after == -1);
  fail_after = 1;
#else
  assert(refresh().code == ErrorCode::kOutOfMemory && !MapsCacheAccess::get(cache));
  reject_sdk_allocation = false;
  fail_after = 0;
#endif
  assert(refresh().code == ErrorCode::kOutOfMemory && !MapsCacheAccess::get(cache));
  assert(fail_after == -1);
  assert(cache.import_text(original.data(), original.size()).ok());
  auto state = MapsCacheAccess::get(cache);
  assert(state && state->mappings.size() == 1);
  auto* saved = state->mappings.data();
  for (uintptr_t page = 0x1000; page < 0x5000; page += 4096)
    assert(state->remember_page(page, *saved).ok());
  auto first = state->pages.begin();
  assert(cache.invalidate().ok());
  reject_sdk_allocation = true;
  // One mapping allocation and four index nodes. Refresh must reuse the
  // published control block even when the SDK allocator rejects every call.
  for (int step = 0; step != 5; ++step) {
    fail_after = step;
    const Error e = refresh();
    assert(e.code == ErrorCode::kOutOfMemory && e.sys_errno == 0 && fail_after == -1);
    assert(MapsCacheAccess::get(cache).get() == state.get() && state->invalid);
    assert(state->mappings.data() == saved && !saved->writable);
    assert(state->pages.size() == 4 && state->pages.begin() == first);
  }
  reject_update = true;
  assert(refresh().code == ErrorCode::kPermissionDenied);
  reject_update = false;
  assert(state->invalid && state->mappings.data() == saved && state->pages.begin() == first);
  if (capture) {
    read_error = EIO;
    const Error error = refresh();
    assert(error.code == ErrorCode::kVmaUnavailable && error.sys_errno == EIO && !read_error);
    assert(state->invalid && state->mappings.data() == saved && state->pages.begin() == first);
    read_error = EINTR;
  }
  assert(refresh().ok() && !read_error);
  reject_sdk_allocation = false;
  assert(MapsCacheAccess::get(cache).get() == state.get() && !state->invalid);
  assert(state->mappings.size() == 1 && state->mappings[0].writable);
  assert(state->pages.size() == 4 && state->pages.begin()->second.vma.writable);
  assert(!cache.has_bindings());
  MapsCache moved(std::move(cache));
  assert(!MapsCacheAccess::get(cache) && MapsCacheAccess::get(moved).get() == state.get());
  cache = std::move(moved);
  assert(!MapsCacheAccess::get(moved) && MapsCacheAccess::get(cache).get() == state.get());
}
}  // namespace

int main() {
  check_sdk(false);
  check_sdk(true);
}
