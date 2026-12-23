// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <fcntl.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string_view>
#include <type_traits>

#include "maps_cache.hpp"
#include "registry_access.hpp"

#if defined(TEST_HOST_EXCEPTIONS) != defined(__cpp_exceptions)
#error "Library and host must be able to select exception flags independently"
#endif

namespace {
constexpr std::string_view original = "1000-5000 r--p 0 00:00 0\n";
constexpr std::string_view replacement = "1000-5000 rw-p 0 00:00 0\n";
constexpr std::string_view non_monotonic = "1000-4000 r--p 0 00:00 0\n2000-5000 rw-p 0 00:00 0\n";
constexpr std::string_view malformed_suffix = "1000-2000 r--p 0 00:00\n";
constexpr std::string_view unaligned_vma = "1000-2001 r--p 0 00:00 0\n";
int reader = -1;
std::size_t attempts = 0;
std::size_t fail_at = 0;
std::size_t open_calls = 0;
std::size_t non_monotonic_opens = 0;
std::size_t open_error_at = 0;
int open_error_code = 0;
bool open_interrupt = false;
std::string_view snapshot_override{};
bool reject_sdk_allocation = false;
bool reject_update = false;
bool capturing = false;
int read_error = 0;

std::size_t live = 0;
[[gnu::noinline]] void* allocate(std::size_t size) noexcept {
  void* p = std::malloc(size ? size : 1);
  if (p) ++live;
  return p;
}
}  // namespace

void* operator new(std::size_t size) {
  assert(!reject_sdk_allocation && "unexpected ordinary SDK allocation");
  void* result = allocate(size);
  assert(result);
  return result;
}
[[gnu::noinline]] void operator delete(void* p) noexcept {
  if (p) --live;
  std::free(p);
}
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  ++attempts;
  if (attempts == fail_at) return nullptr;
  return allocate(size);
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
  assert(reader < 0 || (fcntl(reader, F_GETFD) == -1 && errno == EBADF));
  ++open_calls;
  if (open_interrupt) {
    open_interrupt = false;
    errno = EINTR;
    return -1;
  }
  if (open_error_at && open_calls == open_error_at) {
    errno = open_error_code;
    return -1;
  }
  std::string_view payload = replacement;
  if (!snapshot_override.empty()) {
    payload = snapshot_override;
  } else if (non_monotonic_opens > 0) {
    --non_monotonic_opens;
    payload = non_monotonic;
  }
  int fds[2];
  assert(pipe(fds) == 0);
  assert(write(fds[1], payload.data(), payload.size()) == static_cast<ssize_t>(payload.size()));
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
  static_assert(
      std::is_same_v<detail::MapsCacheOwner, detail::CheckedShared<detail::MapsCacheState>>);
  const auto baseline = live;
  MapsCache cache;
  auto refresh = [&] {
    if (!capture) return cache.import_text(replacement.data(), replacement.size());
    reader = -1;
    open_calls = 0;
    capturing = true;
    const Error result = cache.capture();
    capturing = false;
    assert(reader >= 0 && fcntl(reader, F_GETFD) == -1 && errno == EBADF);
    return result;
  };
  // Each retry fails the next checked allocation. The first success must
  // exhaust the path without consuming that failure or skipping an error.
  auto sweep = [&](std::size_t minimum, auto verify_failure) {
    const auto before = live;
    for (std::size_t step = 1;; ++step) {
      attempts = 0;
      fail_at = step;
      const Error error = refresh();
      fail_at = 0;
      if (error.ok()) {
        assert(attempts >= minimum && attempts == step - 1);
        break;
      }
      assert(error.code == ErrorCode::kOutOfMemory && error.sys_errno == 0);
      assert(attempts == step && live == before);
      verify_failure();
    }
  };

  reject_sdk_allocation = true;
  // Initial publication needs a mapping and a control block.
  sweep(2, [&] { assert(!MapsCacheAccess::get(cache)); });
  assert(MapsCacheAccess::get(cache));
  cache = MapsCache{};
  assert(live == baseline);
  assert(cache.import_text(original.data(), original.size()).ok());
  auto state = MapsCacheAccess::get(cache);
  assert(state && state->mappings.size() == 1);
  auto* saved = state->mappings.data();
  for (uintptr_t page = 0x1000; page < 0x5000; page += 4096)
    assert(state->remember_page(page, *saved).ok());
  auto first = state->pages.begin();
  assert(cache.invalidate().ok());
  const auto published = live;
  assert(published > baseline);
  reject_update = true;
  assert(refresh().code == ErrorCode::kPermissionDenied);
  reject_update = false;
  assert(live == published);
  assert(state->invalid && state->mappings.data() == saved && state->pages.begin() == first);
  if (capture) {
    read_error = EIO;
    const Error error = refresh();
    assert(error.code == ErrorCode::kVmaUnavailable && error.sys_errno == EIO && !read_error);
    assert(live == published);
    assert(state->invalid && state->mappings.data() == saved && state->pages.begin() == first);
  }
  // Refresh reuses the control block and stages a mapping and four index nodes.
  sweep(1 + state->pages.size(), [&] {
    assert(MapsCacheAccess::get(cache).get() == state.get() && state->invalid);
    assert(state->mappings.data() == saved && !saved->writable);
    assert(state->pages.size() == 4 && state->pages.begin() == first);
  });
  auto check_published = [&] {
    assert(MapsCacheAccess::get(cache).get() == state.get() && !state->invalid);
    assert(state->mappings.size() == 1 && state->mappings[0].writable);
    assert(state->pages.size() == 4 && state->pages.begin()->second.vma.writable);
    assert(live == published);
  };
  check_published();
  if (capture) {
    read_error = EINTR;
    assert(refresh().ok() && !read_error && open_calls == 1);
    check_published();

    open_interrupt = true;
    assert(refresh().ok() && !open_interrupt && open_calls == 2);
    check_published();

    for (std::size_t retries : {std::size_t{1}, std::size_t{3}}) {
      assert(cache.invalidate().ok());
      non_monotonic_opens = retries;
      assert(refresh().ok() && non_monotonic_opens == 0 && open_calls == retries + 1);
      check_published();
    }

    auto* updated = state->mappings.data();
    auto updated_first = state->pages.begin();
    auto verify_untouched = [&] {
      assert(MapsCacheAccess::get(cache).get() == state.get() && state->invalid);
      assert(state->mappings.data() == updated && state->pages.begin() == updated_first);
      assert(state->pages.size() == 4 && live == published);
    };

    assert(cache.invalidate().ok());
    for (std::size_t step = 1;; ++step) {
      attempts = 0;
      fail_at = step;
      non_monotonic_opens = 1;
      const Error error = refresh();
      fail_at = 0;
      if (error.ok()) {
        assert(attempts >= 1 + state->pages.size() && attempts == step - 1);
        assert(non_monotonic_opens == 0 && open_calls == 2);
        break;
      }
      assert(error.code == ErrorCode::kOutOfMemory && error.sys_errno == 0);
      assert(attempts == step && open_calls == (step == 1 ? 1 : 2));
      verify_untouched();
    }
    non_monotonic_opens = 0;
    check_published();

    updated = state->mappings.data();
    updated_first = state->pages.begin();
    assert(cache.invalidate().ok());

    non_monotonic_opens = 10;
    Error error = refresh();
    assert(error.code == ErrorCode::kVmaUnavailable && error.sys_errno == 0);
    assert(open_calls == 8 && non_monotonic_opens == 2);
    non_monotonic_opens = 0;
    verify_untouched();

    for (std::string_view bad : {malformed_suffix, unaligned_vma}) {
      snapshot_override = bad;
      error = refresh();
      snapshot_override = {};
      assert(error.code == ErrorCode::kVmaUnavailable && error.sys_errno == 0);
      assert(open_calls == 1);
      verify_untouched();
    }

    non_monotonic_opens = 1;
    open_error_at = 2;
    open_error_code = EMFILE;
    error = refresh();
    non_monotonic_opens = 0;
    open_error_at = 0;
    open_error_code = 0;
    assert(error.code == ErrorCode::kVmaUnavailable && error.sys_errno == EMFILE);
    assert(open_calls == 2);
    verify_untouched();
  }
  reject_sdk_allocation = false;
  assert(!cache.has_bindings());
  MapsCache moved(std::move(cache));
  assert(!MapsCacheAccess::get(cache) && MapsCacheAccess::get(moved).get() == state.get());
  cache = std::move(moved);
  assert(!MapsCacheAccess::get(moved) && MapsCacheAccess::get(cache).get() == state.get());
}
}  // namespace

int main() {
  const auto baseline = live;
  check_sdk(false);
  assert(live == baseline);
  check_sdk(true);
  assert(live == baseline);
}
