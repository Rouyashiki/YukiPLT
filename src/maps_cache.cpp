// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "maps_cache.hpp"

#include <cerrno>
#include <utility>

#include "checked_lock.hpp"
#include "registry_access.hpp"
#include "sdk_compat.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "Maps cache must be compiled with -fno-exceptions"
#endif

#if defined(__linux__) || defined(__ANDROID__)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace yukiplt::detail {
MapsCacheOwner MapsCacheAccess::get(const MapsCache& cache) noexcept { return cache.state_; }
}  // namespace yukiplt::detail

namespace yukiplt {
namespace {
template <class Call>
Error with_cache_lock(Call call) noexcept {
  detail::OperationGuard admission;
  if (admission.error()) return admission.error();
  if (Error e = detail::process_entry()) return e;
  static_assert(noexcept(call()));
  detail::CheckedLock lock(detail::op_mutex());
  if (Error e = lock.error()) return e;
  return call();
}

template <class Feed>
Error update_snapshot(detail::MapsCacheOwner& state, Feed feed) noexcept {
  // Existing owners keep their control block. Only the first successful import
  // needs shared ownership, and failures never publish a partially built index.
  detail::MapsCacheState staging;
  detail::MapsCacheOwner initial;
  if (!state) {
    if (Error e = detail::make_cache_owner(initial)) return e;
  }
  auto& next = initial ? *initial : staging;
  detail::SnapshotParser parser(next);
  static_assert(noexcept(feed(parser)));
  if (Error e = feed(parser)) return e;
  if (Error e = parser.finish()) return e;
  if (Error e = detail::process_entry()) return e;
  if (Error e = detail::prepare_cache_update(state.get(), next)) return e;
  if (state) return state->replace_from(next);
  state = std::move(initial);
  return Error::Ok();
}
}  // namespace

Error MapsCache::import_text(const char* text, size_t length) {
  return with_cache_lock([&]() noexcept {
    return update_snapshot(
        state_, [&](detail::SnapshotParser& parser) noexcept { return parser.feed(text, length); });
  });
}

Error MapsCache::capture() {
#if defined(__linux__) || defined(__ANDROID__)
  return with_cache_lock([&]() noexcept {
    // The host's stability window includes capture and publication.
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return Error::Sys(ErrorCode::kVmaUnavailable, errno);
    struct Close {
      int fd;
      ~Close() { close(fd); }
    } close_fd{fd};
    return update_snapshot(state_, [fd](detail::SnapshotParser& parser) noexcept {
      char buffer[8192];
      for (;;) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) {
          if (errno == EINTR) continue;
          return Error::Sys(ErrorCode::kVmaUnavailable, errno);
        }
        if (count == 0) return Error::Ok();
        if (Error e = parser.feed(buffer, static_cast<size_t>(count))) return e;
      }
    });
  });
#else
  detail::OperationGuard admission;
  if (admission.error()) return admission.error();
  if (Error e = detail::process_entry()) return e;
  return Error::Make(ErrorCode::kUnsupportedFormat);
#endif
}

Error MapsCache::invalidate() {
  return with_cache_lock([&]() noexcept {
    if (state_) state_->invalid = true;
    return Error::Ok();
  });
}

bool MapsCache::has_bindings() const noexcept {
  bool bound = false;
  Error error = with_cache_lock([&]() noexcept {
    bound = state_ && detail::cache_bound(state_.get());
    return Error::Ok();
  });
  return error || bound;
}
}  // namespace yukiplt
