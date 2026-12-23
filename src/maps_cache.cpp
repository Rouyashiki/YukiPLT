// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "maps_cache.hpp"

#include <cerrno>
#include <utility>

#include "checked_lock.hpp"
#include "registry_access.hpp"

#if defined(__cpp_exceptions)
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

template <class Populate>
Error update_snapshot(detail::MapsCacheOwner& state, Populate populate) noexcept {
  // Existing owners keep their control block. Only the first successful import
  // needs shared ownership, and failures never publish a partially built index.
  detail::MapsCacheState staging;
  detail::MapsCacheOwner initial;
  if (!state) {
    initial = detail::try_make_shared<detail::MapsCacheState>();
    if (!initial) return Error::Make(ErrorCode::kOutOfMemory);
  }
  auto& next = initial ? *initial : staging;
  detail::SnapshotParser parser(next);
  static_assert(noexcept(populate(parser)));
  if (Error e = populate(parser)) return e;
  if (Error e = detail::process_entry()) return e;
  if (Error e = detail::prepare_cache_update(state.get(), next)) return e;
  if (state) return state->replace_from(next);
  state = std::move(initial);
  return Error::Ok();
}

#if defined(__linux__) || defined(__ANDROID__)
int open_maps() noexcept {
  for (;;) {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd >= 0 || errno != EINTR) return fd;
  }
}
#endif
}  // namespace

Error MapsCache::import_text(const char* text, size_t length) {
  return with_cache_lock([&]() noexcept {
    return update_snapshot(state_, [&](detail::SnapshotParser& parser) noexcept {
      if (Error e = parser.feed(text, length)) return e;
      return parser.finish();
    });
  });
}

Error MapsCache::capture() {
#if defined(__linux__) || defined(__ANDROID__)
  return with_cache_lock([&]() noexcept {
    // The host's stability window includes capture and publication.
    struct Close {
      int fd;
      ~Close() {
        if (fd >= 0) close(fd);
      }
    } close_fd{open_maps()};
    if (close_fd.fd < 0) return Error::Sys(ErrorCode::kVmaUnavailable, errno);
    return update_snapshot(state_, [&close_fd](detail::SnapshotParser& parser) noexcept {
      constexpr size_t kMaxAttempts = 8;
      char buffer[8192];
      for (size_t attempt = 0;; ++attempt) {
        Error error;
        for (;;) {
          ssize_t count = read(close_fd.fd, buffer, sizeof(buffer));
          if (count < 0) {
            if (errno == EINTR) continue;
            error = Error::Sys(ErrorCode::kVmaUnavailable, errno);
            break;
          }
          if (count == 0) {
            error = parser.finish();
            break;
          }
          error = parser.feed(buffer, static_cast<size_t>(count));
          if (error) break;
        }
        if (!error) return Error::Ok();
        // Concurrent VMA changes can make seq_file restart out of order; reopen
        // and discard the partial snapshot so only one monotonic pass is published.
        if (!parser.non_monotonic() || attempt + 1 >= kMaxAttempts) return error;
        close(close_fd.fd);
        close_fd.fd = -1;
        parser.reset();
        close_fd.fd = open_maps();
        if (close_fd.fd < 0) return Error::Sys(ErrorCode::kVmaUnavailable, errno);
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
