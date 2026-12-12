// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_RANDOM_WORD_HPP_
#define YUKIPLT_RANDOM_WORD_HPP_

#include <cerrno>
#include <cstddef>
#include <cstdint>

#if defined(__linux__) || defined(__ANDROID__)
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif

// clang-format off
#include <windows.h>
#include <bcrypt.h>
// clang-format on
#pragma comment(lib, "bcrypt")
#endif

namespace yukiplt::detail {

#if defined(__linux__) || defined(__ANDROID__)
// The kernel CSPRNG through its device node.  Used only when getrandom(2) does
// not exist (Linux < 3.17, as on old API 23 emulator kernels): it is the same
// system random source, not a weaker fallback.  Returns 0 or an errno value.
inline int read_urandom(unsigned char* bytes, size_t size) noexcept {
  int fd;
  do {
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return errno;
  size_t filled = 0;
  int error = 0;
  while (filled < size) {
    const ssize_t n = read(fd, bytes + filled, size - filled);
    if (n < 0) {
      if (errno == EINTR) continue;
      error = errno;
      break;
    }
    if (n == 0) {
      error = EIO;
      break;
    }
    filled += static_cast<size_t>(n);
  }
  close(fd);
  return error;
}
#endif

// Use kernel randomness; fall back to /dev/urandom only for ENOSYS.
// The syscall supports bionic before API 28. No predictable salt fallback.
inline int draw_salt(uint64_t& out) noexcept {
#if defined(__linux__) || defined(__ANDROID__)
  unsigned char* bytes = reinterpret_cast<unsigned char*>(&out);
#if defined(SYS_getrandom)
  size_t filled = 0;
  while (filled < sizeof(out)) {
    const long n = syscall(SYS_getrandom, bytes + filled, sizeof(out) - filled, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == ENOSYS && filled == 0) break;
      return errno;
    }
    if (n == 0) return EIO;
    filled += static_cast<size_t>(n);
  }
  if (filled == sizeof(out)) return 0;
#endif
  return read_urandom(bytes, sizeof(out));
#elif defined(_WIN32)
  return BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&out), sizeof(out),
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0
             ? 0
             : EIO;
#else
  (void)out;
  return ENOSYS;
#endif
}

}  // namespace yukiplt::detail

#endif  // YUKIPLT_RANDOM_WORD_HPP_
