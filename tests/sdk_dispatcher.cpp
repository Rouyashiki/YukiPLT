// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <type_traits>
#if !defined(YUKIPLT_EMBEDDED) || !YUKIPLT_EMBEDDED
#include <new>
#include <stdexcept>
#endif

#include "sdk_compat.hpp"

namespace {
using yukiplt::Error;
using yukiplt::ErrorCode;
using yukiplt::ForkConfig;
using yukiplt::detail::subscribe_dispatcher;
using yukiplt::detail::unsubscribe_dispatcher;
using Callbacks = yukiplt_c_fork_callbacks;

#if (defined(YUKIPLT_EMBEDDED) && YUKIPLT_EMBEDDED)
#if defined(__cpp_exceptions)
#error "Compile the embedded dispatcher test without exceptions"
#endif
constexpr bool kEmbedded = true;
#else
#if !defined(__cpp_exceptions)
#error "Compile the standalone dispatcher test with exceptions"
#endif
constexpr bool kEmbedded = false;
#endif

static_assert(std::is_same_v<ForkConfig, yukiplt_c_fork_config>);
static_assert(
    std::is_same_v<decltype(ForkConfig::subscribe), int (*)(void*, const Callbacks*, uint64_t*)>);
static_assert(
    std::is_same_v<decltype(ForkConfig::unsubscribe_and_drain), int (*)(void*, uint64_t)>);
static_assert(std::is_same_v<decltype(&yukiplt_c_enable_atfork),
                             yukiplt_c_error (*)(const ForkConfig*) noexcept>);
static_assert(std::is_same_v<decltype(&yukiplt_c_disable_atfork), yukiplt_c_error (*)() noexcept>);
static_assert(std::is_same_v<decltype(&subscribe_dispatcher),
                             Error (*)(const ForkConfig&, const Callbacks&, uint64_t&) noexcept>);
static_assert(std::is_same_v<decltype(&unsubscribe_dispatcher),
                             Error (*)(const ForkConfig&, uint64_t) noexcept>);

constexpr uint64_t kToken = 0xfedcba9876543210ULL;
using Reply = int (*)() noexcept(kEmbedded);
struct Host {
  Reply reply;
  Callbacks copied{};
  bool active = false;
};

// A subscription only transfers the callback table. No callback may run.
extern "C" void unexpected_prepare(void*) noexcept { std::abort(); }
extern "C" void unexpected_parent(void*) noexcept { std::abort(); }
extern "C" void unexpected_child(void*) noexcept { std::abort(); }

extern "C" int fake_subscribe(void* context, const Callbacks* callbacks,
                              uint64_t* token) noexcept(kEmbedded) {
  assert(context && callbacks && token && context != callbacks->context);
  auto& host = *static_cast<Host*>(context);
  assert(!host.active);
  if (int code = host.reply()) return code;
  host.copied = *callbacks;
  host.active = true;
  *token = kToken;
  return 0;
}

extern "C" int fake_unsubscribe(void* context, uint64_t token) noexcept(kEmbedded) {
  assert(context && token == kToken);
  auto& host = *static_cast<Host*>(context);
  assert(host.active);
  if (int code = host.reply()) return code;
  host.active = false;
  return 0;
}

int success() noexcept { return 0; }

void check(Reply reply, ErrorCode expected, int sys_errno = 0) {
  Host host{reply};
  const ForkConfig config{
      sizeof(ForkConfig), YUKIPLT_C_FORK_HOST_DISPATCHER, 0, &host, fake_subscribe,
      fake_unsubscribe};
  int cookie = 0;
  const Callbacks callbacks{unexpected_prepare, unexpected_parent, unexpected_child, &cookie};
  uint64_t token = 0;
  const Error subscribed = subscribe_dispatcher(config, callbacks, token);
  assert(subscribed.code == expected && subscribed.sys_errno == sys_errno);
  if (subscribed) {
    assert(!host.active);
    host.reply = success;
    assert(subscribe_dispatcher(config, callbacks, token).ok());
  }
  assert(host.active && token == kToken && host.copied.context == &cookie);
  assert(host.copied.prepare == callbacks.prepare && host.copied.parent == callbacks.parent &&
         host.copied.child == callbacks.child);

  host.reply = reply;
  const Error unsubscribed = unsubscribe_dispatcher(config, token);
  assert(unsubscribed.code == expected && unsubscribed.sys_errno == sys_errno);
  if (unsubscribed) {
    assert(host.active);
    host.reply = success;
    assert(unsubscribe_dispatcher(config, token).ok());
  }
  assert(!host.active);
}
}  // namespace

int main() {
  check(success, ErrorCode::kSuccess);
  check([]() noexcept { return ENOMEM; }, ErrorCode::kInvalidArgument, ENOMEM);
#if !defined(YUKIPLT_EMBEDDED) || !YUKIPLT_EMBEDDED
  check([]() -> int { throw std::bad_alloc(); }, ErrorCode::kOutOfMemory);
  check([]() -> int { throw std::length_error("length"); }, ErrorCode::kIntegerOverflow);
  check([]() -> int { throw std::runtime_error("host"); }, ErrorCode::kUnsupportedFormat);
#endif
}
