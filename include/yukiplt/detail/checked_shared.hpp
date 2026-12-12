// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_SHARED_HPP_
#define YUKIPLT_CHECKED_SHARED_HPP_

#include <atomic>
#include <cstddef>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace yukiplt::detail {

namespace shared_storage {

// A failed acquisition leaves the new handle empty, including at saturation.
// A zero strong count is terminal even while the block still has weak owners.
inline bool retain(std::atomic<std::size_t>& count) noexcept {
  auto n = count.load(std::memory_order_relaxed);
  while (n != 0 && n != (std::numeric_limits<std::size_t>::max)()) {
    if (count.compare_exchange_weak(n, n + 1, std::memory_order_acquire, std::memory_order_relaxed))
      return true;
  }
  return false;
}

struct Control {
  using Action = void (*)(Control*) noexcept;
  Control(Action destroy, Action dispose) noexcept : destroy_(destroy), dispose_(dispose) {}

  void release_weak() noexcept {
    if (weak.fetch_sub(1, std::memory_order_acq_rel) == 1) dispose_(this);
  }

  void release_strong() noexcept {
    if (strong.fetch_sub(1, std::memory_order_acq_rel) == 1) {
      destroy_(this);
      release_weak();
    }
  }

  std::atomic<std::size_t> strong{1};
  // The strong owners collectively hold one weak reference through destruction.
  std::atomic<std::size_t> weak{1};

 private:
  Action destroy_;
  Action dispose_;
};

template <class T>
struct Block final : Control {
  template <class... Args>
  explicit Block(Args&&... args) noexcept
      : Control([](Control* c) noexcept { static_cast<Block*>(c)->value.~T(); },
                [](Control* c) noexcept { delete static_cast<Block*>(c); }),
        value(std::forward<Args>(args)...) {}

  // The last strong reference ends value's lifetime separately from the block.
  ~Block() noexcept {}
  union {
    T value;
  };
};

}  // namespace shared_storage

template <class T>
class CheckedWeak;

template <class T>
class CheckedShared {
 public:
  constexpr CheckedShared() noexcept = default;
  constexpr CheckedShared(std::nullptr_t) noexcept {}

  CheckedShared(const CheckedShared& other) noexcept : CheckedShared(other, other.ptr_) {}
  template <class U, std::enable_if_t<std::is_convertible_v<U*, T*>, int> = 0>
  CheckedShared(const CheckedShared<U>& other) noexcept : CheckedShared(other, other.ptr_) {}

  CheckedShared(CheckedShared&& other) noexcept
      : ctrl_(std::exchange(other.ctrl_, nullptr)), ptr_(std::exchange(other.ptr_, nullptr)) {}
  template <class U, std::enable_if_t<std::is_convertible_v<U*, T*>, int> = 0>
  CheckedShared(CheckedShared<U>&& other) noexcept
      : ctrl_(std::exchange(other.ctrl_, nullptr)), ptr_(std::exchange(other.ptr_, nullptr)) {}

  ~CheckedShared() {
    if (ctrl_) ctrl_->release_strong();
  }

  CheckedShared& operator=(CheckedShared other) noexcept {
    swap(other);
    return *this;
  }

  void swap(CheckedShared& other) noexcept {
    std::swap(ctrl_, other.ctrl_);
    std::swap(ptr_, other.ptr_);
  }

  void reset() noexcept { CheckedShared{}.swap(*this); }

  [[nodiscard]] T* get() const noexcept { return ptr_; }
  [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }
  [[nodiscard]] T* operator->() const noexcept { return ptr_; }
  template <class U = T, std::enable_if_t<!std::is_void_v<U> && std::is_same_v<U, T>, int> = 0>
  [[nodiscard]] U& operator*() const noexcept {
    return *ptr_;
  }

  [[nodiscard]] std::size_t use_count() const noexcept {
    return ctrl_ ? ctrl_->strong.load(std::memory_order_relaxed) : 0;
  }

 private:
  template <class U>
  friend class CheckedShared;
  template <class U>
  friend class CheckedWeak;
  template <class U, class... Args>
  friend CheckedShared<U> try_make_shared(Args&&...) noexcept;
  template <class U, class V>
  friend CheckedShared<U> static_pointer_cast(const CheckedShared<V>&) noexcept;

  CheckedShared(shared_storage::Control* ctrl, T* ptr) noexcept : ctrl_(ctrl), ptr_(ptr) {}

  template <class U>
  CheckedShared(const CheckedShared<U>& other, T* ptr) noexcept {
    if (other.ctrl_ && shared_storage::retain(other.ctrl_->strong)) {
      ctrl_ = other.ctrl_;
      ptr_ = ptr;
    }
  }

  shared_storage::Control* ctrl_ = nullptr;
  T* ptr_ = nullptr;
};

template <class T, class... Args>
[[nodiscard]] CheckedShared<T> try_make_shared(Args&&... args) noexcept {
  static_assert(std::is_nothrow_constructible_v<T, Args&&...>);
  static_assert(std::is_nothrow_destructible_v<T>);
  static_assert(!std::is_array_v<T>);
  auto* block = new (std::nothrow) shared_storage::Block<T>(std::forward<Args>(args)...);
  if (!block) return {};
  return CheckedShared<T>(block, std::addressof(block->value));
}

template <class T, class U>
[[nodiscard]] CheckedShared<T> static_pointer_cast(const CheckedShared<U>& other) noexcept {
  return CheckedShared<T>(other, static_cast<T*>(other.get()));
}

template <class T>
class CheckedWeak {
 public:
  constexpr CheckedWeak() noexcept = default;

  template <class U, std::enable_if_t<std::is_convertible_v<U*, T*>, int> = 0>
  CheckedWeak(const CheckedShared<U>& owner) noexcept : CheckedWeak(owner.ctrl_, owner.ptr_) {}

  CheckedWeak(const CheckedWeak& other) noexcept : CheckedWeak(other.ctrl_, other.ptr_) {}
  CheckedWeak(CheckedWeak&& other) noexcept
      : ctrl_(std::exchange(other.ctrl_, nullptr)), ptr_(std::exchange(other.ptr_, nullptr)) {}

  ~CheckedWeak() {
    if (ctrl_) ctrl_->release_weak();
  }

  CheckedWeak& operator=(CheckedWeak other) noexcept {
    swap(other);
    return *this;
  }

  void swap(CheckedWeak& other) noexcept {
    std::swap(ctrl_, other.ctrl_);
    std::swap(ptr_, other.ptr_);
  }

  void reset() noexcept { CheckedWeak{}.swap(*this); }

  [[nodiscard]] std::size_t use_count() const noexcept {
    return ctrl_ ? ctrl_->strong.load(std::memory_order_relaxed) : 0;
  }

  [[nodiscard]] bool expired() const noexcept { return use_count() == 0; }

  [[nodiscard]] CheckedShared<T> lock() const noexcept {
    if (ctrl_ && shared_storage::retain(ctrl_->strong)) return CheckedShared<T>(ctrl_, ptr_);
    return {};
  }

 private:
  CheckedWeak(shared_storage::Control* ctrl, T* ptr) noexcept {
    if (ctrl && shared_storage::retain(ctrl->weak)) {
      ctrl_ = ctrl;
      ptr_ = ptr;
    }
  }

  shared_storage::Control* ctrl_ = nullptr;
  T* ptr_ = nullptr;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_SHARED_HPP_
