// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_ARRAY_HPP_
#define YUKIPLT_CHECKED_ARRAY_HPP_

#include <cstddef>
#include <iterator>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace yukiplt::detail {

enum class SmallVecStatus { kOk, kOutOfMemory, kIntegerOverflow };

struct SmallVecNoExceptions {
  static constexpr bool kCanThrow = false;
};

namespace array_storage {
template <typename T, std::size_t N>
struct InlineBuffer {
  alignas(T) unsigned char storage_[N * sizeof(T)];

  T* inline_data() noexcept { return reinterpret_cast<T*>(storage_); }
  const T* inline_data() const noexcept { return reinterpret_cast<const T*>(storage_); }
};

// A heap-only vector needs neither an inline byte nor the element's alignment.
template <typename T>
struct InlineBuffer<T, 0> {
  T* inline_data() noexcept { return nullptr; }
  const T* inline_data() const noexcept { return nullptr; }
};
}  // namespace array_storage

// Storage failures are returned before consuming arguments. In exception-enabled
// callers, exceptions from T propagate after the partial result is destroyed.
// In-place construction cannot undo side effects on its arguments. During growth,
// use aliased subobjects read-only if construction or relocation can throw.
template <typename T, std::size_t N, typename Policy>
class SmallVecStorage : private array_storage::InlineBuffer<T, N> {
  using array_storage::InlineBuffer<T, N>::inline_data;
  using Status = SmallVecStatus;
  using Size = std::size_t;
  template <typename U>
  using EnableCopy = std::enable_if_t<
      std::is_same_v<T, U> && (Policy::kCanThrow || std::is_nothrow_copy_constructible_v<T>), int>;
  static constexpr bool kNoThrowRelocation =
      std::is_nothrow_move_constructible_v<T> || std::is_nothrow_copy_constructible_v<T>;
  static constexpr Size kMaxSize = std::numeric_limits<std::ptrdiff_t>::max() / sizeof(T);
  static_assert(N <= kMaxSize);
  static_assert(std::is_nothrow_destructible_v<T>);
  static_assert(std::is_nothrow_move_constructible_v<T> || std::is_copy_constructible_v<T>,
                "Growth requires nonthrowing move or a copy constructor");
  static_assert(Policy::kCanThrow || kNoThrowRelocation, "Relocation must not throw");

 public:
  SmallVecStorage() noexcept = default;
  ~SmallVecStorage() { reset(); }

  SmallVecStorage(const SmallVecStorage&) = delete;
  SmallVecStorage& operator=(const SmallVecStorage&) = delete;
  SmallVecStorage(SmallVecStorage&& other) noexcept(kNoThrowRelocation) : SmallVecStorage() {
    take(other);
  }

  SmallVecStorage& operator=(SmallVecStorage&& other) noexcept(kNoThrowRelocation) {
    if (this == &other) return *this;
    if constexpr (!kNoThrowRelocation) {
      if (!other.heap_) {
        Policy::check(try_copy_from(other));
        other.clear();
        return *this;
      }
    }
    reset();
    take(other);
    return *this;
  }

  [[nodiscard]] Status try_reserve(Size n) noexcept(kNoThrowRelocation) {
    if (n <= capacity()) return Status::kOk;
    if (n > kMaxSize) return Status::kIntegerOverflow;
    Pending next(n);
    if (!next.data) return Status::kOutOfMemory;
    for (auto& value : *this) next.append(std::move_if_noexcept(value));
    commit(next, n);
    return Status::kOk;
  }

  template <typename U = T, EnableCopy<U> = 0>
  [[nodiscard]] Status try_push_back(const T& value) noexcept(
      kNoThrowRelocation && std::is_nothrow_copy_constructible_v<T>) {
    return try_emplace_back(value);
  }

  [[nodiscard]] Status try_push_back(T&& value) noexcept(std::is_nothrow_move_constructible_v<T>) {
    return try_emplace_back(std::move(value));
  }

  // Copy a contiguous range, including a subrange of the current elements.
  // A zero count accepts nullptr. The limit bounds both the size and new allocations.
  template <typename U = T, EnableCopy<U> = 0>
  [[nodiscard]] Status try_append(const T* source, Size count, Size limit = kMaxSize) noexcept(
      std::is_nothrow_copy_constructible_v<T>) {
    if (count == 0) return Status::kOk;
    if (limit > kMaxSize) limit = kMaxSize;
    if (size_ > limit || count > limit - size_) return Status::kIntegerOverflow;
    const Size needed = size_ + count;
    if (needed <= capacity()) {
      append_in_place(source, count);
      return Status::kOk;
    }

    const Size grown = capacity() > limit / 2 ? limit : capacity() * 2;
    const Size n = grown < needed ? needed : grown;
    Pending next(n);
    if (!next.data) return Status::kOutOfMemory;
    if constexpr (std::is_nothrow_move_constructible_v<T> && !std::is_trivially_copyable_v<T>) {
      // Finish the potentially throwing copy while aliased sources are intact.
      std::uninitialized_copy_n(source, count, next.data + size_);
      for (auto& value : *this) next.append(std::move(value));
    } else {
      // A failed tail copy destroys its partial range. Pending owns the prefix.
      if (size_) std::uninitialized_copy_n(std::as_const(*this).data(), size_, next.data);
      next.size = size_;
      std::uninitialized_copy_n(source, count, next.data + size_);
    }
    next.size = needed;
    commit(next, n);
    return Status::kOk;
  }

  template <
      typename... Args,
      std::enable_if_t<Policy::kCanThrow || std::is_nothrow_constructible_v<T, Args&&...>, int> = 0>
  [[nodiscard]] Status try_emplace_back(Args&&... args) noexcept(
      kNoThrowRelocation && std::is_nothrow_constructible_v<T, Args&&...>) {
    if (size_ < capacity()) {
      construct_in_place(std::forward<Args>(args)...);
      return Status::kOk;
    }
    if (size_ == kMaxSize) return Status::kIntegerOverflow;
    const Size n = size_ == 0 ? 1 : (size_ > kMaxSize / 2 ? kMaxSize : size_ * 2);
    Pending next(n);
    if (!next.data) return Status::kOutOfMemory;
    if constexpr (std::is_nothrow_move_constructible_v<T> ||
                  (kNoThrowRelocation && std::is_nothrow_constructible_v<T, Args&&...>)) {
      // Consume aliased arguments before relocating their enclosing elements.
      ::new (static_cast<void*>(next.data + size_)) T(std::forward<Args>(args)...);
      for (auto& value : *this) next.append(std::move_if_noexcept(value));
      ++next.size;
    } else {
      // Finish all potentially throwing copies before consuming any arguments.
      for (const auto& value : *this) next.append(value);
      next.append(staged_argument(next, std::forward<Args>(args))...);
    }
    commit(next, n);
    return Status::kOk;
  }

  template <typename U = T, EnableCopy<U> = 0>
  [[nodiscard]] Status try_copy_from(const SmallVecStorage& other) noexcept(
      std::is_nothrow_copy_constructible_v<T>) {
    if (this == &other) return Status::kOk;
    if (other.empty() || (std::is_nothrow_copy_constructible_v<T> && other.size_ <= capacity())) {
      clear();
      for (const auto& value : other) {
        ::new (static_cast<void*>(data() + size_)) T(value);
        ++size_;
      }
      return Status::kOk;
    }
    if (other.size_ <= N && (empty() || heap_)) {
      Pending next(inline_data());
      for (const auto& value : other) next.append(value);
      commit(next, N);
      return Status::kOk;
    }
    if constexpr (!std::is_nothrow_copy_constructible_v<T> && kNoThrowRelocation) {
      if (other.size_ <= N) {
        SmallVecStorage tmp;
        const auto status = tmp.try_copy_from(other);
        if (status == Status::kOk) *this = std::move(tmp);
        return status;
      }
    }
    const Size n = other.size_ < N ? N : other.size_;
    Pending next(n);
    if (!next.data) return Status::kOutOfMemory;
    for (const auto& value : other) next.append(value);
    commit(next, n);
    return Status::kOk;
  }

  void clear() noexcept {
    if constexpr (!std::is_trivially_destructible_v<T>) {
      while (size_) pop_back();
    } else {
      size_ = 0;
    }
  }

  void pop_back() noexcept {
    --size_;
    if constexpr (!std::is_trivially_destructible_v<T>) std::launder(data() + size_)->~T();
  }

  [[nodiscard]] T& operator[](Size i) noexcept { return data()[i]; }
  [[nodiscard]] const T& operator[](Size i) const noexcept { return data()[i]; }
  [[nodiscard]] T* begin() noexcept { return data(); }
  [[nodiscard]] T* end() noexcept { return size_ ? data() + size_ : data(); }
  [[nodiscard]] const T* begin() const noexcept { return data(); }
  [[nodiscard]] const T* end() const noexcept { return size_ ? data() + size_ : data(); }
  [[nodiscard]] auto rbegin() noexcept { return std::make_reverse_iterator(end()); }
  [[nodiscard]] auto rend() noexcept { return std::make_reverse_iterator(begin()); }
  [[nodiscard]] auto rbegin() const noexcept { return std::make_reverse_iterator(end()); }
  [[nodiscard]] auto rend() const noexcept { return std::make_reverse_iterator(begin()); }
  [[nodiscard]] T* data() noexcept {
    auto* p = heap_ ? heap_ : inline_data();
    return size_ ? std::launder(p) : p;
  }
  [[nodiscard]] const T* data() const noexcept {
    auto* p = heap_ ? heap_ : inline_data();
    return size_ ? std::launder(p) : p;
  }
  [[nodiscard]] Size size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
  [[nodiscard]] Size capacity() const noexcept { return heap_ ? capacity_ : N; }
  [[nodiscard]] static constexpr Size max_size() noexcept { return kMaxSize; }

 protected:
  template <typename... Args>
  void construct_in_place(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args&&...>) {
    ::new (static_cast<void*>(data() + size_)) T(std::forward<Args>(args)...);
    ++size_;
  }

  void append_in_place(const T* source,
                       Size count) noexcept(std::is_nothrow_copy_constructible_v<T>) {
    std::uninitialized_copy_n(source, count, data() + size_);
    size_ += count;
  }

  template <
      typename U = T,
      std::enable_if_t<std::is_same_v<T, U> && std::is_nothrow_default_constructible_v<U>, int> = 0>
  [[nodiscard]] Status try_resize(Size n) noexcept(kNoThrowRelocation) {
    if (n > size_) {
      const auto status = try_reserve(n);
      if (status != Status::kOk) return status;
      std::uninitialized_value_construct_n(data() + size_, n - size_);
    } else if constexpr (!std::is_trivially_destructible_v<T>) {
      while (size_ > n) pop_back();
    }
    size_ = n;
    return Status::kOk;
  }

 private:
  static T* allocate(Size n) noexcept {
    if constexpr (alignof(T) > __STDCPP_DEFAULT_NEW_ALIGNMENT__) {
      return static_cast<T*>(
          ::operator new(n * sizeof(T), std::align_val_t{alignof(T)}, std::nothrow));
    } else {
      return static_cast<T*>(::operator new(n * sizeof(T), std::nothrow));
    }
  }

  static void release(T* p) noexcept {
    if (!p) return;
    if constexpr (alignof(T) > __STDCPP_DEFAULT_NEW_ALIGNMENT__) {
      ::operator delete(p, std::align_val_t{alignof(T)});
    } else {
      ::operator delete(p);
    }
  }

  struct Pending {
    explicit Pending(Size n) noexcept : data(allocate(n)), owned(true) {}
    explicit Pending(T* storage) noexcept : data(storage), owned(false) {}
    Pending(const Pending&) = delete;
    Pending& operator=(const Pending&) = delete;
    ~Pending() {
      if constexpr (!std::is_trivially_destructible_v<T>) {
        while (size) std::launder(data + --size)->~T();
      }
      if (owned) release(data);
    }

    template <typename... Args>
    void append(Args&&... args) {
      ::new (static_cast<void*>(data + size)) T(std::forward<Args>(args)...);
      ++size;
    }

    T* data;
    bool owned;
    Size size = 0;
  };

  template <typename U>
  U&& staged_argument(Pending& next, U&& value) noexcept {
    if constexpr (std::is_same_v<U, T>) {
      for (Size i = 0; i < size_; ++i) {
        if (std::addressof(value) == data() + i) return std::move(next.data[i]);
      }
    }
    return std::forward<U>(value);
  }

  void commit(Pending& next, Size capacity) noexcept {
    reset();
    if (next.owned) heap_ = std::exchange(next.data, nullptr);
    size_ = std::exchange(next.size, 0);
    capacity_ = capacity;
  }

  void reset() noexcept {
    clear();
    release(std::exchange(heap_, nullptr));
  }

  void take(SmallVecStorage& other) noexcept(kNoThrowRelocation) {
    if (other.heap_) {
      heap_ = std::exchange(other.heap_, nullptr);
      size_ = std::exchange(other.size_, 0);
      capacity_ = other.capacity_;
    } else if constexpr (N != 0) {
      for (; size_ < other.size_; ++size_) {
        ::new (static_cast<void*>(inline_data() + size_)) T(std::move_if_noexcept(other[size_]));
      }
      other.clear();
    }
  }

  T* heap_ = nullptr;
  Size capacity_ = 0;
  Size size_ = 0;
};

// Records shared by exception-enabled and exception-free translation units must
// have identical member types, construction constraints and inline definitions.
template <typename T, std::size_t N = 8>
class CheckedSmallVec final : public SmallVecStorage<T, N, SmallVecNoExceptions> {
  static_assert(std::is_nothrow_move_constructible_v<T>, "CheckedSmallVec requires noexcept move");
  template <typename U>
  using EnableReservedCopy =
      std::enable_if_t<std::is_same_v<T, U> && std::is_nothrow_copy_constructible_v<U>, int>;

 public:
  using value_type = T;
  using SmallVecStorage<T, N, SmallVecNoExceptions>::try_resize;

  // Requires count <= capacity() - size(). The source may be a subrange
  // of the current elements. A zero count accepts nullptr.
  template <typename U = T, EnableReservedCopy<U> = 0>
  void append_reserved(const T* source, std::size_t count) noexcept {
    if (count) this->append_in_place(source, count);
  }

  // Requires size() < capacity().
  void push_reserved(T&& value) noexcept { this->construct_in_place(std::move(value)); }

  template <typename U = T, EnableReservedCopy<U> = 0>
  void push_reserved(const T& value) noexcept {
    this->append_in_place(std::addressof(value), 1);
  }
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_ARRAY_HPP_
