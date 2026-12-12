// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_DETAIL_CHECKED_MAP_HPP_
#define YUKIPLT_DETAIL_CHECKED_MAP_HPP_

#include <cstddef>
#include <iterator>
#include <memory>
#include <optional>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <yukiplt/detail/checked_array.hpp>

namespace yukiplt::detail {

// Insert-only table. Successful growth invalidates all pointers and iterators.
template <typename Key, typename Value, typename Hash>
class alignas(std::unordered_map<Key, Value, Hash>) CheckedMap final {
  using Size = std::size_t;
  using Status = SmallVecStatus;
  using Entry = std::pair<const Key, Value>;
  using Slot = std::optional<Entry>;
  using Table = CheckedSmallVec<Slot, 0>;
  using SdkMap = std::unordered_map<Key, Value, Hash>;
  static_assert(std::is_empty_v<Hash> && std::is_nothrow_default_constructible_v<Hash>);
  static_assert(std::is_nothrow_invocable_r_v<Size, const Hash&, const Key&>);
  static_assert(noexcept(static_cast<bool>(std::declval<const Key&>() ==
                                           std::declval<const Key&>())));
  static_assert(std::is_nothrow_copy_constructible_v<Key> &&
                std::is_nothrow_copy_constructible_v<Value> &&
                std::is_nothrow_copy_assignable_v<Value>);

 public:
  using value_type = Entry;
  class const_iterator {
    friend class CheckedMap;
    const_iterator(const Slot* slot, const Slot* end) noexcept : slot_(slot), end_(end) { skip(); }
    void skip() noexcept {
      while (slot_ != end_ && !*slot_) ++slot_;
    }
    const Slot* slot_ = nullptr;
    const Slot* end_ = nullptr;

   public:
    using iterator_category = std::forward_iterator_tag;
    using value_type = Entry;
    using difference_type = std::ptrdiff_t;
    using pointer = const Entry*;
    using reference = const Entry&;

    const_iterator() noexcept = default;
    reference operator*() const noexcept { return *operator->(); }
    pointer operator->() const noexcept { return entry_at(*slot_); }
    const_iterator& operator++() noexcept {
      ++slot_;
      skip();
      return *this;
    }
    const_iterator operator++(int) noexcept {
      auto old = *this;
      ++*this;
      return old;
    }
    bool operator==(const const_iterator& other) const noexcept { return slot_ == other.slot_; }
    bool operator!=(const const_iterator& other) const noexcept { return !(*this == other); }
  };

  CheckedMap() noexcept = default;
  CheckedMap(const CheckedMap&) = delete;
  CheckedMap& operator=(const CheckedMap&) = delete;
  CheckedMap(CheckedMap&& other) noexcept
      : table_(std::move(other.table_)), size_(std::exchange(other.size_, 0)) {}
  CheckedMap& operator=(CheckedMap&& other) noexcept {
    if (this != &other) {
      table_ = std::move(other.table_);
      size_ = std::exchange(other.size_, 0);
    }
    return *this;
  }

  void swap(CheckedMap& other) noexcept {
    std::swap(table_, other.table_);
    std::swap(size_, other.size_);
  }
  [[nodiscard]] Size size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
  [[nodiscard]] const_iterator begin() const noexcept { return {table_.begin(), table_.end()}; }
  [[nodiscard]] const_iterator end() const noexcept { return {table_.end(), table_.end()}; }

  [[nodiscard]] const Entry* find(const Key& key) const noexcept {
    if (empty()) return nullptr;
    return entry_at(table_[locate(table_, key)]);
  }

  [[nodiscard]] Status try_reserve(Size count) noexcept {
    if (count <= limit(table_.size())) return Status::kOk;
    Size n = table_.empty() ? 4 : table_.size();
    while (count > limit(n)) {
      if (n > Table::max_size() / 2) return Status::kIntegerOverflow;
      n *= 2;
    }
    Table next;
    if (auto status = next.try_resize(n); status != Status::kOk) return status;
    for (const auto& entry : *this) next[locate(next, entry.first)].emplace(entry);
    table_ = std::move(next);
    return Status::kOk;
  }

  [[nodiscard]] Status try_insert_or_assign(const Key& key, const Value& value) noexcept {
    if (!table_.empty()) {
      auto& slot = table_[locate(table_, key)];
      if (slot) {
        if (std::addressof(slot->second) != std::addressof(value)) slot->second = value;
        return Status::kOk;
      }
      if (size_ < limit(table_.size())) {
        slot.emplace(key, value);
        ++size_;
        return Status::kOk;
      }
    }
    // Both arguments may alias existing entries. The load bound leaves room
    // for size_ + 1 even at the maximum representable table size.
    const Entry incoming(key, value);
    if (auto status = try_reserve(size_ + 1); status != Status::kOk) return status;
    table_[locate(table_, incoming.first)].emplace(incoming);
    ++size_;
    return Status::kOk;
  }

 private:
  static const Entry* entry_at(const Slot& slot) noexcept {
    return slot ? std::addressof(*slot) : nullptr;
  }

  // A power-of-two table at most three quarters full always has a free slot.
  static constexpr Size limit(Size capacity) noexcept { return capacity - capacity / 4; }
  static Size locate(const Table& table, const Key& key) noexcept {
    const Hash hash{};
    const Size mask = table.size() - 1;
    Size i = static_cast<Size>(hash(key)) & mask;
    while (const auto& slot = table[i]) {
      if (slot->first == key) break;
      i = (i + 1) & mask;
    }
    return i;
  }

  Table table_;
  Size size_ = 0;
  // Keep the SDK's object footprint for records that embed this private owner.
  static_assert(sizeof(SdkMap) > sizeof(Table) + sizeof(Size));
  [[maybe_unused]] std::byte padding_[sizeof(SdkMap) - sizeof(Table) - sizeof(Size)]{};
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_DETAIL_CHECKED_MAP_HPP_
