// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_CHECKED_INDEX_HPP_
#define YUKIPLT_CHECKED_INDEX_HPP_

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace yukiplt::detail {

// The AVL tree bounds lookup and insertion depth. Its nodes also form a sorted
// list, so rotations preserve iterators and destruction needs no traversal stack.
template <typename V>
class CheckedIndex {
  static_assert(std::is_nothrow_copy_constructible_v<V>);
  static_assert(std::is_nothrow_destructible_v<V>);

 public:
  using value_type = std::pair<const std::uintptr_t, V>;

 private:
  struct Node {
    Node(std::uintptr_t key, const V& value, Node* successor) noexcept
        : entry(key, value), next(successor) {}

    value_type entry;
    Node* next;
    Node* child[2]{};
    int height = 1;
  };

  template <bool Const>
  class Iterator {
    friend class CheckedIndex;
    template <bool>
    friend class Iterator;

    explicit Iterator(Node* node) noexcept : node_(node) {}
    Node* node_ = nullptr;

   public:
    using iterator_category = std::forward_iterator_tag;
    using value_type = typename CheckedIndex::value_type;
    using difference_type = std::ptrdiff_t;
    using pointer = std::conditional_t<Const, const value_type*, value_type*>;
    using reference = std::conditional_t<Const, const value_type&, value_type&>;

    Iterator() noexcept = default;
    template <bool Enabled = Const, std::enable_if_t<Enabled, int> = 0>
    Iterator(const Iterator<false>& other) noexcept : node_(other.node_) {}

    reference operator*() const noexcept { return node_->entry; }
    pointer operator->() const noexcept { return std::addressof(node_->entry); }
    Iterator& operator++() noexcept {
      node_ = node_->next;
      return *this;
    }
    Iterator operator++(int) noexcept {
      auto old = *this;
      ++*this;
      return old;
    }
    template <bool Other>
    bool operator==(const Iterator<Other>& other) const noexcept {
      return node_ == other.node_;
    }
    template <bool Other>
    bool operator!=(const Iterator<Other>& other) const noexcept {
      return !(*this == other);
    }
  };

 public:
  using iterator = Iterator<false>;
  using const_iterator = Iterator<true>;

  CheckedIndex() noexcept = default;
  CheckedIndex(const CheckedIndex&) = delete;
  CheckedIndex& operator=(const CheckedIndex&) = delete;
  CheckedIndex(CheckedIndex&& other) noexcept { swap(other); }
  CheckedIndex& operator=(CheckedIndex&& other) noexcept {
    CheckedIndex old(std::move(other));
    swap(old);
    return *this;
  }
  ~CheckedIndex() {
    while (first_) {
      auto* node = first_;
      first_ = node->next;
      delete node;
    }
  }

  void swap(CheckedIndex& other) noexcept {
    std::swap(root_, other.root_);
    std::swap(first_, other.first_);
    std::swap(size_, other.size_);
  }

  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
  [[nodiscard]] iterator begin() noexcept { return iterator(first_); }
  [[nodiscard]] const_iterator begin() const noexcept { return const_iterator(first_); }
  [[nodiscard]] iterator end() noexcept { return {}; }
  [[nodiscard]] const_iterator end() const noexcept { return {}; }
  [[nodiscard]] iterator find(std::uintptr_t key) noexcept { return iterator(lookup(key)); }
  [[nodiscard]] const_iterator find(std::uintptr_t key) const noexcept {
    return const_iterator(lookup(key));
  }

  // An existing key succeeds without allocating or replacing its value.
  [[nodiscard]] bool try_emplace(std::uintptr_t key, const V& value) noexcept {
    return insert(root_, first_, key, value);
  }

 private:
  Node* lookup(std::uintptr_t key) const noexcept {
    auto* node = root_;
    while (node && key != node->entry.first) node = node->child[key > node->entry.first];
    return node;
  }

  static int height(const Node* node) noexcept { return node ? node->height : 0; }
  static void update(Node* node) noexcept {
    const int left = height(node->child[0]);
    const int right = height(node->child[1]);
    node->height = 1 + (left > right ? left : right);
  }

  static void promote(Node*& node, bool right) noexcept {
    auto* pivot = node->child[right];
    node->child[right] = pivot->child[!right];
    pivot->child[!right] = node;
    update(node);
    update(pivot);
    node = pivot;
  }

  // link is the list pointer from the predecessor, or first_ at the left edge.
  bool insert(Node*& node, Node*& link, std::uintptr_t key, const V& value) noexcept {
    if (!node) {
      auto* added = new (std::nothrow) Node(key, value, link);
      if (!added) return false;
      node = added;
      link = added;
      ++size_;
      return true;
    }
    if (key == node->entry.first) return true;
    const bool right = key > node->entry.first;
    auto*& child = node->child[right];
    if (!insert(child, right ? node->next : link, key, value)) return false;
    if (height(child) > height(node->child[!right]) + 1) {
      if (height(child->child[!right]) > height(child->child[right])) promote(child, !right);
      promote(node, right);
    } else {
      update(node);
    }
    return true;
  }

  Node* root_ = nullptr;
  Node* first_ = nullptr;
  std::size_t size_ = 0;
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_INDEX_HPP_
