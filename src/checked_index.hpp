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
namespace index_detail {

struct Key {
  explicit Key(std::uintptr_t key) noexcept : first(key) {}
  const std::uintptr_t first;
};

// The AVL tree bounds lookup and insertion depth. Its nodes also form a sorted
// list, so rotations preserve iterators and destruction needs no traversal stack.
template <typename Entry>
class Tree {
 public:
  using value_type = Entry;

 private:
  struct Node {
    template <typename... Args>
    Node(Node* successor, std::uintptr_t key, const Args&... args) noexcept
        : entry(key, args...), next(successor) {}

    value_type entry;
    Node* next;
    Node* child[2]{};
    int height = 1;
  };
  static_assert(!std::is_same_v<Entry, Key> || sizeof(Node) <= 5 * sizeof(std::uintptr_t));
  static_assert(!std::is_same_v<Entry, std::pair<const std::uintptr_t, std::uintptr_t>> ||
                sizeof(Node) <= 6 * sizeof(std::uintptr_t));

  template <bool Const>
  class Iterator {
    friend class Tree;
    template <bool>
    friend class Iterator;

    explicit Iterator(Node* node) noexcept : node_(node) {}
    Node* node_ = nullptr;

   public:
    using iterator_category = std::forward_iterator_tag;
    using value_type = Entry;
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

  Tree() noexcept = default;
  Tree(const Tree&) = delete;
  Tree& operator=(const Tree&) = delete;
  Tree(Tree&& other) noexcept { swap(other); }
  Tree& operator=(Tree&& other) noexcept {
    Tree old(std::move(other));
    swap(old);
    return *this;
  }
  ~Tree() {
    while (first_) {
      auto* node = first_;
      first_ = node->next;
      delete node;
    }
  }

  void swap(Tree& other) noexcept {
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

  // Equality belongs to the lower bound. Continue left for the strict predecessor.
  [[nodiscard]] std::pair<const_iterator, const_iterator> neighbors(
      std::uintptr_t key) const noexcept {
    Node* before = nullptr;
    Node* lower = nullptr;
    auto* node = root_;
    while (node) {
      if (node->entry.first < key) {
        before = node;
        node = node->child[1];
      } else {
        lower = node;
        node = node->child[0];
      }
    }
    return {const_iterator(before), const_iterator(lower)};
  }

  bool erase(std::uintptr_t key) noexcept {
    Node* target = lookup(key);
    if (!target) return false;
    Node* prev = neighbors(key).first.node_;
    if (prev)
      prev->next = target->next;
    else
      first_ = target->next;
    Node* detached = detach(root_, key);
    --size_;
    delete detached;
    return true;
  }

 protected:
  template <typename... Args>
  [[nodiscard]] bool add(std::uintptr_t key, const Args&... args) noexcept {
    return insert(root_, first_, key, args...);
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

  static void rebalance(Node*& node) noexcept {
    update(node);
    const int bf = height(node->child[0]) - height(node->child[1]);
    if (bf > 1) {
      if (height(node->child[0]->child[1]) > height(node->child[0]->child[0])) {
        promote(node->child[0], true);
      }
      promote(node, false);
    } else if (bf < -1) {
      if (height(node->child[1]->child[0]) > height(node->child[1]->child[1])) {
        promote(node->child[1], false);
      }
      promote(node, true);
    }
  }

  static Node* detach_min(Node*& node) noexcept {
    if (!node->child[0]) {
      Node* min_node = node;
      node = node->child[1];
      return min_node;
    }
    Node* min_node = detach_min(node->child[0]);
    rebalance(node);
    return min_node;
  }

  static Node* detach(Node*& node, std::uintptr_t key) noexcept {
    if (!node) return nullptr;
    Node* removed = nullptr;
    if (key < node->entry.first) {
      removed = detach(node->child[0], key);
    } else if (key > node->entry.first) {
      removed = detach(node->child[1], key);
    } else {
      removed = node;
      if (!node->child[0] || !node->child[1]) {
        node = node->child[0] ? node->child[0] : node->child[1];
        return removed;
      }
      Node* succ = detach_min(node->child[1]);
      succ->child[0] = node->child[0];
      succ->child[1] = node->child[1];
      node = succ;
    }
    if (node) rebalance(node);
    return removed;
  }

  // link is the list pointer from the predecessor, or first_ at the left edge.
  template <typename... Args>
  bool insert(Node*& node, Node*& link, std::uintptr_t key, const Args&... args) noexcept {
    if (!node) {
      auto* added = new (std::nothrow) Node(link, key, args...);
      if (!added) return false;
      node = added;
      link = added;
      ++size_;
      return true;
    }
    if (key == node->entry.first) return true;
    const bool right = key > node->entry.first;
    auto*& child = node->child[right];
    if (!insert(child, right ? node->next : link, key, args...)) return false;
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
}  // namespace index_detail

template <typename V>
class CheckedIndex : public index_detail::Tree<std::pair<const std::uintptr_t, V>> {
  static_assert(std::is_nothrow_copy_constructible_v<V>);
  static_assert(std::is_nothrow_destructible_v<V>);
  using Base = index_detail::Tree<std::pair<const std::uintptr_t, V>>;

 public:
  void swap(CheckedIndex& other) noexcept { Base::swap(other); }

  // An existing key succeeds without allocating or replacing its value.
  [[nodiscard]] bool try_emplace(std::uintptr_t key, const V& value) noexcept {
    return this->add(key, value);
  }
};

class CheckedSet : private index_detail::Tree<index_detail::Key> {
 public:
  using Tree::empty;
  using Tree::size;

  [[nodiscard]] bool contains(std::uintptr_t key) const noexcept { return find(key) != end(); }
  [[nodiscard]] bool try_insert(std::uintptr_t key) noexcept { return add(key); }
};

}  // namespace yukiplt::detail

#endif  // YUKIPLT_CHECKED_INDEX_HPP_
