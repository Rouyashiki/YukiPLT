// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIPLT_C_OBJECT_TABLE_HPP_
#define YUKIPLT_C_OBJECT_TABLE_HPP_

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <utility>

#include "checked_lock.hpp"
#include "yukiplt.hpp"
#include "yukiplt/detail/checked_shared.hpp"

namespace yukiplt::detail::c_objects {
enum class Kind {
  kImages,
  kImports,
  kPlan,
  kSession,
  kRules,
  kRuleReport,
  kBindings,
  kCandidates,
  kMapsCache
};
struct Object {
  explicit Object(Kind value) noexcept : kind(value) {}
  virtual ~Object() = default;
  virtual bool can_destroy() const noexcept { return true; }
  const Kind kind;
};

// The table owns one reference per live handle. A lease can outlive the
// handle. Callers still serialize use of each object, including destruction.
class ObjectTable {
 public:
  explicit ObjectTable(uint64_t salt, uint64_t next = 1) noexcept : salt_(salt), next_(next) {}
  ObjectTable(const ObjectTable&) = delete;
  ObjectTable& operator=(const ObjectTable&) = delete;

  ~ObjectTable() {
    for (size_t i = 0; i < capacity_; ++i) {
      while (auto* node = buckets_[i]) {
        buckets_[i] = node->next;
        delete node;
      }
    }
  }

  Result<uint64_t> publish(CheckedShared<Object> object) noexcept {
    if (!object) return Error::Make(ErrorCode::kOutOfMemory);
    CheckedLock lock(mutex_);
    if (Error error = lock.error()) return error;
    // Never reuse a generation, including after a failed allocation.
    uint64_t token;
    do {
      if (next_ == std::numeric_limits<uint64_t>::max())
        return Error::Make(ErrorCode::kOutOfBounds);
      token = next_++ ^ salt_;
    } while (!token);

    // An error must release the lock before the last reference goes away.
    std::unique_ptr<Node> node(new (std::nothrow) Node{});
    if (!node) return Error::Make(ErrorCode::kOutOfMemory);
    if (size_ == capacity_) {
      if (Error error = grow()) return error;
    }
    auto& head = buckets_[bucket(token, capacity_)];
    node->token = token;
    node->object = std::move(object);
    node->next = head;
    head = node.release();
    ++size_;
    return token;
  }

  [[nodiscard]] Result<CheckedShared<Object>> acquire(uint64_t token, Kind kind) noexcept {
    if (!token) return Error::Make(ErrorCode::kInvalidArgument);
    CheckedLock lock(mutex_);
    if (Error error = lock.error()) return error;
    Node** link = find(token, kind);
    if (!link) return Error::Make(ErrorCode::kInvalidArgument);
    auto lease = (*link)->object;
    if (!lease) return Error::Make(ErrorCode::kOutOfBounds);
    return lease;
  }

  Error destroy(uint64_t& token, Kind kind) noexcept {
    if (!token) return Error::Ok();
    auto lease = acquire(token, kind);
    if (!lease) return lease.error();
    if (!lease.value()->can_destroy()) return Error::Make(ErrorCode::kInvalidArgument);
    std::unique_ptr<Node> retired;
    {
      CheckedLock lock(mutex_);
      if (Error error = lock.error()) return error;
      Node** link = find(token, kind);
      if (!link) return Error::Make(ErrorCode::kInvalidArgument);
      retired.reset(*link);
      *link = retired->next;
      token = 0;
      if (--size_ == 0) {
        // Static SDK copies must retain no allocated storage once drained.
        buckets_.reset();
        capacity_ = 0;
      }
    }
    return Error::Ok();
  }

 private:
  struct Node {
    uint64_t token;
    CheckedShared<Object> object;
    Node* next;
  };

  // Sequential generations XORed with a constant visit every low-bit bucket
  // once per cycle, even on 32-bit hosts.
  static size_t bucket(uint64_t token, size_t capacity) noexcept {
    return static_cast<size_t>(token) & (capacity - 1);
  }

  Node** find(uint64_t token, Kind kind) noexcept {
    if (!capacity_) return nullptr;
    Node** link = &buckets_[bucket(token, capacity_)];
    while (*link && (*link)->token != token) link = &(*link)->next;
    return *link && (*link)->object->kind == kind ? link : nullptr;
  }

  Error grow() noexcept {
    constexpr size_t limit = std::numeric_limits<std::ptrdiff_t>::max() / sizeof(Node*);
    if (capacity_ > limit / 2) return Error::Make(ErrorCode::kOutOfBounds);
    const size_t count = capacity_ ? capacity_ * 2 : 8;
    std::unique_ptr<Node*[]> next(new (std::nothrow) Node* [count] {});
    if (!next) return Error::Make(ErrorCode::kOutOfMemory);
    for (size_t i = 0; i < capacity_; ++i) {
      while (auto* node = buckets_[i]) {
        buckets_[i] = node->next;
        auto& head = next[bucket(node->token, count)];
        node->next = head;
        head = node;
      }
    }
    buckets_ = std::move(next);
    capacity_ = count;
    return Error::Ok();
  }

  std::mutex mutex_;
  const uint64_t salt_;
  uint64_t next_;
  std::unique_ptr<Node*[]> buckets_;
  size_t capacity_ = 0;
  size_t size_ = 0;
};

Result<uint64_t> publish(CheckedShared<Object> object) noexcept;
Result<CheckedShared<Object>> acquire(uint64_t token, Kind kind) noexcept;
Error destroy(uint64_t& token, Kind kind) noexcept;
}  // namespace yukiplt::detail::c_objects

#endif  // YUKIPLT_C_OBJECT_TABLE_HPP_
