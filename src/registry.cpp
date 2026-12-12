// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "registry.hpp"

#include <algorithm>

#include "common.hpp"
#include "maps_cache.hpp"
#include "memory.hpp"
#include "random_word.hpp"
#include "registry_access.hpp"

#if defined(YUKIPLT_REQUIRE_NO_EXCEPTIONS) && defined(__cpp_exceptions)
#error "Registry storage must be compiled with -fno-exceptions"
#endif

namespace yukiplt::detail {

Registry::Registry() noexcept {
  uint64_t salt = 0;
  const int error = draw_salt(salt);
  if (error != 0) {
    salt_errno_ = error;
    return;
  }
  salt_errno_ = 0;
  // Keep bit 31 of the salt clear and every record index below 2^31 (claim()
  // enforces it): then index ^ low32(salt) never has bit 31 set where
  // low32(~salt) does, so no issued id can equal kInvalidId.
  salt_ = salt & kSaltMask;
  salt_ready_ = true;
}

Registry& Registry::instance() noexcept {
  // Never destroyed: a HookHandle (or a thread) may call in after static
  // destructors have begun.
  static NoDestructor<Registry> reg;
  return reg.get();
}

Registry::Record* Registry::resolve(uint64_t id) noexcept {
  if (id == kInvalidId) return nullptr;
  const uint64_t raw = id ^ salt_;
  uint32_t index = static_cast<uint32_t>(raw & 0xffffffffu);
  uint32_t gen = static_cast<uint32_t>(raw >> 32);
  if (index >= records_.size()) return nullptr;
  Record& r = records_[index];
  if (!r.in_use || r.generation != gen) return nullptr;
  return &r;
}

const Registry::Record* Registry::resolve(uint64_t id) const noexcept {
  return const_cast<Registry*>(this)->resolve(id);
}

bool Registry::slot_is_live(uintptr_t addr) const noexcept {
  // An invalidated group (its image was forgotten) no longer owns its slots: the
  // caller has relinquished them, so a new instance may be hooked at the same
  // address.  forget_custom_image() removes such a group's slots from the index,
  // so presence in the index is exactly "owned by a live, non-invalidated group".
  return index_find(addr) != index_.size();
}

namespace {
// Fibonacci hashing of a GOT slot address; retain the distinguishing bit of
// adjacent 4-byte slots on a 32-bit process.
inline size_t slot_hash(uintptr_t addr, size_t mask) noexcept {
  return static_cast<size_t>((static_cast<uint64_t>(addr >> (sizeof(uintptr_t) == 8 ? 3 : 2)) *
                              0x9E3779B97F4A7C15ull) >>
                             17) &
         mask;
}
}  // namespace

size_t Registry::index_find(uintptr_t addr) const noexcept {
  const size_t cap = index_.size();
  if (cap == 0 || addr == 0) return cap;
  const size_t mask = cap - 1;
  for (size_t i = slot_hash(addr, mask);; i = (i + 1) & mask) {
    if (index_[i].address == addr) return i;
    if (index_[i].address == 0) return cap;
  }
}

void Registry::index_insert(uintptr_t addr, uint32_t record) noexcept {
  // Capacity was reserved by index_reserve(); the load factor stays <= 1/2, so
  // an empty position always exists.
  const size_t mask = index_.size() - 1;
  size_t i = slot_hash(addr, mask);
  while (index_[i].address != 0) i = (i + 1) & mask;
  index_[i].address = addr;
  index_[i].record = record;
  ++index_used_;
}

void Registry::index_erase(uintptr_t addr, uint32_t record) noexcept {
  size_t i = index_find(addr);
  if (i == index_.size() || index_[i].record != record) return;
  // Backward-shift deletion keeps every probe chain unbroken without tombstones.
  const size_t mask = index_.size() - 1;
  size_t hole = i;
  for (size_t j = (hole + 1) & mask; index_[j].address != 0; j = (j + 1) & mask) {
    const size_t home = slot_hash(index_[j].address, mask);
    // Move j into the hole if its home position does not lie cyclically in (hole, j].
    const bool in_range = hole <= j ? (home > hole && home <= j) : (home > hole || home <= j);
    if (!in_range) {
      index_[hole] = index_[j];
      hole = j;
    }
  }
  index_[hole] = IndexEntry{};
  --index_used_;
}

void Registry::index_erase_record(const Record& r, uint32_t record) noexcept {
  for (const SlotRecord& s : r.slots) index_erase(s.address, record);
}

namespace {
// Both tables cap their load factor at one half. Compute the new size before
// allocating so a failed growth leaves all existing entries in place.
template <typename T>
Error prepare_table(CheckedSmallVec<T, 16>& table, size_t current, size_t used,
                    size_t extra) noexcept {
  constexpr size_t limit = CheckedSmallVec<T, 16>::max_size();
  if (used > limit / 2 || extra > limit / 2 - used) return Error::Make(ErrorCode::kIntegerOverflow);
  const size_t needed = (used + extra) * 2;
  if (needed <= current) return Error::Ok();
  size_t cap = current ? current : 16;
  while (cap < needed) {
    if (cap > limit / 2) return Error::Make(ErrorCode::kIntegerOverflow);
    cap *= 2;
  }
  return small_vec_error(table.try_resize(cap));
}
}  // namespace

Error Registry::index_reserve(size_t extra) noexcept {
  CheckedSmallVec<IndexEntry, 16> table;
  if (Error e = prepare_table(table, index_.size(), index_used_, extra)) return e;
  if (table.empty()) return Error::Ok();
  const size_t cap = table.size();
  const size_t mask = cap - 1;
  for (const IndexEntry& e : index_) {
    if (e.address == 0) continue;
    size_t i = slot_hash(e.address, mask);
    while (table[i].address != 0) i = (i + 1) & mask;
    table[i] = e;
  }
  index_ = std::move(table);
  return Error::Ok();
}

namespace {
size_t page_hash(uintptr_t address, size_t mask) noexcept {
  return static_cast<size_t>((static_cast<uint64_t>(address) * 0x9E3779B97F4A7C15ull) >> 32) & mask;
}
}  // namespace
size_t Registry::page_find(uintptr_t page) const noexcept {
  if (pages_.empty()) return 0;
  size_t mask = pages_.size() - 1;
  size_t i = page_hash(page, mask);
  while (pages_[i].owners && pages_[i].address != page) i = (i + 1) & mask;
  return pages_[i].owners ? i : pages_.size();
}
Error Registry::page_reserve(size_t extra) noexcept {
  CheckedSmallVec<PageEntry, 16> next;
  if (Error e = prepare_table(next, pages_.size(), pages_used_, extra)) return e;
  if (next.empty()) return Error::Ok();
  const size_t cap = next.size();
  for (const auto& entry : pages_) {
    if (!entry.owners) continue;
    size_t i = page_hash(entry.address, cap - 1);
    while (next[i].owners) i = (i + 1) & (cap - 1);
    next[i] = entry;
  }
  pages_ = std::move(next);
  return Error::Ok();
}
void Registry::page_insert(uintptr_t page) noexcept {
  size_t i = page_hash(page, pages_.size() - 1);
  while (pages_[i].owners && pages_[i].address != page) i = (i + 1) & (pages_.size() - 1);
  if (!pages_[i].owners) {
    pages_[i].address = page;
    ++pages_used_;
  }
  ++pages_[i].owners;
}
void Registry::page_erase(uintptr_t page) noexcept {
  size_t hole = page_find(page);
  if (hole == pages_.size() || --pages_[hole].owners) return;
  const size_t mask = pages_.size() - 1;
  for (size_t j = (hole + 1) & mask; pages_[j].owners; j = (j + 1) & mask) {
    size_t home = page_hash(pages_[j].address, mask);
    bool in_range = hole <= j ? (home > hole && home <= j) : (home > hole || home <= j);
    if (!in_range) {
      pages_[hole] = pages_[j];
      hole = j;
    }
  }
  pages_[hole] = {};
  --pages_used_;
}
void Registry::update_pending(const Record& record, bool add) noexcept {
  if (record.image.invalidated) return;
  for (const auto& residue : record.residue) {
    auto& page = pages_[page_find(residue.page)];
    if (add)
      ++page.pending;
    else
      --page.pending;
  }
}
void Registry::unindex_pages(Record& record) noexcept {
  if (record.image.invalidated) return;
  update_pending(record, false);
  for (uintptr_t address : record.pages) {
    auto& page = pages_[page_find(address)];
    if (record.cache && --page.bindings == 0) page.cache = nullptr;
    page_erase(address);
  }
}

Result<uint64_t> Registry::claim(const ImageIdentity& image, const SlotRecord* slots, size_t count,
                                 const char* system_path) noexcept {
  if (slots == nullptr || count == 0 || !salt_ready_ || ids_exhausted_)
    return Error::Make(ErrorCode::kAlreadyHooked);

  // No slot may already be owned by a live group (one slot, one owner).  The
  // liveness test and the insert happen under one lock, closing the
  // check-then-insert race against a concurrent claim of the same slot.
  for (size_t i = 0; i < count; ++i) {
    if (slot_is_live(slots[i].address)) return Error::Make(ErrorCode::kAlreadyHooked);
  }

  // Grow the index before anything else, so inserting below cannot fail.
  if (Error e = index_reserve(count)) return e;
  CheckedSmallVec<uintptr_t, 2> group_pages;
  const size_t ps = page_size();
  if (!ps) return Error::Make(ErrorCode::kAlreadyHooked);
  if (Error e = small_vec_error(group_pages.try_reserve(count))) return e;
  for (size_t i = 0; i < count; ++i)
    group_pages.push_reserved(slots[i].address & ~(uintptr_t(ps) - 1));
  std::sort(group_pages.begin(), group_pages.end());
  CheckedSmallVec<uintptr_t, 2> unique_pages;
  for (uintptr_t page : group_pages) {
    if (!unique_pages.empty() && unique_pages[unique_pages.size() - 1] == page) continue;
    if (Error e = small_vec_error(unique_pages.try_push_back(page))) return e;
  }
  if (Error e = page_reserve(unique_pages.size())) return e;

  if (free_list_.empty()) {
    // Indices stay below 2^31 so a salted id can never equal kInvalidId.
    if (records_.size() >= kIndexLimit) return Error::Make(ErrorCode::kOutOfBounds);
    // Keep the free list able to hold every record without a later allocation,
    // so freeing a record (finish_restore/release) never allocates. Reserve before
    // adding the record, so either allocation can fail without losing it.
    const size_t needed = records_.size() + 1;
    if (needed > free_list_.capacity()) {
      const size_t limit = std::min(size_t{kIndexLimit}, free_list_.max_size());
      if (needed > limit) return Error::Make(ErrorCode::kOutOfBounds);
      const size_t capacity = free_list_.capacity();
      const size_t target = capacity > limit / 2 ? limit : std::max(needed, capacity * 2);
      if (Error e = small_vec_error(free_list_.try_reserve(target))) return e;
    }
    const auto index = static_cast<uint32_t>(records_.size());
    Record record;
    record.generation = generation_floor_;
    if (Error e = small_vec_error(records_.try_push_back(std::move(record)))) return e;
    free_list_.push_reserved(index);
  }

  const uint32_t index = free_list_[free_list_.size() - 1];
  Record& r = records_[index];
  // Prepare the record while it is still on the free list. Every residual
  // page belongs to one of these slots, so count also bounds the residue.
  if (Error e = small_vec_error(r.slots.try_reserve(count))) return e;
  if (Error e = small_vec_error(r.residue.try_reserve(count))) return e;
  OwnedText path;
  if (image.instance_token == 0 && system_path) {
    if (Error e = small_vec_error(path.try_assign(system_path))) return e;
  }
  r.slots.clear();
  r.residue.clear();
  r.slots.append_reserved(slots, count);
  r.pages = std::move(unique_pages);
  r.image = image;
  r.system_path = std::move(path);
  r.diagnostic = {};
  r.state = GroupState::kPrepared;
  r.in_use = true;
  free_list_.pop_back();
  for (size_t i = 0; i < count; ++i) index_insert(slots[i].address, index);
  for (uintptr_t page : r.pages) page_insert(page);
  return make_id(r.generation, index);
}

void Registry::advance_generation(Record& record) noexcept {
  if (record.generation == UINT32_MAX) {
    ids_exhausted_ = true;
  } else {
    ++record.generation;
  }
}

Error trim_registry_storage() noexcept { return Registry::instance().trim_idle_storage(); }

Error Registry::trim_idle_storage() noexcept {
  for (const auto& record : records_)
    if (record.in_use) return Error::Make(ErrorCode::kInvalidArgument);
  for (const auto& record : records_)
    if (record.generation > generation_floor_) generation_floor_ = record.generation;
  records_ = {};
  free_list_ = {};
  index_ = {};
  index_used_ = 0;
  pages_ = {};
  pages_used_ = 0;
  return Error::Ok();
}

void Registry::mark_installed(uint64_t id) {
  Record* r = resolve(id);
  if (r == nullptr || r->state != GroupState::kPrepared) return;
  r->state = GroupState::kInstalled;
}

void Registry::mark_indeterminate(uint64_t id, const SlotRecord* slots, size_t count,
                                  const PageResidueRecord* pages, size_t page_count) {
  Record* r = resolve(id);
  if (r == nullptr) return;
  update_pending(*r, false);
  r->state = GroupState::kIndeterminate;
  if (slots != nullptr) {
    // The written-back slots are the group's own slots with updated values; the
    // addresses (and so the index) do not change.  `count` never exceeds the
    // reserved capacity.
    r->slots.clear();
    r->slots.append_reserved(slots, count);
  }
  r->residue.clear();
  r->residue.append_reserved(pages, page_count);
  update_pending(*r, true);
}

void Registry::drop(uint64_t id) { (void)release(id); }

Error Registry::begin_restore(uint64_t id, ImageIdentity& image, SlotRecord* slots, size_t slot_cap,
                              size_t* slot_count, PageResidueRecord* pages, size_t page_cap,
                              size_t* page_count) {
  Record* r = resolve(id);
  if (r == nullptr) return Error::Make(ErrorCode::kInvalidArgument);
  if (r->image.invalidated) return Error::Make(ErrorCode::kImageInvalidated);
  if (r->state != GroupState::kInstalled && r->state != GroupState::kIndeterminate)
    return Error::Make(ErrorCode::kNotInstalled);

  r->state = GroupState::kRestoring;
  image = r->image;
  size_t n = r->slots.size() < slot_cap ? r->slots.size() : slot_cap;
  for (size_t i = 0; i < n; ++i) slots[i] = r->slots[i];
  if (slot_count != nullptr) *slot_count = r->slots.size();
  size_t pn = r->residue.size() < page_cap ? r->residue.size() : page_cap;
  for (size_t i = 0; i < pn; ++i) pages[i] = r->residue[i];
  if (page_count != nullptr) *page_count = r->residue.size();
  return Error::Ok();
}

void Registry::finish_restore(uint64_t id, bool released, GroupState not_released_state,
                              const SlotRecord* slots, size_t slot_count,
                              const PageResidueRecord* pages, size_t page_count) {
  Record* r = resolve(id);
  if (r == nullptr) return;
  if (released) {
    const auto index = index_of(id);
    if (!r->image.invalidated) index_erase_record(*r, index);
    if (r->image.invalidated) invalidate_cache(id);
    unindex_pages(*r);
    r->cache.reset();
    r->in_use = false;
    advance_generation(*r);
    r->slots.clear();
    r->residue.clear();
    r->system_path = {};
    free_list_.push_reserved(index);
    return;
  }
  r->state = not_released_state;
  if (slots != nullptr) {
    r->slots.clear();
    r->slots.append_reserved(slots, slot_count);
  }
  if (pages != nullptr) {
    update_pending(*r, false);
    r->residue.clear();
    r->residue.append_reserved(pages, page_count);
    update_pending(*r, true);
  }
}

Error Registry::release(uint64_t id) {
  Record* r = resolve(id);
  if (r == nullptr) return Error::Make(ErrorCode::kInvalidArgument);
  const auto index = index_of(id);
  if (!r->image.invalidated) index_erase_record(*r, index);
  if (!r->residue.empty() || r->image.invalidated) invalidate_cache(id);
  unindex_pages(*r);
  r->cache.reset();
  r->in_use = false;
  advance_generation(*r);
  r->slots.clear();
  r->residue.clear();
  r->system_path = {};
  free_list_.push_reserved(index);
  return Error::Ok();
}

Error Registry::snapshot_path(uint64_t id, OwnedText& path) const noexcept {
  const Record* r = resolve(id);
  if (r == nullptr) return Error::Make(ErrorCode::kInvalidArgument);
  return small_vec_error(path.try_assign(r->system_path.view()));
}

Error Registry::snapshot(uint64_t id, ImageIdentity& image, SlotRecord* slots, size_t cap,
                         size_t* count) const {
  const Record* r = resolve(id);
  if (r == nullptr) return Error::Make(ErrorCode::kInvalidArgument);
  image = r->image;
  size_t n = r->slots.size() < cap ? r->slots.size() : cap;
  for (size_t i = 0; i < n; ++i) slots[i] = r->slots[i];
  if (count != nullptr) *count = r->slots.size();
  return Error::Ok();
}

void Registry::record_diagnostic(uint64_t id, const RecoveryDiagnostic& diagnostic) noexcept {
  if (Record* r = resolve(id)) r->diagnostic = diagnostic;
}

Error Registry::recovery_snapshot(uint64_t id, RecoveryDiagnostic& diagnostic, ResidualPage* pages,
                                  size_t capacity) const noexcept {
  const Record* r = resolve(id);
  if (r == nullptr) return Error::Make(ErrorCode::kInvalidArgument);
  diagnostic = r->diagnostic;
  diagnostic.image_invalidated = r->image.invalidated;
  diagnostic.residual_page_count = r->residue.size();
  for (size_t i = 0; i < capacity && i < r->residue.size(); ++i) {
    const auto& p = r->residue[i];
    pages[i] = {p.page, static_cast<uint32_t>(p.original_prot),
                static_cast<uint32_t>(p.original_prot | kProtWrite), p.sys_errno};
  }
  return Error::Ok();
}

size_t Registry::forget_custom_image(const ImageIdentity& image) {
  size_t n = 0;
  for (size_t index = 0; index < records_.size(); ++index) {
    Record& r = records_[index];
    if (!r.in_use || r.image.invalidated) continue;
    if (r.image.instance_token == 0) continue;  // system images are not forgettable
    if (r.image.load_bias == image.load_bias && r.image.phdr_addr == image.phdr_addr &&
        r.image.phdr_count == image.phdr_count && r.image.instance_token == image.instance_token) {
      // An invalidated group no longer owns its slots; drop them from the index
      // so a new instance at the same address can be claimed.
      index_erase_record(r, static_cast<uint32_t>(index));
      invalidate_cache(make_id(r.generation, static_cast<uint32_t>(index)));
      unindex_pages(r);
      r.cache.reset();
      r.image.invalidated = true;
      ++n;
    }
  }
  return n;
}

bool Registry::is_installed(uint64_t id) const {
  const Record* r = resolve(id);
  return r != nullptr && r->state == GroupState::kInstalled;
}

bool Registry::owns_live_replacement(uint64_t id) const {
  const Record* r = resolve(id);
  if (r == nullptr) return false;
  if (r->state == GroupState::kInstalled) return true;
  if (r->state == GroupState::kIndeterminate) {
    for (const SlotRecord& s : r->slots) {
      if (s.ever_written) return true;
    }
  }
  return false;
}

uintptr_t Registry::first_slot_of(uint64_t id) const {
  const Record* r = resolve(id);
  return (r != nullptr && !r->slots.empty()) ? r->slots[0].address : 0;
}

size_t Registry::live_count() const {
  size_t n = 0;
  for (const Record& r : records_) {
    if (r.in_use) ++n;
  }
  return n;
}

}  // namespace yukiplt::detail

namespace yukiplt::detail {
Error Registry::check_cache(uint64_t id, const MapsCacheState* cache) const noexcept {
  const auto* record = resolve(id);
  if (!record || !cache || cache->invalid) return Error::Make(ErrorCode::kInvalidArgument);
  if (record->cache && record->cache.get() != cache)
    return Error::Make(ErrorCode::kInvalidArgument);
  if (record->cache.get() == cache) return Error::Ok();
  if (!record->cache && !record->residue.empty()) return Error::Make(ErrorCode::kInvalidArgument);
  for (uintptr_t page : record->pages) {
    size_t i = page_find(page);
    if (i != pages_.size() && pages_[i].cache && pages_[i].cache != cache)
      return Error::Make(ErrorCode::kInvalidArgument);
  }
  return Error::Ok();
}
Error Registry::bind_cache(uint64_t id, const MapsCacheOwner& cache) {
  auto* record = resolve(id);
  if (!record || !cache || cache->invalid) return Error::Make(ErrorCode::kInvalidArgument);
  if (record->cache && record->cache.get() != cache.get())
    return Error::Make(ErrorCode::kInvalidArgument);
  if (record->cache.get() == cache.get()) return Error::Ok();
  if (record->state != GroupState::kPrepared &&
      (record->state != GroupState::kInstalled || !record->residue.empty()))
    return Error::Make(ErrorCode::kInvalidArgument);
  auto held = cache;
  if (!held) return Error::Make(ErrorCode::kOutOfBounds);
  const size_t ps = cache->page_size;
  struct PendingCacheEntry {
    uintptr_t page;
    VmaInfo vma;
  };
  CheckedSmallVec<PendingCacheEntry, 8> to_add;
  for (const auto& slot : record->slots) {
    const uintptr_t page = slot.address & ~(static_cast<uintptr_t>(ps) - 1);
    size_t i = page_find(page);
    if (i != pages_.size() && pages_[i].cache && pages_[i].cache != cache.get())
      return Error::Make(ErrorCode::kInvalidArgument);
    VmaInfo vma;
    if (Error e = cache->lookup(page, vma)) return e;
    if (cache->pages.find(page) == cache->pages.end()) {
      bool duplicate = false;
      for (const auto& pending : to_add) {
        if (pending.page == page) {
          duplicate = true;
          break;
        }
      }
      if (!duplicate) {
        const auto status = to_add.try_push_back(PendingCacheEntry{page, vma});
        if (status != SmallVecStatus::kOk) {
          return Error::Make(status == SmallVecStatus::kOutOfMemory ? ErrorCode::kOutOfMemory
                                                                    : ErrorCode::kOutOfBounds);
        }
      }
    }
  }
  for (size_t inserted = 0; inserted != to_add.size(); ++inserted) {
    if (Error e = cache->remember_page(to_add[inserted].page, to_add[inserted].vma)) {
      for (size_t j = 0; j != inserted; ++j) (void)cache->pages.erase(to_add[j].page);
      return e;
    }
  }
  record->cache = std::move(held);
  // Preserve cache validation/invalidation across the restore lock handoff.
  // The forgotten image has already relinquished its page index entries.
  if (record->image.invalidated) return Error::Ok();
  for (uintptr_t page : record->pages) {
    auto& entry = pages_[page_find(page)];
    entry.cache = cache.get();
    ++entry.bindings;
  }
  return Error::Ok();
}
CachedPage* Registry::cached_page(uintptr_t page) noexcept {
  size_t i = page_find(page);
  if (i == pages_.size() || !pages_[i].cache) return nullptr;
  auto& tracked = pages_[i].cache->pages;
  auto found = tracked.find(page);
  return found == tracked.end() ? nullptr : &found->second;
}
bool Registry::cache_bound(const MapsCacheState* cache) const noexcept {
  for (const auto& record : records_)
    if (record.in_use && record.cache.get() == cache) return true;
  return false;
}
Error Registry::prepare_cache_update(const MapsCacheState* cache,
                                     MapsCacheState& next) const noexcept {
  if (free_list_.size() == records_.size()) return Error::Ok();
  for (const auto& record : records_) {
    if (!record.in_use || record.image.invalidated) continue;
    if (!cache || record.cache.get() != cache) {
      // A foreign residual page can change protection after this snapshot is
      // published. Require a refresh before using it through this cache.
      for (const auto& page : record.residue) {
        VmaInfo vma;
        Error coverage = next.lookup(page.page, vma, true);
        if (coverage.code == ErrorCode::kOutOfBounds) continue;
        if (coverage) return coverage;
        if (Error e = next.remember_page(page.page, vma)) return e;
        next.pages.find(page.page)->second.invalid = true;
      }
      continue;
    }
    for (const auto& slot : record.slots) {
      VmaInfo vma;
      if (Error e = next.lookup(slot.address & ~(uintptr_t(next.page_size) - 1), vma, true))
        return e;
      if (!vma.readable || vma.executable || vma.shared)
        return Error::Make(ErrorCode::kPermissionDenied);
    }
    for (const auto& page : record.residue) {
      VmaInfo vma;
      if (Error e = next.lookup(page.page, vma, true)) return e;
      int prot = prot_of(vma);
      if (prot != page.original_prot && prot != (page.original_prot | kProtWrite))
        return Error::Make(ErrorCode::kPermissionDenied);
    }
  }
  return Error::Ok();
}
bool Registry::page_pending(uintptr_t page) const noexcept {
  size_t i = page_find(page);
  return i != pages_.size() && pages_[i].pending != 0;
}
bool Registry::fork_clean() const noexcept {
  for (const auto& record : records_)
    if (record.in_use && (record.state != GroupState::kInstalled || !record.residue.empty()))
      return false;
  return true;
}
void Registry::invalidate_cache(uint64_t id) noexcept {
  auto* record = resolve(id);
  if (!record || !record->cache) return;
  for (const auto& slot : record->slots) {
    auto page = slot.address & ~(uintptr_t(record->cache->page_size) - 1);
    auto it = record->cache->pages.find(page);
    if (it != record->cache->pages.end()) it->second.invalid = true;
  }
}

bool registry_ready() noexcept { return Registry::instance().salt_ready(); }
bool registry_fork_clean() noexcept { return Registry::instance().fork_clean(); }
bool cache_bound(const MapsCacheState* state) noexcept {
  return Registry::instance().cache_bound(state);
}
Error prepare_cache_update(const MapsCacheState* current, MapsCacheState& next) noexcept {
  return Registry::instance().prepare_cache_update(current, next);
}
}  // namespace yukiplt::detail
