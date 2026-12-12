// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "imports.hpp"

#include <algorithm>
#include <bitset>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <new>
#include <set>
#include <stdexcept>

#include "common.hpp"
#include "elf.hpp"
#include "yukiplt.hpp"

namespace yukiplt::detail {
namespace {

bool readable(const InspectedImage& image, uintptr_t address, size_t size) {
  uintptr_t end;
  if (size == 0 || !safe_add(address, size, end)) return false;
  for (const auto& segment : image.load_segments) {
    if ((segment.flags & PF_R) && address >= segment.vaddr_begin && end <= segment.vaddr_end)
      return true;
  }
  return false;
}

template <typename T>
[[gnu::always_inline]] inline Result<T> read(const InspectedImage& image, uintptr_t base,
                                             size_t index = 0) {
  if (index > std::numeric_limits<uintptr_t>::max() / sizeof(T))
    return Error::Make(ErrorCode::kIntegerOverflow);
  uintptr_t address;
  if (!safe_add(base, index * sizeof(T), address)) return Error::Make(ErrorCode::kIntegerOverflow);
  if (!readable(image, address, sizeof(T))) return Error::Make(ErrorCode::kOutOfBounds);
  T value;
  std::memcpy(&value, reinterpret_cast<const void*>(address), sizeof(T));
  return value;
}

bool array_readable(const InspectedImage& image, uintptr_t base, size_t count, size_t size) {
  return count <= std::numeric_limits<size_t>::max() / size && readable(image, base, count * size);
}

// Bound dynsym before interpreting an r_info index. A nonempty GNU hash's
// final bucket chain bounds the table. An empty GNU hash is different: GNU ld
// may emit symoffset=1 even when unhashed imports follow, so only the readable
// LOAD containing dynsym supplies a bound in that case (not an exact count).
Result<size_t> symbol_count(const InspectedImage& image) {
  if (image.sysv_hash != 0) {
    auto buckets = read<uint32_t>(image, image.sysv_hash);
    auto chains = read<uint32_t>(image, image.sysv_hash, 1);
    if (!buckets) return buckets.error();
    if (!chains) return chains.error();
    const uint64_t words = uint64_t{2} + buckets.value() + chains.value();
    if (buckets.value() == 0 || chains.value() == 0 || words > std::numeric_limits<size_t>::max() ||
        !array_readable(image, image.sysv_hash, static_cast<size_t>(words), sizeof(uint32_t)) ||
        !array_readable(image, image.symtab, chains.value(), sizeof(NativeElfSym)))
      return Error::Make(ErrorCode::kCorruptedElf);
    return static_cast<size_t>(chains.value());
  }
  if (image.gnu_hash == 0) return Error::Make(ErrorCode::kNoHashTable);
  auto buckets = read<uint32_t>(image, image.gnu_hash);
  auto first = read<uint32_t>(image, image.gnu_hash, 1);
  auto bloom = read<uint32_t>(image, image.gnu_hash, 2);
  if (!buckets) return buckets.error();
  if (!first) return first.error();
  if (!bloom) return bloom.error();
  if (buckets.value() == 0 || first.value() == 0 || bloom.value() == 0 ||
      (bloom.value() & (bloom.value() - 1)) != 0)
    return Error::Make(ErrorCode::kCorruptedElf);

  const uint64_t prefix = uint64_t{16} + uint64_t{bloom.value()} * sizeof(NativeElfAddr);
  const uint64_t header_size = prefix + uint64_t{buckets.value()} * 4;
  if (header_size > std::numeric_limits<size_t>::max() ||
      !readable(image, image.gnu_hash, static_cast<size_t>(header_size)))
    return Error::Make(ErrorCode::kCorruptedElf);
  // readable() above proves both additions cannot overflow.
  const uintptr_t bucket_base = image.gnu_hash + static_cast<uintptr_t>(prefix);
  const uintptr_t chain_base = image.gnu_hash + static_cast<uintptr_t>(header_size);
  uint32_t last_bucket = 0;
  for (size_t i = 0; i < buckets.value(); ++i) {
    auto bucket = read<uint32_t>(image, bucket_base, i);
    if (!bucket) return bucket.error();
    if (bucket.value() != 0 && bucket.value() < first.value())
      return Error::Make(ErrorCode::kCorruptedElf);
    last_bucket = std::max(last_bucket, bucket.value());
  }
  if (last_bucket == 0) {
    for (const auto& segment : image.load_segments) {
      if ((segment.flags & PF_R) && image.symtab >= segment.vaddr_begin &&
          image.symtab < segment.vaddr_end) {
        const size_t bound = (segment.vaddr_end - image.symtab) / sizeof(NativeElfSym);
        if (bound == 0) return Error::Make(ErrorCode::kCorruptedElf);
        return bound;
      }
    }
    return Error::Make(ErrorCode::kOutOfBounds);
  }
  size_t count = first.value();
  if (last_bucket != 0) {
    // Each iteration must have a mapped chain word AND symbol, so a missing
    // terminator cannot turn into an unbounded walk or read past PT_LOAD.
    size_t index = last_bucket;
    for (;;) {
      auto symbol = read<NativeElfSym>(image, image.symtab, index);
      auto chain = read<uint32_t>(image, chain_base, index - first.value());
      if (!symbol) return symbol.error();
      if (!chain) return chain.error();
      if (index == std::numeric_limits<uint32_t>::max())
        return Error::Make(ErrorCode::kIntegerOverflow);
      count = ++index;
      if (chain.value() & 1) break;
    }
  }
  if (!array_readable(image, image.symtab, count, sizeof(NativeElfSym)))
    return Error::Make(ErrorCode::kCorruptedElf);
  return count;
}

}  // namespace

Result<size_t> dynamic_symbol_count(const InspectedImage& image) noexcept {
  return symbol_count(image);
}

namespace {
struct BatchImportScan {
  ScanBudget& budget;
  size_t eager_bytes;
  std::string_view previous{};
  const char* furthest_nul = nullptr;
  bool group_long_names = false;

  const char* name_end(const char* name, size_t remaining) {
    if (name == previous.data()) return name + previous.size();
    const char* end;
    if (furthest_nul && name <= furthest_nul) {
      // A previously verified NUL bounds this name, even at a suffix offset.
      // One string table's worth of eager reads lets disjoint names arrive in any order.
      const size_t limit = std::max(eager_bytes, SelectedRequests::kShortNameBytes);
      end = static_cast<const char*>(std::memchr(name, 0, std::min(remaining, limit)));
      if (end) {
        eager_bytes -= std::min(eager_bytes, static_cast<size_t>(end - name) + 1);
      } else {
        eager_bytes = 0;
        end = furthest_nul;
        group_long_names = true;
      }
    } else {
      end = static_cast<const char*>(std::memchr(name, 0, remaining));
      if (!end) return nullptr;
      furthest_nul = end;
    }
    previous = {name, static_cast<size_t>(end - name)};
    return end;
  }

  void finish_names(std::vector<VersionedImportView>& records) const {
    if (!group_long_names) return;
    // All relocation and version errors have been checked in table order. Reuse
    // the batch's scratch records to group long names by their string-table offset.
    auto first = std::partition(records.begin(), records.end(), [](const auto& record) {
      return record.import.symbol.size() < SelectedRequests::kShortNameBytes;
    });
    std::sort(first, records.end(), [](const auto& a, const auto& b) {
      return a.import.symbol.data() < b.import.symbol.data();
    });
    const char* end = nullptr;
    for (; first != records.end(); ++first) {
      auto& name = first->import.symbol;
      if (!end || name.data() > end) {
        // name.end() is a verified terminator. An earlier NUL shortens the name.
        end = name.data() + std::min(name.find('\0'), name.size());
      }
      name = {name.data(), static_cast<size_t>(end - name.data())};
    }
  }
};

template <bool Own, bool Budgeted = false>
Result<ImportSnapshot> walk_imports_impl(const InspectedImage& image,
                                         void (*visit)(void*, const ImportView&) = nullptr,
                                         void* context = nullptr,
                                         BatchImportScan* batch = nullptr) {
  ImportSnapshot snapshot;
  if (image.jmprel_count == 0) return snapshot;
  auto count = symbol_count(image);
  if (!count) return count.error();
  if (!readable(image, image.strtab, image.strsz)) return Error::Make(ErrorCode::kOutOfBounds);

  // Every non-NONE DT_JMPREL record is a write to its destination, named or
  // not, so all of them take part in the duplicate-slot check — the same rule
  // the function-import scan applies to the tables it reads.  (This legacy
  // path reads only DT_JMPREL and has no scan budget; see yukiplt.h.)
  std::vector<uintptr_t> addresses;
  const bool collect_addresses = !Budgeted || image.jmprel_count > 1;
  for (size_t i = 0; i < image.jmprel_count; ++i) {
    auto record = read<NativeElfRelocation>(image, image.jmprel, i);
    if (!record) return record.error();
    const auto& rela = record.value();
    const auto symbol_index = static_cast<uint32_t>(native_reloc_symbol(rela.r_info));
    const auto type = native_reloc_type(rela.r_info);
    if (type != YUKIPLT_RELOC_JUMP_SLOT || symbol_index == 0) {
      ++snapshot.skipped_relocations;
      if (type != 0) {
        uintptr_t destination;
        if (!image.resolve_address(static_cast<uintptr_t>(rela.r_offset), destination))
          return Error::Make(ErrorCode::kIntegerOverflow);
        if constexpr (Budgeted)
          if (auto error = batch->budget.take_objects<uintptr_t>(1)) return error;
        if (collect_addresses) addresses.push_back(destination);
      }
      continue;
    }
    if (symbol_index >= count.value()) return Error::Make(ErrorCode::kCorruptedElf);
    auto symbol = read<NativeElfSym>(image, image.symtab, symbol_index);
    if (!symbol) return symbol.error();
    const auto name_offset = symbol.value().st_name;
    if (name_offset >= image.strsz) return Error::Make(ErrorCode::kCorruptedElf);
    const char* name = reinterpret_cast<const char*>(image.strtab + name_offset);
    const size_t remaining = image.strsz - name_offset;
    const char* end;
    if constexpr (Budgeted)
      end = batch->name_end(name, remaining);
    else
      end = static_cast<const char*>(std::memchr(name, 0, remaining));
    if (end == nullptr) return Error::Make(ErrorCode::kCorruptedElf);

    uintptr_t address;
    if (!image.resolve_address(static_cast<uintptr_t>(rela.r_offset), address))
      return Error::Make(ErrorCode::kIntegerOverflow);
    if (address % kNativeSlotSize != 0 || !image.addr_in_writable_load(address, kNativeSlotSize))
      return Error::Make(ErrorCode::kCorruptedElf);

    if constexpr (Budgeted) {
      if (auto error = batch->budget.take_objects<VersionedImportView>(1)) return error;
      if (auto error = batch->budget.take_objects<uintptr_t>(1)) return error;
    }
    if constexpr (Own) {
      snapshot.imports.push_back(
          {std::string(name, static_cast<size_t>(end - name)), symbol_index, i, address});
    } else {
      visit(context,
            {std::string_view(name, static_cast<size_t>(end - name)), symbol_index, i, address});
    }
    if (collect_addresses) addresses.push_back(address);
  }
  // Preserve table order in the snapshot; sort a separate address list so
  // thousands of imports do not require quadratic duplicate detection.
  std::sort(addresses.begin(), addresses.end());
  if (std::adjacent_find(addresses.begin(), addresses.end()) != addresses.end())
    return Error::Make(ErrorCode::kCorruptedElf);
  return snapshot;
}
}  // namespace

Error walk_imports(const InspectedImage& image, void (*visit)(void*, const ImportView&),
                   void* context, size_t& skipped) {
  auto result = walk_imports_impl<false>(image, visit, context);
  if (!result) return result.error();
  skipped = result.value().skipped_relocations;
  return Error::Ok();
}
Result<ImportSnapshot> snapshot_imports(const InspectedImage& image) {
  return walk_imports_impl<true>(image);
}

// Relocation resolver

Expected<CheckedSmallVec<ResolvedSlot>, Error> resolve_slots(const InspectedImage& image,
                                                             const char* symbol_name) {
  if (symbol_name == nullptr) return Error::Make(ErrorCode::kNullPointer);

  // Validate all JMPREL metadata and reject duplicate slots before filtering.
  // Undefined imports require relocation scanning, not hash lookup.
  auto snapshot = snapshot_imports(image);
  if (!snapshot) return snapshot.error();

  CheckedSmallVec<ResolvedSlot> slots;
  for (const ImportInfo& entry : snapshot.value().imports) {
    if (entry.symbol != symbol_name) continue;
    if (Error e = small_vec_error(slots.try_push_back({entry.slot_address, entry.symbol_index})))
      return e;
  }
  if (slots.empty()) return Error::Make(ErrorCode::kSymbolNotFound);
  return slots;
}

Expected<ResolvedSlot, Error> resolve_unique_slot(const InspectedImage& image,
                                                  const char* symbol_name) {
  auto slots = resolve_slots(image, symbol_name);
  if (!slots) return slots.error();

  const auto& matches = slots.value();
  // resolve_slots never returns an empty success, but keep the guard explicit.
  if (matches.empty()) return Error::Make(ErrorCode::kSymbolNotFound);

  // resolve_slots() already rejected any two records naming one slot, so
  // several matches are distinct slots.

  // Distinct matching slots are ambiguous even when their values agree.
  if (matches.size() > 1) return Error::Make(ErrorCode::kAmbiguousSymbol);

  return matches[0];
}

namespace {

constexpr uint16_t kVersionMask = 0x7fff;
constexpr uint16_t kHiddenBit = 0x8000;

template <typename T>
Result<T> read_version(const InspectedImage& image, uintptr_t address, size_t index = 0) {
  if (index > std::numeric_limits<uintptr_t>::max() / sizeof(T) ||
      !safe_add(address, index * sizeof(T), address))
    return Error::Make(ErrorCode::kIntegerOverflow);
  if (!readable(image, address, sizeof(T))) return Error::Make(ErrorCode::kOutOfBounds);
  T value;
  std::memcpy(&value, reinterpret_cast<const void*>(address), sizeof(T));
  return value;
}

template <typename Text>
Result<Text> string_at(const InspectedImage& image, uint32_t offset, ScanBudget& budget) {
  if (offset >= image.strsz || !readable(image, image.strtab, image.strsz))
    return Error::Make(ErrorCode::kCorruptedElf);
  const char* begin = reinterpret_cast<const char*>(image.strtab + offset);
  const auto* end = static_cast<const char*>(std::memchr(begin, 0, image.strsz - offset));
  if (end == nullptr || end == begin) return Error::Make(ErrorCode::kCorruptedElf);
  if (Error e = budget.take_bytes(static_cast<size_t>(end - begin) + 1)) return e;
  return Text(begin, static_cast<size_t>(end - begin));
}

Result<uintptr_t> advance(uintptr_t base, uint32_t offset, size_t minimum) {
  if (offset < minimum) return Error::Make(ErrorCode::kCorruptedElf);
  uintptr_t address;
  if (!safe_add(base, offset, address)) return Error::Make(ErrorCode::kIntegerOverflow);
  return address;
}

struct Tags {
  uint64_t values[5]{};  // VERSYM, VERNEED, VERNEEDNUM, VERDEF, VERDEFNUM
  bool present[5]{};
};

Result<Tags> version_tags(const InspectedImage& image) {
  Tags tags;
  constexpr int64_t wanted[] = {DT_VERSYM, DT_VERNEED, DT_VERNEEDNUM, DT_VERDEF, DT_VERDEFNUM};
  for (size_t i = 0; i < image.dynamic_size / sizeof(NativeElfDyn); ++i) {
    auto entry = read_version<NativeElfDyn>(image, image.dynamic, i);
    if (!entry) return entry.error();
    if (entry.value().d_tag == DT_NULL) return tags;
    for (size_t j = 0; j < 5; ++j) {
      if (entry.value().d_tag != wanted[j]) continue;
      if (tags.present[j]) return Error::Make(ErrorCode::kCorruptedElf);
      tags.present[j] = true;
      tags.values[j] = dyn_uval(entry.value());
    }
  }
  return Error::Make(ErrorCode::kCorruptedElf);
}

template <typename Text>
struct NamedVersionData {
  uint16_t index;
  VersionSource source;
  Text name;
  Text dependency;
};
using NamedVersion = NamedVersionData<std::string>;

struct VersionScan {
  ScanBudget& budget;
  std::map<uintptr_t, uintptr_t> ranges;
  std::bitset<1u << 15> indices;

  Error claim_index(uint16_t index) {
    if (indices.test(index)) return Error::Make(ErrorCode::kCorruptedElf);
    indices.set(index);
    return budget.take_objects<NamedVersion>(1);
  }
};

Error claim_range(std::map<uintptr_t, uintptr_t>& ranges, uintptr_t address, size_t size,
                  ScanBudget& budget) {
  uintptr_t end;
  if (!safe_add(address, size, end)) return Error::Make(ErrorCode::kIntegerOverflow);
  const auto next = ranges.empty() || ranges.rbegin()->first < address
                        ? ranges.end()
                        : ranges.lower_bound(address);
  if ((next != ranges.end() && next->first < end) ||
      (next != ranges.begin() && std::prev(next)->second > address))
    return Error::Make(ErrorCode::kCorruptedElf);
  // Charge a node-based map entry at its real cost: the pair plus the parent,
  // left, right links and color a red-black tree node carries (R-10).
  struct RangeNodeCost {
    void* links[3];
    uintptr_t color;
    std::pair<uintptr_t, uintptr_t> value;
  };
  if (Error e = budget.take_objects<RangeNodeCost>(1)) return e;
  ranges.emplace_hint(next, address, end);
  return Error::Ok();
}

template <typename T>
Result<T> read_record(const InspectedImage& image, uintptr_t address, VersionScan& scan) {
  auto value = read_version<T>(image, address);
  if (!value) return value.error();
  if (Error e = claim_range(scan.ranges, address, sizeof(T), scan.budget)) return e;
  return value;
}

// Validate every linked entry, even versions that no selected import uses.
// Forward, non-overlapping relative offsets and exact terminal links bound
// traversal by both the declared counts and the readable mapping.
template <typename Text>
Error read_needs(const InspectedImage& image, uintptr_t address, uint64_t count,
                 std::vector<NamedVersionData<Text>>& out, VersionScan& scan) {
  for (uint64_t i = 0; i < count; ++i) {
    auto record = read_record<NativeElfVerneed>(image, address, scan);
    if (!record) return record.error();
    const auto& need = record.value();
    if (need.vn_version != 1 || need.vn_cnt == 0 || (i + 1 == count) != (need.vn_next == 0))
      return Error::Make(ErrorCode::kCorruptedElf);
    auto file = string_at<Text>(image, need.vn_file, scan.budget);
    if (!file) return file.error();
    auto aux = advance(address, need.vn_aux, sizeof(NativeElfVerneed));
    if (!aux) return aux.error();
    uintptr_t next_record = 0;
    if (need.vn_next != 0) {
      auto next = advance(address, need.vn_next, sizeof(NativeElfVerneed));
      if (!next) return next.error();
      next_record = next.value();
    }
    for (size_t j = 0; j < need.vn_cnt; ++j) {
      auto item = read_record<NativeElfVernaux>(image, aux.value(), scan);
      if (!item) return item.error();
      const auto& value = item.value();
      const uint16_t index = value.vna_other & kVersionMask;
      if (index < 2 || (j + 1 == need.vn_cnt) != (value.vna_next == 0))
        return Error::Make(ErrorCode::kCorruptedElf);
      if (Error e = scan.claim_index(index)) return e;
      if (Error e = scan.budget.take_bytes(file.value().size() + 1)) return e;
      auto name = string_at<Text>(image, value.vna_name, scan.budget);
      if (!name) return name.error();
      if (elf_hash_value(name.value().data()) != value.vna_hash)
        return Error::Make(ErrorCode::kCorruptedElf);
      out.push_back({index, VersionSource::kNeeded, std::move(name.value()), file.value()});
      if (value.vna_next != 0) {
        aux = advance(aux.value(), value.vna_next, sizeof(NativeElfVernaux));
        if (!aux) return aux.error();
      }
    }
    address = next_record;
  }
  return Error::Ok();
}

template <typename Text>
Error read_definitions(const InspectedImage& image, uintptr_t address, uint64_t count,
                       std::vector<NamedVersionData<Text>>& out, VersionScan& scan) {
  for (uint64_t i = 0; i < count; ++i) {
    auto record = read_record<NativeElfVerdef>(image, address, scan);
    if (!record) return record.error();
    const auto& definition = record.value();
    const uint16_t index = definition.vd_ndx & kVersionMask;
    if (definition.vd_version != 1 || definition.vd_cnt == 0 || index == 0 ||
        (index == 1) != ((definition.vd_flags & 1) != 0) ||
        (i + 1 == count) != (definition.vd_next == 0))
      return Error::Make(ErrorCode::kCorruptedElf);
    if (Error e = scan.claim_index(index)) return e;
    auto aux = advance(address, definition.vd_aux, sizeof(NativeElfVerdef));
    if (!aux) return aux.error();
    uintptr_t next_record = 0;
    if (definition.vd_next != 0) {
      auto next = advance(address, definition.vd_next, sizeof(NativeElfVerdef));
      if (!next) return next.error();
      next_record = next.value();
    }
    for (size_t j = 0; j < definition.vd_cnt; ++j) {
      auto item = read_record<NativeElfVerdaux>(image, aux.value(), scan);
      if (!item) return item.error();
      if ((j + 1 == definition.vd_cnt) != (item.value().vda_next == 0))
        return Error::Make(ErrorCode::kCorruptedElf);
      auto name = string_at<Text>(image, item.value().vda_name, scan.budget);
      if (!name) return name.error();
      if (j == 0) {
        if (elf_hash_value(name.value().data()) != definition.vd_hash)
          return Error::Make(ErrorCode::kCorruptedElf);
        out.push_back({index, VersionSource::kDefined, std::move(name.value()), {}});
      }
      if (item.value().vda_next != 0) {
        aux = advance(aux.value(), item.value().vda_next, sizeof(NativeElfVerdaux));
        if (!aux) return aux.error();
      }
    }
    address = next_record;
  }
  return Error::Ok();
}

}  // namespace

namespace {
template <typename Version = SymbolVersion, typename EntryAt, typename Prepare, typename Store>
Error resolve_versions_impl(const InspectedImage& image, size_t count, EntryAt entry_at,
                            Prepare prepare, Store store, ScanBudget& budget) {
  auto tags = version_tags(image);
  if (!tags) return tags.error();
  const auto& t = tags.value();
  if (t.present[1] != t.present[2] || t.present[3] != t.present[4] ||
      (!t.present[0] && (t.present[1] || t.present[3])))
    return Error::Make(ErrorCode::kCorruptedElf);
  using Named = NamedVersionData<decltype(Version::name)>;
  std::vector<Named> versions;
  VersionScan scan{budget, {}, {}};
  for (size_t pair : {size_t{1}, size_t{3}}) {
    if (!t.present[pair]) continue;
    if (t.values[pair + 1] == 0) return Error::Make(ErrorCode::kCorruptedElf);
    uintptr_t ver_vaddr, address;
    // Unlike SYMTAB and VERSYM, glibc leaves VERNEED/VERDEF load-relative.
    if (!narrow_address(t.values[pair], ver_vaddr) || !image.resolve_address(ver_vaddr, address))
      return Error::Make(ErrorCode::kIntegerOverflow);
    auto error = pair == 1 ? read_needs(image, address, t.values[pair + 1], versions, scan)
                           : read_definitions(image, address, t.values[pair + 1], versions, scan);
    if (error) return error;
  }
  std::sort(versions.begin(), versions.end(),
            [](const Named& a, const Named& b) { return a.index < b.index; });
  uintptr_t versym = 0;
  if (t.present[0]) {
    if (!narrow_address(t.values[0], versym) ||
        (!image.dptr_adjusted && !image.resolve_address(versym, versym)))
      return Error::Make(ErrorCode::kIntegerOverflow);
    // A referenced symbol proves this contiguous VERSYM prefix exists. Do not
    // use a LOAD-derived dynsym upper bound as an exact version-table count.
    uintptr_t last = 0;
    for (size_t i = 0; i < count; ++i) last = std::max(last, uintptr_t{entry_at(i).symbol_index});
    uintptr_t count, bytes, end;
    if (!safe_add(last, 1, count) || !safe_mul(count, sizeof(NativeElfHalf), bytes) ||
        !safe_add(versym, bytes, end))
      return Error::Make(ErrorCode::kIntegerOverflow);
    if (!readable(image, versym, bytes)) return Error::Make(ErrorCode::kOutOfBounds);
    const auto next = scan.ranges.lower_bound(versym);
    if ((next != scan.ranges.end() && next->first < end) ||
        (next != scan.ranges.begin() && std::prev(next)->second > versym))
      return Error::Make(ErrorCode::kCorruptedElf);
  }
  if (Error e = budget.take_objects<VersionedImport>(count)) return e;
  prepare(count);
  for (size_t i = 0; i < count; ++i) {
    auto& entry = entry_at(i);
    Version version;
    version.table_present = t.present[0];
    if (t.present[0]) {
      auto value = read_version<NativeElfHalf>(image, versym, entry.symbol_index);
      if (!value) return value.error();
      version.index = value.value() & kVersionMask;
      version.hidden = (value.value() & kHiddenBit) != 0;
      if (version.index < 2 && version.hidden) return Error::Make(ErrorCode::kCorruptedElf);
      if (version.index >= 2) {
        auto found =
            std::lower_bound(versions.begin(), versions.end(), version.index,
                             [](const Named& v, uint16_t index) { return v.index < index; });
        if (found == versions.end() || found->index != version.index)
          return Error::Make(ErrorCode::kCorruptedElf);
        auto symbol = read_version<NativeElfSym>(image, image.symtab, entry.symbol_index);
        if (!symbol) return symbol.error();
        if ((symbol.value().st_shndx == SHN_UNDEF) != (found->source == VersionSource::kNeeded))
          return Error::Make(ErrorCode::kCorruptedElf);
        if (Error e = budget.take_bytes(found->name.size() + 1)) return e;
        if (Error e = budget.take_bytes(found->dependency.size() + 1)) return e;
        version.name = found->name;
        version.dependency = found->dependency;
        version.source = found->source;
      }
    }
    store(i, std::move(version));
  }
  return Error::Ok();
}

}  // namespace

Result<VersionedImportSnapshot> resolve_versions(const InspectedImage& image,
                                                 std::vector<ImportInfo> imports,
                                                 size_t skipped_relocations,
                                                 ScanBudget* shared_budget) {
  ScanBudget local_budget;
  ScanBudget& budget = shared_budget ? *shared_budget : local_budget;
  VersionedImportSnapshot result;
  result.skipped_relocations = skipped_relocations;
  auto error = resolve_versions_impl(
      image, imports.size(), [&](size_t i) -> ImportInfo& { return imports[i]; },
      [&](size_t count) { result.imports.reserve(count); },
      [&](size_t i, SymbolVersion version) {
        result.imports.push_back({std::move(imports[i]), std::move(version)});
      },
      budget);
  if (error) return error;
  return result;
}

Result<VersionedImportSnapshot> snapshot_versioned_imports(const InspectedImage& image,
                                                           CauseContext* cause) {
  auto raw = snapshot_imports(image);
  if (!raw) return raw.error();
  ScanBudget budget;
  budget.cause = cause;
  return resolve_versions(image, std::move(raw.value().imports), raw.value().skipped_relocations,
                          &budget);
}

Error validate_selector(const ImportSelector& selector) noexcept {
  if (selector.symbol == nullptr) return Error::Make(ErrorCode::kNullPointer);
  if (*selector.symbol == '\0' ||
      (selector.version_match != VersionMatch::kAny &&
       selector.version_match != VersionMatch::kUnversioned &&
       selector.version_match != VersionMatch::kExact) ||
      (selector.hidden != HiddenMatch::kAny && selector.hidden != HiddenMatch::kNonHidden &&
       selector.hidden != HiddenMatch::kHidden) ||
      (selector.version_match == VersionMatch::kExact
           ? selector.version == nullptr || *selector.version == '\0'
           : selector.version != nullptr) ||
      (selector.dependency != nullptr && *selector.dependency == '\0'))
    return Error::Make(ErrorCode::kInvalidArgument);
  return Error::Ok();
}

template <typename Entry>
bool qualifiers_match(const Entry& entry, const ImportSelector& selector) noexcept {
  return !(
      (selector.relocation_index != ~size_t{0} &&
       entry.import.relocation_index != selector.relocation_index) ||
      (selector.version_match == VersionMatch::kUnversioned && entry.version.index >= 2) ||
      (selector.version_match == VersionMatch::kExact && entry.version.name != selector.version) ||
      (selector.dependency != nullptr && entry.version.dependency != selector.dependency) ||
      (selector.hidden == HiddenMatch::kHidden && !entry.version.hidden) ||
      (selector.hidden == HiddenMatch::kNonHidden && entry.version.hidden));
}

template <typename Snapshot>
Result<size_t> select_import_impl(const Snapshot& snapshot, const ImportSelector& selector) {
  auto invalid = validate_selector(selector);
  if (invalid) return invalid;
  const std::string_view requested(selector.symbol);
  const char* previous = nullptr;
  bool same_name = false;
  size_t selected = ~size_t{0};
  for (size_t i = 0; i < snapshot.imports.size(); ++i) {
    const auto& entry = snapshot.imports[i];
    const std::string_view name = entry.import.symbol;
    if (name.size() != requested.size()) continue;
    if (name.data() != previous) {
      previous = name.data();
      same_name = name == requested;
    }
    if (!same_name || !qualifiers_match(entry, selector)) continue;
    if (selected != ~size_t{0}) return Error::Make(ErrorCode::kAmbiguousSymbol);
    selected = i;
  }
  if (selected == ~size_t{0}) return Error::Make(ErrorCode::kSymbolNotFound);
  return selected;
}

bool import_matches(const VersionedImport& entry, const ImportSelector& selector) noexcept {
  return entry.import.symbol == selector.symbol && qualifiers_match(entry, selector);
}
bool import_matches(const VersionedImportView& entry, const ImportSelector& selector) noexcept {
  return entry.import.symbol == selector.symbol && qualifiers_match(entry, selector);
}
bool import_qualifiers_match(const VersionedImportView& entry,
                             const ImportSelector& selector) noexcept {
  return qualifiers_match(entry, selector);
}
Result<size_t> select_import(const VersionedImportSnapshot& scan, const ImportSelector& selector) {
  return select_import_impl(scan, selector);
}
Result<size_t> select_import(const VersionedScanView& scan, const ImportSelector& selector) {
  return select_import_impl(scan, selector);
}

VersionedImport own_import(const VersionedImportView& entry) {
  const auto& v = entry.version;
  return {{std::string(entry.import.symbol), entry.import.symbol_index,
           entry.import.relocation_index, entry.import.slot_address},
          {std::string(v.name), std::string(v.dependency), v.index, v.table_present, v.hidden,
           v.source}};
}
FunctionImport own_import(const FunctionImportView& entry) {
  return {own_import(entry.base), entry.source, entry.relocation_type, entry.symbol_type};
}

static Result<VersionedScanView> scan_versioned_views_impl(const InspectedImage& image,
                                                           ScanBudget& budget,
                                                           BatchImportScan* batch) {
  VersionedScanView result;
  auto visit = [](void* context, const ImportView& entry) {
    static_cast<VersionedScanView*>(context)->imports.push_back({entry, {}});
  };
  auto raw = batch ? walk_imports_impl<false, true>(image, visit, &result, batch)
                   : walk_imports_impl<false>(image, visit, &result);
  if (!raw) return raw.error();
  result.skipped_relocations = raw.value().skipped_relocations;
  auto error = resolve_versions_impl<SymbolVersionView>(
      image, result.imports.size(),
      [&](size_t i) -> ImportView& { return result.imports[i].import; }, [](size_t) {},
      [&](size_t i, SymbolVersionView version) { result.imports[i].version = version; }, budget);
  if (error) return error;
  if (batch) batch->finish_names(result.imports);
  return result;
}

Result<VersionedScanView> scan_versioned_views(const InspectedImage& image, CauseContext* cause) {
  ScanBudget budget;
  budget.cause = cause;
  return scan_versioned_views_impl(image, budget, nullptr);
}
Result<VersionedScanView> scan_batch_versioned_views(const InspectedImage& image,
                                                     ScanBudget& budget) {
  BatchImportScan batch{budget, image.strsz};
  return scan_versioned_views_impl(image, budget, &batch);
}

namespace {

// True if [addr, addr + size) lies entirely within one readable (PF_R) LOAD.

// Resolve r_offset to a runtime slot address.
bool resolve_slot(const InspectedImage& image, uint64_t r_offset, uintptr_t& out) noexcept {
  uintptr_t offset;
  return narrow_address(r_offset, offset) && image.resolve_address(offset, out);
}

}  // namespace

Error decode_dynamic_relocations(const InspectedImage& image, RelocVisitor visit, void* context,
                                 ScanBudget* budget) {
  if (image.rela_size == 0) return Error::Ok();
  if (image.rela_ent != 0 && image.rela_ent != sizeof(NativeElfRelocation))
    return Error::Make(ErrorCode::kUnsupportedFormat);
  if (image.rela_size % sizeof(NativeElfRelocation) != 0)
    return Error::Make(ErrorCode::kCorruptedElf);
  if (!readable(image, image.rela, image.rela_size)) return Error::Make(ErrorCode::kOutOfBounds);

  size_t count = image.rela_size / sizeof(NativeElfRelocation);

  // Allow overlap only when JMPREL is wholly inside the native table and shares
  // its end; decode the prefix once. Reject all other overlaps.
  if (image.jmprel_count != 0) {
    uintptr_t rela_begin = image.rela;
    uintptr_t rela_end = image.rela + image.rela_size;  // readable() proved no overflow.
    uintptr_t plt_begin = image.jmprel;
    uintptr_t plt_bytes;
    if (!safe_mul(image.jmprel_count, sizeof(NativeElfRelocation), plt_bytes))
      return Error::Make(ErrorCode::kIntegerOverflow);
    uintptr_t plt_end;
    if (!safe_add(plt_begin, plt_bytes, plt_end)) return Error::Make(ErrorCode::kIntegerOverflow);
    const bool disjoint = plt_end <= rela_begin || plt_begin >= rela_end;
    if (!disjoint) {
      const bool contained_with_shared_end =
          plt_begin >= rela_begin && plt_end == rela_end &&
          (plt_begin - rela_begin) % sizeof(NativeElfRelocation) == 0;
      if (!contained_with_shared_end) return Error::Make(ErrorCode::kCorruptedElf);
      count = (plt_begin - rela_begin) / sizeof(NativeElfRelocation);
    }
  }

  if (budget) {
    if (Error e = budget->take_records(count)) return e;
  }
  for (size_t i = 0; i < count; ++i) {
    NativeElfRelocation rela;
    std::memcpy(&rela, reinterpret_cast<const void*>(image.rela + i * sizeof(NativeElfRelocation)),
                sizeof(rela));
    DecodedReloc decoded;
    if (!resolve_slot(image, rela.r_offset, decoded.slot_address))
      return Error::Make(ErrorCode::kIntegerOverflow);
    decoded.symbol_index = reloc_sym_of(rela.r_info);
    decoded.type = reloc_type_of(rela.r_info);
    decoded.addend = native_reloc_addend(rela);
    decoded.source = kNativeUsesRela ? RelocSource::kRela : RelocSource::kRel;
    decoded.index = i;
    if (Error e = visit(context, decoded)) return e;
  }
  return Error::Ok();
}

namespace {

/// A bounds-checked cursor over the packed byte stream.  Every read verifies it
/// stays within [base, base + size); SLEB128 reads also cap the encoding length.
class ByteCursor {
 public:
  ByteCursor(uintptr_t base, size_t size) noexcept : at_(base), end_(base + size), ok_(true) {
    // The caller proved [base, base+size) is readable, so base+size cannot wrap.
  }

  bool ok() const noexcept { return ok_; }
  size_t remaining() const noexcept { return ok_ ? static_cast<size_t>(end_ - at_) : 0; }

  // Read one byte; sets failure and returns 0 at end of stream.
  uint8_t byte() noexcept {
    if (!ok_ || at_ >= end_) {
      ok_ = false;
      return 0;
    }
    uint8_t value;
    std::memcpy(&value, reinterpret_cast<const void*>(at_), 1);
    ++at_;
    return value;
  }

  // SLEB128 must fit int64_t: byte ten may only terminate with 0x00 or 0x7f.
  // Reject truncation, continuation and invalid sign extension.
  int64_t sleb128() noexcept {
    uint64_t result = 0;
    int shift = 0;
    constexpr int kMaxBytes = 10;
    for (int i = 0; i < kMaxBytes; ++i) {
      const uint8_t byte_value = byte();
      if (!ok_) return 0;
      if (i == kMaxBytes - 1) {
        if (byte_value != 0x00 && byte_value != 0x7f) break;
        if (byte_value == 0x7f) result |= uint64_t{1} << 63;
        return static_cast<int64_t>(result);
      }
      result |= static_cast<uint64_t>(byte_value & 0x7f) << shift;
      shift += 7;
      if ((byte_value & 0x80) == 0) {
        // Sign-extend from the final bit (shift <= 63 here).
        if (byte_value & 0x40) result |= ~uint64_t{0} << shift;
        return static_cast<int64_t>(result);
      }
    }
    ok_ = false;
    return 0;
  }

 private:
  uintptr_t at_;
  uintptr_t end_;
  bool ok_;
};

constexpr uint64_t kKnownGroupFlags =
    kRelocGroupedByInfo | kRelocGroupedByOffsetDelta | kRelocGroupedByAddend | kRelocGroupHasAddend;

}  // namespace

Error decode_android_packed(const InspectedImage& image, RelocVisitor visit, void* context,
                            ScanBudget* budget) {
  if (image.android_rela_size == 0) return Error::Ok();
  if (image.android_rela_size > kMaxPackedBytes)
    return with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget,
                      budget == nullptr ? nullptr : budget->cause);
  if (!readable(image, image.android_rela, image.android_rela_size))
    return Error::Make(ErrorCode::kOutOfBounds);

  ByteCursor cursor(image.android_rela, image.android_rela_size);

  // Magic "APS2".
  for (unsigned char expected : kAps2Magic) {
    if (cursor.byte() != expected || !cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
  }

  const int64_t total_signed = cursor.sleb128();
  const int64_t group_base_offset = cursor.sleb128();
  if (!cursor.ok() || total_signed < 0 || group_base_offset < 0)
    return Error::Make(ErrorCode::kCorruptedElf);
  const uint64_t total = static_cast<uint64_t>(total_signed);
  if (total > kMaxPackedRelocations)
    return with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget,
                      budget == nullptr ? nullptr : budget->cause);
  if (budget) {
    if (Error e = budget->take_records(static_cast<size_t>(total))) return e;
  }

  // r_offset and the addend are accumulated with checked signed arithmetic: a
  // stream whose running value overflows int64_t is rejected, never wrapped.
  // Every emitted r_offset must also be non-negative.
  int64_t offset = group_base_offset;
  int64_t addend = 0;
  uint64_t emitted = 0;

  while (emitted < total) {
    const int64_t group_size_signed = cursor.sleb128();
    const int64_t group_flags_signed = cursor.sleb128();
    if (!cursor.ok() || group_size_signed <= 0) return Error::Make(ErrorCode::kCorruptedElf);
    const uint64_t group_size = static_cast<uint64_t>(group_size_signed);
    if (group_size > total - emitted) return Error::Make(ErrorCode::kCorruptedElf);
    if (group_flags_signed < 0 ||
        (static_cast<uint64_t>(group_flags_signed) & ~kKnownGroupFlags) != 0)
      return Error::Make(ErrorCode::kCorruptedElf);
    const uint64_t flags = static_cast<uint64_t>(group_flags_signed);

    const bool grouped_by_delta = (flags & kRelocGroupedByOffsetDelta) != 0;
    const bool grouped_by_info = (flags & kRelocGroupedByInfo) != 0;
    const bool group_has_addend = (flags & kRelocGroupHasAddend) != 0;
    const bool grouped_by_addend = (flags & kRelocGroupedByAddend) != 0;
    if (!kNativeUsesRela && (group_has_addend || grouped_by_addend))
      return Error::Make(ErrorCode::kCorruptedElf);
    // "grouped by addend" without "has addend" is contradictory.
    if (grouped_by_addend && !group_has_addend) return Error::Make(ErrorCode::kCorruptedElf);

    int64_t group_offset_delta = 0;
    uint64_t group_info = 0;
    if (grouped_by_delta) {
      group_offset_delta = cursor.sleb128();
      if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
    }
    if (grouped_by_info) {
      group_info = static_cast<uint64_t>(cursor.sleb128());
      if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
    }
    if (grouped_by_addend) {
      const int64_t group_addend_delta = cursor.sleb128();
      if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
      if (__builtin_add_overflow(addend, group_addend_delta, &addend))
        return Error::Make(ErrorCode::kIntegerOverflow);
    }

    for (uint64_t i = 0; i < group_size; ++i) {
      int64_t delta = group_offset_delta;
      if (!grouped_by_delta) {
        delta = cursor.sleb128();
        if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
      }
      if (__builtin_add_overflow(offset, delta, &offset))
        return Error::Make(ErrorCode::kIntegerOverflow);
      if (offset < 0) return Error::Make(ErrorCode::kCorruptedElf);
      uint64_t info = group_info;
      if (!grouped_by_info) {
        info = static_cast<uint64_t>(cursor.sleb128());
        if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
      }
      if (group_has_addend && !grouped_by_addend) {
        const int64_t addend_delta = cursor.sleb128();
        if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
        if (__builtin_add_overflow(addend, addend_delta, &addend))
          return Error::Make(ErrorCode::kIntegerOverflow);
      }
      if (!group_has_addend) addend = 0;

      DecodedReloc decoded;
      if (!kNativeUsesRela && info > UINT32_MAX) return Error::Make(ErrorCode::kIntegerOverflow);
      if (!resolve_slot(image, static_cast<uint64_t>(offset), decoded.slot_address))
        return Error::Make(ErrorCode::kIntegerOverflow);
      decoded.symbol_index = reloc_sym_of(info);
      decoded.type = reloc_type_of(info);
      decoded.addend = addend;
      decoded.source = kNativeUsesRela ? RelocSource::kAndroidRela : RelocSource::kAndroidRel;
      decoded.index = static_cast<size_t>(emitted);
      if (Error e = visit(context, decoded)) return e;
      ++emitted;
    }
  }

  // The declared count is consumed.  Any remaining bytes must be all-zero
  // padding (LLD aligns the section); a non-zero trailing byte is malformed.
  while (cursor.remaining() != 0) {
    if (cursor.byte() != 0) return Error::Make(ErrorCode::kCorruptedElf);
  }
  if (!cursor.ok()) return Error::Make(ErrorCode::kCorruptedElf);
  return Error::Ok();
}

namespace {

RelocationSource to_public_source(RelocSource source) noexcept {
  switch (source) {
    case RelocSource::kJmprel:
      return RelocationSource::kJmprel;
    case RelocSource::kRela:
      return RelocationSource::kRela;
    case RelocSource::kAndroidRela:
      return RelocationSource::kAndroidRela;
    case RelocSource::kRel:
      return RelocationSource::kRel;
    case RelocSource::kAndroidRel:
      return RelocationSource::kAndroidRel;
  }
  return RelocationSource::kJmprel;  // Internal enum is constructed only by decoders.
}

Error validate_sources(uint32_t sources) noexcept {
  constexpr uint32_t known =
      kSourceJmprel | kSourceRela | kSourceAndroidRela | kSourceRel | kSourceAndroidRel;
  constexpr uint32_t native = kSourceJmprel | kSourceNativeDynamic | kSourceNativeAndroidPacked;
  if (sources == 0 || (sources & ~known) != 0) return Error::Make(ErrorCode::kInvalidArgument);
  if ((sources & ~native) != 0) return Error::Make(ErrorCode::kUnsupportedFormat);
  return Error::Ok();
}

uint32_t source_bit(RelocationSource source) noexcept {
  switch (source) {
    case RelocationSource::kJmprel:
      return kSourceJmprel;
    case RelocationSource::kRela:
      return kSourceRela;
    case RelocationSource::kAndroidRela:
      return kSourceAndroidRela;
    case RelocationSource::kRel:
      return kSourceRel;
    case RelocationSource::kAndroidRel:
      return kSourceAndroidRel;
  }
  return 0;
}

// Per-scan state shared by every source.  The dynsym bound and the string
// table are validated on the first record that needs a symbol, so an image
// with nothing to import never has its hash table or strings read.
template <typename Snapshot>
struct ScanState {
  const InspectedImage& image;
  Snapshot& result;
  ScanBudget& budget;
  uint32_t address_tables;
  /// Destination of every non-NONE record.  Duplicates are detected as each
  /// record is decoded (AGENTS: checked early, before later records or
  /// version metadata are materialized), so this is an ordered set.
  std::set<uintptr_t> slots;
  std::map<uintptr_t, uintptr_t> slot_ranges;
  size_t symbol_bound = 0;
  bool symbols_ready = false;
};

template <typename Snapshot>
Error ensure_symbols(ScanState<Snapshot>& state) {
  if (state.symbols_ready) return Error::Ok();
  auto bound = dynamic_symbol_count(state.image);
  if (!bound) return bound.error();
  if (!readable(state.image, state.image.strtab, state.image.strsz))
    return Error::Make(ErrorCode::kOutOfBounds);
  state.symbol_bound = bound.value();
  state.symbols_ready = true;
  return Error::Ok();
}

template <typename Snapshot>
Result<NativeElfSym> function_symbol(const ScanState<Snapshot>& state, uint32_t index) {
  if (index == 0 || index >= state.symbol_bound) return Error::Make(ErrorCode::kCorruptedElf);
  return read_version<NativeElfSym>(state.image, state.image.symtab, index);
}

// Read a record's symbol name (bounded by STRSZ), ELF symbol type and whether it
// is undefined.  An empty name is recorded as-is, as the legacy snapshot does;
// no selector can match it, because a selector's symbol must be non-empty.
template <typename Snapshot, typename Text>
Error read_symbol(const ScanState<Snapshot>& state, uint32_t symbol_index, Text& name,
                  uint8_t& symbol_type, bool& undefined) {
  const InspectedImage& image = state.image;
  auto symbol = function_symbol(state, symbol_index);
  if (!symbol) return symbol.error();
  const auto& sym = symbol.value();
  if (sym.st_name >= image.strsz) return Error::Make(ErrorCode::kCorruptedElf);
  const char* begin = reinterpret_cast<const char*>(image.strtab + sym.st_name);
  const auto* end = static_cast<const char*>(std::memchr(begin, 0, image.strsz - sym.st_name));
  if (end == nullptr) return Error::Make(ErrorCode::kCorruptedElf);
  if (Error e = state.budget.take_bytes(static_cast<size_t>(end - begin) + 1)) return e;
  name = Text(begin, static_cast<size_t>(end - begin));
  symbol_type = static_cast<uint8_t>(ELF64_ST_TYPE(sym.st_info));
  undefined = sym.st_shndx == kShnUndef;
  return Error::Ok();
}

// Byte widths of fixed-size dynamic relocations from the RISC-V ELF psABI.
// Other non-NONE records still participate by their destination address.
constexpr size_t riscv64_relocation_width(uint32_t type) noexcept {
  switch (type) {
    case 1:   // R_RISCV_32
    case 6:   // TLS_DTPMOD32
    case 8:   // TLS_DTPREL32
    case 10:  // TLS_TPREL32
      return 4;
    case 2:   // R_RISCV_64
    case 3:   // RELATIVE
    case 5:   // JUMP_SLOT
    case 7:   // TLS_DTPMOD64
    case 9:   // TLS_DTPREL64
    case 11:  // TLS_TPREL64
    case 58:  // IRELATIVE
      return 8;
    case 12:  // TLSDESC (resolver and argument)
      return 16;
    default:
      return 1;
  }
}

template <typename Snapshot>
Error remember_destination(ScanState<Snapshot>& state, const DecodedReloc& reloc) {
  if (reloc.type == 0) return Error::Ok();
  // A tree node contains three links and a color in addition to its value.
  constexpr size_t node_overhead = sizeof(void*) * 4;
  if (kNativeHasRiscv64FunctionAddress && state.address_tables != 0) {
    size_t width = riscv64_relocation_width(reloc.type);
    if (reloc.type == 4) {  // R_RISCV_COPY occupies the destination symbol's size.
      if (Error e = ensure_symbols(state)) return e;
      auto symbol = function_symbol(state, reloc.symbol_index);
      if (!symbol) return symbol.error();
      width = std::max<size_t>(1, symbol.value().st_size);
    }
    return claim_range(state.slot_ranges, reloc.slot_address, width, state.budget);
  }
  auto& slots = state.slots;
  const auto position = slots.empty() || *slots.rbegin() < reloc.slot_address
                            ? slots.end()
                            : slots.lower_bound(reloc.slot_address);
  if (position != slots.end() && *position == reloc.slot_address)
    return Error::Make(ErrorCode::kCorruptedElf);
  if (Error e = state.budget.take_bytes(node_overhead + sizeof(uintptr_t))) return e;
  slots.emplace_hint(position, reloc.slot_address);
  return Error::Ok();
}

// Keep function records with their actual source and type. R_RISCV_64 needs
// explicit opt-in for this table because it also describes ordinary data.
template <typename Snapshot>
Error keep(ScanState<Snapshot>& state, const DecodedReloc& reloc) {
  if (Error e = remember_destination(state, reloc)) return e;
  const auto source = to_public_source(reloc.source);
  const uint32_t type = function_type_bit(reloc.type);
  const bool address = type == kTypeRiscv64FunctionAddress;
  if (type == 0 || reloc.symbol_index == 0 ||
      (address && !(state.address_tables & source_bit(source)))) {
    ++state.result.skipped_relocations;
    return Error::Ok();
  }
  const bool slot_eligible = reloc.slot_address % kNativeSlotSize == 0 &&
                             state.image.addr_in_writable_load(reloc.slot_address, kNativeSlotSize);
  // Absolute relocations can legally refer to packed data. Such a destination
  // can never be installed, but unrelated selections can still use this image.
  if (!slot_eligible &&
      (!address || !state.image.addr_in_load(reloc.slot_address, kNativeSlotSize)))
    return Error::Make(ErrorCode::kCorruptedElf);
  if (Error e = ensure_symbols(state)) return e;
  if (Error e = state.budget.template take_objects<FunctionReloc>(1)) return e;
  typename decltype(state.result.records)::value_type record;
  if (Error e = read_symbol(state, reloc.symbol_index, record.entry.base.import.symbol,
                            record.entry.symbol_type, record.symbol_undefined))
    return e;
  record.entry.base.import.symbol_index = reloc.symbol_index;
  record.entry.base.import.relocation_index = reloc.index;
  record.entry.base.import.slot_address = reloc.slot_address;
  record.entry.source = source;
  record.entry.relocation_type = reloc.type;
  record.addend = reloc.addend;
  record.slot_eligible = slot_eligible;
  state.result.records.push_back(std::move(record));
  return Error::Ok();
}

template <typename Snapshot>
Error visit_record(void* context, const DecodedReloc& reloc) {
  return keep(*static_cast<ScanState<Snapshot>*>(context), reloc);
}

}  // namespace

template <typename Snapshot, typename Version>
Result<Snapshot> scan_functions_impl(const InspectedImage& image, FunctionScanSources scan_sources,
                                     ScanBudget* shared_budget) {
  const uint32_t sources = scan_sources.tables;
  if (Error e = validate_sources(sources)) return e;
  // Scanning DT_RELA or DT_ANDROID_RELA refuses an image whose relocation tags
  // are unusable (a repeated tag, a pointer without its size, an overflowing
  // address, or a REL form).  A DT_JMPREL-only scan does not read those tables
  // and, like the legacy path, ignores them.
  if (image.reloc_tags_unusable &&
      (sources & (kSourceNativeDynamic | kSourceNativeAndroidPacked)) != 0)
    return Error::Make(ErrorCode::kUnsupportedFormat);

  Snapshot result;
  ScanBudget local_budget;
  ScanBudget& budget = shared_budget ? *shared_budget : local_budget;
  ScanState<Snapshot> state{image, result, budget, scan_sources.address_tables, {}, {}};

  if ((sources & kSourceJmprel) != 0 && image.jmprel_count != 0) {
    if (Error e = budget.take_records(image.jmprel_count)) return e;
    // inspect() bounded the table within a LOAD; reading it also needs PF_R.
    uintptr_t table_bytes;
    if (!safe_mul(image.jmprel_count, sizeof(NativeElfRelocation), table_bytes))
      return Error::Make(ErrorCode::kIntegerOverflow);
    if (!readable(image, image.jmprel, table_bytes)) return Error::Make(ErrorCode::kOutOfBounds);
    for (size_t i = 0; i < image.jmprel_count; ++i) {
      NativeElfRelocation rela;
      std::memcpy(&rela,
                  reinterpret_cast<const void*>(image.jmprel + i * sizeof(NativeElfRelocation)),
                  sizeof(rela));
      DecodedReloc reloc;
      if (!image.resolve_address(static_cast<uintptr_t>(rela.r_offset), reloc.slot_address))
        return Error::Make(ErrorCode::kIntegerOverflow);
      reloc.symbol_index = reloc_sym_of(rela.r_info);
      reloc.type = reloc_type_of(rela.r_info);
      reloc.addend = native_reloc_addend(rela);
      reloc.source = RelocSource::kJmprel;
      reloc.index = i;
      if (Error e = keep(state, reloc)) return e;
    }
  }
  if (sources & kSourceNativeDynamic) {
    if (Error e = decode_dynamic_relocations(image, visit_record<Snapshot>, &state, &budget))
      return e;
  }
  if (sources & kSourceNativeAndroidPacked) {
    if (Error e = decode_android_packed(image, visit_record<Snapshot>, &state, &budget)) return e;
  }
  state.slots = {};
  state.slot_ranges = {};

  // Preserve the logical budget and its order while attaching versions in place.
  if (Error e = budget.take_objects<ImportInfo>(result.records.size())) return e;
  auto error = resolve_versions_impl<Version>(
      image, result.records.size(),
      [&](size_t i) -> auto& { return result.records[i].entry.base.import; }, [](size_t) {},
      [&](size_t i, Version version) { result.records[i].entry.base.version = std::move(version); },
      budget);
  if (error) return error;
  return result;
}

Result<RawFunctionSnapshot> scan_function_imports(const InspectedImage& image,
                                                  FunctionScanSources sources, ScanBudget* budget) {
  return scan_functions_impl<RawFunctionSnapshot, SymbolVersion>(image, sources, budget);
}
Result<FunctionScanView> scan_function_views(const InspectedImage& image,
                                             FunctionScanSources sources, ScanBudget* budget) {
  return scan_functions_impl<FunctionScanView, SymbolVersionView>(image, sources, budget);
}

Result<FunctionImportSnapshot> snapshot_function_imports(const InspectedImage& image,
                                                         uint32_t sources) {
  ScanBudget budget;
  auto scan = scan_function_imports(image, {sources}, &budget);
  if (!scan) return scan.error();
  FunctionImportSnapshot result;
  result.skipped_relocations = scan.value().skipped_relocations;
  if (Error e = budget.take_objects<FunctionImport>(scan.value().records.size())) return e;
  result.imports.reserve(scan.value().records.size());
  for (auto& record : scan.value().records) result.imports.push_back(std::move(record.entry));
  return result;
}

Error validate_function_sources(uint32_t sources) noexcept { return validate_sources(sources); }

Error validate_function_types(uint32_t types) noexcept {
  constexpr uint32_t known = kTypeJumpSlot | kTypeGlobDat | kTypeRiscv64FunctionAddress;
  constexpr uint32_t supported =
      kTypeNativeFunctions |
      (kNativeHasRiscv64FunctionAddress ? static_cast<uint32_t>(kTypeRiscv64FunctionAddress) : 0u);
  if (types == 0 || (types & ~known) != 0) return Error::Make(ErrorCode::kInvalidArgument);
  if ((types & ~supported) != 0) return Error::Make(ErrorCode::kUnsupportedFormat);
  return Error::Ok();
}

Error validate_function_selector(const FunctionImportSelector& selector) noexcept {
  if (Error e = validate_selector(selector.base)) return e;
  if (static_cast<uint8_t>(selector.index_source) >
      static_cast<uint8_t>(RelocationSource::kAndroidRel))
    return Error::Make(ErrorCode::kInvalidArgument);
  if (Error e = validate_sources(selector.sources)) return e;
  return validate_function_types(selector.types);
}

namespace {

template <typename Record>
bool is_acceptable(const Record& record) noexcept {
  return record.addend == 0 && record.entry.symbol_type == kSttFunc && record.symbol_undefined &&
         record.slot_eligible;
}

// Does the base (name/version/hidden/index) selector match this record?
template <typename Record>
bool base_matches(const Record& record, const FunctionImportSelector& selector) {
  const auto& entry = record.entry;
  const auto& sel = selector.base;
  if (entry.base.import.symbol != sel.symbol) return false;
  if (sel.relocation_index != ~size_t{0}) {
    if (entry.source != selector.index_source) return false;
    if (entry.base.import.relocation_index != sel.relocation_index) return false;
  }
  if (sel.version_match == VersionMatch::kUnversioned && entry.base.version.index >= 2)
    return false;
  if (sel.version_match == VersionMatch::kExact && entry.base.version.name != sel.version)
    return false;
  if (sel.dependency != nullptr && entry.base.version.dependency != sel.dependency) return false;
  if (sel.hidden == HiddenMatch::kHidden && !entry.base.version.hidden) return false;
  if (sel.hidden == HiddenMatch::kNonHidden && entry.base.version.hidden) return false;
  return true;
}

}  // namespace

template <typename Record>
bool function_matches_impl(const Record& record, const FunctionImportSelector& selector) noexcept {
  return (source_bit(record.entry.source) & selector.sources) != 0 &&
         (function_type_bit(record.entry.relocation_type) & selector.types) != 0 &&
         base_matches(record, selector);
}

template <typename Snapshot>
Result<size_t> select_function_impl(const Snapshot& scan, const FunctionImportSelector& selector) {
  if (Error e = validate_function_selector(selector)) return e;
  size_t selected = ~size_t{0};
  bool ambiguous = false;
  for (size_t i = 0; i < scan.records.size(); ++i) {
    const auto& record = scan.records[i];
    // Only records in the opted-in sources and types are candidates.
    if (!function_reloc_matches(record, selector)) continue;
    // A matched record that is not hookable fails the whole call: never skip it
    // and silently hook a different slot of the same name.
    if (!is_acceptable(record)) return Error::Make(ErrorCode::kUnsupportedRelocation);
    if (selected != ~size_t{0}) ambiguous = true;
    selected = i;
  }
  if (selected == ~size_t{0}) return Error::Make(ErrorCode::kSymbolNotFound);
  if (ambiguous) return Error::Make(ErrorCode::kAmbiguousSymbol);
  return selected;
}

bool function_reloc_acceptable(const FunctionReloc& record) noexcept {
  return is_acceptable(record);
}

bool function_reloc_matches(const FunctionReloc& record,
                            const FunctionImportSelector& selector) noexcept {
  return function_matches_impl(record, selector);
}
bool function_reloc_matches(const FunctionRelocView& record,
                            const FunctionImportSelector& selector) noexcept {
  return function_matches_impl(record, selector);
}
bool function_reloc_acceptable(const FunctionRelocView& record) noexcept {
  return is_acceptable(record);
}
Result<size_t> select_function_reloc(const RawFunctionSnapshot& scan,
                                     const FunctionImportSelector& selector) {
  return select_function_impl(scan, selector);
}
Result<size_t> select_function_reloc(const FunctionScanView& scan,
                                     const FunctionImportSelector& selector) {
  return select_function_impl(scan, selector);
}

}  // namespace yukiplt::detail

namespace yukiplt {
namespace {
bool same_image(const ImageView& a, const ImageView& b) noexcept {
  return a.load_bias == b.load_bias && a.phdr_table == b.phdr_table &&
         a.phdr_count == b.phdr_count && a.instance_token == b.instance_token;
}
struct OwnedMatch {
  TextMatchKind kind;
  std::string text;
  bool matches(std::string_view value) const noexcept {
    switch (kind) {
      case TextMatchKind::kAny:
        return true;
      case TextMatchKind::kExact:
        return value == text;
      case TextMatchKind::kPrefix:
        return value.substr(0, text.size()) == text;
      case TextMatchKind::kSuffix:
        return value.size() >= text.size() && value.substr(value.size() - text.size()) == text;
      case TextMatchKind::kSubstring:
        return value.find(text) != std::string_view::npos;
    }
    return false;
  }
};
struct OwnedPattern {
  OwnedMatch path;
  OwnedMatch symbol;
  bool matches(const std::string& image_path, const std::string& symbol_name) const noexcept {
    return path.matches(image_path) && symbol.matches(symbol_name);
  }
};
bool valid(const TextMatch& match) noexcept {
  return match.kind <= TextMatchKind::kSubstring &&
         (match.kind != TextMatchKind::kAny || match.text.empty()) &&
         (match.text.empty() || match.text.data() != nullptr);
}
Result<OwnedPattern> copy_pattern(const CandidatePattern& pattern, detail::ScanBudget& budget) {
  if (!valid(pattern.path) || !valid(pattern.symbol))
    return Error::Make(ErrorCode::kInvalidArgument);
  if (Error e = budget.take_bytes(pattern.path.text.size())) return e;
  if (Error e = budget.take_bytes(pattern.symbol.text.size())) return e;
  return OwnedPattern{{pattern.path.kind, std::string(pattern.path.text)},
                      {pattern.symbol.kind, std::string(pattern.symbol.text)}};
}
}  // namespace

static Result<std::vector<FunctionCandidate>> expand_impl(const NamedImage* images, size_t count,
                                                          const CandidateSelection& selection,
                                                          detail::ScanBudget& budget) {
  if (Error e = detail::process_entry()) return e;
  if ((!images && count != 0) || (!selection.exclude && selection.exclude_count != 0))
    return Error::Make(ErrorCode::kNullPointer);
  const FunctionImportSelector validation{{"candidate"}, selection.sources, selection.types};
  if (Error e = detail::validate_function_selector(validation)) return e;
  const CandidateLimits limits = selection.limits;
  if (limits.text_bytes > CandidateLimits{}.text_bytes ||
      limits.candidates > CandidateLimits{}.candidates)
    return Error::Make(ErrorCode::kInvalidArgument);
  const auto predicate = selection.predicate;
  void* const context = selection.context;
  detail::FunctionScanSources sources;
  sources.include(validation);
  const uint32_t types = selection.types;
  try {
    auto include = copy_pattern(selection.include, budget);
    if (!include) return include.error();
    std::vector<OwnedPattern> exclusions;
    if (Error e = budget.take_objects<OwnedPattern>(selection.exclude_count)) return e;
    exclusions.reserve(selection.exclude_count);
    for (size_t i = 0; i < selection.exclude_count; ++i) {
      auto pattern = copy_pattern(selection.exclude[i], budget);
      if (!pattern) return pattern.error();
      exclusions.push_back(std::move(pattern.value()));
    }
    struct Snapshot {
      ImageView image;
      std::string path;
      detail::RawFunctionSnapshot imports;
    };
    std::vector<Snapshot> snapshots;
    if (Error e = budget.take_objects<Snapshot>(count)) return e;
    snapshots.reserve(count);
    for (size_t i = 0; i < count; ++i) {
      if (images[i].image.instance_token == 0 && images[i].path.find('\0') != std::string::npos)
        return Error::Make(ErrorCode::kImageInvalidated);
      for (size_t j = 0; j < i; ++j)
        if (same_image(images[i].image, images[j].image))
          return Error::Make(ErrorCode::kInvalidArgument);
      if (Error e = budget.take_bytes(images[i].path.size() + 1)) return e;
      auto snapshot = detail::inspect_function_relocs(images[i].image, sources, &budget,
                                                      images[i].path.c_str());
      if (!snapshot) return snapshot.error();
      snapshots.push_back({images[i].image, images[i].path, std::move(snapshot.value())});
    }
    // Every snapshot call has returned: neither the linker nor the op lock is
    // held below. No user callback runs during snapshot acquisition.
    std::vector<FunctionCandidate> result;
    size_t text_remaining = limits.text_bytes;
    for (auto& snapshot : snapshots) {
      for (auto& record : snapshot.imports.records) {
        const auto exact = exact_function_selector(record.entry);
        if ((exact.types & types) == 0) continue;
        const auto& symbol = record.entry.base.import.symbol;
        if (snapshot.path.size() > text_remaining)
          return detail::with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget,
                                    budget.cause);
        text_remaining -= snapshot.path.size();
        if (symbol.size() > text_remaining)
          return detail::with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget,
                                    budget.cause);
        text_remaining -= symbol.size();
        if (!include.value().matches(snapshot.path, symbol)) continue;
        bool excluded = false;
        for (const auto& pattern : exclusions)
          if (pattern.matches(snapshot.path, symbol)) {
            excluded = true;
            break;
          }
        if (excluded) continue;
        if (!detail::function_reloc_acceptable(record))
          return Error::Make(ErrorCode::kUnsupportedRelocation);
        if (Error e = budget.take_objects<FunctionCandidate>(1)) return e;
        if (Error e = budget.take_bytes(snapshot.path.size() + 1)) return e;
        FunctionCandidate candidate{snapshot.image, snapshot.path, std::move(record.entry)};
        if (predicate) {
          Result<bool> keep = Error::Make(ErrorCode::kUnsupportedFormat);
          try {
            keep = predicate(candidate, context);
          } catch (...) {
            return detail::current_exception_error(detail::ExceptionOrigin::kHostCallback,
                                                   budget.cause);
          }
          if (!keep)
            return keep.error().ok() ? detail::with_cause(Error::Make(ErrorCode::kInvalidArgument),
                                                          ErrorCause::kHostCallback, budget.cause)
                                     : keep.error();
          if (!keep.value()) continue;
        }
        if (result.size() == limits.candidates)
          return detail::with_cause(Error::Make(ErrorCode::kOutOfBounds), ErrorCause::kScanBudget,
                                    budget.cause);
        result.push_back(std::move(candidate));
      }
    }
    std::vector<uintptr_t> addresses;
    if (Error e = budget.take_objects<uintptr_t>(result.size())) return e;
    addresses.reserve(result.size());
    for (const auto& candidate : result)
      addresses.push_back(candidate.selected.base.import.slot_address);
    std::sort(addresses.begin(), addresses.end());
    if (std::adjacent_find(addresses.begin(), addresses.end()) != addresses.end())
      return detail::with_cause(Error::Make(ErrorCode::kInvalidArgument),
                                ErrorCause::kDuplicateTarget, budget.cause);
    return result;
  } catch (...) {
    return detail::current_exception_error(detail::ExceptionOrigin::kInternal, budget.cause);
  }
}

Result<std::vector<FunctionCandidate>> detail::expand_candidates_budgeted(
    const NamedImage* images, size_t count, const CandidateSelection& selection, ScanBudget& budget,
    OperationDiagnostic* diagnostic) {
  detail::CauseContext context;
  auto local_budget = budget;
  local_budget.cause = &context;
  auto result = expand_impl(images, count, selection, local_budget);
  budget.bytes = local_budget.bytes;
  budget.relocations = local_budget.relocations;
  if (diagnostic) {
    *diagnostic = {};
    diagnostic->error = result ? Error::Ok() : result.error();
    diagnostic->stage = result ? OperationStage::kComplete : OperationStage::kPrepare;
    diagnostic->cause = detail::resolve_cause(diagnostic->error, context.value);
  }
  return result;
}
Result<std::vector<FunctionCandidate>> expand_function_candidates(
    const NamedImage* images, size_t count, const CandidateSelection& selection) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) return admission.error();

  detail::ScanBudget budget;
  return expand_impl(images, count, selection, budget);
}
Result<std::vector<FunctionCandidate>> expand_function_candidates_diagnosed(
    const NamedImage* images, size_t count, const CandidateSelection& selection,
    OperationDiagnostic* diagnostic) {
  yukiplt::detail::OperationGuard admission;
  if (admission.error()) {
    yukiplt::detail::admission_diagnostic(diagnostic, admission.error());
    return admission.error();
  }

  detail::ScanBudget budget;
  return detail::expand_candidates_budgeted(images, count, selection, budget, diagnostic);
}
}  // namespace yukiplt
