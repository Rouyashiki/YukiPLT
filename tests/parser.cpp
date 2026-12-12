// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <gtest/gtest.h>
#include <sys/mman.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <vector>

#include "aps2_encoder.hpp"
#include "elf.hpp"
#include "elf_builder.hpp"
#include "imports.hpp"
#include "memory.hpp"
#include "overrides.hpp"
#include "registry.hpp"
#include "system_images.hpp"
#include "versioned_elf.hpp"
#include "yukiplt.h"
#include "yukiplt.hpp"

namespace {
template <typename T>
yukiplt::ErrorCode result_code(const yukiplt::Result<T>& result) {
  return result ? yukiplt::ErrorCode::kSuccess : result.error().code;
}

struct ScopedUntaggedMapping {
  uint8_t* data = nullptr;
  size_t size = 0;

  explicit ScopedUntaggedMapping(size_t bytes) : size(bytes) {
    void* p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) data = static_cast<uint8_t*>(p);
  }
  ~ScopedUntaggedMapping() {
    if (data != nullptr) munmap(data, size);
  }
  ScopedUntaggedMapping(const ScopedUntaggedMapping&) = delete;
  ScopedUntaggedMapping& operator=(const ScopedUntaggedMapping&) = delete;
};

struct ScopedSystemIterator {
  explicit ScopedSystemIterator(yukiplt::detail::SystemIterator it) noexcept {
    yukiplt::detail::set_system_iterator(it);
  }
  ~ScopedSystemIterator() { yukiplt::detail::set_system_iterator(nullptr); }
  ScopedSystemIterator(const ScopedSystemIterator&) = delete;
  ScopedSystemIterator& operator=(const ScopedSystemIterator&) = delete;
};
}  // namespace

namespace elf_inspector_checks {
using namespace yukiplt;
using namespace yukiplt::detail;
using namespace yukiplt::test;

TEST(ElfInspector, RejectsDynamicReadWithoutReadableLoadAndUnalignedEntries) {
  ElfBuilder unreadable;
  unreadable.set_load_flags(PF_W);
  auto no_read = unreadable.build();
  EXPECT_EQ(inspect(no_read.load_bias(), no_read.phdr_table(), no_read.phdr_count).error().code,
            ErrorCode::kOutOfBounds);
  ElfBuilder builder;
  auto image = builder.build();
  image.buffer.resize(image.buffer.size() + 8);
  auto* headers = const_cast<yukiplt::NativeElfPhdr*>(image.phdr_table());
  for (size_t i = 0; i < image.phdr_count; ++i) {
    auto& header = headers[i];
    if (header.p_type == PT_LOAD) header.p_memsz += 8;
    if (header.p_type == PT_DYNAMIC) {
      std::memmove(image.buffer.data() + header.p_vaddr + 1, image.buffer.data() + header.p_vaddr,
                   header.p_memsz);
      ++header.p_vaddr;
    }
  }
  EXPECT_EQ(inspect(image.load_bias(), image.phdr_table(), image.phdr_count).error().code,
            ErrorCode::kCorruptedElf);
}

TEST(ElfInspector, ProgramHeaderViewMustMatchTheElfHeader) {
  ElfBuilder b;
  b.with_elf_header().add_symbol("f", 1).add_jump_slot(1).set_relro(true);
  auto img = b.build();
  ASSERT_TRUE(inspect(img.load_bias(), img.phdr_table(), img.phdr_count).has_value());

  auto short_view = inspect(img.load_bias(), img.phdr_table(), img.phdr_count - 1);
  ASSERT_FALSE(short_view.has_value());
  EXPECT_EQ(short_view.error().code, ErrorCode::kCorruptedElf);

  std::vector<yukiplt::NativeElfPhdr> copy(img.phdr_table(), img.phdr_table() + img.phdr_count);
  EXPECT_TRUE(inspect(img.load_bias(), copy.data(), copy.size()).has_value());

  auto shifted = img;
  const size_t table_bytes = img.phdr_count * sizeof(yukiplt::NativeElfPhdr);
  const size_t moved = (img.buffer.size() + 15) & ~size_t{15};
  shifted.buffer.resize(moved + table_bytes, 0);
  std::memcpy(shifted.buffer.data() + moved, shifted.buffer.data() + img.phdr_offset, table_bytes);
  auto* load = reinterpret_cast<yukiplt::NativeElfPhdr*>(shifted.buffer.data() + moved);
  ASSERT_EQ(load[0].p_type, static_cast<uint32_t>(PT_LOAD));
  load[0].p_filesz = load[0].p_memsz = shifted.buffer.size();

  std::memcpy(shifted.buffer.data() + img.phdr_offset, load, table_bytes);
  ASSERT_TRUE(inspect(shifted.load_bias(),
                      reinterpret_cast<const yukiplt::NativeElfPhdr*>(shifted.buffer.data() +
                                                                      img.phdr_offset),
                      img.phdr_count)
                  .has_value());
  auto moved_view = inspect(shifted.load_bias(), load, img.phdr_count);
  ASSERT_FALSE(moved_view.has_value());
  EXPECT_EQ(moved_view.error().code, ErrorCode::kCorruptedElf);
}

#if defined(__riscv)
TEST(ElfInspector, RequiresNativeRiscvCallingConvention) {
  auto image = ElfBuilder().with_elf_header().build();
  NativeElfEhdr header;
  std::memcpy(&header, image.buffer.data(), sizeof(header));
  constexpr uint32_t abi_mask = EF_RISCV_FLOAT_ABI | EF_RISCV_RVE;
  const uint32_t native_abi = header.e_flags & abi_mask;
  for (uint32_t flags = 0; flags <= (abi_mask | EF_RISCV_RVC); ++flags) {
    header.e_flags = flags;
    std::memcpy(image.buffer.data(), &header, sizeof(header));
    auto result = inspect(image.load_bias(), image.phdr_table(), image.phdr_count);
    const auto expected =
        (flags & abi_mask) == native_abi ? ErrorCode::kSuccess : ErrorCode::kUnsupportedFormat;
    EXPECT_EQ(result_code(result), expected) << flags;
  }
}
#endif

TEST(ElfInspector, MissingDtNull) {
  ElfBuilder b;
  b.add_symbol("f", 1);
  b.add_jump_slot(1);
  b.set_gnu_hash(true);
  b.omit_dt_null();

  auto img = b.build();
  auto result = inspect(img.load_bias(), img.phdr_table(), img.phdr_count);

  ASSERT_FALSE(result.has_value());
  EXPECT_EQ(result.error().code, ErrorCode::kCorruptedElf);
}

TEST(ElfInspector, SupportsAnchoredDownwardLoadBiasAndRejectsUnanchoredWrap) {
  VersionedElf v;
  const uintptr_t runtime_base = v.image.load_bias();
  const uintptr_t link_base =
      (std::numeric_limits<uintptr_t>::max() - v.image.buffer.size() - 0x1000) & ~uintptr_t{0xfff};
  ASSERT_GT(link_base, runtime_base);
  const uintptr_t neg_bias = static_cast<uintptr_t>(runtime_base - link_base);
  {
    yukiplt::NativeElfDyn high_dyn{};
    constexpr auto kHighBit = yukiplt::NativeElfAddr{1} << (sizeof(yukiplt::NativeElfAddr) * 8 - 1);
    high_dyn.d_un.d_val =
        static_cast<decltype(high_dyn.d_un.d_val)>(kHighBit | yukiplt::NativeElfAddr{0x240});
    uintptr_t narrowed = 0;
    ASSERT_TRUE(narrow_address(dyn_uval(high_dyn), narrowed));
    EXPECT_EQ(narrowed, static_cast<uintptr_t>(kHighBit | yukiplt::NativeElfAddr{0x240}));
  }

  for (size_t i = 0; i < v.image.phdr_count; ++i) {
    auto ph = v.get<yukiplt::NativeElfPhdr>(i * sizeof(yukiplt::NativeElfPhdr));
    ph.p_vaddr = static_cast<yukiplt::NativeElfAddr>(ph.p_vaddr + link_base);
    ph.p_paddr = ph.p_vaddr;
    v.put(i * sizeof(yukiplt::NativeElfPhdr), ph);
  }
  size_t jmprel_off = 0;
  for (size_t offset = v.dynamic;; offset += sizeof(yukiplt::NativeElfDyn)) {
    auto tag = v.get<yukiplt::NativeElfDyn>(offset);
    if (tag.d_tag == DT_NULL) break;
    if (tag.d_tag == DT_JMPREL) jmprel_off = static_cast<size_t>(tag.d_un.d_ptr);
    if (tag.d_tag == DT_SYMTAB || tag.d_tag == DT_STRTAB || tag.d_tag == DT_GNU_HASH ||
        tag.d_tag == DT_HASH || tag.d_tag == DT_JMPREL || tag.d_tag == DT_VERSYM ||
        tag.d_tag == DT_VERNEED) {
      tag.d_un.d_ptr = static_cast<yukiplt::NativeElfAddr>(tag.d_un.d_ptr + link_base);
      v.put(offset, tag);
    }
  }
  ASSERT_NE(jmprel_off, 0u);
  for (size_t i = 0; i < 2; ++i) {
    const size_t rel_off = jmprel_off + i * sizeof(yukiplt::NativeElfRelocation);
    auto rel = v.get<yukiplt::NativeElfRelocation>(rel_off);
    rel.r_offset = static_cast<yukiplt::NativeElfAddr>(rel.r_offset + link_base);
    v.put(rel_off, rel);
  }

  const ImageView anchored{neg_bias, v.image.phdr_table(), v.image.phdr_count, 9};
  auto contains_hit = image_contains_address(anchored, runtime_base + v.image.got_offset);
  ASSERT_TRUE(contains_hit);
  EXPECT_TRUE(contains_hit.value());
  auto contains_miss = image_contains_address(anchored, runtime_base - 1);
  ASSERT_TRUE(contains_miss);
  EXPECT_FALSE(contains_miss.value());

  const ImageView unaligned{
      neg_bias, reinterpret_cast<const yukiplt::NativeElfPhdr*>(runtime_base + 1), 1, 9};
  EXPECT_EQ(result_code(image_contains_address(unaligned, runtime_base)),
            ErrorCode::kInvalidArgument);

  std::vector<yukiplt::NativeElfPhdr> external_phdrs(v.image.phdr_table(),
                                                     v.image.phdr_table() + v.image.phdr_count);
  const ImageView unanchored{neg_bias, external_phdrs.data(), external_phdrs.size(), 9};
  EXPECT_EQ(result_code(image_contains_address(unanchored, runtime_base + v.image.got_offset)),
            ErrorCode::kIntegerOverflow);
  EXPECT_EQ(
      result_code(inspect(unanchored.load_bias, unanchored.phdr_table, unanchored.phdr_count)),
      ErrorCode::kIntegerOverflow);

  yukiplt::NativeElfPhdr dyn_dup{};
  dyn_dup.p_type = PT_DYNAMIC;
  const std::array<yukiplt::NativeElfPhdr, 3> wrap_first = {external_phdrs[0], dyn_dup, dyn_dup};
  EXPECT_EQ(result_code(inspect(neg_bias, wrap_first.data(), wrap_first.size())),
            ErrorCode::kIntegerOverflow);
  const std::array<yukiplt::NativeElfPhdr, 3> dup_first = {dyn_dup, dyn_dup, external_phdrs[0]};
  EXPECT_EQ(result_code(inspect(neg_bias, dup_first.data(), dup_first.size())),
            ErrorCode::kCorruptedElf);

  // A pure .bss segment (p_filesz == 0) cannot anchor an in-image PHDR table.
  auto bss_ph = v.get<yukiplt::NativeElfPhdr>(0);
  const auto saved_filesz = bss_ph.p_filesz;
  bss_ph.p_filesz = 0;
  v.put(0, bss_ph);
  EXPECT_EQ(result_code(image_contains_address(anchored, runtime_base + v.image.got_offset)),
            ErrorCode::kIntegerOverflow);
  EXPECT_EQ(result_code(inspect(anchored.load_bias, anchored.phdr_table, anchored.phdr_count)),
            ErrorCode::kIntegerOverflow);
  bss_ph.p_filesz = saved_filesz;
  v.put(0, bss_ph);

  // Place expanded PHDR tables inside the anchored PT_LOAD to test multi-entry edge cases.
  const size_t extra_phdr_off = (v.image.buffer.size() + 15) & ~size_t{15};
  v.image.buffer.resize(extra_phdr_off + 8 * sizeof(yukiplt::NativeElfPhdr), 0);
  const uintptr_t expanded_base = v.image.load_bias();
  const uintptr_t expanded_bias = static_cast<uintptr_t>(expanded_base - link_base);
  auto expanded_load = v.get<yukiplt::NativeElfPhdr>(0);
  expanded_load.p_filesz = expanded_load.p_memsz = v.image.buffer.size();
  v.put(0, expanded_load);
  const auto* in_image_extra =
      reinterpret_cast<const yukiplt::NativeElfPhdr*>(v.image.buffer.data() + extra_phdr_off);

  // Corrupt trailing PT_LOAD (p_filesz > p_memsz) must not pollute min_vaddr and
  // flip its own CorruptedElf into an earlier IntegerOverflow on ph[0].
  yukiplt::NativeElfPhdr corrupt_tail{};
  corrupt_tail.p_type = PT_LOAD;
  corrupt_tail.p_flags = PF_R | PF_W;
  corrupt_tail.p_vaddr = 0;
  corrupt_tail.p_filesz = 0x2000;
  corrupt_tail.p_memsz = 0x1000;
  v.put(extra_phdr_off, expanded_load);
  v.put(extra_phdr_off + sizeof(yukiplt::NativeElfPhdr),
        v.get<yukiplt::NativeElfPhdr>(sizeof(yukiplt::NativeElfPhdr)));
  v.put(extra_phdr_off + 2 * sizeof(yukiplt::NativeElfPhdr), corrupt_tail);
  const ImageView tail_corrupt_view{expanded_bias, in_image_extra, 3, 9};
  EXPECT_EQ(result_code(image_contains_address(tail_corrupt_view, expanded_base)),
            ErrorCode::kCorruptedElf);
  EXPECT_EQ(result_code(inspect(expanded_bias, in_image_extra, 3)), ErrorCode::kCorruptedElf);

  // Zero-length PT_LOAD and PT_GNU_RELRO placeholders at p_vaddr = 0 must be ignored.
  yukiplt::NativeElfPhdr empty_load{};
  empty_load.p_type = PT_LOAD;
  yukiplt::NativeElfPhdr empty_relro{};
  empty_relro.p_type = PT_GNU_RELRO;
  v.put(extra_phdr_off + 2 * sizeof(yukiplt::NativeElfPhdr), empty_load);
  v.put(extra_phdr_off + 3 * sizeof(yukiplt::NativeElfPhdr), empty_relro);
  const ImageView empty_seg_view{expanded_bias, in_image_extra, 4, 9};
  auto empty_seg_contains =
      image_contains_address(empty_seg_view, expanded_base + v.image.got_offset);
  ASSERT_TRUE(empty_seg_contains);
  EXPECT_TRUE(empty_seg_contains.value());
  EXPECT_TRUE(inspect(expanded_bias, in_image_extra, 4).has_value());

  const ImageView anchored_expanded{expanded_bias, v.image.phdr_table(), v.image.phdr_count, 9};

  auto corrupt_high = ElfBuilder()
                          .set_load_vaddr(std::numeric_limits<uintptr_t>::max() - 0x10000)
                          .add_symbol("f", 1)
                          .add_jump_slot(1)
                          .build();
  const ImageView corrupt_view{corrupt_high.load_bias(), corrupt_high.phdr_table(),
                               corrupt_high.phdr_count, 10};
  EXPECT_EQ(result_code(image_contains_address(corrupt_view, corrupt_high.load_bias())),
            ErrorCode::kIntegerOverflow);
  EXPECT_EQ(result_code(
                inspect(corrupt_view.load_bias, corrupt_view.phdr_table, corrupt_view.phdr_count)),
            ErrorCode::kIntegerOverflow);

  auto imports = inspect_versioned_imports(anchored_expanded);
  ASSERT_TRUE(imports);
  ASSERT_EQ(imports.value().imports.size(), 2u);
  EXPECT_EQ(imports.value().imports[0].import.slot_address, expanded_base + v.image.got_offset);
  EXPECT_EQ(imports.value().imports[0].version.name, "VERSION_1");
  EXPECT_EQ(imports.value().imports[1].version.name, "VERSION_2");

  auto funcs = inspect_function_imports(anchored_expanded, kSourceJmprel);
  ASSERT_TRUE(funcs);
  EXPECT_EQ(funcs.value().imports.size(), 2u);

  auto underflow = v.get<yukiplt::NativeElfRelocation>(jmprel_off);
  underflow.r_offset = 0;
  v.put(jmprel_off, underflow);
  EXPECT_EQ(result_code(inspect_imports(anchored_expanded)), ErrorCode::kIntegerOverflow);
}

TEST(ElfInspector, SupportsOverlappingDownwardLoadBiasAcrossHeadersVersionsAndSources) {
  VersionedElf vdef(/*definition=*/true);
  vdef.image.buffer.resize(0x4000, 0);
  auto load0 = vdef.get<yukiplt::NativeElfPhdr>(0);
  load0.p_filesz = load0.p_memsz = vdef.image.buffer.size();
  vdef.put(0, load0);

  const uintptr_t runtime_base = vdef.image.load_bias();
  const uintptr_t link_base = runtime_base + 0x1000;
  const uintptr_t neg_bias = static_cast<uintptr_t>(runtime_base - link_base);

  for (size_t i = 0; i < vdef.image.phdr_count; ++i) {
    auto ph = vdef.get<yukiplt::NativeElfPhdr>(i * sizeof(yukiplt::NativeElfPhdr));
    ph.p_vaddr = static_cast<yukiplt::NativeElfAddr>(ph.p_vaddr + link_base);
    ph.p_paddr = ph.p_vaddr;
    vdef.put(i * sizeof(yukiplt::NativeElfPhdr), ph);
  }
  size_t jmprel_off = 0;
  for (size_t offset = vdef.dynamic;; offset += sizeof(yukiplt::NativeElfDyn)) {
    auto tag = vdef.get<yukiplt::NativeElfDyn>(offset);
    if (tag.d_tag == DT_NULL) break;
    if (tag.d_tag == DT_JMPREL) jmprel_off = static_cast<size_t>(tag.d_un.d_ptr);
    if (tag.d_tag == DT_SYMTAB || tag.d_tag == DT_STRTAB || tag.d_tag == DT_GNU_HASH ||
        tag.d_tag == DT_HASH || tag.d_tag == DT_JMPREL || tag.d_tag == DT_VERSYM ||
        tag.d_tag == DT_VERDEF) {
      tag.d_un.d_val += link_base;
      vdef.put(offset, tag);
    }
  }
  ASSERT_NE(jmprel_off, 0u);
  for (size_t i = 0; i < 2; ++i) {
    const size_t rel_off = jmprel_off + i * sizeof(yukiplt::NativeElfRelocation);
    auto rel = vdef.get<yukiplt::NativeElfRelocation>(rel_off);
    rel.r_offset = static_cast<yukiplt::NativeElfAddr>(rel.r_offset + link_base);
    vdef.put(rel_off, rel);
  }

  const ImageView custom_overlap{neg_bias, vdef.image.phdr_table(), vdef.image.phdr_count, 11};
  auto custom_inspected = inspect(custom_overlap.load_bias, custom_overlap.phdr_table,
                                  custom_overlap.phdr_count, /*system_image=*/false);
  ASSERT_TRUE(custom_inspected);
  EXPECT_FALSE(custom_inspected.value().dptr_adjusted);
  EXPECT_EQ(custom_inspected.value().symtab, runtime_base + vdef.symtab);

  auto def_imports = inspect_versioned_imports(custom_overlap);
  ASSERT_TRUE(def_imports);
  ASSERT_EQ(def_imports.value().imports.size(), 2u);
  EXPECT_EQ(def_imports.value().imports[0].import.slot_address,
            runtime_base + vdef.image.got_offset);
  EXPECT_EQ(def_imports.value().imports[0].version.name, "VERSION_1");
  EXPECT_EQ(def_imports.value().imports[1].version.name, "VERSION_2");

  // Read-only PT_LOAD (e.g. kernel vDSO) or read-only PT_DYNAMIC inside a writable
  // PT_LOAD (e.g. -z rodynamic --no-rosegment) never has adjusted d_ptr.
  auto ro_ph = vdef.get<yukiplt::NativeElfPhdr>(0);
  ro_ph.p_flags = PF_R;
  vdef.put(0, ro_ph);
  auto ro_system = inspect(neg_bias, vdef.image.phdr_table(), vdef.image.phdr_count,
                           /*system_image=*/true);
  ASSERT_TRUE(ro_system);
  EXPECT_FALSE(ro_system.value().dptr_adjusted);
  EXPECT_EQ(ro_system.value().symtab, runtime_base + vdef.symtab);
  ro_ph.p_flags = PF_R | PF_W;
  vdef.put(0, ro_ph);

  auto ro_dyn = vdef.get<yukiplt::NativeElfPhdr>(sizeof(yukiplt::NativeElfPhdr));
  ro_dyn.p_flags = PF_R;
  vdef.put(sizeof(yukiplt::NativeElfPhdr), ro_dyn);
  auto rodynamic_system = inspect(neg_bias, vdef.image.phdr_table(), vdef.image.phdr_count,
                                  /*system_image=*/true);
  ASSERT_TRUE(rodynamic_system);
  EXPECT_FALSE(rodynamic_system.value().dptr_adjusted);
  EXPECT_EQ(rodynamic_system.value().symtab, runtime_base + vdef.symtab);
  ro_dyn.p_flags = PF_R | PF_W;
  vdef.put(sizeof(yukiplt::NativeElfPhdr), ro_dyn);

#if defined(__GLIBC__) && !defined(__ANDROID__) && !defined(__riscv)
  for (size_t offset = vdef.dynamic;; offset += sizeof(yukiplt::NativeElfDyn)) {
    auto tag = vdef.get<yukiplt::NativeElfDyn>(offset);
    if (tag.d_tag == DT_NULL) break;
    if (tag.d_tag == DT_SYMTAB || tag.d_tag == DT_STRTAB || tag.d_tag == DT_GNU_HASH ||
        tag.d_tag == DT_HASH || tag.d_tag == DT_JMPREL || tag.d_tag == DT_VERSYM) {
      tag.d_un.d_val =
          static_cast<yukiplt::NativeElfAddr>(tag.d_un.d_val - link_base + runtime_base);
      vdef.put(offset, tag);
    }
  }
  auto glibc_system = inspect(neg_bias, vdef.image.phdr_table(), vdef.image.phdr_count,
                              /*system_image=*/true);
  ASSERT_TRUE(glibc_system);
  EXPECT_TRUE(glibc_system.value().dptr_adjusted);
  auto glibc_versions = snapshot_versioned_imports(glibc_system.value());
  ASSERT_TRUE(glibc_versions);
  ASSERT_EQ(glibc_versions.value().imports.size(), 2u);
  EXPECT_EQ(glibc_versions.value().imports[0].import.slot_address,
            runtime_base + vdef.image.got_offset);
  EXPECT_EQ(glibc_versions.value().imports[0].version.name, "VERSION_1");
  EXPECT_EQ(glibc_versions.value().imports[1].version.name, "VERSION_2");

  // Malformed DT_PLTREL + out-of-bounds DT_PLTRELSZ on an adjusted image must keep
  // reporting UnsupportedFormat rather than flipping dptr_adjusted to false.
  vdef.change_tag(DT_PLTREL, DT_PLTREL, kDtForeignRel);
  vdef.change_tag(DT_PLTRELSZ, DT_PLTRELSZ, 0x100000);
  EXPECT_EQ(result_code(inspect(neg_bias, vdef.image.phdr_table(), vdef.image.phdr_count,
                                /*system_image=*/true)),
            ErrorCode::kUnsupportedFormat);
#endif

  // Use an untagged anonymous mapping so AArch64 HWASan heap tags never set bit 63
  // on link-time APS2 offsets.
  constexpr uint32_t kFnReloc =
      YUKIPLT_HAS_GLOB_DAT ? YUKIPLT_RELOC_GLOB_DAT : YUKIPLT_RELOC_JUMP_SLOT;
  auto multi_built = ElfBuilder()
                         .with_elf_header()
                         .set_relro(true)
                         .add_symbol("plt_fn", 1)
                         .set_symbol_undefined(1)
                         .add_jump_slot(1)
                         .add_symbol("dyn_fn", 2)
                         .set_symbol_undefined(2)
                         .add_rela(2, kFnReloc)
                         .add_symbol("aps_fn", 3)
                         .set_symbol_undefined(3)
                         .set_android_rela(std::vector<uint8_t>(64, 0), 1)
                         .build();
  ScopedUntaggedMapping multi_map(0x4000);
  ASSERT_NE(multi_map.data, nullptr);
  ASSERT_LE(multi_built.buffer.size(), multi_map.size);
  std::memcpy(multi_map.data, multi_built.buffer.data(), multi_built.buffer.size());

  const uintptr_t m_runtime = reinterpret_cast<uintptr_t>(multi_map.data);
  const uintptr_t m_link = m_runtime + 0x1000;
  const uintptr_t m_bias = static_cast<uintptr_t>(m_runtime - m_link);

  auto* m_phdrs =
      reinterpret_cast<yukiplt::NativeElfPhdr*>(multi_map.data + multi_built.phdr_offset);
  size_t m_dyn_off = 0;
  for (size_t i = 0; i < multi_built.phdr_count; ++i) {
    if (m_phdrs[i].p_type == PT_LOAD || m_phdrs[i].p_type == PT_GNU_RELRO) {
      m_phdrs[i].p_filesz = m_phdrs[i].p_memsz = multi_map.size;
    }
    if (m_phdrs[i].p_type == PT_DYNAMIC) m_dyn_off = static_cast<size_t>(m_phdrs[i].p_offset);
    m_phdrs[i].p_vaddr = static_cast<yukiplt::NativeElfAddr>(m_phdrs[i].p_vaddr + m_link);
    m_phdrs[i].p_paddr = m_phdrs[i].p_vaddr;
  }
  ASSERT_NE(m_dyn_off, 0u);

  size_t m_jmprel_off = 0;
  size_t m_rela_off = 0;
  size_t m_aps_off = 0;
  size_t m_relasz_dyn_off = 0;
  size_t m_rela_dyn_off = 0;
  size_t m_apssz_dyn_off = 0;
  size_t m_aps_dyn_off = 0;
  for (size_t offset = m_dyn_off;; offset += sizeof(yukiplt::NativeElfDyn)) {
    yukiplt::NativeElfDyn tag;
    std::memcpy(&tag, multi_map.data + offset, sizeof(tag));
    if (tag.d_tag == DT_NULL) break;
    if (tag.d_tag == DT_JMPREL) m_jmprel_off = static_cast<size_t>(tag.d_un.d_ptr);
    if (tag.d_tag == kDtNativeRel) {
      m_rela_off = static_cast<size_t>(tag.d_un.d_ptr);
      m_rela_dyn_off = offset;
    }
    if (tag.d_tag == kDtNativeRelSz) m_relasz_dyn_off = offset;
    if (tag.d_tag == kDtNativeAndroidRel) {
      m_aps_off = static_cast<size_t>(tag.d_un.d_ptr);
      m_aps_dyn_off = offset;
    }
    if (tag.d_tag == kDtNativeAndroidRelSz) m_apssz_dyn_off = offset;
    if (tag.d_tag == DT_SYMTAB || tag.d_tag == DT_STRTAB || tag.d_tag == DT_GNU_HASH ||
        tag.d_tag == DT_HASH || tag.d_tag == DT_JMPREL || tag.d_tag == kDtNativeRel ||
        tag.d_tag == kDtNativeAndroidRel) {
      tag.d_un.d_val += m_link;
      std::memcpy(multi_map.data + offset, &tag, sizeof(tag));
    }
  }
  ASSERT_NE(m_jmprel_off, 0u);
  ASSERT_NE(m_rela_off, 0u);
  ASSERT_NE(m_aps_off, 0u);

  for (size_t off : {m_jmprel_off, m_rela_off}) {
    yukiplt::NativeElfRelocation rel;
    std::memcpy(&rel, multi_map.data + off, sizeof(rel));
    rel.r_offset = static_cast<yukiplt::NativeElfAddr>(rel.r_offset + m_link);
    std::memcpy(multi_map.data + off, &rel, sizeof(rel));
  }

  const auto aps_bytes = encode_aps2(
      static_cast<int64_t>(static_cast<uint64_t>(m_link + multi_built.android_got_offset)),
      {Aps2Group{0, 0, 0, 0, {Aps2Reloc{0, yukiplt::native_reloc_info(3, kFnReloc), 0}}}});
  ASSERT_LE(aps_bytes.size(), 64u);
  std::memcpy(multi_map.data + m_aps_off, aps_bytes.data(), aps_bytes.size());

  const uint32_t kAllSources = kSourceJmprel | kSourceNativeDynamic | kSourceNativeAndroidPacked;
  const ImageView multi_view{m_bias, m_phdrs, multi_built.phdr_count, 12};
  auto all_funcs = inspect_function_imports(multi_view, kAllSources);
  ASSERT_TRUE(all_funcs);
  ASSERT_EQ(all_funcs.value().imports.size(), 3u);
  EXPECT_EQ(all_funcs.value().imports[0].base.import.symbol, "plt_fn");
  EXPECT_EQ(all_funcs.value().imports[0].base.import.slot_address,
            m_runtime + multi_built.got_offset);
  EXPECT_EQ(all_funcs.value().imports[1].base.import.symbol, "dyn_fn");
  EXPECT_EQ(all_funcs.value().imports[1].base.import.slot_address,
            m_runtime + multi_built.rela_got_offset);
  EXPECT_EQ(all_funcs.value().imports[2].base.import.symbol, "aps_fn");
  EXPECT_EQ(all_funcs.value().imports[2].base.import.slot_address,
            m_runtime + multi_built.android_got_offset);

  auto set_dyn_val = [&](size_t dyn_off, uint64_t val) {
    yukiplt::NativeElfDyn tag;
    std::memcpy(&tag, multi_map.data + dyn_off, sizeof(tag));
    tag.d_un.d_val = val;
    std::memcpy(multi_map.data + dyn_off, &tag, sizeof(tag));
  };

  // Empty optional relocation tables {0, 0} under negative load_bias must succeed;
  // non-empty tables resolving to runtime address 0 (vaddr = m_link - m_runtime)
  // must fail with kOutOfBounds rather than being skipped as absent.
  set_dyn_val(m_rela_dyn_off, m_link - m_runtime);
  set_dyn_val(m_relasz_dyn_off, sizeof(yukiplt::NativeElfRelocation));
  EXPECT_EQ(result_code(inspect_function_imports(multi_view, kSourceNativeDynamic)),
            ErrorCode::kOutOfBounds);

  set_dyn_val(m_rela_dyn_off, 0);
  set_dyn_val(m_relasz_dyn_off, 0);
  set_dyn_val(m_aps_dyn_off, m_link - m_runtime);
  set_dyn_val(m_apssz_dyn_off, 16);
  EXPECT_EQ(result_code(inspect_function_imports(multi_view, kSourceNativeAndroidPacked)),
            ErrorCode::kOutOfBounds);

  set_dyn_val(m_aps_dyn_off, 0);
  set_dyn_val(m_apssz_dyn_off, 0);
  auto empty_opt = inspect_function_imports(multi_view, kAllSources);
  ASSERT_TRUE(empty_opt);
  EXPECT_EQ(empty_opt.value().imports.size(), 1u);

  // Nonzero underflowing pointers with zero size remain unusable on downward views,
  // and nonzero overflowing pointers with zero size remain unusable on upward views.
  set_dyn_val(m_rela_dyn_off, 1);
  EXPECT_EQ(result_code(inspect_function_imports(multi_view, kSourceNativeDynamic)),
            ErrorCode::kUnsupportedFormat);
  set_dyn_val(m_rela_dyn_off, 0);
  set_dyn_val(m_aps_dyn_off, 1);
  EXPECT_EQ(result_code(inspect_function_imports(multi_view, kSourceNativeAndroidPacked)),
            ErrorCode::kUnsupportedFormat);
  set_dyn_val(m_aps_dyn_off, 0);

  auto upward_copy = multi_built;
  for (size_t offset = m_dyn_off;; offset += sizeof(yukiplt::NativeElfDyn)) {
    yukiplt::NativeElfDyn tag;
    std::memcpy(&tag, upward_copy.buffer.data() + offset, sizeof(tag));
    if (tag.d_tag == DT_NULL) break;
    if (tag.d_tag == kDtNativeRel) tag.d_un.d_val = std::numeric_limits<uintptr_t>::max();
    if (tag.d_tag == kDtNativeRelSz) tag.d_un.d_val = 0;
    std::memcpy(upward_copy.buffer.data() + offset, &tag, sizeof(tag));
  }
  const ImageView upward_overflow{upward_copy.load_bias(), upward_copy.phdr_table(),
                                  upward_copy.phdr_count, 13};
  EXPECT_EQ(result_code(inspect_function_imports(upward_overflow, kSourceNativeDynamic)),
            ErrorCode::kUnsupportedFormat);

  set_dyn_val(m_rela_dyn_off, m_link + m_rela_off);
  set_dyn_val(m_relasz_dyn_off, sizeof(yukiplt::NativeElfRelocation));
  set_dyn_val(m_aps_dyn_off, m_link + m_aps_off);
  set_dyn_val(m_apssz_dyn_off, 64);

#if defined(__GLIBC__) && !defined(__ANDROID__) && !defined(__riscv)
  // On glibc system images (dptr_adjusted == true), DT_ANDROID_* remains unadjusted.
  for (size_t offset = m_dyn_off;; offset += sizeof(yukiplt::NativeElfDyn)) {
    yukiplt::NativeElfDyn tag;
    std::memcpy(&tag, multi_map.data + offset, sizeof(tag));
    if (tag.d_tag == DT_NULL) break;
    if (tag.d_tag == DT_SYMTAB || tag.d_tag == DT_STRTAB || tag.d_tag == DT_GNU_HASH ||
        tag.d_tag == DT_HASH || tag.d_tag == DT_JMPREL || tag.d_tag == kDtNativeRel) {
      tag.d_un.d_val = static_cast<yukiplt::NativeElfAddr>(tag.d_un.d_val - m_link + m_runtime);
      std::memcpy(multi_map.data + offset, &tag, sizeof(tag));
    }
  }
  auto glibc_multi = inspect(m_bias, m_phdrs, multi_built.phdr_count, /*system_image=*/true);
  ASSERT_TRUE(glibc_multi);
  EXPECT_TRUE(glibc_multi.value().dptr_adjusted);
  auto glibc_aps = snapshot_function_imports(glibc_multi.value(), kAllSources);
  ASSERT_TRUE(glibc_aps);
  ASSERT_EQ(glibc_aps.value().imports.size(), 3u);
  EXPECT_EQ(glibc_aps.value().imports[2].base.import.slot_address,
            m_runtime + multi_built.android_got_offset);
#endif

  // Multi-PT_LOAD downward-relocated system image end-to-end via find_image_containing().
  auto split = ElfBuilder()
                   .with_elf_header()
                   .set_split_got_load(PF_R | PF_W)
                   .add_symbol("split_fn", 1)
                   .add_jump_slot(1)
                   .build();
  const uintptr_t s_runtime = split.load_bias();
  const uintptr_t s_link = s_runtime + 0x2000;
  const uintptr_t s_bias = static_cast<uintptr_t>(s_runtime - s_link);
  auto* s_phdrs =
      reinterpret_cast<yukiplt::NativeElfPhdr*>(split.buffer.data() + split.phdr_offset);
  uintptr_t second_seg_runtime = 0;
  for (size_t i = 0; i < split.phdr_count; ++i) {
    if (s_phdrs[i].p_type == PT_LOAD && s_phdrs[i].p_offset != 0) {
      second_seg_runtime = s_runtime + static_cast<uintptr_t>(s_phdrs[i].p_vaddr);
    }
    s_phdrs[i].p_vaddr = static_cast<yukiplt::NativeElfAddr>(s_phdrs[i].p_vaddr + s_link);
    s_phdrs[i].p_paddr = s_phdrs[i].p_vaddr;
  }
  ASSERT_NE(second_seg_runtime, 0u);

  static ImageView g_sys_view{};
  g_sys_view = {s_bias, split.phdr_table(), split.phdr_count, 0};
  ScopedSystemIterator sys_it([](int (*cb)(dl_phdr_info*, size_t, void*), void* data) -> int {
    dl_phdr_info info{};
    info.dlpi_addr = static_cast<yukiplt::NativeElfAddr>(g_sys_view.load_bias);
    info.dlpi_name = "/system/lib/libdownward_split.so";
    info.dlpi_phdr = reinterpret_cast<const ElfW(Phdr)*>(g_sys_view.phdr_table);
    info.dlpi_phnum = static_cast<ElfW(Half)>(g_sys_view.phdr_count);
    return cb(&info, sizeof(info), data);
  });

  auto hit_first = find_image_containing(reinterpret_cast<const void*>(s_runtime));
  ASSERT_TRUE(hit_first);
  EXPECT_EQ(hit_first.value().path, "/system/lib/libdownward_split.so");
  EXPECT_EQ(hit_first.value().image.load_bias, s_bias);

  auto hit_second = find_image_containing(reinterpret_cast<const void*>(second_seg_runtime));
  ASSERT_TRUE(hit_second);
  EXPECT_EQ(hit_second.value().path, "/system/lib/libdownward_split.so");

  EXPECT_EQ(result_code(find_image_containing(reinterpret_cast<const void*>(s_runtime - 1))),
            ErrorCode::kImageNotFound);
}

}  // namespace elf_inspector_checks

namespace imports_checks {
using namespace yukiplt;
using namespace yukiplt::detail;
using namespace yukiplt::test;

namespace {

ImageView view_of(const ElfBuilder::BuiltImage& image) {
  return {image.load_bias(), image.phdr_table(), image.phdr_count, 1};
}

template <typename T>
void write_at(uintptr_t address, const T& value) {
  std::memcpy(reinterpret_cast<void*>(address), &value, sizeof(value));
}

ElfBuilder builder() {
  ElfBuilder b;
  b.add_symbol("first_import_with_a_long_owned_name", 1).add_symbol("second", 2);
  b.add_jump_slot(2).add_jump_slot(1);
  return b;
}

}  // namespace

TEST(Imports, RejectsInvalidAndUnterminatedNames) {
  for (bool unterminated : {false, true}) {
    auto image = builder().build();
    auto inspected = inspect(image.load_bias(), image.phdr_table(), image.phdr_count);
    ASSERT_TRUE(inspected);
    if (unterminated) {
      std::memset(reinterpret_cast<void*>(inspected.value().strtab), 'x', inspected.value().strsz);
    } else {
      write_at<uint32_t>(inspected.value().symtab + 2 * sizeof(yukiplt::NativeElfSym),
                         static_cast<uint32_t>(inspected.value().strsz));
    }
    auto result = inspect_imports(view_of(image));
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code, ErrorCode::kCorruptedElf);
  }
}

TEST(Imports, RejectsMisalignedOutOfRangeAndOverflowingSlots) {
  for (int mode : {0, 1, 2}) {
    auto image = builder().build();
    auto inspected = inspect(image.load_bias(), image.phdr_table(), image.phdr_count);
    ASSERT_TRUE(inspected);
    const uintptr_t offset = mode == 0   ? image.got_offset + 1
                             : mode == 1 ? image.buffer.size() + 8
                                         : std::numeric_limits<uintptr_t>::max();
    write_at<yukiplt::NativeElfRelocation>(
        inspected.value().jmprel,
        test::test_relocation(offset, yukiplt::native_reloc_info(2, YUKIPLT_RELOC_JUMP_SLOT)));
    auto result = inspect_imports(view_of(image));
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code,
              mode == 2 ? ErrorCode::kIntegerOverflow : ErrorCode::kCorruptedElf);
  }
}

}  // namespace imports_checks

namespace hash_checks {
using namespace yukiplt;
using namespace yukiplt::detail;
using namespace yukiplt::test;

TEST(Resolver, UniqueSlotAmbiguousTwoDistinctSlots) {
  ElfBuilder b;
  b.add_symbol("dup", 1);
  b.add_jump_slot(1);
  b.add_jump_slot(1);
  b.set_gnu_hash(true);

  auto img = b.build();
  auto insp = inspect(img.load_bias(), img.phdr_table(), img.phdr_count);
  ASSERT_TRUE(insp.has_value());

  EXPECT_NE(img.got_slot_addr(0), img.got_slot_addr(1));

  auto r = resolve_unique_slot(insp.value(), "dup");
  ASSERT_FALSE(r.has_value());
  EXPECT_EQ(r.error().code, ErrorCode::kAmbiguousSymbol);
}

TEST(Resolver, UniqueSlotDuplicateRecordsRejected) {
  ElfBuilder b;
  b.add_symbol("aliased", 1);
  b.add_jump_slot(1);
  b.alias_jump_slot(1, 0);
  b.set_gnu_hash(true);

  auto img = b.build();
  auto insp = inspect(img.load_bias(), img.phdr_table(), img.phdr_count);
  ASSERT_TRUE(insp.has_value());

  auto raw = resolve_slots(insp.value(), "aliased");
  ASSERT_FALSE(raw.has_value());
  EXPECT_EQ(raw.error().code, ErrorCode::kCorruptedElf);

  auto r = resolve_unique_slot(insp.value(), "aliased");
  ASSERT_FALSE(r.has_value());
  EXPECT_EQ(r.error().code, ErrorCode::kCorruptedElf);
}

}  // namespace hash_checks

namespace function_imports_checks {
using namespace yukiplt;
using test::Aps2Group;
using test::Aps2Reloc;
using test::ElfBuilder;
using test::encode_aps2;

namespace {

size_t live_groups() {
  std::lock_guard<std::mutex> lock(detail::op_mutex());
  return detail::Registry::instance().live_count();
}

constexpr uint32_t kAll = kSourceJmprel | kSourceNativeDynamic | kSourceNativeAndroidPacked;

}  // namespace

namespace {

constexpr uint64_t kGlobDatSym1 = yukiplt::native_reloc_info(
    1, YUKIPLT_HAS_GLOB_DAT ? YUKIPLT_RELOC_GLOB_DAT : YUKIPLT_RELOC_JUMP_SLOT);

struct RawAps2 {
  std::vector<uint8_t> bytes;
  detail::InspectedImage image;
  size_t visited = 0;

  explicit RawAps2(std::vector<uint8_t> stream, size_t padded_size = 0) : bytes(std::move(stream)) {
    if (padded_size > bytes.size()) bytes.resize(padded_size, 0);
    const uintptr_t base = reinterpret_cast<uintptr_t>(bytes.data());
    EXPECT_EQ(image.load_segments.try_push_back({base, base + bytes.size(), PF_R | PF_W}),
              detail::SmallVecStatus::kOk);
    image.android_rela = base;
    image.android_rela_size = bytes.size();
  }

  Error decode() {
    visited = 0;
    return detail::decode_android_packed(
        image,
        [](void* context, const detail::DecodedReloc&) noexcept {
          ++*static_cast<size_t*>(context);
          return Error::Ok();
        },
        &visited);
  }
};

std::vector<uint8_t> aps2_header(int64_t total, int64_t initial_offset) {
  std::vector<uint8_t> out = {0x41, 0x50, 0x53, 0x32};
  test::append_sleb128(out, total);
  test::append_sleb128(out, initial_offset);
  return out;
}

void append_single(std::vector<uint8_t>& out, int64_t delta, uint64_t info) {
  test::append_sleb128(out, 1);
  test::append_sleb128(out, 0);
  test::append_sleb128(out, delta);
  test::append_sleb128(out, static_cast<int64_t>(info));
}

}  // namespace

TEST(FunctionImportsAps2, CorruptionAfterTheTargetFailsTheWholeDecode) {
  auto bytes = aps2_header(2, 0);
  append_single(bytes, 8, kGlobDatSym1);
  test::append_sleb128(bytes, 1);
  test::append_sleb128(bytes, 0);
  test::append_sleb128(bytes, 8);
  bytes.push_back(0x80);
  RawAps2 raw(bytes);
  EXPECT_EQ(raw.decode().code, ErrorCode::kCorruptedElf);
}

TEST(FunctionImportsAps2, OverlongOrOutOfRangeSlebRejected) {
  auto overlong = aps2_header(1, 0);
  test::append_sleb128(overlong, 1);
  test::append_sleb128(overlong, 0);
  for (int i = 0; i < 10; ++i) overlong.push_back(0x80);
  overlong.push_back(0x00);
  test::append_sleb128(overlong, static_cast<int64_t>(kGlobDatSym1));
  RawAps2 overlong_raw(overlong);
  EXPECT_EQ(overlong_raw.decode().code, ErrorCode::kCorruptedElf);

  auto wide = aps2_header(1, 0);
  test::append_sleb128(wide, 1);
  test::append_sleb128(wide, 0);
  for (int i = 0; i < 9; ++i) wide.push_back(0x80);
  wide.push_back(0x01);
  test::append_sleb128(wide, static_cast<int64_t>(kGlobDatSym1));
  RawAps2 wide_raw(wide);
  EXPECT_EQ(wide_raw.decode().code, ErrorCode::kCorruptedElf);

  for (int64_t extreme : {INT64_MAX, INT64_MIN}) {
    std::vector<uint8_t> encoded;
    test::append_sleb128(encoded, extreme);
    ASSERT_EQ(encoded.size(), 10u);
    auto bytes = aps2_header(1, 0);
    test::append_sleb128(bytes, 1);
    test::append_sleb128(bytes, 8);
    test::append_sleb128(bytes, 8);
    test::append_sleb128(bytes, static_cast<int64_t>(kGlobDatSym1));
    test::append_sleb128(bytes, extreme);
    RawAps2 raw(bytes);
    if (kNativeUsesRela)
      EXPECT_FALSE(raw.decode()) << extreme;
    else
      EXPECT_EQ(raw.decode().code, ErrorCode::kCorruptedElf);
  }
}

namespace {
FunctionImportSelector sel(const char* symbol, uint32_t sources = kAll,
                           uint32_t types = kTypeNativeFunctions) {
  FunctionImportSelector s;
  s.base.symbol = symbol;
  s.sources = sources;
  s.types = types;
  return s;
}
}  // namespace

namespace {

struct FuncInstallFixture : testing::Test {
  ElfBuilder::BuiltImage image;
  uintptr_t first_page = 0;
  uintptr_t end_page = 0;
  std::vector<int> page_protections;
  size_t protect_calls = 0;
  uintptr_t fail_restore_page = 0;
  bool restore_failure_injected = false;
  size_t maps_calls = 0;
  size_t cas_calls = 0;

  size_t race_before_cas = 0;
  uintptr_t race_slot_addr = 0;
  uintptr_t race_value = 0;
  void* outputs[4]{};

  detail::PlatformOps ops{
      [](void* p, uintptr_t page, size_t length, int prot) {
        auto& self = *static_cast<FuncInstallFixture*>(p);
        ++self.protect_calls;
        const size_t ps = detail::page_size();
        if (page < self.first_page || page >= self.end_page || page % ps != 0 || length == 0 ||
            length % ps != 0 || length > self.end_page - page)
          return EINVAL;
        if (page == self.fail_restore_page && prot == detail::kProtRead &&
            !self.restore_failure_injected) {
          self.restore_failure_injected = true;
          return EACCES;
        }
        for (size_t offset = 0; offset < length; offset += ps)
          self.page_protections[(page - self.first_page + offset) / ps] = prot;
        return 0;
      },
      [](void* p, detail::MapsCoverage& coverage) {
        auto& self = *static_cast<FuncInstallFixture*>(p);
        ++self.maps_calls;
        char line[128];
        const size_t ps = detail::page_size();
        for (size_t i = 0; i < self.page_protections.size(); ++i) {
          const uintptr_t page = self.first_page + i * ps;
          std::snprintf(line, sizeof(line), "%zx-%zx %s 00000000 00:00 0",
                        static_cast<size_t>(page), static_cast<size_t>(page + ps),
                        (self.page_protections[i] & detail::kProtWrite) ? "rw-p" : "r--p");
          coverage.feed_line(line, std::strlen(line));
        }
        return coverage.finish();
      },
      [](void*, uintptr_t address) {
        return __atomic_load_n(reinterpret_cast<uintptr_t*>(address), __ATOMIC_ACQUIRE);
      },
      [](void* p, uintptr_t address, uintptr_t* expected, uintptr_t desired) {
        auto& self = *static_cast<FuncInstallFixture*>(p);
        EXPECT_EQ(self.page_protections[(address - self.first_page) / detail::page_size()],
                  detail::kProtRead | detail::kProtWrite);
        if (++self.cas_calls == self.race_before_cas && self.race_slot_addr != 0)
          __atomic_store_n(reinterpret_cast<uintptr_t*>(self.race_slot_addr), self.race_value,
                           __ATOMIC_RELEASE);
        return __atomic_compare_exchange_n(reinterpret_cast<uintptr_t*>(address), expected, desired,
                                           false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
      },
      this};

  void set_backing(ElfBuilder::BuiltImage&& built) {
    image = std::move(built);
    const size_t ps = detail::page_size();
    ASSERT_NE(ps, 0u);
    first_page = image.load_bias() & ~(ps - 1);
    end_page = (image.load_bias() + image.buffer.size() + ps - 1) & ~(ps - 1);
    page_protections.assign((end_page - first_page) / ps, detail::kProtRead);
  }

  void SetUp() override { detail::set_active_ops(&ops); }
  void TearDown() override { detail::set_active_ops(nullptr); }

  ImageView view(uint64_t token = 0x51) const {
    return {image.load_bias(), image.phdr_table(), image.phdr_count, token};
  }
  uintptr_t rd(uintptr_t addr) const {
    return __atomic_load_n(reinterpret_cast<uintptr_t*>(addr), __ATOMIC_ACQUIRE);
  }
  void wr(uintptr_t addr, uintptr_t value) {
    __atomic_store_n(reinterpret_cast<uintptr_t*>(addr), value, __ATOMIC_RELEASE);
  }
};

void* const kReplA = reinterpret_cast<void*>(uintptr_t{0xA000});
void* const kReplB = reinterpret_cast<void*>(uintptr_t{0xB000});

}  // namespace

TEST(FunctionImportsFeature, GlobDatFeatureMatchesNativeAbi) {
  EXPECT_NE(yukiplt_c_has_feature(YUKIPLT_C_FEATURE_FUNCTION_IMPORTS), 0);
  EXPECT_EQ(yukiplt_c_has_feature(YUKIPLT_C_FEATURE_GLOB_DAT_IMPORTS) != 0, kNativeHasGlobDat);
  EXPECT_EQ(yukiplt_c_has_feature(YUKIPLT_C_FEATURE_RISCV64_FUNCTION_ADDRESSES) != 0,
            kNativeHasRiscv64FunctionAddress);
}

#if YUKIPLT_HAS_GLOB_DAT
TEST_F(FuncInstallFixture, ZeroValuedGlobDatSlotIsRefusedWholeBatchZeroModification) {
  ElfBuilder b;
  b.add_symbol("gfunc", 1).set_symbol_undefined(1);
  b.add_rela(1, YUKIPLT_RELOC_GLOB_DAT, 0);
  set_backing(b.build());
  wr(image.rela_slot_addr(0), 0);

  const size_t baseline = live_groups();
  EXPECT_EQ(
      result_code(find_function_import(view(), sel("gfunc", kAll, kTypeRiscv64FunctionAddress))),
      ErrorCode::kUnsupportedFormat);
  auto result = hook_function_import(view(), sel("gfunc"), kReplA, &outputs[0]);
  EXPECT_EQ(result.error.code, ErrorCode::kUnsupportedRelocation);
  EXPECT_FALSE(result.handle.valid());
  EXPECT_EQ(rd(image.rela_slot_addr(0)), 0u);
  EXPECT_EQ(cas_calls, 0u);
  EXPECT_EQ(outputs[0], nullptr);
  EXPECT_EQ(live_groups(), baseline);
}
#else
TEST_F(FuncInstallFixture, GlobDatTypeRejectedAndAbsoluteFunctionPointerSkipped) {
  ElfBuilder b;
  b.add_symbol("target", 1).set_symbol_undefined(1);
  b.add_jump_slot(1);
  b.add_rela(1, YUKIPLT_RELOC_ABSOLUTE, 0);
  set_backing(b.build());
  wr(image.got_slot_addr(0), 0x1111);
  wr(image.rela_slot_addr(0), 0x2222);

  EXPECT_EQ(result_code(find_function_import(view(), sel("target", kAll, kTypeGlobDat))),
            ErrorCode::kUnsupportedFormat);
  EXPECT_EQ(
      result_code(find_function_import(view(), sel("target", kAll, kTypeJumpSlot | kTypeGlobDat))),
      ErrorCode::kUnsupportedFormat);
  EXPECT_EQ(
      result_code(find_function_import(view(), sel("target", kAll, (1u << 31) | kTypeGlobDat))),
      ErrorCode::kInvalidArgument);

  auto bad_hook =
      hook_function_import(view(), sel("target", kAll, kTypeGlobDat), kReplA, &outputs[0]);
  EXPECT_EQ(bad_hook.error.code, ErrorCode::kUnsupportedFormat);
  EXPECT_FALSE(bad_hook.handle.valid());
  EXPECT_EQ(outputs[0], nullptr);

  FunctionHookRequestEx bad_ex{sel("target", kAll, kTypeGlobDat), kReplA, &outputs[0], false, 0};
  OperationDiagnostic diag{};
  auto bad_diag = hook_function_imports_diagnosed(view(), &bad_ex, 1, nullptr, &diag);
  EXPECT_EQ(bad_diag.error.code, ErrorCode::kUnsupportedFormat);
  EXPECT_FALSE(bad_diag.handle.valid());
  EXPECT_EQ(diag.stage, OperationStage::kPrepare);
  EXPECT_EQ(diag.cause, ErrorCause::kNone);
  EXPECT_EQ(diag.error.code, ErrorCode::kUnsupportedFormat);

  RuleSet rules;
  ImageSelector main_sel{};
  EXPECT_EQ(
      result_code(rules.add_rule(main_sel, sel("target", kAll, kTypeGlobDat), kReplA, nullptr, 0)),
      ErrorCode::kUnsupportedFormat);

  FunctionImportSelector batch[] = {sel("target"), sel("target", kAll, kTypeGlobDat)};
  size_t failed = 0;
  EXPECT_EQ(result_code(find_function_imports(view(), batch, 2, &failed)),
            ErrorCode::kUnsupportedFormat);
  EXPECT_EQ(failed, 1u);
  const NativeElfPhdr empty_phdr{};
  const ImageView missing_dyn{image.load_bias(), &empty_phdr, 1, 0x99};
  EXPECT_EQ(result_code(find_function_imports(missing_dyn, &batch[1], 1, &failed)),
            ErrorCode::kInvalidImage);
  EXPECT_EQ(failed, SIZE_MAX);

  FunctionHookTarget target{view(), {sel("target", kAll, kTypeGlobDat), kReplA, &outputs[0]}};
  EXPECT_EQ(result_code(build_function_hook_plan(&target, 1, &failed)),
            ErrorCode::kUnsupportedFormat);
  EXPECT_EQ(failed, 0u);

  NamedImage named{view(), {}};
  ASSERT_EQ(named.path.try_assign("custom.so"), detail::SmallVecStatus::kOk);
  CandidateSelection csel;
  csel.sources = kAll;
  csel.types = kTypeGlobDat;
  EXPECT_EQ(result_code(expand_function_candidates(&named, 1, csel)),
            ErrorCode::kUnsupportedFormat);

  auto snap = inspect_function_imports(view(), kAll);
  ASSERT_TRUE(snap);
  ASSERT_EQ(snap.value().imports.size(), 1u);
  EXPECT_EQ(snap.value().skipped_relocations, 1u);

  auto res = hook_function_import(view(), sel("target"), kReplA, &outputs[0]);
  ASSERT_TRUE(res.ok());
  EXPECT_EQ(rd(image.got_slot_addr(0)), reinterpret_cast<uintptr_t>(kReplA));
  EXPECT_EQ(rd(image.rela_slot_addr(0)), 0x2222u);
  ASSERT_FALSE(unhook(res.handle));

  ElfBuilder corrupt;
  corrupt.add_symbol("target", 1)
      .set_symbol_undefined(1)
      .add_rela(1, YUKIPLT_RELOC_JUMP_SLOT, 0)
      .alias_rela(1, YUKIPLT_RELOC_ABSOLUTE, 0);
  auto corrupt_img = corrupt.build();
  const ImageView corrupt_view{corrupt_img.load_bias(), corrupt_img.phdr_table(),
                               corrupt_img.phdr_count, 0x98};
  EXPECT_EQ(result_code(inspect_function_imports(corrupt_view, kAll)), ErrorCode::kCorruptedElf);
}

TEST_F(FuncInstallFixture, RiscvFunctionAddressRejectsIneligibleMatchesBeforeWriting) {
  ElfBuilder b;
  b.add_symbol("target", 1).set_symbol_undefined(1);
  b.add_symbol("target", 2).set_symbol_type(2, STT_OBJECT).set_symbol_undefined(2);
  b.add_symbol("target", 3);
  b.add_rela(1, kNativeAbsolute)
      .add_rela(2, kNativeAbsolute)
      .add_rela(3, kNativeAbsolute)
      .add_rela(1, kNativeAbsolute, 4);
  set_backing(b.build());
  auto selector = sel("target", kSourceNativeDynamic, kTypeRiscv64FunctionAddress);
  EXPECT_EQ(result_code(find_function_import(view(), selector)), ErrorCode::kUnsupportedRelocation);
  selector.index_source = RelocationSource::kRela;
  for (size_t i = 0; i < 4; ++i) {
    selector.base.relocation_index = i;
    wr(image.rela_slot_addr(i), i == 0 ? 0 : 0x1111);
    auto selected = find_function_import(view(), selector);
    if (i == 0) {
      ASSERT_TRUE(selected);
    } else {
      EXPECT_EQ(result_code(selected), ErrorCode::kUnsupportedRelocation);
    }
    auto installed = hook_function_import(view(), selector, kReplA, &outputs[0]);
    EXPECT_EQ(installed.error.code, ErrorCode::kUnsupportedRelocation);
    EXPECT_FALSE(installed.handle.valid());
    EXPECT_EQ(outputs[0], nullptr);
    EXPECT_EQ(cas_calls, 0u);
  }
}

TEST_F(FuncInstallFixture, RiscvFunctionAddressOptInIsScopedToEachRequestedTable) {
  ElfBuilder b;
  b.add_symbol("target", 1).set_symbol_undefined(1);
  b.add_rela(1, kNativeJumpSlot).add_rela(0xffff, kNativeAbsolute);
  const auto offset = b.set_android_rela({}, 2).build().android_got_offset;
  auto bytes = aps2_header(2, static_cast<int64_t>(offset));
  append_single(bytes, 0, native_reloc_info(1, kNativeAbsolute));
  append_single(bytes, 9, native_reloc_info(1, kNativeAbsolute));
  set_backing(b.set_android_rela(std::move(bytes), 3).build());
  auto packed = sel("target", kSourceNativeAndroidPacked, kTypeRiscv64FunctionAddress);
  EXPECT_EQ(result_code(find_function_import(view(), packed)), ErrorCode::kUnsupportedRelocation);
  packed.index_source = RelocationSource::kAndroidRela;
  packed.base.relocation_index = 0;
  const uintptr_t address = image.android_slot_addr(0);
  wr(address, 0x2222);
  FunctionHookRequest requests[] = {{sel("target", kSourceNativeDynamic, kTypeJumpSlot), kReplA},
                                    {packed, kReplB}};
  auto installed = hook_function_imports(view(), requests, 2);
  ASSERT_TRUE(installed.ok());
  EXPECT_EQ(rd(address), reinterpret_cast<uintptr_t>(kReplB));
  EXPECT_EQ(rd(image.rela_slot_addr(0)), reinterpret_cast<uintptr_t>(kReplA));
  ASSERT_FALSE(unhook(installed.handle));
  EXPECT_EQ(rd(address), 0x2222u);
}

TEST_F(FuncInstallFixture, RiscvFunctionAddressRejectsOverlappingBytesInEitherRecordOrder) {
  const uint64_t info = native_reloc_info(1, kNativeAbsolute);
  for (int delta : {4, -4, 8}) {
    ElfBuilder b;
    b.add_symbol("target", 1).set_symbol_undefined(1).set_android_rela({}, 2);
    const auto offset = static_cast<int64_t>(b.build().android_got_offset);
    auto bytes = aps2_header(2, offset + (delta < 0 ? 4 : 0));
    append_single(bytes, 0, info);
    append_single(bytes, delta, info);
    set_backing(b.set_android_rela(std::move(bytes), 2).build());
    auto selector = sel("target", kSourceNativeAndroidPacked, kTypeRiscv64FunctionAddress);
    selector.index_source = RelocationSource::kAndroidRela;
    selector.base.relocation_index = delta < 0 ? 1 : 0;
    wr(image.android_slot_addr(0), 0x1111);
    auto installed = hook_function_import(view(), selector, kReplA, nullptr);
    if (delta == 8) {
      ASSERT_TRUE(installed.ok());
      EXPECT_FALSE(unhook(installed.handle));
    } else {
      EXPECT_EQ(installed.error.code, ErrorCode::kCorruptedElf);
      EXPECT_EQ(cas_calls, 0u);
    }
    EXPECT_EQ(rd(image.android_slot_addr(0)), 0x1111u);
  }

  ElfBuilder b;
  b.add_symbol("target", 1).set_symbol_undefined(1).add_rela(1, kNativeAbsolute);
  auto bytes = aps2_header(1, static_cast<int64_t>(b.build().rela_got_offset) - 4);
  append_single(bytes, 0, info);
  set_backing(b.set_android_rela(std::move(bytes), 0).build());
  auto selector = sel("target", kAll, kTypeRiscv64FunctionAddress);
  selector.index_source = RelocationSource::kRela;
  selector.base.relocation_index = 0;
  EXPECT_EQ(result_code(find_function_import(view(), selector)), ErrorCode::kCorruptedElf);

  const auto unnamed = sel(nullptr, kAll, kTypeJumpSlot);
  for (const auto& batch : {std::array{unnamed, selector}, std::array{selector, unnamed}}) {
    size_t failed = 0;
    EXPECT_EQ(result_code(find_function_imports(view(), batch.data(), batch.size(), &failed)),
              ErrorCode::kCorruptedElf);
    EXPECT_EQ(failed, SIZE_MAX);
  }
}

TEST_F(FuncInstallFixture, RiscvCopyExtentCannotOverlapTheSelectedAddress) {
  ElfBuilder b;
  b.add_symbol("target", 1)
      .set_symbol_undefined(1)
      .add_symbol("object", 2)
      .set_symbol_type(2, STT_OBJECT);
  b.add_rela(2, 4).add_rela(1, kNativeAbsolute);  // R_RISCV_COPY followed by R_RISCV_64.
  set_backing(b.build());
  auto parsed = detail::inspect(image.load_bias(), image.phdr_table(), image.phdr_count);
  ASSERT_TRUE(parsed);
  auto& object = reinterpret_cast<NativeElfSym*>(parsed.value().symtab)[2];
  auto selector = sel("target", kSourceNativeDynamic, kTypeRiscv64FunctionAddress);
  wr(image.rela_slot_addr(1), 0x1111);
  object.st_size = 12;
  EXPECT_EQ(hook_function_import(view(), selector, kReplA, nullptr).error.code,
            ErrorCode::kCorruptedElf);
  EXPECT_EQ(cas_calls, 0u);
  EXPECT_EQ(rd(image.rela_slot_addr(1)), 0x1111u);
  object.st_size = 8;
  auto installed = hook_function_import(view(), selector, kReplA, nullptr);
  ASSERT_TRUE(installed.ok());
  EXPECT_FALSE(unhook(installed.handle));
}
#endif

TEST_F(FuncInstallFixture, UnsupportedMatchRejectsBatchBeforeAnyWrite) {
  ElfBuilder b;
  b.add_symbol("good", 1).set_symbol_undefined(1);
  b.add_symbol("bad", 2).set_symbol_undefined(2).set_symbol_type(2, STT_OBJECT);
  b.add_jump_slot(1);
  b.add_rela(2, YUKIPLT_HAS_GLOB_DAT ? YUKIPLT_RELOC_GLOB_DAT : YUKIPLT_RELOC_JUMP_SLOT, 0);
  set_backing(b.build());
  wr(image.got_slot_addr(0), 0x1111);
  wr(image.rela_slot_addr(0), 0x2222);

  const size_t baseline = live_groups();
  FunctionHookRequest reqs[] = {{sel("good"), kReplA, &outputs[0]},
                                {sel("bad"), kReplB, &outputs[1]}};
  auto result = hook_function_imports(view(), reqs, 2);
  EXPECT_EQ(result.error.code, ErrorCode::kUnsupportedRelocation);
  EXPECT_FALSE(result.handle.valid());
  EXPECT_EQ(rd(image.got_slot_addr(0)), 0x1111u);
  EXPECT_EQ(rd(image.rela_slot_addr(0)), 0x2222u);
  EXPECT_EQ(cas_calls, 0u);
  EXPECT_EQ(maps_calls, 0u);
  EXPECT_EQ(live_groups(), baseline);
}

TEST_F(FuncInstallFixture, ExplicitJumpSlotRequiresUndefinedFunctionAndZeroAddend) {
  for (int invalid = 0; invalid < 6; ++invalid) {
#if !YUKIPLT_USES_RELA
    if (invalid == 5) continue;
#endif
    ElfBuilder b;
    b.add_symbol("target", 1).set_symbol_undefined(1);
    const uint8_t types[] = {STT_OBJECT, STT_NOTYPE, STT_TLS, 10};
    if (invalid < 4) b.set_symbol_type(1, types[invalid]);
    if (invalid == 4) b.set_symbol_undefined(1, false);
    b.add_jump_slot(1, invalid == 5 ? 1 : 0);
    set_backing(b.build());
    wr(image.got_slot_addr(0), 0x1111);
    auto selector = sel("target", kSourceJmprel, kTypeJumpSlot);
    const auto baseline = live_groups();
    auto result = hook_function_import(view(), selector, kReplA, &outputs[0]);
    EXPECT_EQ(result.error.code, ErrorCode::kUnsupportedRelocation) << invalid;
    EXPECT_FALSE(result.handle.valid());
    EXPECT_EQ(rd(image.got_slot_addr(0)), 0x1111u);
    EXPECT_EQ(outputs[0], nullptr);
    EXPECT_EQ(cas_calls, 0u);
    EXPECT_EQ(maps_calls, 0u);
    EXPECT_EQ(live_groups(), baseline);
    FunctionHookTarget target{view(), {selector, kReplA, nullptr, false, 0}};
    EXPECT_EQ(build_function_hook_plan(&target, 1).error().code, ErrorCode::kUnsupportedRelocation);
    auto legacy = hook(view(), "target", kReplA, nullptr);
    ASSERT_TRUE(legacy.ok());
    EXPECT_FALSE(unhook(legacy.handle));
    cas_calls = maps_calls = 0;
  }
}

TEST_F(FuncInstallFixture, LegacyBatchKeepsRequestOrderAndValidatesUnselectedImports) {
  for (size_t count : {1u, 8u, 9u, 64u}) {
    ElfBuilder b;
    std::vector<std::string> names;
    for (size_t i = 0; i <= count; ++i) {
      names.push_back("indexed_import_" + std::to_string(i));
      b.add_symbol(names.back().c_str(), i + 1).add_jump_slot(i + 1);
    }
    set_backing(b.build());
    std::vector<HookRequest> requests;
    std::vector<SlotReport> reports(count);
    for (size_t i = 0; i < count; ++i) {
      wr(image.got_slot_addr(i), 0x1111 + i);
      requests.push_back({names[count - i - 1].c_str(), kReplA, nullptr});
    }
    auto installed = hook_batch(view(), requests.data(), count, reports.data());
    ASSERT_TRUE(installed.ok());
    for (size_t i = 0; i < count; ++i) {
      EXPECT_EQ(reports[i].address, image.got_slot_addr(count - i - 1));
      EXPECT_EQ(rd(reports[i].address), reinterpret_cast<uintptr_t>(kReplA));
    }
    ASSERT_FALSE(unhook(installed.handle));
    if (count > 1) {
      requests.back().symbol = requests.front().symbol;
      EXPECT_EQ(hook_batch(view(), requests.data(), count).error.code, ErrorCode::kInvalidArgument);
    }
    auto inspected = detail::inspect(image.load_bias(), image.phdr_table(), image.phdr_count);
    ASSERT_TRUE(inspected);
    auto* symbol = reinterpret_cast<NativeElfSym*>(inspected.value().symtab) + count + 1;
    symbol->st_name = inspected.value().strsz;
    requests[0].symbol = nullptr;
    cas_calls = maps_calls = 0;
    auto bad = hook_batch(view(), requests.data(), count);
    EXPECT_EQ(bad.error.code, ErrorCode::kCorruptedElf);
    EXPECT_FALSE(bad.handle.valid());
    EXPECT_EQ(cas_calls, 0u);
    EXPECT_EQ(maps_calls, 0u);
  }
}

TEST_F(FuncInstallFixture, IndexedSelectorsPreserveCollisionsChainsAndErrorOrder) {
  const auto bucket = detail::SelectedRequests::initial_bucket;
  std::vector<std::string> names{"same_name", "same_name"};
  const size_t collision_bucket = bucket(names[0]);
  for (size_t i = 0; names.size() < 64; ++i) {
    auto name = "collision_" + std::to_string(i);
    if (bucket(name) == collision_bucket) names.push_back(std::move(name));
  }
  for (size_t count : {8u, 9u, 64u}) {
    for (bool invalid_tail : {false, true}) {
      ElfBuilder builder;
      for (size_t i = 0; i < count; ++i)
        builder.add_symbol(names[i].c_str(), i + 1)
            .set_symbol_undefined(i + 1)
            .add_jump_slot(i + 1);
      if (invalid_tail)
        builder.add_symbol(names[0].c_str(), count + 1)
            .set_symbol_undefined(count + 1)
            .set_symbol_type(count + 1, STT_OBJECT)
            .add_jump_slot(count + 1);
      set_backing(builder.build());
      std::vector<SelectedHookRequest> selected;
      std::vector<FunctionHookRequest> functions;
      std::vector<SlotReport> reports(count);
      for (size_t i = 0; i < count; ++i) {
        ImportSelector target{names[i].c_str()};
        target.relocation_index = i;
        selected.push_back({target, kReplA, nullptr});
        functions.push_back({{target, kSourceJmprel, kTypeJumpSlot}, kReplA, nullptr});
        wr(image.got_slot_addr(i), 0x1111 + i);
      }
      auto legacy = hook_imports(view(), selected.data(), count, reports.data());
      ASSERT_TRUE(legacy.ok());
      for (size_t i = 0; i < count; ++i) EXPECT_EQ(reports[i].address, image.got_slot_addr(i));
      ASSERT_FALSE(unhook(legacy.handle));
      std::vector<HookTarget> plan_targets;
      for (const auto& request : selected)
        plan_targets.push_back({view(), request.target, request.replacement, nullptr});
      auto plan = build_hook_plan(plan_targets.data(), plan_targets.size());
      ASSERT_TRUE(plan);
      for (size_t i = 0; i < count; ++i)
        EXPECT_EQ(plan.value().targets()[i].selected.import.slot_address, image.got_slot_addr(i));
      const auto last_selector = plan_targets.back().import;
      plan_targets.back().import = plan_targets.front().import;
      size_t failed = ~size_t{0};
      auto duplicate_plan = build_hook_plan(plan_targets.data(), plan_targets.size(), &failed);
      ASSERT_FALSE(duplicate_plan);
      EXPECT_EQ(duplicate_plan.error().code, ErrorCode::kInvalidArgument);
      EXPECT_EQ(failed, count - 1);
      plan_targets.back().import = last_selector;
      plan_targets[0].import.relocation_index = ~size_t{0};
      plan_targets.back().import.symbol = nullptr;
      auto rejected_plan = build_hook_plan(plan_targets.data(), plan_targets.size(), &failed);
      ASSERT_FALSE(rejected_plan);
      EXPECT_EQ(rejected_plan.error().code, ErrorCode::kAmbiguousSymbol);
      EXPECT_EQ(failed, 0u);
      plan_targets[0].import.relocation_index = 0;
      rejected_plan = build_hook_plan(plan_targets.data(), plan_targets.size(), &failed);
      ASSERT_FALSE(rejected_plan);
      EXPECT_EQ(rejected_plan.error().code, ErrorCode::kNullPointer);
      EXPECT_EQ(failed, count - 1);
      auto explicit_functions =
          hook_function_imports(view(), functions.data(), count, reports.data());
      ASSERT_TRUE(explicit_functions.ok());
      for (size_t i = 0; i < count; ++i) EXPECT_EQ(reports[i].address, image.got_slot_addr(i));
      ASSERT_FALSE(unhook(explicit_functions.handle));

      selected[0].target.relocation_index = ~size_t{0};
      functions[0].target.base.relocation_index = ~size_t{0};
      cas_calls = maps_calls = 0;
      EXPECT_EQ(hook_imports(view(), selected.data(), count).error.code,
                ErrorCode::kAmbiguousSymbol);
      EXPECT_EQ(hook_function_imports(view(), functions.data(), count).error.code,
                invalid_tail ? ErrorCode::kUnsupportedRelocation : ErrorCode::kAmbiguousSymbol);
      functions[1].target.base = functions[0].target.base;
      functions[0].target.base.symbol = "missing";
      EXPECT_EQ(hook_function_imports(view(), functions.data(), count).error.code,
                ErrorCode::kSymbolNotFound);
      std::swap(functions[0], functions[1]);
      EXPECT_EQ(hook_function_imports(view(), functions.data(), count).error.code,
                invalid_tail ? ErrorCode::kUnsupportedRelocation : ErrorCode::kAmbiguousSymbol);
      EXPECT_EQ(cas_calls, 0u);
      EXPECT_EQ(maps_calls, 0u);
    }
  }
}

TEST_F(FuncInstallFixture, ZeroWeakJumpSlotRemainsSupported) {
  ElfBuilder b;
  b.add_symbol("weak", 1)
      .set_symbol_type(1, STT_FUNC, STB_WEAK)
      .set_symbol_undefined(1)
      .add_jump_slot(1);
  set_backing(b.build());
  wr(image.got_slot_addr(0), 0);
  SlotReport report{};
  auto result = hook_function_import(view(), sel("weak", kSourceJmprel, kTypeJumpSlot), kReplA,
                                     &outputs[0], &report);
  ASSERT_TRUE(result.ok());
  EXPECT_EQ(outputs[0], nullptr);

  EXPECT_EQ(rd(image.got_slot_addr(0)), reinterpret_cast<uintptr_t>(kReplA));
  EXPECT_EQ(report.address, image.got_slot_addr(0));
  EXPECT_EQ(report.value_before, 0u);
  EXPECT_EQ(report.status, SlotStatus::kInstalled);
  EXPECT_FALSE(unhook(result.handle));
  EXPECT_EQ(rd(image.got_slot_addr(0)), 0u);
}

}  // namespace function_imports_checks

TEST(Plans, LargeGroupsKeepIdentityOrderAndCrossImageRejections) {
  using namespace yukiplt;
  test::ElfBuilder builder;
  std::vector<std::string> names;
  for (size_t i = 0; i < 96; ++i) {
    names.push_back("large_plan_" + std::to_string(i));
    builder.add_symbol(names.back().c_str(), static_cast<uint32_t>(i + 1))
        .set_symbol_undefined(static_cast<uint32_t>(i + 1))
        .add_jump_slot(static_cast<uint32_t>(i + 1));
  }
  auto image = builder.build();
  void* outputs[96]{};
  std::vector<HookTarget> targets;
  for (size_t i = 0; i < 96; ++i)
    targets.push_back({{image.load_bias(), image.phdr_table(), image.phdr_count, 41 + i % 3},
                       {names[i].c_str()},
                       reinterpret_cast<void*>(uintptr_t{0x1234}),
                       &outputs[i]});
  auto check = [&](ErrorCode expected, size_t failure) {
    std::vector<FunctionHookTarget> functions;
    for (const auto& target : targets)
      functions.push_back({target.image,
                           {{target.import, kSourceJmprel, kTypeJumpSlot},
                            target.replacement,
                            target.out_original}});
    size_t failed = ~size_t{0};
    auto legacy = build_hook_plan(targets.data(), targets.size(), &failed);
    EXPECT_EQ(legacy ? ErrorCode::kSuccess : legacy.error().code, expected);
    EXPECT_EQ(failed, failure);
    auto explicit_plan = build_function_hook_plan(functions.data(), functions.size(), &failed);
    EXPECT_EQ(explicit_plan ? ErrorCode::kSuccess : explicit_plan.error().code, expected);
    EXPECT_EQ(failed, failure);
    if (legacy && explicit_plan) {
      auto a = prepare_session(legacy.value());
      auto b = prepare_function_session(explicit_plan.value());
      ASSERT_TRUE(a);
      ASSERT_TRUE(b);
      ASSERT_EQ(a.value().images().size(), 3u);
      ASSERT_EQ(b.value().images().size(), 3u);
      for (size_t g = 0; g < 3; ++g) {
        EXPECT_EQ(a.value().images()[g].image.instance_token, 41 + g);
        EXPECT_EQ(b.value().images()[g].image.instance_token, 41 + g);
        for (size_t j = 0; j < 32; ++j) {
          EXPECT_EQ(a.value().images()[g].target_indices[j], g + 3 * j);
          EXPECT_EQ(b.value().images()[g].target_indices[j], g + 3 * j);
        }
      }
    }
  };
  check(ErrorCode::kSuccess, ~size_t{0});
  targets.back().out_original = &outputs[0];
  check(ErrorCode::kInvalidArgument, 95);
  targets.back().out_original = &outputs[95];
  targets.back().import = targets.front().import;
  check(ErrorCode::kInvalidArgument, 95);
  targets.back().import = {names.back().c_str()};
  targets.front().out_original = reinterpret_cast<void**>(image.got_slot_addr(1));
  check(ErrorCode::kInvalidArgument, 0);
  targets.front().out_original = &outputs[0];
  for (auto& target : targets) target.image.instance_token = 41;
  check(ErrorCode::kInvalidArgument, 64);
}

namespace versions_checks {
using namespace yukiplt;
using namespace yukiplt::test;

TEST(Versions, BatchReportsSkippedRelocationsFromScannedSources) {
  ElfBuilder builder;
  auto image = builder.add_symbol("target", 1)
                   .set_symbol_undefined(1)
                   .add_jump_slot(1)
                   .add_custom_rela(0, kNativeRelative)
                   .add_rela(0, kNativeRelative)
                   .build();
  const ImageView view{image.load_bias(), image.phdr_table(), image.phdr_count, 1};
  const ImportSelector selector{"target"};
  auto versioned = find_imports(view, &selector, 1);
  ASSERT_TRUE(versioned);
  EXPECT_EQ(versioned.value().skipped_relocations, 1U);

  const yukiplt_c_image c_view{view.load_bias, view.phdr_table, view.phdr_count,
                               view.instance_token};
  yukiplt_c_function_selector function = YUKIPLT_C_FUNCTION_SELECTOR("target");
  function.sources = YUKIPLT_C_SOURCE_JMPREL | YUKIPLT_C_SOURCE_NATIVE_DYNAMIC;
  yukiplt_c_import_snapshot snapshot{};
  ASSERT_EQ(yukiplt_c_select_function_imports(&c_view, &function, 1, &snapshot, nullptr).code,
            YUKIPLT_C_SUCCESS);
  size_t count = 0, bytes = 0, skipped = 0;
  uint32_t kind = 0;
  EXPECT_EQ(yukiplt_c_import_snapshot_copy(&snapshot, nullptr, 0, nullptr, 0, &count, &bytes, &kind,
                                           &skipped)
                .code,
            YUKIPLT_C_SUCCESS);
  EXPECT_EQ(count, 1U);
  EXPECT_EQ(skipped, 2U);
  EXPECT_EQ(yukiplt_c_import_snapshot_destroy(&snapshot).code, YUKIPLT_C_SUCCESS);
}

TEST(Versions, BatchOwnsRepeatedResultsAndReturnsTheFirstInvalidRequest) {
  VersionedElf fixture;
  const ImportSelector exact{"versioned", VersionMatch::kExact, "VERSION_1"};
  std::array<ImportSelector, 12> requests;
  requests.fill(exact);
  size_t failed = 0;
  auto result = find_imports(fixture.view(), requests.data(), requests.size(), &failed);
  ASSERT_TRUE(result);
  EXPECT_EQ(failed, SIZE_MAX);
  ASSERT_EQ(result.value().imports.size(), requests.size());
  auto& rows = result.value().imports;
  rows[0].version.name = {};
  EXPECT_TRUE(rows[0].version.name.empty());
  EXPECT_EQ(rows[rows.size() - 1].version.name, "VERSION_1");

  const auto v = fixture.view();
  const yukiplt_c_image c_image{v.load_bias, v.phdr_table, v.phdr_count, v.instance_token};
  yukiplt_c_selector invalid[] = {YUKIPLT_C_SELECTOR("missing"), YUKIPLT_C_SELECTOR("versioned")};
  invalid[1].version_match = UINT32_MAX;
  yukiplt_c_import_snapshot out{};
  EXPECT_EQ(yukiplt_c_select_imports(&c_image, invalid, 2, &out, &failed).code,
            YUKIPLT_C_SYMBOL_NOT_FOUND);
  EXPECT_EQ(failed, 0U);
  invalid[0] = {exact.symbol, YUKIPLT_C_VERSION_EXACT, exact.version,
                nullptr,      YUKIPLT_C_HIDDEN_ANY,    SIZE_MAX};
  EXPECT_EQ(yukiplt_c_select_imports(&c_image, invalid, 2, &out, &failed).code,
            YUKIPLT_C_INVALID_ARGUMENT);
  EXPECT_EQ(failed, 1U);
  EXPECT_EQ(out.token, 0U);
}

TEST(Versions, BatchChargesTheRequestIndexOnlyWhenUsed) {
  for (size_t count : {8U, 9U}) {
    const size_t records = sizeof(detail::VersionedImportView) + sizeof(uintptr_t) +
                           (count + 1) * sizeof(VersionedImport);
    // Leave fewer bytes than an index after copying all three strings per row.
    const size_t length = (detail::ScanBudget{}.bytes - records) / count - 3;
    const std::string name(length, 'a');
    ElfBuilder builder;
    auto image =
        builder.add_symbol(name.c_str(), 1).set_symbol_undefined(1).add_jump_slot(1).build();
    std::array<ImportSelector, 9> requests;
    requests.fill({name.c_str()});
    size_t failed = 0;
    auto result = find_imports({image.load_bias(), image.phdr_table(), image.phdr_count, 1},
                               requests.data(), count, &failed);
    EXPECT_EQ(failed, SIZE_MAX);
    if (count == 8) {
      ASSERT_TRUE(result);
      EXPECT_EQ(result.value().imports.size(), count);
    } else {
      ASSERT_FALSE(result);
      EXPECT_EQ(result.error().code, ErrorCode::kOutOfBounds);
    }
  }
}

TEST(Versions, BatchResolvesSharedOffsetsAndSuffixesInRequestOrder) {
  const std::string first(192, 'a'), second(192, 'b');
  ElfBuilder builder;
  builder.add_symbol(first.c_str(), 1)
      .add_symbol(second.c_str(), 2)
      .add_symbol("alias", 3)
      .add_symbol("suffix", 4)
      .add_symbol("tail", 5);
  for (uint32_t symbol : {2U, 1U, 2U, 3U, 4U, 5U}) builder.add_jump_slot(symbol);
  auto image = builder.build();
  const ImageView view{image.load_bias(), image.phdr_table(), image.phdr_count, 1};
  auto parsed = detail::inspect(view.load_bias, view.phdr_table, view.phdr_count);
  ASSERT_TRUE(parsed);
  auto* symbols = reinterpret_cast<NativeElfSym*>(parsed.value().symtab);
  symbols[3].st_name = symbols[1].st_name;
  symbols[4].st_name = symbols[1].st_name + 8;

  for (size_t count : {2U, 9U}) {
    std::array<ImportSelector, 9> requests;
    requests.fill({first.c_str()});
    for (auto& request : requests) request.relocation_index = 3;
    requests[0].symbol = first.c_str() + 8;
    requests[0].relocation_index = 4;
    requests[1].symbol = second.c_str();
    requests[1].relocation_index = 2;
    size_t failed = 0;
    auto result = find_imports(view, requests.data(), count, &failed);
    ASSERT_TRUE(result);
    EXPECT_EQ(failed, SIZE_MAX);
    ASSERT_EQ(result.value().imports.size(), count);
    for (size_t i = 0; i < count; ++i) {
      const auto& row = result.value().imports[i].import;
      EXPECT_EQ(row.symbol, requests[i].symbol);
      EXPECT_EQ(row.symbol_index, i == 0 ? 4U : i == 1 ? 2U : 3U);
      EXPECT_EQ(row.relocation_index, requests[i].relocation_index);
      EXPECT_EQ(row.slot_address, image.got_slot_addr(requests[i].relocation_index));
    }
    requests[count - 1].relocation_index = SIZE_MAX;
    result = find_imports(view, requests.data(), count, &failed);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code, ErrorCode::kAmbiguousSymbol);
    EXPECT_EQ(failed, count - 1);
    requests[count - 1] = {};
    result = find_imports(view, requests.data(), count, &failed);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code, ErrorCode::kNullPointer);
    EXPECT_EQ(failed, count - 1);
  }

  auto* strings = reinterpret_cast<char*>(parsed.value().strtab);
  std::memset(strings + symbols[5].st_name, 'x', parsed.value().strsz - symbols[5].st_name);
  const ImportSelector invalid{};
  size_t failed = 0;
  auto damaged = find_imports(view, &invalid, 1, &failed);
  ASSERT_FALSE(damaged);
  EXPECT_EQ(damaged.error().code, ErrorCode::kCorruptedElf);
  EXPECT_EQ(failed, SIZE_MAX);
}

TEST(Versions, VersymCannotAliasNamedVersionRecordsOrChangeSelection) {
  for (bool definitions : {false, true}) {
    VersionedElf fixture(definitions);
    ASSERT_TRUE(inspect_versioned_imports(fixture.view()));
    fixture.change_tag(DT_VERSYM, DT_VERSYM, fixture.need - sizeof(NativeElfHalf));
    const auto before = fixture.image.buffer;
    auto snapshot = inspect_versioned_imports(fixture.view());
    ASSERT_FALSE(snapshot);
    EXPECT_EQ(snapshot.error().code, ErrorCode::kCorruptedElf);
    auto selected = find_import(fixture.view(), {"versioned", VersionMatch::kUnversioned});
    ASSERT_FALSE(selected);
    EXPECT_EQ(selected.error().code, ErrorCode::kCorruptedElf);
    EXPECT_EQ(fixture.image.buffer, before);

    EXPECT_TRUE(inspect_imports(fixture.view()));
  }
}

TEST(Versions, FunctionSnapshotOwnsVersionTextAfterImageChanges) {
  VersionedElf fixture;
  auto snapshot = inspect_function_imports(fixture.view(), kSourceJmprel);
  ASSERT_TRUE(snapshot);
  ASSERT_EQ(snapshot.value().imports.size(), 2u);
  EXPECT_EQ(snapshot.value().imports[0].base.version.name, "VERSION_1");
  EXPECT_TRUE(snapshot.value().imports[0].base.version.hidden);
  EXPECT_EQ(snapshot.value().imports[1].base.version.name, "VERSION_2");
  ImportSelector selector{"versioned", VersionMatch::kExact, "VERSION_1"};
  auto selected = find_import(fixture.view(), selector);
  auto function = find_function_import(fixture.view(), {selector, kSourceJmprel, kTypeJumpSlot});
  ASSERT_TRUE(selected);
  ASSERT_TRUE(function);
  HookTarget targets[2]{
      {fixture.view(), selector, reinterpret_cast<void*>(uintptr_t{0x1234}), nullptr},
      {fixture.view(),
       {"versioned", VersionMatch::kExact, "VERSION_2"},
       reinterpret_cast<void*>(uintptr_t{0x1234}),
       nullptr}};
  auto plan = build_hook_plan(targets, 2);
  ASSERT_TRUE(plan);
  std::memset(fixture.image.buffer.data(), 0, fixture.image.buffer.size());
  for (const auto& entry : snapshot.value().imports) {
    EXPECT_EQ(entry.base.import.symbol, "versioned");
    EXPECT_EQ(entry.base.version.dependency, "libversions.so");
    EXPECT_EQ(entry.base.version.source, VersionSource::kNeeded);
  }
  EXPECT_EQ(snapshot.value().imports[0].base.version.name, "VERSION_1");
  EXPECT_EQ(snapshot.value().imports[1].base.version.name, "VERSION_2");
  EXPECT_EQ(selected.value().version.name, "VERSION_1");
  EXPECT_EQ(function.value().base.version.dependency, "libversions.so");
  EXPECT_EQ(plan.value().targets()[1].selected.version.name, "VERSION_2");
  EXPECT_EQ(plan.value().targets()[0].selected.import.symbol, "versioned");
}

}  // namespace versions_checks

namespace scan_limits_checks {
using namespace yukiplt;
using namespace yukiplt::detail;

TEST(ScanLimits, SharedRecordAndMaterializationBudgetsHaveExactBoundaries) {
  test::ElfBuilder builder;
  auto image = builder.add_symbol("long_function_name_for_budget", 1)
                   .set_symbol_undefined(1)
                   .add_jump_slot(1)
                   .add_rela(1, kNativeHasGlobDat ? kNativeGlobDat : kNativeJumpSlot)
                   .build();
  auto parsed = inspect(image.load_bias(), image.phdr_table(), image.phdr_count);
  ASSERT_TRUE(parsed);
  const FunctionScanSources sources{kSourceJmprel | kSourceNativeDynamic};
  ScanBudget baseline;
  ASSERT_TRUE(scan_function_imports(parsed.value(), sources, &baseline));
  const size_t used = ScanBudget{}.bytes - baseline.bytes;
  for (size_t size : {used - 1, used}) {
    ScanBudget budget{2, size};
    auto result = scan_function_imports(parsed.value(), sources, &budget);
    EXPECT_EQ(bool(result), size == used);
    if (!result) EXPECT_EQ(result.error().code, ErrorCode::kOutOfBounds);
    ScanBudget view_budget{2, size};
    auto view = scan_function_views(parsed.value(), sources, &view_budget);
    EXPECT_EQ(bool(view), bool(result));
    if (!view) EXPECT_EQ(view.error().code, result.error().code);
    EXPECT_EQ(view_budget.bytes, budget.bytes);
    EXPECT_EQ(view_budget.relocations, budget.relocations);
  }
  ScanBudget across_images{3, ScanBudget{}.bytes};
  ASSERT_TRUE(scan_function_imports(parsed.value(), sources, &across_images));
  auto result = scan_function_imports(parsed.value(), sources, &across_images);
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code, ErrorCode::kOutOfBounds);
}

}  // namespace scan_limits_checks
