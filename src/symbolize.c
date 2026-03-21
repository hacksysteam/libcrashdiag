#include <limits.h>
#include <linux/elf.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#include "internal.h"

#ifndef STT_GNU_IFUNC
#define STT_GNU_IFUNC 10
#endif

typedef struct elf_symbol_match {
  bool valid;
  bool contains_pc;
  uint64_t symbol_value;
  uint32_t symbol_name_offset;
  uint64_t strtab_offset;
  uint64_t strtab_size;
} elf_symbol_match;

static bool libcrashdiag_mul_add_u64(uint64_t base, uint64_t index,
                                     uint64_t stride, uint64_t* out);
static bool libcrashdiag_read_at(int fd, uint64_t offset, void* buffer,
                                 size_t size);
static bool libcrashdiag_elf_data_needs_swap(unsigned char ei_data);
static void libcrashdiag_swap_elf64_ehdr(Elf64_Ehdr* header);
static void libcrashdiag_swap_elf32_ehdr(Elf32_Ehdr* header);
static void libcrashdiag_swap_elf64_shdr(Elf64_Shdr* section);
static void libcrashdiag_swap_elf32_shdr(Elf32_Shdr* section);
static void libcrashdiag_swap_elf64_phdr(Elf64_Phdr* program_header);
static void libcrashdiag_swap_elf32_phdr(Elf32_Phdr* program_header);
static void libcrashdiag_swap_elf64_sym(Elf64_Sym* symbol);
static void libcrashdiag_swap_elf32_sym(Elf32_Sym* symbol);

static bool libcrashdiag_elf64_section_is_executable(int fd,
                                                     const Elf64_Ehdr* header,
                                                     uint16_t section_index,
                                                     bool swap) {
  Elf64_Shdr section;
  uint64_t section_offset;

  if (!header || section_index >= header->e_shnum) {
    return false;
  }

  memset(&section, 0, sizeof(section));
  if (!libcrashdiag_mul_add_u64(header->e_shoff, section_index,
                                header->e_shentsize, &section_offset)) {
    return false;
  }
  if (!libcrashdiag_read_at(fd, section_offset, &section, sizeof(section))) {
    return false;
  }
  if (swap) {
    libcrashdiag_swap_elf64_shdr(&section);
  }

  return (section.sh_flags & SHF_EXECINSTR) != 0U;
}

static bool libcrashdiag_elf32_section_is_executable(int fd,
                                                     const Elf32_Ehdr* header,
                                                     uint16_t section_index,
                                                     bool swap) {
  Elf32_Shdr section;
  uint64_t section_offset;

  if (!header || section_index >= header->e_shnum) {
    return false;
  }

  memset(&section, 0, sizeof(section));
  if (!libcrashdiag_mul_add_u64(header->e_shoff, section_index,
                                header->e_shentsize, &section_offset)) {
    return false;
  }
  if (!libcrashdiag_read_at(fd, section_offset, &section, sizeof(section))) {
    return false;
  }
  if (swap) {
    libcrashdiag_swap_elf32_shdr(&section);
  }

  return (section.sh_flags & SHF_EXECINSTR) != 0U;
}

static bool libcrashdiag_mul_add_u64(uint64_t base, uint64_t index,
                                     uint64_t stride, uint64_t* out) {
  if (!out) {
    return false;
  }

  if (stride != 0U && index > (UINT64_MAX - base) / stride) {
    return false;
  }

  *out = base + (index * stride);
  return true;
}

static uint64_t libcrashdiag_off_max(void) {
  return sizeof(off_t) >= sizeof(int64_t) ? (uint64_t)INT64_MAX
                                          : (uint64_t)INT32_MAX;
}

static bool libcrashdiag_read_at(int fd, uint64_t offset, void* buffer,
                                 size_t size) {
  unsigned char* out;
  size_t total;

  if (!buffer || size == 0U) {
    return false;
  }

  if (offset > libcrashdiag_off_max()) {
    return false;
  }

  out = (unsigned char*)buffer;
  total = 0;
  while (total < size) {
    uint64_t chunk_offset;
    ssize_t read_count;

    if (!libcrashdiag_mul_add_u64(offset, total, 1U, &chunk_offset)) {
      return false;
    }
    if (chunk_offset > libcrashdiag_off_max()) {
      return false;
    }

    read_count =
        libcrashdiag_sys_pread(fd, out + total, size - total, chunk_offset);
    if (read_count <= 0) {
      return false;
    }
    total += (size_t)read_count;
  }

  return true;
}

static bool libcrashdiag_elf_data_needs_swap(unsigned char ei_data) {
  switch (ei_data) {
    case ELFDATA2LSB:
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
      return true;
#else
      return false;
#endif
    case ELFDATA2MSB:
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
      return true;
#else
      return false;
#endif
    default:
      return false;
  }
}

static uint16_t libcrashdiag_bswap_u16(uint16_t value) {
  return __builtin_bswap16(value);
}

static uint32_t libcrashdiag_bswap_u32(uint32_t value) {
  return __builtin_bswap32(value);
}

static uint64_t libcrashdiag_bswap_u64(uint64_t value) {
  return __builtin_bswap64(value);
}

static void libcrashdiag_swap_elf64_ehdr(Elf64_Ehdr* header) {
  if (!header) {
    return;
  }

  header->e_type = libcrashdiag_bswap_u16(header->e_type);
  header->e_machine = libcrashdiag_bswap_u16(header->e_machine);
  header->e_version = libcrashdiag_bswap_u32(header->e_version);
  header->e_entry = libcrashdiag_bswap_u64(header->e_entry);
  header->e_phoff = libcrashdiag_bswap_u64(header->e_phoff);
  header->e_shoff = libcrashdiag_bswap_u64(header->e_shoff);
  header->e_flags = libcrashdiag_bswap_u32(header->e_flags);
  header->e_ehsize = libcrashdiag_bswap_u16(header->e_ehsize);
  header->e_phentsize = libcrashdiag_bswap_u16(header->e_phentsize);
  header->e_phnum = libcrashdiag_bswap_u16(header->e_phnum);
  header->e_shentsize = libcrashdiag_bswap_u16(header->e_shentsize);
  header->e_shnum = libcrashdiag_bswap_u16(header->e_shnum);
  header->e_shstrndx = libcrashdiag_bswap_u16(header->e_shstrndx);
}

static void libcrashdiag_swap_elf32_ehdr(Elf32_Ehdr* header) {
  if (!header) {
    return;
  }

  header->e_type = libcrashdiag_bswap_u16(header->e_type);
  header->e_machine = libcrashdiag_bswap_u16(header->e_machine);
  header->e_version = libcrashdiag_bswap_u32(header->e_version);
  header->e_entry = libcrashdiag_bswap_u32(header->e_entry);
  header->e_phoff = libcrashdiag_bswap_u32(header->e_phoff);
  header->e_shoff = libcrashdiag_bswap_u32(header->e_shoff);
  header->e_flags = libcrashdiag_bswap_u32(header->e_flags);
  header->e_ehsize = libcrashdiag_bswap_u16(header->e_ehsize);
  header->e_phentsize = libcrashdiag_bswap_u16(header->e_phentsize);
  header->e_phnum = libcrashdiag_bswap_u16(header->e_phnum);
  header->e_shentsize = libcrashdiag_bswap_u16(header->e_shentsize);
  header->e_shnum = libcrashdiag_bswap_u16(header->e_shnum);
  header->e_shstrndx = libcrashdiag_bswap_u16(header->e_shstrndx);
}

static void libcrashdiag_swap_elf64_shdr(Elf64_Shdr* section) {
  if (!section) {
    return;
  }

  section->sh_name = libcrashdiag_bswap_u32(section->sh_name);
  section->sh_type = libcrashdiag_bswap_u32(section->sh_type);
  section->sh_flags = libcrashdiag_bswap_u64(section->sh_flags);
  section->sh_addr = libcrashdiag_bswap_u64(section->sh_addr);
  section->sh_offset = libcrashdiag_bswap_u64(section->sh_offset);
  section->sh_size = libcrashdiag_bswap_u64(section->sh_size);
  section->sh_link = libcrashdiag_bswap_u32(section->sh_link);
  section->sh_info = libcrashdiag_bswap_u32(section->sh_info);
  section->sh_addralign = libcrashdiag_bswap_u64(section->sh_addralign);
  section->sh_entsize = libcrashdiag_bswap_u64(section->sh_entsize);
}

static void libcrashdiag_swap_elf32_shdr(Elf32_Shdr* section) {
  if (!section) {
    return;
  }

  section->sh_name = libcrashdiag_bswap_u32(section->sh_name);
  section->sh_type = libcrashdiag_bswap_u32(section->sh_type);
  section->sh_flags = libcrashdiag_bswap_u32(section->sh_flags);
  section->sh_addr = libcrashdiag_bswap_u32(section->sh_addr);
  section->sh_offset = libcrashdiag_bswap_u32(section->sh_offset);
  section->sh_size = libcrashdiag_bswap_u32(section->sh_size);
  section->sh_link = libcrashdiag_bswap_u32(section->sh_link);
  section->sh_info = libcrashdiag_bswap_u32(section->sh_info);
  section->sh_addralign = libcrashdiag_bswap_u32(section->sh_addralign);
  section->sh_entsize = libcrashdiag_bswap_u32(section->sh_entsize);
}

static void libcrashdiag_swap_elf64_phdr(Elf64_Phdr* program_header) {
  if (!program_header) {
    return;
  }

  program_header->p_type = libcrashdiag_bswap_u32(program_header->p_type);
  program_header->p_flags = libcrashdiag_bswap_u32(program_header->p_flags);
  program_header->p_offset = libcrashdiag_bswap_u64(program_header->p_offset);
  program_header->p_vaddr = libcrashdiag_bswap_u64(program_header->p_vaddr);
  program_header->p_paddr = libcrashdiag_bswap_u64(program_header->p_paddr);
  program_header->p_filesz = libcrashdiag_bswap_u64(program_header->p_filesz);
  program_header->p_memsz = libcrashdiag_bswap_u64(program_header->p_memsz);
  program_header->p_align = libcrashdiag_bswap_u64(program_header->p_align);
}

static void libcrashdiag_swap_elf32_phdr(Elf32_Phdr* program_header) {
  if (!program_header) {
    return;
  }

  program_header->p_type = libcrashdiag_bswap_u32(program_header->p_type);
  program_header->p_offset = libcrashdiag_bswap_u32(program_header->p_offset);
  program_header->p_vaddr = libcrashdiag_bswap_u32(program_header->p_vaddr);
  program_header->p_paddr = libcrashdiag_bswap_u32(program_header->p_paddr);
  program_header->p_filesz = libcrashdiag_bswap_u32(program_header->p_filesz);
  program_header->p_memsz = libcrashdiag_bswap_u32(program_header->p_memsz);
  program_header->p_flags = libcrashdiag_bswap_u32(program_header->p_flags);
  program_header->p_align = libcrashdiag_bswap_u32(program_header->p_align);
}

static void libcrashdiag_swap_elf64_sym(Elf64_Sym* symbol) {
  if (!symbol) {
    return;
  }

  symbol->st_name = libcrashdiag_bswap_u32(symbol->st_name);
  symbol->st_shndx = libcrashdiag_bswap_u16(symbol->st_shndx);
  symbol->st_value = libcrashdiag_bswap_u64(symbol->st_value);
  symbol->st_size = libcrashdiag_bswap_u64(symbol->st_size);
}

static void libcrashdiag_swap_elf32_sym(Elf32_Sym* symbol) {
  if (!symbol) {
    return;
  }

  symbol->st_name = libcrashdiag_bswap_u32(symbol->st_name);
  symbol->st_value = libcrashdiag_bswap_u32(symbol->st_value);
  symbol->st_size = libcrashdiag_bswap_u32(symbol->st_size);
  symbol->st_shndx = libcrashdiag_bswap_u16(symbol->st_shndx);
}

static bool libcrashdiag_read_cstring_at(int fd, uint64_t offset,
                                         uint64_t max_length, char* destination,
                                         size_t destination_size) {
  size_t read_limit;
  size_t written;

  if (!destination || destination_size == 0U || max_length == 0U) {
    return false;
  }

  read_limit = (size_t)max_length;
  if ((uint64_t)read_limit != max_length ||
      read_limit > destination_size - 1U) {
    read_limit = destination_size - 1U;
  }

  if (read_limit == 0U) {
    destination[0] = '\0';
    return false;
  }

  written = 0;
  while (written < read_limit) {
    char chunk[64];
    size_t chunk_size;
    size_t i;

    chunk_size = sizeof(chunk);
    if (chunk_size > read_limit - written) {
      chunk_size = read_limit - written;
    }

    if (!libcrashdiag_read_at(fd, offset + written, chunk, chunk_size)) {
      destination[0] = '\0';
      return false;
    }

    for (i = 0; i < chunk_size; ++i) {
      destination[written + i] = chunk[i];
      if (chunk[i] == '\0') {
        return (written + i) > 0U;
      }
    }

    written += chunk_size;
  }

  destination[read_limit] = '\0';
  return destination[0] != '\0';
}

static bool libcrashdiag_translate_elf64_vaddr_to_file_offset(
    int fd, const Elf64_Ehdr* header, uint64_t vaddr,
    uint64_t* file_offset_out, bool swap) {
  uint16_t program_index;

  if (!header || !file_offset_out) {
    return false;
  }

  for (program_index = 0; program_index < header->e_phnum; ++program_index) {
    Elf64_Phdr program_header;
    uint64_t program_header_offset;
    uint64_t delta;
    uint64_t translated_file_offset;

    memset(&program_header, 0, sizeof(program_header));
    if (!libcrashdiag_mul_add_u64(header->e_phoff, program_index,
                                  header->e_phentsize,
                                  &program_header_offset)) {
      continue;
    }
    if (!libcrashdiag_read_at(fd, program_header_offset, &program_header,
                              sizeof(program_header))) {
      continue;
    }
    if (swap) {
      libcrashdiag_swap_elf64_phdr(&program_header);
    }
    if (program_header.p_type != PT_LOAD || program_header.p_filesz == 0U) {
      continue;
    }
    if (vaddr < program_header.p_vaddr) {
      continue;
    }

    delta = vaddr - program_header.p_vaddr;
    if (delta >= program_header.p_filesz ||
        program_header.p_offset > UINT64_MAX - delta) {
      continue;
    }

    translated_file_offset = program_header.p_offset + delta;
    *file_offset_out = translated_file_offset;
    return true;
  }

  return false;
}

static bool libcrashdiag_translate_elf32_vaddr_to_file_offset(
    int fd, const Elf32_Ehdr* header, uint32_t vaddr,
    uint32_t* file_offset_out, bool swap) {
  uint16_t program_index;

  if (!header || !file_offset_out) {
    return false;
  }

  for (program_index = 0; program_index < header->e_phnum; ++program_index) {
    Elf32_Phdr program_header;
    uint64_t program_header_offset;
    uint64_t delta;
    uint64_t translated_file_offset;

    memset(&program_header, 0, sizeof(program_header));
    if (!libcrashdiag_mul_add_u64(header->e_phoff, program_index,
                                  header->e_phentsize,
                                  &program_header_offset)) {
      continue;
    }
    if (!libcrashdiag_read_at(fd, program_header_offset, &program_header,
                              sizeof(program_header))) {
      continue;
    }
    if (swap) {
      libcrashdiag_swap_elf32_phdr(&program_header);
    }
    if (program_header.p_type != PT_LOAD || program_header.p_filesz == 0U) {
      continue;
    }
    if ((uint64_t)vaddr < (uint64_t)program_header.p_vaddr) {
      continue;
    }

    delta = (uint64_t)vaddr - (uint64_t)program_header.p_vaddr;
    if (delta >= (uint64_t)program_header.p_filesz ||
        (uint64_t)program_header.p_offset > UINT64_MAX - delta) {
      continue;
    }

    translated_file_offset = (uint64_t)program_header.p_offset + delta;
    if (translated_file_offset > UINT32_MAX) {
      continue;
    }

    *file_offset_out = (uint32_t)translated_file_offset;
    return true;
  }

  return false;
}

static bool libcrashdiag_is_better_match(const elf_symbol_match* candidate,
                                         const elf_symbol_match* current) {
  if (!current->valid) {
    return true;
  }

  if (candidate->contains_pc != current->contains_pc) {
    return candidate->contains_pc;
  }

  return candidate->symbol_value > current->symbol_value;
}

static void libcrashdiag_scan_elf64_symbols(int fd, const Elf64_Ehdr* header,
                                            uint64_t module_offset,
                                            elf_symbol_match* best_match,
                                            bool swap) {
  uint16_t section_index;

  if (!header || !best_match) {
    return;
  }

  for (section_index = 0; section_index < header->e_shnum; ++section_index) {
    Elf64_Shdr symbol_section;
    Elf64_Shdr strtab_section;
    uint64_t section_offset;
    uint64_t strtab_header_offset;
    uint64_t symbol_count;
    uint64_t symbol_index;

    memset(&symbol_section, 0, sizeof(symbol_section));
    if (!libcrashdiag_mul_add_u64(header->e_shoff, section_index,
                                  header->e_shentsize, &section_offset)) {
      continue;
    }
    if (!libcrashdiag_read_at(fd, section_offset, &symbol_section,
                              sizeof(symbol_section))) {
      continue;
    }
    if (swap) {
      libcrashdiag_swap_elf64_shdr(&symbol_section);
    }

    if (symbol_section.sh_type != SHT_SYMTAB &&
        symbol_section.sh_type != SHT_DYNSYM) {
      continue;
    }

    if (symbol_section.sh_entsize != sizeof(Elf64_Sym) ||
        symbol_section.sh_size == 0U ||
        symbol_section.sh_link >= header->e_shnum) {
      continue;
    }

    memset(&strtab_section, 0, sizeof(strtab_section));
    if (!libcrashdiag_mul_add_u64(header->e_shoff, symbol_section.sh_link,
                                  header->e_shentsize, &strtab_header_offset)) {
      continue;
    }
    if (!libcrashdiag_read_at(fd, strtab_header_offset, &strtab_section,
                              sizeof(strtab_section))) {
      continue;
    }
    if (swap) {
      libcrashdiag_swap_elf64_shdr(&strtab_section);
    }

    if (strtab_section.sh_type != SHT_STRTAB || strtab_section.sh_size == 0U) {
      continue;
    }

    symbol_count = symbol_section.sh_size / sizeof(Elf64_Sym);
    for (symbol_index = 0; symbol_index < symbol_count; ++symbol_index) {
      Elf64_Sym symbol;
      uint64_t symbol_offset_in_file;
      unsigned char symbol_type;
      uint64_t value;
      uint64_t file_value;
      uint64_t end;
      bool contains_pc;
      uint64_t name_offset;
      elf_symbol_match candidate;

      memset(&symbol, 0, sizeof(symbol));
      if (!libcrashdiag_mul_add_u64(symbol_section.sh_offset, symbol_index,
                                    sizeof(Elf64_Sym),
                                    &symbol_offset_in_file)) {
        continue;
      }
      if (!libcrashdiag_read_at(fd, symbol_offset_in_file, &symbol,
                                sizeof(symbol))) {
        continue;
      }
      if (swap) {
        libcrashdiag_swap_elf64_sym(&symbol);
      }

      if (symbol.st_name == 0U || symbol.st_shndx == SHN_UNDEF) {
        continue;
      }

      symbol_type = ELF64_ST_TYPE(symbol.st_info);
      if (symbol_type != STT_FUNC && symbol_type != STT_GNU_IFUNC) {
        continue;
      }

      if (!libcrashdiag_elf64_section_is_executable(fd, header,
                                                    symbol.st_shndx, swap)) {
        continue;
      }

      value = symbol.st_value;
      if (!libcrashdiag_translate_elf64_vaddr_to_file_offset(fd, header, value,
                                                             &file_value, swap)) {
        continue;
      }
      if (module_offset < file_value) {
        continue;
      }

      contains_pc = false;
      if (symbol.st_size != 0U) {
        if (!libcrashdiag_mul_add_u64(file_value, symbol.st_size, 1U, &end)) {
          continue;
        }
        contains_pc = module_offset < end;
        if (!contains_pc) {
          continue;
        }
      }

      name_offset = (uint64_t)symbol.st_name;
      if (name_offset >= strtab_section.sh_size) {
        continue;
      }

      memset(&candidate, 0, sizeof(candidate));
      candidate.valid = true;
      candidate.contains_pc = contains_pc;
      candidate.symbol_value = file_value;
      candidate.symbol_name_offset = symbol.st_name;
      candidate.strtab_offset = strtab_section.sh_offset;
      candidate.strtab_size = strtab_section.sh_size;

      if (libcrashdiag_is_better_match(&candidate, best_match)) {
        *best_match = candidate;
      }
    }
  }
}

static void libcrashdiag_scan_elf32_symbols(int fd, const Elf32_Ehdr* header,
                                            uint32_t module_offset,
                                            elf_symbol_match* best_match,
                                            bool swap) {
  uint16_t section_index;

  if (!header || !best_match) {
    return;
  }

  for (section_index = 0; section_index < header->e_shnum; ++section_index) {
    Elf32_Shdr symbol_section;
    Elf32_Shdr strtab_section;
    uint64_t section_offset;
    uint64_t strtab_header_offset;
    uint32_t symbol_count;
    uint32_t symbol_index;

    memset(&symbol_section, 0, sizeof(symbol_section));
    if (!libcrashdiag_mul_add_u64(header->e_shoff, section_index,
                                  header->e_shentsize, &section_offset)) {
      continue;
    }
    if (!libcrashdiag_read_at(fd, section_offset, &symbol_section,
                              sizeof(symbol_section))) {
      continue;
    }
    if (swap) {
      libcrashdiag_swap_elf32_shdr(&symbol_section);
    }

    if (symbol_section.sh_type != SHT_SYMTAB &&
        symbol_section.sh_type != SHT_DYNSYM) {
      continue;
    }

    if (symbol_section.sh_entsize != sizeof(Elf32_Sym) ||
        symbol_section.sh_size == 0U ||
        symbol_section.sh_link >= header->e_shnum) {
      continue;
    }

    memset(&strtab_section, 0, sizeof(strtab_section));
    if (!libcrashdiag_mul_add_u64(header->e_shoff, symbol_section.sh_link,
                                  header->e_shentsize, &strtab_header_offset)) {
      continue;
    }
    if (!libcrashdiag_read_at(fd, strtab_header_offset, &strtab_section,
                              sizeof(strtab_section))) {
      continue;
    }
    if (swap) {
      libcrashdiag_swap_elf32_shdr(&strtab_section);
    }

    if (strtab_section.sh_type != SHT_STRTAB || strtab_section.sh_size == 0U) {
      continue;
    }

    symbol_count = symbol_section.sh_size / sizeof(Elf32_Sym);
    for (symbol_index = 0; symbol_index < symbol_count; ++symbol_index) {
      Elf32_Sym symbol;
      uint64_t symbol_offset_in_file;
      unsigned char symbol_type;
      uint32_t value;
      uint32_t file_value;
      uint64_t end;
      bool contains_pc;
      uint32_t name_offset;
      elf_symbol_match candidate;

      memset(&symbol, 0, sizeof(symbol));
      if (!libcrashdiag_mul_add_u64(symbol_section.sh_offset, symbol_index,
                                    sizeof(Elf32_Sym),
                                    &symbol_offset_in_file)) {
        continue;
      }
      if (!libcrashdiag_read_at(fd, symbol_offset_in_file, &symbol,
                                sizeof(symbol))) {
        continue;
      }
      if (swap) {
        libcrashdiag_swap_elf32_sym(&symbol);
      }

      if (symbol.st_name == 0U || symbol.st_shndx == SHN_UNDEF) {
        continue;
      }

      symbol_type = ELF32_ST_TYPE(symbol.st_info);
      if (symbol_type != STT_FUNC && symbol_type != STT_GNU_IFUNC) {
        continue;
      }

      if (!libcrashdiag_elf32_section_is_executable(fd, header,
                                                    symbol.st_shndx, swap)) {
        continue;
      }

      value = symbol.st_value;
      if (!libcrashdiag_translate_elf32_vaddr_to_file_offset(fd, header, value,
                                                             &file_value, swap)) {
        continue;
      }
      if (module_offset < file_value) {
        continue;
      }

      contains_pc = false;
      if (symbol.st_size != 0U) {
        if (!libcrashdiag_mul_add_u64(file_value, symbol.st_size, 1U, &end)) {
          continue;
        }
        contains_pc = module_offset < end;
        if (!contains_pc) {
          continue;
        }
      }

      name_offset = symbol.st_name;
      if (name_offset >= strtab_section.sh_size) {
        continue;
      }

      memset(&candidate, 0, sizeof(candidate));
      candidate.valid = true;
      candidate.contains_pc = contains_pc;
      candidate.symbol_value = file_value;
      candidate.symbol_name_offset = symbol.st_name;
      candidate.strtab_offset = strtab_section.sh_offset;
      candidate.strtab_size = strtab_section.sh_size;

      if (libcrashdiag_is_better_match(&candidate, best_match)) {
        *best_match = candidate;
      }
    }
  }
}

bool libcrashdiag_lookup_elf_symbol_by_offset(const char* module_path,
                                              uintptr_t module_offset,
                                              char* symbol_name,
                                              size_t symbol_name_size,
                                              uintptr_t* symbol_value_out) {
  int fd;
  unsigned char ident[EI_NIDENT];
  elf_symbol_match best_match;
  bool success;
  bool swap;

  if (!module_path || !symbol_name || symbol_name_size == 0U ||
      !symbol_value_out) {
    return false;
  }

  symbol_name[0] = '\0';

  fd = libcrashdiag_sys_open_readonly(module_path);
  if (fd < 0) {
    return false;
  }

  memset(ident, 0, sizeof(ident));
  if (!libcrashdiag_read_at(fd, 0U, ident, sizeof(ident)) ||
      ident[EI_MAG0] != ELFMAG0 || ident[EI_MAG1] != ELFMAG1 ||
      ident[EI_MAG2] != ELFMAG2 || ident[EI_MAG3] != ELFMAG3) {
    libcrashdiag_sys_close(fd);
    return false;
  }

  swap = libcrashdiag_elf_data_needs_swap(ident[EI_DATA]);
  memset(&best_match, 0, sizeof(best_match));

  if (ident[EI_CLASS] == ELFCLASS64) {
    Elf64_Ehdr header;

    memset(&header, 0, sizeof(header));
    if (!libcrashdiag_read_at(fd, 0U, &header, sizeof(header))) {
      libcrashdiag_sys_close(fd);
      return false;
    }
    if (swap) {
      libcrashdiag_swap_elf64_ehdr(&header);
    }
    if (header.e_shoff == 0U || header.e_shentsize != sizeof(Elf64_Shdr) ||
        header.e_shnum == 0U) {
      libcrashdiag_sys_close(fd);
      return false;
    }

    libcrashdiag_scan_elf64_symbols(fd, &header, (uint64_t)module_offset,
                                    &best_match, swap);
  } else if (ident[EI_CLASS] == ELFCLASS32) {
    Elf32_Ehdr header;

    if ((uint64_t)module_offset > UINT32_MAX) {
      libcrashdiag_sys_close(fd);
      return false;
    }

    memset(&header, 0, sizeof(header));
    if (!libcrashdiag_read_at(fd, 0U, &header, sizeof(header))) {
      libcrashdiag_sys_close(fd);
      return false;
    }
    if (swap) {
      libcrashdiag_swap_elf32_ehdr(&header);
    }
    if (header.e_shoff == 0U || header.e_shentsize != sizeof(Elf32_Shdr) ||
        header.e_shnum == 0U) {
      libcrashdiag_sys_close(fd);
      return false;
    }

    libcrashdiag_scan_elf32_symbols(fd, &header, (uint32_t)module_offset,
                                    &best_match, swap);
  } else {
    libcrashdiag_sys_close(fd);
    return false;
  }

  success = false;
  if (best_match.valid &&
      best_match.symbol_name_offset < best_match.strtab_size) {
    uint64_t name_offset;
    uint64_t name_max_len;

    if (!libcrashdiag_mul_add_u64(best_match.strtab_offset,
                                  best_match.symbol_name_offset, 1U,
                                  &name_offset)) {
      libcrashdiag_sys_close(fd);
      return false;
    }

    name_max_len = best_match.strtab_size - best_match.symbol_name_offset;
    success = libcrashdiag_read_cstring_at(fd, name_offset, name_max_len,
                                           symbol_name, symbol_name_size);
    if (success) {
      *symbol_value_out = (uintptr_t)best_match.symbol_value;
    }
  }

  libcrashdiag_sys_close(fd);
  return success;
}
