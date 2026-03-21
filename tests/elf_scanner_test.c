#include <elf.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "internal.h"

static bool write_all(int fd, const void* data, size_t size) {
  const unsigned char* bytes = (const unsigned char*)data;
  size_t written = 0U;

  while (written < size) {
    ssize_t write_count = write(fd, bytes + written, size - written);
    if (write_count <= 0) {
      return false;
    }
    written += (size_t)write_count;
  }
  return true;
}

static bool write_fixture_file(const unsigned char* data, size_t size,
                               char* out_path, size_t out_path_size) {
  int fd;

  if (!data || size == 0U || !out_path || out_path_size == 0U) {
    return false;
  }

  if (out_path_size < 32U) {
    return false;
  }

  strncpy(out_path, "/tmp/libcrashdiag_elf_test_XXXXXX", out_path_size - 1U);
  out_path[out_path_size - 1U] = '\0';

  fd = mkstemp(out_path);
  if (fd < 0) {
    return false;
  }

  if (!write_all(fd, data, size)) {
    close(fd);
    unlink(out_path);
    return false;
  }

  close(fd);
  return true;
}

static int test_elf32_symtab_lookup(void) {
  unsigned char image[2048];
  Elf32_Ehdr* header;
  Elf32_Phdr* programs;
  Elf32_Sym* symbols;
  Elf32_Shdr* sections;
  char* strings;
  char path[64];
  char symbol_name[256];
  uintptr_t symbol_value = 0U;
  bool ok;

  memset(image, 0, sizeof(image));
  memset(path, 0, sizeof(path));
  memset(symbol_name, 0, sizeof(symbol_name));

  header = (Elf32_Ehdr*)image;
  header->e_ident[EI_MAG0] = ELFMAG0;
  header->e_ident[EI_MAG1] = ELFMAG1;
  header->e_ident[EI_MAG2] = ELFMAG2;
  header->e_ident[EI_MAG3] = ELFMAG3;
  header->e_ident[EI_CLASS] = ELFCLASS32;
  header->e_ident[EI_DATA] = ELFDATA2LSB;
  header->e_ident[EI_VERSION] = EV_CURRENT;
  header->e_type = ET_DYN;
  header->e_machine = EM_386;
  header->e_version = EV_CURRENT;
  header->e_phoff = sizeof(Elf32_Ehdr);
  header->e_phentsize = sizeof(Elf32_Phdr);
  header->e_phnum = 1U;
  header->e_shoff = 0x300U;
  header->e_shentsize = sizeof(Elf32_Shdr);
  header->e_shnum = 4U;

  programs = (Elf32_Phdr*)(image + header->e_phoff);
  memset(&programs[0], 0, sizeof(Elf32_Phdr));
  programs[0].p_type = PT_LOAD;
  programs[0].p_offset = 0x1000U;
  programs[0].p_vaddr = 0x1000U;
  programs[0].p_filesz = 0x400U;
  programs[0].p_memsz = 0x400U;

  strings = (char*)(image + 0x100U);
  strings[0] = '\0';
  memcpy(strings + 1, "elf32_target", sizeof("elf32_target"));

  symbols = (Elf32_Sym*)(image + 0x200U);
  memset(&symbols[1], 0, sizeof(Elf32_Sym));
  symbols[1].st_name = 1U;
  symbols[1].st_info = ELF32_ST_INFO(STB_GLOBAL, STT_FUNC);
  symbols[1].st_shndx = 2U;
  symbols[1].st_value = 0x1234U;
  symbols[1].st_size = 0x20U;

  sections = (Elf32_Shdr*)(image + 0x300U);
  memset(&sections[1], 0, sizeof(Elf32_Shdr));
  sections[1].sh_type = SHT_SYMTAB;
  sections[1].sh_offset = 0x200U;
  sections[1].sh_size = (Elf32_Word)(2U * sizeof(Elf32_Sym));
  sections[1].sh_entsize = sizeof(Elf32_Sym);
  sections[1].sh_link = 3U;

  memset(&sections[2], 0, sizeof(Elf32_Shdr));
  sections[2].sh_type = SHT_PROGBITS;
  sections[2].sh_flags = SHF_ALLOC | SHF_EXECINSTR;

  memset(&sections[3], 0, sizeof(Elf32_Shdr));
  sections[3].sh_type = SHT_STRTAB;
  sections[3].sh_offset = 0x100U;
  sections[3].sh_size = (Elf32_Word)(1U + sizeof("elf32_target"));

  if (!write_fixture_file(image, sizeof(image), path, sizeof(path))) {
    fprintf(stderr, "elf_scanner_test: failed to write elf32 fixture\n");
    return 1;
  }

  ok = libcrashdiag_lookup_elf_symbol_by_offset(
      path, (uintptr_t)0x1238U, symbol_name, sizeof(symbol_name),
      &symbol_value);
  unlink(path);

  if (!ok) {
    fprintf(stderr, "elf_scanner_test: elf32 lookup failed\n");
    return 1;
  }
  if (strcmp(symbol_name, "elf32_target") != 0 || symbol_value != 0x1234U) {
    fprintf(stderr,
            "elf_scanner_test: elf32 mismatch symbol='%s' value=0x%zx\n",
            symbol_name, (size_t)symbol_value);
    return 1;
  }

  return 0;
}

static int test_elf64_dynsym_only_lookup(void) {
  unsigned char image[4096];
  Elf64_Ehdr* header;
  Elf64_Phdr* programs;
  Elf64_Sym* symbols;
  Elf64_Shdr* sections;
  char* strings;
  char path[64];
  char symbol_name[256];
  uintptr_t symbol_value = 0U;
  bool ok;

  memset(image, 0, sizeof(image));
  memset(path, 0, sizeof(path));
  memset(symbol_name, 0, sizeof(symbol_name));

  header = (Elf64_Ehdr*)image;
  header->e_ident[EI_MAG0] = ELFMAG0;
  header->e_ident[EI_MAG1] = ELFMAG1;
  header->e_ident[EI_MAG2] = ELFMAG2;
  header->e_ident[EI_MAG3] = ELFMAG3;
  header->e_ident[EI_CLASS] = ELFCLASS64;
  header->e_ident[EI_DATA] = ELFDATA2LSB;
  header->e_ident[EI_VERSION] = EV_CURRENT;
  header->e_type = ET_DYN;
  header->e_machine = EM_X86_64;
  header->e_version = EV_CURRENT;
  header->e_phoff = sizeof(Elf64_Ehdr);
  header->e_phentsize = sizeof(Elf64_Phdr);
  header->e_phnum = 1U;
  header->e_shoff = 0x500U;
  header->e_shentsize = sizeof(Elf64_Shdr);
  header->e_shnum = 4U;

  programs = (Elf64_Phdr*)(image + header->e_phoff);
  memset(&programs[0], 0, sizeof(Elf64_Phdr));
  programs[0].p_type = PT_LOAD;
  programs[0].p_offset = 0x4000U;
  programs[0].p_vaddr = 0x4000U;
  programs[0].p_filesz = 0x800U;
  programs[0].p_memsz = 0x800U;

  strings = (char*)(image + 0x100U);
  strings[0] = '\0';
  memcpy(strings + 1, "dynsym_target", sizeof("dynsym_target"));

  symbols = (Elf64_Sym*)(image + 0x200U);
  memset(&symbols[1], 0, sizeof(Elf64_Sym));
  symbols[1].st_name = 1U;
  symbols[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
  symbols[1].st_shndx = 2U;
  symbols[1].st_value = 0x4560U;
  symbols[1].st_size = 0x40U;

  sections = (Elf64_Shdr*)(image + 0x500U);
  memset(&sections[1], 0, sizeof(Elf64_Shdr));
  sections[1].sh_type = SHT_DYNSYM;
  sections[1].sh_offset = 0x200U;
  sections[1].sh_size = (Elf64_Xword)(2U * sizeof(Elf64_Sym));
  sections[1].sh_entsize = sizeof(Elf64_Sym);
  sections[1].sh_link = 3U;

  memset(&sections[2], 0, sizeof(Elf64_Shdr));
  sections[2].sh_type = SHT_PROGBITS;
  sections[2].sh_flags = SHF_ALLOC | SHF_EXECINSTR;

  memset(&sections[3], 0, sizeof(Elf64_Shdr));
  sections[3].sh_type = SHT_STRTAB;
  sections[3].sh_offset = 0x100U;
  sections[3].sh_size = (Elf64_Xword)(1U + sizeof("dynsym_target"));

  if (!write_fixture_file(image, sizeof(image), path, sizeof(path))) {
    fprintf(stderr, "elf_scanner_test: failed to write elf64 fixture\n");
    return 1;
  }

  ok = libcrashdiag_lookup_elf_symbol_by_offset(
      path, (uintptr_t)0x4570U, symbol_name, sizeof(symbol_name),
      &symbol_value);
  unlink(path);

  if (!ok) {
    fprintf(stderr, "elf_scanner_test: dynsym lookup failed\n");
    return 1;
  }
  if (strcmp(symbol_name, "dynsym_target") != 0 || symbol_value != 0x4560U) {
    fprintf(stderr,
            "elf_scanner_test: dynsym mismatch symbol='%s' value=0x%zx\n",
            symbol_name, (size_t)symbol_value);
    return 1;
  }

  return 0;
}

static int test_non_elf_and_stripped_failures(void) {
  unsigned char text_blob[] = "not an elf\n";
  unsigned char stripped_image[256];
  Elf64_Ehdr* stripped_header;
  char non_elf_path[64];
  char stripped_path[64];
  char symbol_name[256];
  uintptr_t symbol_value = 0U;

  memset(stripped_image, 0, sizeof(stripped_image));
  memset(non_elf_path, 0, sizeof(non_elf_path));
  memset(stripped_path, 0, sizeof(stripped_path));
  memset(symbol_name, 0, sizeof(symbol_name));

  stripped_header = (Elf64_Ehdr*)stripped_image;
  stripped_header->e_ident[EI_MAG0] = ELFMAG0;
  stripped_header->e_ident[EI_MAG1] = ELFMAG1;
  stripped_header->e_ident[EI_MAG2] = ELFMAG2;
  stripped_header->e_ident[EI_MAG3] = ELFMAG3;
  stripped_header->e_ident[EI_CLASS] = ELFCLASS64;
  stripped_header->e_ident[EI_DATA] = ELFDATA2LSB;
  stripped_header->e_ident[EI_VERSION] = EV_CURRENT;
  stripped_header->e_shoff = 0U;
  stripped_header->e_shentsize = sizeof(Elf64_Shdr);
  stripped_header->e_shnum = 0U;

  if (!write_fixture_file(text_blob, sizeof(text_blob), non_elf_path,
                          sizeof(non_elf_path))) {
    fprintf(stderr, "elf_scanner_test: failed to write non-elf fixture\n");
    return 1;
  }
  if (!write_fixture_file(stripped_image, sizeof(stripped_image), stripped_path,
                          sizeof(stripped_path))) {
    unlink(non_elf_path);
    fprintf(stderr, "elf_scanner_test: failed to write stripped fixture\n");
    return 1;
  }

  if (libcrashdiag_lookup_elf_symbol_by_offset(non_elf_path, (uintptr_t)0x10U,
                                               symbol_name, sizeof(symbol_name),
                                               &symbol_value)) {
    unlink(non_elf_path);
    unlink(stripped_path);
    fprintf(stderr,
            "elf_scanner_test: non-elf fixture unexpectedly resolved\n");
    return 1;
  }

  if (libcrashdiag_lookup_elf_symbol_by_offset(stripped_path, (uintptr_t)0x10U,
                                               symbol_name, sizeof(symbol_name),
                                               &symbol_value)) {
    unlink(non_elf_path);
    unlink(stripped_path);
    fprintf(stderr,
            "elf_scanner_test: stripped fixture unexpectedly resolved\n");
    return 1;
  }

  unlink(non_elf_path);
  unlink(stripped_path);
  return 0;
}

static int test_elf64_lookup_with_load_offset_skew(void) {
  unsigned char image[8192];
  Elf64_Ehdr* header;
  Elf64_Shdr* sections;
  Elf64_Sym* symbols;
  Elf64_Phdr* programs;
  char* strings;
  char path[64];
  char symbol_name[256];
  uintptr_t symbol_value = 0U;
  bool ok;

  memset(image, 0, sizeof(image));
  memset(path, 0, sizeof(path));
  memset(symbol_name, 0, sizeof(symbol_name));

  header = (Elf64_Ehdr*)image;
  header->e_ident[EI_MAG0] = ELFMAG0;
  header->e_ident[EI_MAG1] = ELFMAG1;
  header->e_ident[EI_MAG2] = ELFMAG2;
  header->e_ident[EI_MAG3] = ELFMAG3;
  header->e_ident[EI_CLASS] = ELFCLASS64;
  header->e_ident[EI_DATA] = ELFDATA2LSB;
  header->e_ident[EI_VERSION] = EV_CURRENT;
  header->e_type = ET_DYN;
  header->e_machine = EM_AARCH64;
  header->e_version = EV_CURRENT;
  header->e_phoff = sizeof(Elf64_Ehdr);
  header->e_phentsize = sizeof(Elf64_Phdr);
  header->e_phnum = 2U;
  header->e_shoff = 0x500U;
  header->e_shentsize = sizeof(Elf64_Shdr);
  header->e_shnum = 4U;

  programs = (Elf64_Phdr*)(image + header->e_phoff);
  memset(&programs[0], 0, sizeof(Elf64_Phdr));
  programs[0].p_type = PT_LOAD;
  programs[0].p_offset = 0U;
  programs[0].p_vaddr = 0U;
  programs[0].p_filesz = 0x4f0cU;
  programs[0].p_memsz = 0x4f0cU;

  memset(&programs[1], 0, sizeof(Elf64_Phdr));
  programs[1].p_type = PT_LOAD;
  programs[1].p_offset = 0x4f10U;
  programs[1].p_vaddr = 0x5f10U;
  programs[1].p_filesz = 0x0f590U;
  programs[1].p_memsz = 0x0f590U;

  strings = (char*)(image + 0x100U);
  strings[0] = '\0';
  memcpy(strings + 1, "skewed_load_target", sizeof("skewed_load_target"));

  symbols = (Elf64_Sym*)(image + 0x200U);
  memset(&symbols[1], 0, sizeof(Elf64_Sym));
  symbols[1].st_name = 1U;
  symbols[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
  symbols[1].st_shndx = 2U;
  symbols[1].st_value = 0x8a50U;
  symbols[1].st_size = 0x100U;

  sections = (Elf64_Shdr*)(image + 0x500U);
  memset(&sections[1], 0, sizeof(Elf64_Shdr));
  sections[1].sh_type = SHT_DYNSYM;
  sections[1].sh_offset = 0x200U;
  sections[1].sh_size = (Elf64_Xword)(2U * sizeof(Elf64_Sym));
  sections[1].sh_entsize = sizeof(Elf64_Sym);
  sections[1].sh_link = 3U;

  memset(&sections[2], 0, sizeof(Elf64_Shdr));
  sections[2].sh_type = SHT_PROGBITS;
  sections[2].sh_flags = SHF_ALLOC | SHF_EXECINSTR;

  memset(&sections[3], 0, sizeof(Elf64_Shdr));
  sections[3].sh_type = SHT_STRTAB;
  sections[3].sh_offset = 0x100U;
  sections[3].sh_size = (Elf64_Xword)(1U + sizeof("skewed_load_target"));

  if (!write_fixture_file(image, sizeof(image), path, sizeof(path))) {
    fprintf(stderr,
            "elf_scanner_test: failed to write skewed-load fixture\n");
    return 1;
  }

  ok = libcrashdiag_lookup_elf_symbol_by_offset(
      path, (uintptr_t)0x7ad4U, symbol_name, sizeof(symbol_name),
      &symbol_value);
  unlink(path);

  if (!ok) {
    fprintf(stderr,
            "elf_scanner_test: skewed-load lookup unexpectedly failed\n");
    return 1;
  }
  if (strcmp(symbol_name, "skewed_load_target") != 0 ||
      symbol_value != (uintptr_t)0x7a50U) {
    fprintf(stderr,
            "elf_scanner_test: skewed-load mismatch symbol='%s' value=0x%zx\n",
            symbol_name, (size_t)symbol_value);
    return 1;
  }
  return 0;
}

int main(void) {
  if (test_elf32_symtab_lookup() != 0) {
    return 1;
  }
  if (test_elf64_dynsym_only_lookup() != 0) {
    return 2;
  }
  if (test_elf64_lookup_with_load_offset_skew() != 0) {
    return 3;
  }
  if (test_non_elf_and_stripped_failures() != 0) {
    return 4;
  }

  return 0;
}
