#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "internal.h"

static int assert_module(const char* maps_text, uintptr_t pc,
                         const char* expected_path,
                         uintptr_t expected_module_offset) {
  char module_path[1024];
  uintptr_t module_offset = 0U;

  memset(module_path, 0, sizeof(module_path));
  if (!libcrashdiag_test_find_module_for_pc_in_maps_text(
          maps_text, strlen(maps_text), pc, module_path, sizeof(module_path),
          &module_offset)) {
    fprintf(stderr, "maps_parser_test: expected match for pc=0x%zx\n",
            (size_t)pc);
    return 1;
  }

  if (strcmp(module_path, expected_path) != 0) {
    fprintf(stderr,
            "maps_parser_test: module path mismatch, got '%s', expected '%s'\n",
            module_path, expected_path);
    return 1;
  }

  if (module_offset != expected_module_offset) {
    fprintf(stderr,
            "maps_parser_test: module offset mismatch, got 0x%zx expected "
            "0x%zx\n",
            (size_t)module_offset, (size_t)expected_module_offset);
    return 1;
  }

  return 0;
}

static int assert_no_module(const char* maps_text, uintptr_t pc) {
  char module_path[1024];
  uintptr_t module_offset = 0U;

  memset(module_path, 0, sizeof(module_path));
  if (libcrashdiag_test_find_module_for_pc_in_maps_text(
          maps_text, strlen(maps_text), pc, module_path, sizeof(module_path),
          &module_offset)) {
    fprintf(stderr,
            "maps_parser_test: unexpected match for pc=0x%zx path='%s' "
            "offset=0x%zx\n",
            (size_t)pc, module_path, (size_t)module_offset);
    return 1;
  }

  return 0;
}

static int test_deleted_suffix_and_base_scan(void) {
  static const char maps_text[] =
      "0000000000001000-0000000000002000 r--p 00000000 00:00 0 \n"
      "0000000000004000-0000000000005000 r-xp 00001000 00:00 0 "
      "/tmp/libdeleted.so (deleted)\n"
      "0000000000003000-0000000000003800 r--p 00000000 00:00 0 "
      "/tmp/libdeleted.so (deleted)\n"
      "0000000000006000-0000000000007000 rw-p 00002000 00:00 0 "
      "/tmp/libdeleted.so (deleted)\n";

  return assert_module(maps_text, (uintptr_t)0x4800U, "/tmp/libdeleted.so",
                       (uintptr_t)0x1800U);
}

static int test_anonymous_mapping_ignored(void) {
  static const char maps_text[] =
      "0000000000001000-0000000000002000 rw-p 00000000 00:00 0 \n"
      "0000000000004000-0000000000005000 r--p 00000000 00:00 0 /tmp/libx.so\n";

  return assert_no_module(maps_text, (uintptr_t)0x1800U);
}

static int test_cross_boundary_read(void) {
  char maps_text[16384];
  char filler_line[] =
      "0000000000100000-0000000000101000 rw-p 00000000 00:00 0 \n";
  size_t filler_len = sizeof(filler_line) - 1U;
  const char target_line[] =
      "0000000000200000-0000000000201000 r-xp 00000000 00:00 0 "
      "/tmp/libboundary.so\n";
  size_t used = 0U;

  memset(maps_text, 0, sizeof(maps_text));

  while (used + filler_len + sizeof(target_line) < sizeof(maps_text) &&
         used + filler_len < 8188U) {
    memcpy(maps_text + used, filler_line, filler_len);
    used += filler_len;
  }

  if (used < 8180U || used >= 8192U) {
    size_t pad_len = 0U;
    if (used < 8188U) {
      pad_len = 8188U - used;
    }
    if (pad_len > 0U) {
      memset(maps_text + used, 'X', pad_len);
      used += pad_len;
      maps_text[used++] = '\n';
    }
  }

  if (used < 8180U || used >= 8192U) {
    fprintf(stderr,
            "maps_parser_test: failed to position target at read boundary "
            "(used=%zu)\n",
            used);
    return 1;
  }

  memcpy(maps_text + used, target_line, sizeof(target_line) - 1U);
  used += sizeof(target_line) - 1U;
  maps_text[used] = '\0';

  return assert_module(maps_text, (uintptr_t)0x200123U, "/tmp/libboundary.so",
                       (uintptr_t)0x123U);
}

static int test_duplicate_path_uses_matching_mapping(void) {
  static const char maps_text[] =
      "0000000000100000-0000000000101000 r--p 00000000 00:00 0 "
      "/tmp/libdup.so\n"
      "0000000000101000-0000000000104000 r-xp 00001000 00:00 0 "
      "/tmp/libdup.so\n"
      "0000000000900000-0000000000901000 r--p 00000000 00:00 0 "
      "/tmp/libdup.so\n"
      "0000000000902000-0000000000905000 r-xp 00002000 00:00 0 "
      "/tmp/libdup.so\n";

  return assert_module(maps_text, (uintptr_t)0x902500U, "/tmp/libdup.so",
                       (uintptr_t)0x2500U);
}

int main(void) {
  if (test_deleted_suffix_and_base_scan() != 0) {
    return 1;
  }
  if (test_anonymous_mapping_ignored() != 0) {
    return 2;
  }
  if (test_cross_boundary_read() != 0) {
    return 3;
  }
  if (test_duplicate_path_uses_matching_mapping() != 0) {
    return 4;
  }

  return 0;
}
