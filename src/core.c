#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "internal.h"
#include "libcrashdiag/libcrashdiag.h"

#define CANDIDATE_PC_MAX 4U

typedef struct candidate_pcs {
  uintptr_t values[CANDIDATE_PC_MAX];
  size_t count;
} candidate_pcs;

static void libcrashdiag_add_candidate_pc(candidate_pcs* pcs, uintptr_t pc) {
  size_t i;

  if (!pcs || pcs->count >= CANDIDATE_PC_MAX) {
    return;
  }
  for (i = 0; i < pcs->count; ++i) {
    if (pcs->values[i] == pc) {
      return;
    }
  }
  pcs->values[pcs->count++] = pc;
}

#if defined(__aarch64__) && UINTPTR_MAX > 0xffffffffU
static uintptr_t libcrashdiag_sign_extend_pc(uintptr_t pc,
                                             unsigned int top_bit) {
  uintptr_t sign_bit;
  uintptr_t low_mask;
  uintptr_t normalized;

  if (top_bit == 0U || top_bit >= (sizeof(uintptr_t) * 8U - 1U)) {
    return pc;
  }

  sign_bit = ((uintptr_t)1U) << top_bit;
  low_mask = (sign_bit << 1U) - (uintptr_t)1U;
  normalized = pc & low_mask;
  if ((normalized & sign_bit) != 0U) {
    normalized |= ~low_mask;
  }
  return normalized;
}
#endif

static candidate_pcs libcrashdiag_build_candidate_pcs(uintptr_t pc) {
  candidate_pcs pcs;

  memset(&pcs, 0, sizeof(pcs));
  libcrashdiag_add_candidate_pc(&pcs, pc);

#if defined(__aarch64__) && UINTPTR_MAX > 0xffffffffU
  {
    uintptr_t untagged = pc & (uintptr_t)UINT64_C(0x00FFFFFFFFFFFFFF);
    uintptr_t va48 = libcrashdiag_sign_extend_pc(untagged, 47U);
    uintptr_t va52 = libcrashdiag_sign_extend_pc(untagged, 51U);

    libcrashdiag_add_candidate_pc(&pcs, untagged);
    libcrashdiag_add_candidate_pc(&pcs, va48);
    libcrashdiag_add_candidate_pc(&pcs, va52);
  }
#endif

  return pcs;
}

void libcrashdiag_copy_cstr(char* dst, size_t dst_size, const char* src) {
  size_t i;

  if (!dst || dst_size == 0U) {
    return;
  }

  if (!src) {
    dst[0] = '\0';
    return;
  }

  for (i = 0; i + 1U < dst_size && src[i] != '\0'; ++i) {
    dst[i] = src[i];
  }
  dst[i] = '\0';
}

size_t libcrashdiag_cstr_len(const char* src) {
  size_t i = 0U;

  if (!src) {
    return 0U;
  }

  while (src[i] != '\0') {
    ++i;
  }

  return i;
}

bool libcrashdiag_symbolize(uintptr_t pc, libcrashdiag_frame* out) {
  candidate_pcs pcs;
  size_t i;

  if (!out) {
    return false;
  }

  memset(out, 0, sizeof(*out));
  out->pc = pc;
  libcrashdiag_copy_cstr(out->module_path, sizeof(out->module_path), "?");
  libcrashdiag_copy_cstr(out->symbol_name, sizeof(out->symbol_name), "?");
  out->demangled_name[0] = '\0';

  pcs = libcrashdiag_build_candidate_pcs(pc);
  for (i = 0; i < pcs.count; ++i) {
    uintptr_t module_offset = 0U;
    char module_path[PATH_MAX];

    memset(module_path, 0, sizeof(module_path));
    if (!libcrashdiag_find_module_for_pc(pcs.values[i], module_path,
                                         sizeof(module_path), &module_offset)) {
      continue;
    }

    if (!libcrashdiag_symbolize_module_offset(module_path, module_offset,
                                              out)) {
      continue;
    }

    out->pc = pcs.values[i];
    break;
  }

  if (!out->have_module) {
    return false;
  }

  return true;
}

bool libcrashdiag_symbolize_module_offset(const char* module_path,
                                          uintptr_t module_offset,
                                          libcrashdiag_frame* out) {
  uintptr_t symbol_value = 0U;

  if (!module_path || module_path[0] == '\0' || !out) {
    return false;
  }

  memset(out, 0, sizeof(*out));
  out->pc = module_offset;
  out->have_module = true;
  out->module_offset = module_offset;
  libcrashdiag_copy_cstr(out->module_path, sizeof(out->module_path),
                         module_path);
  libcrashdiag_copy_cstr(out->symbol_name, sizeof(out->symbol_name), "?");
  out->demangled_name[0] = '\0';

  if (!libcrashdiag_lookup_elf_symbol_by_offset(
          module_path, module_offset, out->symbol_name,
          sizeof(out->symbol_name), &symbol_value)) {
    return true;
  }

  out->have_symbol = true;
  if (module_offset >= symbol_value) {
    out->symbol_offset = module_offset - symbol_value;
  }

  if (libcrashdiag_demangle(out->symbol_name, out->demangled_name,
                            sizeof(out->demangled_name))) {
    out->have_demangled = true;
  }

  return true;
}
