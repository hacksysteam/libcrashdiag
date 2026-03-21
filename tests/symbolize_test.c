#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "libcrashdiag/libcrashdiag.h"

__attribute__((noinline)) static int symbolize_probe(void) {
  volatile int marker = 1;
  marker += 1;
  return marker;
}

static bool contains_substr(const char* text, const char* needle) {
  if (!text || !needle) {
    return false;
  }
  return strstr(text, needle) != NULL;
}

int main(void) {
  libcrashdiag_frame frame;
  libcrashdiag_frame by_offset;
  libcrashdiag_frame frames[2];
  uintptr_t pcs[2];
  size_t count;

  memset(&frame, 0, sizeof(frame));
  if (!libcrashdiag_symbolize((uintptr_t)&symbolize_probe, &frame)) {
    fprintf(stderr, "symbolize_test: expected symbolization success\n");
    return 1;
  }
  if (!frame.have_module || frame.module_path[0] == '\0') {
    fprintf(stderr, "symbolize_test: missing module path\n");
    return 1;
  }
  if (!frame.have_symbol) {
    fprintf(stderr, "symbolize_test: missing symbol name\n");
    return 1;
  }
  if (!contains_substr(frame.symbol_name, "symbolize_probe")) {
    fprintf(stderr, "symbolize_test: unexpected symbol '%s'\n",
            frame.symbol_name);
    return 1;
  }

  memset(&by_offset, 0, sizeof(by_offset));
  if (!libcrashdiag_symbolize_module_offset(frame.module_path,
                                            frame.module_offset, &by_offset)) {
    fprintf(stderr, "symbolize_test: module+offset symbolization failed\n");
    return 1;
  }
  if (!by_offset.have_module || !by_offset.have_symbol) {
    fprintf(stderr, "symbolize_test: module+offset missing module/symbol\n");
    return 1;
  }
  if (!contains_substr(by_offset.symbol_name, "symbolize_probe")) {
    fprintf(stderr, "symbolize_test: module+offset symbol mismatch '%s'\n",
            by_offset.symbol_name);
    return 1;
  }

  memset(&frame, 0, sizeof(frame));
  if (libcrashdiag_symbolize((uintptr_t)1U, &frame)) {
    fprintf(stderr, "symbolize_test: invalid pc unexpectedly symbolized\n");
    return 1;
  }
  if (frame.have_module || frame.have_symbol) {
    fprintf(stderr,
            "symbolize_test: invalid pc should not have module/symbol\n");
    return 1;
  }

  memset(frames, 0, sizeof(frames));
  pcs[0] = (uintptr_t)&symbolize_probe;
  pcs[1] = (uintptr_t)1U;
  count = libcrashdiag_symbolize_backtrace(pcs, 2U, frames, 2U);
  if (count != 2U) {
    fprintf(stderr, "symbolize_test: expected 2 frames, got %zu\n", count);
    return 1;
  }
  if (!frames[0].have_module || !frames[0].have_symbol) {
    fprintf(stderr, "symbolize_test: first frame missing symbolized data\n");
    return 1;
  }
  if (frames[1].have_module) {
    fprintf(stderr,
            "symbolize_test: second frame unexpectedly resolved module\n");
    return 1;
  }

  (void)symbolize_probe();
  return 0;
}
