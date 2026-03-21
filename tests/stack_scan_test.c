#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ucontext.h>

#include "libcrashdiag/libcrashdiag.h"

static uintptr_t test_return_address_for_symbol(uintptr_t fn_pc) {
  return fn_pc + 8U;
}

int main(void) {
#if (defined(__x86_64__) && defined(REG_RIP) && defined(REG_RSP) && \
     defined(REG_RBP)) ||                                           \
    (defined(__i386__) && defined(REG_EIP) && defined(REG_ESP) &&   \
     defined(REG_EBP))
  ucontext_t context;
  uintptr_t synthetic_stack[64];
  uintptr_t pcs[16];
  size_t count;
  size_t i;
  size_t mapped_symbolized = 0U;

  memset(&context, 0, sizeof(context));
  memset(synthetic_stack, 0, sizeof(synthetic_stack));
  memset(pcs, 0, sizeof(pcs));

  synthetic_stack[5] = test_return_address_for_symbol((uintptr_t)&main);
  synthetic_stack[13] =
      test_return_address_for_symbol((uintptr_t)&libcrashdiag_symbolize);

#if defined(__x86_64__)
  context.uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)&main;
  context.uc_mcontext.gregs[REG_RSP] = (greg_t)(uintptr_t)&synthetic_stack[0];
  context.uc_mcontext.gregs[REG_RBP] = (greg_t)(uintptr_t)0x1;
#else
  context.uc_mcontext.gregs[REG_EIP] = (greg_t)(uintptr_t)&main;
  context.uc_mcontext.gregs[REG_ESP] = (greg_t)(uintptr_t)&synthetic_stack[0];
  context.uc_mcontext.gregs[REG_EBP] = (greg_t)(uintptr_t)0x1;
#endif

  count = libcrashdiag_collect_backtrace_from_ucontext(
      &context, pcs, sizeof(pcs) / sizeof(pcs[0]), (uintptr_t)(64U * 1024U));
  if (count < 2U) {
    fprintf(stderr,
            "stack_scan_test: expected >=2 frames with stack scan, got %zu\n",
            count);
    return 1;
  }

  for (i = 1U; i < count; ++i) {
    libcrashdiag_frame frame;
    memset(&frame, 0, sizeof(frame));
    if (!libcrashdiag_symbolize(pcs[i], &frame)) {
      continue;
    }
    if (frame.have_module) {
      mapped_symbolized += 1U;
    }
  }

  if (mapped_symbolized == 0U) {
    fprintf(stderr,
            "stack_scan_test: expected at least one mapped frame from stack "
            "scan\n");
    return 2;
  }

  return 0;
#else
  return 0;
#endif
}
