#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ucontext.h>

#include "internal.h"
#include "libcrashdiag/libcrashdiag.h"

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define LIBCRASHDIAG_HAS_HOST_ASAN 1
#endif
#endif

#if defined(__SANITIZE_ADDRESS__)
#define LIBCRASHDIAG_HAS_HOST_ASAN 1
#endif

#if (defined(__x86_64__) || defined(__i386__)) && \
    !defined(LIBCRASHDIAG_HAS_HOST_ASAN)
#define LIBCRASHDIAG_ENABLE_STACK_SCAN_FALLBACK 1
#endif

#define LIBCRASHDIAG_DEFAULT_MAX_FRAME_CHAIN_SPAN \
  ((uintptr_t)16U * 1024U * 1024U)
#if defined(LIBCRASHDIAG_ENABLE_STACK_SCAN_FALLBACK)
#define LIBCRASHDIAG_STACK_SCAN_SPAN ((uintptr_t)64U * 1024U)
#define LIBCRASHDIAG_STACK_SCAN_CACHE_CAPACITY 64U
#endif

typedef struct libcrashdiag_frame_record {
  uintptr_t next_fp;
  uintptr_t return_address;
} libcrashdiag_frame_record;

#if defined(LIBCRASHDIAG_ENABLE_STACK_SCAN_FALLBACK)
typedef struct libcrashdiag_stack_scan_cache_entry {
  uintptr_t pc;
  bool have_module;
} libcrashdiag_stack_scan_cache_entry;
#endif

static uintptr_t libcrashdiag_adjust_return_pc(uintptr_t return_pc) {
#if defined(__aarch64__)
  if (return_pc >= 4U) {
    return return_pc - 4U;
  }
#elif defined(__x86_64__) || defined(__i386__)
  if (return_pc >= 1U) {
    return return_pc - 1U;
  }
#endif
  return return_pc;
}

#if defined(LIBCRASHDIAG_ENABLE_STACK_SCAN_FALLBACK)
static bool libcrashdiag_backtrace_has_pc(const uintptr_t* pcs, size_t count,
                                          uintptr_t pc) {
  size_t i;

  if (!pcs || pc == 0U) {
    return false;
  }

  for (i = 0U; i < count; ++i) {
    if (pcs[i] == pc) {
      return true;
    }
  }

  return false;
}
#endif

#if defined(LIBCRASHDIAG_ENABLE_STACK_SCAN_FALLBACK)
static bool libcrashdiag_stack_scan_cache_find(
    const libcrashdiag_stack_scan_cache_entry* cache, size_t cache_count,
    uintptr_t pc, bool* have_module) {
  size_t i;

  if (!cache || !have_module || pc == 0U) {
    return false;
  }

  for (i = 0U; i < cache_count; ++i) {
    if (cache[i].pc == pc) {
      *have_module = cache[i].have_module;
      return true;
    }
  }

  return false;
}

static void libcrashdiag_stack_scan_cache_add(
    libcrashdiag_stack_scan_cache_entry* cache, size_t* cache_count,
    uintptr_t pc, bool have_module) {
  size_t slot;

  if (!cache || !cache_count || pc == 0U) {
    return;
  }

  if (*cache_count < LIBCRASHDIAG_STACK_SCAN_CACHE_CAPACITY) {
    slot = *cache_count;
    *cache_count += 1U;
  } else {
    slot = pc % LIBCRASHDIAG_STACK_SCAN_CACHE_CAPACITY;
  }

  cache[slot].pc = pc;
  cache[slot].have_module = have_module;
}

static size_t libcrashdiag_collect_stack_scan_frames(
    uintptr_t stack_pointer, uintptr_t stack_upper_bound, uintptr_t* pcs,
    size_t count, size_t pcs_capacity) {
  uintptr_t mapping_start = 0U;
  uintptr_t mapping_end = 0U;
  uintptr_t stack_scan_limit;
  uintptr_t scan_pointer;
  libcrashdiag_stack_scan_cache_entry
      cache[LIBCRASHDIAG_STACK_SCAN_CACHE_CAPACITY];
  size_t cache_count = 0U;

  if (!pcs || count >= pcs_capacity || stack_pointer == 0U) {
    return count;
  }
  memset(cache, 0, sizeof(cache));
  if (!libcrashdiag_find_mapping_for_address(stack_pointer, &mapping_start,
                                             &mapping_end)) {
    return count;
  }
  if (stack_upper_bound > mapping_end) {
    stack_upper_bound = mapping_end;
  }
  if (stack_pointer < mapping_start || stack_pointer >= stack_upper_bound) {
    return count;
  }

  if (UINTPTR_MAX - stack_pointer < LIBCRASHDIAG_STACK_SCAN_SPAN) {
    stack_scan_limit = UINTPTR_MAX;
  } else {
    stack_scan_limit = stack_pointer + LIBCRASHDIAG_STACK_SCAN_SPAN;
  }
  if (stack_scan_limit > stack_upper_bound) {
    stack_scan_limit = stack_upper_bound;
  }

  scan_pointer = stack_pointer & ~((uintptr_t)sizeof(uintptr_t) - 1U);
  while (scan_pointer + sizeof(uintptr_t) <= stack_scan_limit &&
         count < pcs_capacity) {
    uintptr_t stack_word = 0U;
    uintptr_t candidate_pc;
    libcrashdiag_frame frame;

    memcpy(&stack_word, (const void*)scan_pointer, sizeof(stack_word));
    scan_pointer += sizeof(uintptr_t);

    if (stack_word <= (uintptr_t)0x1000U) {
      continue;
    }

    candidate_pc = libcrashdiag_adjust_return_pc(stack_word);
    if (candidate_pc == 0U ||
        libcrashdiag_backtrace_has_pc(pcs, count, candidate_pc)) {
      continue;
    }

    if (!libcrashdiag_stack_scan_cache_find(cache, cache_count, candidate_pc,
                                            &frame.have_module)) {
      memset(&frame, 0, sizeof(frame));
      if (libcrashdiag_symbolize(candidate_pc, &frame) && frame.have_module) {
        libcrashdiag_stack_scan_cache_add(cache, &cache_count, candidate_pc,
                                          true);
      } else {
        libcrashdiag_stack_scan_cache_add(cache, &cache_count, candidate_pc,
                                          false);
      }
    }

    if (!frame.have_module) {
      continue;
    }

    pcs[count++] = candidate_pc;
  }

  return count;
}
#endif

static bool libcrashdiag_extract_pc_sp_fp_from_ucontext(void* ucontext,
                                                        uintptr_t* pc_out,
                                                        uintptr_t* sp_out,
                                                        uintptr_t* fp_out) {
  if (!ucontext || !pc_out || !sp_out || !fp_out) {
    return false;
  }

#if defined(__aarch64__)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;
    *pc_out = (uintptr_t)context->uc_mcontext.pc;
    *sp_out = (uintptr_t)context->uc_mcontext.sp;
    *fp_out = (uintptr_t)context->uc_mcontext.regs[29];
    return true;
  }
#elif defined(__x86_64__) && defined(REG_RIP) && defined(REG_RSP) && \
    defined(REG_RBP)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;
    *pc_out = (uintptr_t)context->uc_mcontext.gregs[REG_RIP];
    *sp_out = (uintptr_t)context->uc_mcontext.gregs[REG_RSP];
    *fp_out = (uintptr_t)context->uc_mcontext.gregs[REG_RBP];
    return true;
  }
#elif defined(__i386__) && defined(REG_EIP) && defined(REG_ESP) && \
    defined(REG_EBP)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;
    *pc_out = (uintptr_t)context->uc_mcontext.gregs[REG_EIP];
    *sp_out = (uintptr_t)context->uc_mcontext.gregs[REG_ESP];
    *fp_out = (uintptr_t)context->uc_mcontext.gregs[REG_EBP];
    return true;
  }
#elif defined(__arm__)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;
    *pc_out = (uintptr_t)context->uc_mcontext.arm_pc;
    *sp_out = (uintptr_t)context->uc_mcontext.arm_sp;
    *fp_out = (uintptr_t)context->uc_mcontext.arm_fp;
    return true;
  }
#else
  (void)ucontext;
  (void)pc_out;
  (void)sp_out;
  (void)fp_out;
  return false;
#endif
}

bool libcrashdiag_capture_register_snapshot(
    void* ucontext, libcrashdiag_register_snapshot* out) {
  if (!ucontext || !out) {
    return false;
  }

  memset(out, 0, sizeof(*out));

#if defined(__aarch64__)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;
    size_t index;

    out->arch = LIBCRASHDIAG_ARCH_AARCH64;
    out->value_hex_width = 16;
    out->sp = (uint64_t)context->uc_mcontext.sp;
    out->pc = (uint64_t)context->uc_mcontext.pc;
    out->pstate = (uint64_t)context->uc_mcontext.pstate;
    for (index = 0; index < 31; ++index) {
      out->gpr[index] = (uint64_t)context->uc_mcontext.regs[index];
    }
    out->lr = out->gpr[30];
    return true;
  }
#elif defined(__x86_64__) && defined(REG_RAX) && defined(REG_RBX) && \
    defined(REG_RCX) && defined(REG_RDX) && defined(REG_RSI) &&      \
    defined(REG_RDI) && defined(REG_RBP) && defined(REG_RSP) &&      \
    defined(REG_R8) && defined(REG_R9) && defined(REG_R10) &&        \
    defined(REG_R11) && defined(REG_R12) && defined(REG_R13) &&      \
    defined(REG_R14) && defined(REG_R15) && defined(REG_RIP) &&      \
    defined(REG_EFL)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;

    out->arch = LIBCRASHDIAG_ARCH_X86_64;
    out->value_hex_width = 16;
    out->gpr[0] = (uint64_t)context->uc_mcontext.gregs[REG_RAX];
    out->gpr[1] = (uint64_t)context->uc_mcontext.gregs[REG_RBX];
    out->gpr[2] = (uint64_t)context->uc_mcontext.gregs[REG_RCX];
    out->gpr[3] = (uint64_t)context->uc_mcontext.gregs[REG_RDX];
    out->gpr[4] = (uint64_t)context->uc_mcontext.gregs[REG_RSI];
    out->gpr[5] = (uint64_t)context->uc_mcontext.gregs[REG_RDI];
    out->gpr[6] = (uint64_t)context->uc_mcontext.gregs[REG_RBP];
    out->gpr[7] = (uint64_t)context->uc_mcontext.gregs[REG_RSP];
    out->gpr[8] = (uint64_t)context->uc_mcontext.gregs[REG_R8];
    out->gpr[9] = (uint64_t)context->uc_mcontext.gregs[REG_R9];
    out->gpr[10] = (uint64_t)context->uc_mcontext.gregs[REG_R10];
    out->gpr[11] = (uint64_t)context->uc_mcontext.gregs[REG_R11];
    out->gpr[12] = (uint64_t)context->uc_mcontext.gregs[REG_R12];
    out->gpr[13] = (uint64_t)context->uc_mcontext.gregs[REG_R13];
    out->gpr[14] = (uint64_t)context->uc_mcontext.gregs[REG_R14];
    out->gpr[15] = (uint64_t)context->uc_mcontext.gregs[REG_R15];
    out->pc = (uint64_t)context->uc_mcontext.gregs[REG_RIP];
    out->sp = out->gpr[7];
    out->fp = out->gpr[6];
    out->eflags = (uint64_t)context->uc_mcontext.gregs[REG_EFL];
    return true;
  }
#elif defined(__i386__) && defined(REG_EAX) && defined(REG_EBX) && \
    defined(REG_ECX) && defined(REG_EDX) && defined(REG_ESI) &&    \
    defined(REG_EDI) && defined(REG_EBP) && defined(REG_ESP) &&    \
    defined(REG_EIP) && defined(REG_EFL)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;

    out->arch = LIBCRASHDIAG_ARCH_I386;
    out->value_hex_width = 8;
    out->gpr[0] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EAX];
    out->gpr[1] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EBX];
    out->gpr[2] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_ECX];
    out->gpr[3] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EDX];
    out->gpr[4] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_ESI];
    out->gpr[5] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EDI];
    out->gpr[6] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EBP];
    out->gpr[7] = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_ESP];
    out->pc = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EIP];
    out->sp = out->gpr[7];
    out->fp = out->gpr[6];
    out->eflags = (uint64_t)(uint32_t)context->uc_mcontext.gregs[REG_EFL];
    return true;
  }
#elif defined(__arm__)
  {
    const ucontext_t* context = (const ucontext_t*)ucontext;
    size_t index;

    out->arch = LIBCRASHDIAG_ARCH_ARM32;
    out->value_hex_width = 8;
    out->gpr[0] = (uint64_t)context->uc_mcontext.arm_r0;
    out->gpr[1] = (uint64_t)context->uc_mcontext.arm_r1;
    out->gpr[2] = (uint64_t)context->uc_mcontext.arm_r2;
    out->gpr[3] = (uint64_t)context->uc_mcontext.arm_r3;
    out->gpr[4] = (uint64_t)context->uc_mcontext.arm_r4;
    out->gpr[5] = (uint64_t)context->uc_mcontext.arm_r5;
    out->gpr[6] = (uint64_t)context->uc_mcontext.arm_r6;
    out->gpr[7] = (uint64_t)context->uc_mcontext.arm_r7;
    out->gpr[8] = (uint64_t)context->uc_mcontext.arm_r8;
    out->gpr[9] = (uint64_t)context->uc_mcontext.arm_r9;
    out->gpr[10] = (uint64_t)context->uc_mcontext.arm_r10;
    out->gpr[11] = (uint64_t)context->uc_mcontext.arm_fp;
    out->gpr[12] = (uint64_t)context->uc_mcontext.arm_ip;
    out->gpr[13] = (uint64_t)context->uc_mcontext.arm_sp;
    out->gpr[14] = (uint64_t)context->uc_mcontext.arm_lr;
    out->gpr[15] = (uint64_t)context->uc_mcontext.arm_pc;
    for (index = 16; index < 32; ++index) {
      out->gpr[index] = 0U;
    }
    out->sp = out->gpr[13];
    out->lr = out->gpr[14];
    out->pc = out->gpr[15];
    out->cpsr = (uint32_t)context->uc_mcontext.arm_cpsr;
    return true;
  }
#else
  (void)ucontext;
  (void)out;
  return false;
#endif
}

size_t libcrashdiag_collect_backtrace_from_ucontext(
    void* ucontext, uintptr_t* pcs, size_t pcs_capacity,
    uintptr_t max_frame_chain_span) {
  uintptr_t current_pc = 0U;
  uintptr_t frame_pointer = 0U;
  uintptr_t stack_pointer = 0U;
  uintptr_t previous_fp = 0U;
  uintptr_t stack_upper_bound;
  size_t count = 0U;

  if (!ucontext || !pcs || pcs_capacity == 0U) {
    return 0U;
  }

  if (!libcrashdiag_extract_pc_sp_fp_from_ucontext(
          ucontext, &current_pc, &stack_pointer, &frame_pointer)) {
    return 0U;
  }

  if (current_pc != 0U) {
    pcs[count++] = current_pc;
  }
  if (count >= pcs_capacity) {
    return count;
  }

  if (max_frame_chain_span == 0U) {
    max_frame_chain_span = LIBCRASHDIAG_DEFAULT_MAX_FRAME_CHAIN_SPAN;
  }

  if (UINTPTR_MAX - stack_pointer < max_frame_chain_span) {
    stack_upper_bound = UINTPTR_MAX;
  } else {
    stack_upper_bound = stack_pointer + max_frame_chain_span;
  }

  while (frame_pointer != 0U && count < pcs_capacity) {
    libcrashdiag_frame_record record;

    if ((frame_pointer & (sizeof(uintptr_t) - 1U)) != 0U) {
      break;
    }
    if (frame_pointer <= previous_fp) {
      break;
    }
    if (frame_pointer < stack_pointer ||
        frame_pointer + sizeof(record) > stack_upper_bound) {
      break;
    }

    memset(&record, 0, sizeof(record));
    memcpy(&record, (const void*)frame_pointer, sizeof(record));

    if (record.return_address == 0U) {
      break;
    }

    pcs[count++] = libcrashdiag_adjust_return_pc(record.return_address);
    previous_fp = frame_pointer;
    frame_pointer = record.next_fp;
  }

#if defined(LIBCRASHDIAG_ENABLE_STACK_SCAN_FALLBACK)
  if (count <= 1U && count < pcs_capacity) {
    count = libcrashdiag_collect_stack_scan_frames(
        stack_pointer, stack_upper_bound, pcs, count, pcs_capacity);
  }
#endif

  return count;
}

size_t libcrashdiag_symbolize_backtrace(const uintptr_t* pcs, size_t pcs_count,
                                        libcrashdiag_frame* frames,
                                        size_t frames_capacity) {
  size_t i;
  size_t count;

  if (!pcs || !frames || pcs_count == 0U || frames_capacity == 0U) {
    return 0U;
  }

  count = pcs_count < frames_capacity ? pcs_count : frames_capacity;
  for (i = 0; i < count; ++i) {
    libcrashdiag_symbolize(pcs[i], &frames[i]);
  }
  return count;
}
