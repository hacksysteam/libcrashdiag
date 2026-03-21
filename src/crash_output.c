#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"
#include "libcrashdiag/libcrashdiag.h"

#if UINTPTR_MAX == 0xffffffffU
#define LIBCRASHDIAG_PTR_HEX_FMT "%08" PRIxPTR
#else
#define LIBCRASHDIAG_PTR_HEX_FMT "%016" PRIxPTR
#endif
#define LIBCRASHDIAG_PTR_HEX_NOPAD_FMT "%" PRIxPTR

#define REGISTER_LINE_MAX 512U
#define DEFAULT_REGISTER_NAME_WIDTH 3U
#define MAX_HEX_WIDTH_64 16

typedef struct register_line_builder {
  char data[REGISTER_LINE_MAX];
  size_t len;
} register_line_builder;

static void libcrashdiag_register_line_append_char(
    register_line_builder* builder, char ch) {
  if (!builder || builder->len + 1U >= sizeof(builder->data)) {
    return;
  }

  builder->data[builder->len++] = ch;
}

static void libcrashdiag_register_line_append_bytes(
    register_line_builder* builder, const char* data, size_t length) {
  size_t i;

  if (!builder || !data || length == 0) {
    return;
  }

  for (i = 0; i < length && builder->len + 1U < sizeof(builder->data); ++i) {
    builder->data[builder->len++] = data[i];
  }
}

static void libcrashdiag_register_line_append_padding(
    register_line_builder* builder, char ch, size_t count) {
  size_t i;

  if (!builder || count == 0U) {
    return;
  }

  for (i = 0; i < count && builder->len + 1U < sizeof(builder->data); ++i) {
    builder->data[builder->len++] = ch;
  }
}

static void libcrashdiag_register_line_append_hex(
    register_line_builder* builder, uint64_t value, int width) {
  static const char hex_digits[] = "0123456789abcdef";
  int nibble;

  if (!builder) {
    return;
  }
  if (width <= 0 || width > MAX_HEX_WIDTH_64) {
    width = (int)sizeof(uintptr_t) * 2;
    if (width > MAX_HEX_WIDTH_64) {
      width = MAX_HEX_WIDTH_64;
    }
  }

  for (nibble = width - 1; nibble >= 0; --nibble) {
    unsigned int index = (unsigned int)((value >> (nibble * 4)) & 0xFU);
    libcrashdiag_register_line_append_char(builder, hex_digits[index]);
  }
}

void libcrashdiag_log_signal_summary(int signal_number, int signal_code,
                                     uintptr_t fault_address) {
  libcrashdiag_log_write_tagged(
      NULL,
      "signal %d (%s), code %d (%s), fault addr 0x" LIBCRASHDIAG_PTR_HEX_FMT
      "\n",
      signal_number, libcrashdiag_signal_name(signal_number), signal_code,
      libcrashdiag_signal_code_name(signal_number, signal_code), fault_address);
}

void libcrashdiag_log_note(const char* note_text) {
  if (!note_text || note_text[0] == '\0') {
    return;
  }
  libcrashdiag_log_write_tagged(NULL, "note: %s\n", note_text);
}

void libcrashdiag_log_backtrace_header(void) {
  libcrashdiag_log_write_tagged(NULL, "backtrace:\n");
}

void libcrashdiag_log_frame_plain(size_t frame_index, uintptr_t pc) {
  libcrashdiag_log_write_tagged(
      NULL, "#%02zu pc " LIBCRASHDIAG_PTR_HEX_FMT "\n", frame_index, pc);
}

void libcrashdiag_log_frame_symbolized(size_t frame_index,
                                       const libcrashdiag_frame* frame) {
  const char* symbol = NULL;

  if (!frame) {
    return;
  }

  if (frame->have_demangled && frame->demangled_name[0] != '\0') {
    symbol = frame->demangled_name;
  } else if (frame->have_symbol && frame->symbol_name[0] != '\0') {
    symbol = frame->symbol_name;
  }

  if (frame->have_module && frame->module_path[0] != '\0' && symbol != NULL) {
    libcrashdiag_log_write_tagged(
        NULL,
        "#%02zu pc " LIBCRASHDIAG_PTR_HEX_FMT
        "  %s+0x" LIBCRASHDIAG_PTR_HEX_NOPAD_FMT
        " (%s+0x" LIBCRASHDIAG_PTR_HEX_NOPAD_FMT ")\n",
        frame_index, frame->pc, frame->module_path, frame->module_offset,
        symbol, frame->symbol_offset);
    return;
  }

  if (frame->have_module && frame->module_path[0] != '\0') {
    libcrashdiag_log_write_tagged(NULL,
                                  "#%02zu pc " LIBCRASHDIAG_PTR_HEX_FMT
                                  "  %s+0x" LIBCRASHDIAG_PTR_HEX_NOPAD_FMT "\n",
                                  frame_index, frame->pc, frame->module_path,
                                  frame->module_offset);
    return;
  }

  libcrashdiag_log_frame_plain(frame_index, frame->pc);
}

void libcrashdiag_log_frame_chain_stop(const char* reason,
                                       uintptr_t frame_pointer) {
  libcrashdiag_log_write_tagged(
      NULL, "frame-chain stop: %s fp=0x" LIBCRASHDIAG_PTR_HEX_FMT "\n",
      reason ? reason : "unknown", frame_pointer);
}

void libcrashdiag_log_register_group(const libcrashdiag_register_entry* entries,
                                     size_t entry_count, int value_hex_width) {
  register_line_builder builder;
  size_t name_width = DEFAULT_REGISTER_NAME_WIDTH;
  size_t i;

  if (!entries || entry_count == 0U) {
    return;
  }

  builder.len = 0U;
  libcrashdiag_register_line_append_bytes(&builder, "    ", 4U);

  for (i = 0; i < entry_count; ++i) {
    size_t name_len = libcrashdiag_cstr_len(entries[i].name);
    if (name_len > name_width && name_len <= 16U) {
      name_width = name_len;
    }
  }

  for (i = 0; i < entry_count; ++i) {
    const char* name = entries[i].name ? entries[i].name : "?";
    size_t name_len = libcrashdiag_cstr_len(name);

    if (i != 0U) {
      libcrashdiag_register_line_append_bytes(&builder, "  ", 2U);
    }

    libcrashdiag_register_line_append_bytes(&builder, name, name_len);
    if (name_len < name_width) {
      libcrashdiag_register_line_append_padding(&builder, ' ',
                                                name_width - name_len);
    }
    libcrashdiag_register_line_append_char(&builder, ' ');
    libcrashdiag_register_line_append_hex(&builder, entries[i].value,
                                          value_hex_width);
  }

  libcrashdiag_register_line_append_char(&builder, '\n');
  libcrashdiag_register_line_append_char(&builder, '\0');

  libcrashdiag_log_write_tagged(NULL, "%s", builder.data);
}

static int libcrashdiag_default_width_for_arch(libcrashdiag_arch arch) {
  switch (arch) {
    case LIBCRASHDIAG_ARCH_ARM32:
    case LIBCRASHDIAG_ARCH_I386:
    case LIBCRASHDIAG_ARCH_MIPS:
    case LIBCRASHDIAG_ARCH_PPC:
      return 8;
    case LIBCRASHDIAG_ARCH_AARCH64:
    case LIBCRASHDIAG_ARCH_X86_64:
    case LIBCRASHDIAG_ARCH_MIPS64:
    case LIBCRASHDIAG_ARCH_PPC64:
      return 16;
    case LIBCRASHDIAG_ARCH_UNKNOWN:
    default:
      return (int)(sizeof(uintptr_t) * 2U);
  }
}

static int libcrashdiag_register_width(
    const libcrashdiag_register_snapshot* snapshot) {
  int width;

  if (!snapshot) {
    return (int)(sizeof(uintptr_t) * 2U);
  }

  width = snapshot->value_hex_width;
  if (width > 0 && width <= MAX_HEX_WIDTH_64) {
    return width;
  }
  return libcrashdiag_default_width_for_arch(snapshot->arch);
}

static void libcrashdiag_log_aarch64_registers_internal(
    const libcrashdiag_register_snapshot* snapshot) {
  size_t index;
  uint64_t lr = snapshot->lr;

  if (lr == 0U) {
    lr = snapshot->gpr[30];
  }

  for (index = 0; index < 28; index += 4) {
    libcrashdiag_log_write_tagged(
        NULL,
        "    x%-2zu %016" PRIx64 "  x%-2zu %016" PRIx64 "  x%-2zu %016" PRIx64
        "  x%-2zu %016" PRIx64 "\n",
        index, snapshot->gpr[index], index + 1U, snapshot->gpr[index + 1U],
        index + 2U, snapshot->gpr[index + 2U], index + 3U,
        snapshot->gpr[index + 3U]);
  }

  libcrashdiag_log_write_tagged(NULL,
                                "    x28 %016" PRIx64 "  x29 %016" PRIx64 "\n",
                                snapshot->gpr[28], snapshot->gpr[29]);
  libcrashdiag_log_write_tagged(NULL,
                                "    lr  %016" PRIx64 "  sp  %016" PRIx64
                                "  pc  %016" PRIx64 "  pst %016" PRIx64 "\n",
                                lr, snapshot->sp, snapshot->pc,
                                snapshot->pstate);
}

static void libcrashdiag_log_arm32_registers_internal(
    const libcrashdiag_register_snapshot* snapshot) {
  size_t index;

  for (index = 0; index < 12; index += 4) {
    libcrashdiag_log_write_tagged(
        NULL,
        "    r%-2zu %08" PRIx64 "  r%-2zu %08" PRIx64 "  r%-2zu %08" PRIx64
        "  r%-2zu %08" PRIx64 "\n",
        index, snapshot->gpr[index], index + 1U, snapshot->gpr[index + 1U],
        index + 2U, snapshot->gpr[index + 2U], index + 3U,
        snapshot->gpr[index + 3U]);
  }

  libcrashdiag_log_write_tagged(NULL,
                                "    r12 %08" PRIx64 "  sp  %08" PRIx64
                                "  lr  %08" PRIx64 "  pc  %08" PRIx64 "\n",
                                snapshot->gpr[12], snapshot->sp, snapshot->lr,
                                snapshot->pc);
  libcrashdiag_log_write_tagged(NULL, "    cpsr %08" PRIx32 "\n",
                                snapshot->cpsr);
}

static void libcrashdiag_log_x86_64_registers_internal(
    const libcrashdiag_register_snapshot* snapshot) {
  libcrashdiag_log_write_tagged(NULL,
                                "    rax %016" PRIx64 "  rcx %016" PRIx64
                                "  rdx %016" PRIx64 "  rbx %016" PRIx64 "\n",
                                snapshot->gpr[0], snapshot->gpr[2],
                                snapshot->gpr[3], snapshot->gpr[1]);
  libcrashdiag_log_write_tagged(NULL,
                                "    rsp %016" PRIx64 "  rbp %016" PRIx64
                                "  rsi %016" PRIx64 "  rdi %016" PRIx64 "\n",
                                snapshot->gpr[7], snapshot->gpr[6],
                                snapshot->gpr[4], snapshot->gpr[5]);
  libcrashdiag_log_write_tagged(NULL,
                                "    r8  %016" PRIx64 "  r9  %016" PRIx64
                                "  r10 %016" PRIx64 "  r11 %016" PRIx64 "\n",
                                snapshot->gpr[8], snapshot->gpr[9],
                                snapshot->gpr[10], snapshot->gpr[11]);
  libcrashdiag_log_write_tagged(NULL,
                                "    r12 %016" PRIx64 "  r13 %016" PRIx64
                                "  r14 %016" PRIx64 "  r15 %016" PRIx64 "\n",
                                snapshot->gpr[12], snapshot->gpr[13],
                                snapshot->gpr[14], snapshot->gpr[15]);
  libcrashdiag_log_write_tagged(NULL,
                                "    rip %016" PRIx64 "  efl %016" PRIx64 "\n",
                                snapshot->pc, snapshot->eflags);
}

static void libcrashdiag_log_i386_registers_internal(
    const libcrashdiag_register_snapshot* snapshot) {
  libcrashdiag_log_write_tagged(NULL,
                                "    eax %08" PRIx64 "  ecx %08" PRIx64
                                "  edx %08" PRIx64 "  ebx %08" PRIx64 "\n",
                                snapshot->gpr[0], snapshot->gpr[2],
                                snapshot->gpr[3], snapshot->gpr[1]);
  libcrashdiag_log_write_tagged(NULL,
                                "    esp %08" PRIx64 "  ebp %08" PRIx64
                                "  esi %08" PRIx64 "  edi %08" PRIx64 "\n",
                                snapshot->gpr[7], snapshot->gpr[6],
                                snapshot->gpr[4], snapshot->gpr[5]);
  libcrashdiag_log_write_tagged(NULL,
                                "    eip %08" PRIx64 "  efl %08" PRIx64 "\n",
                                snapshot->pc, snapshot->eflags);
}

static void libcrashdiag_log_mips_registers_internal(
    const libcrashdiag_register_snapshot* snapshot) {
  size_t index;
  int width = libcrashdiag_register_width(snapshot);

  for (index = 0; index < 32; index += 4) {
    libcrashdiag_log_write_tagged(
        NULL,
        "    r%-2zu %0*" PRIx64 "  r%-2zu %0*" PRIx64 "  r%-2zu %0*" PRIx64
        "  r%-2zu %0*" PRIx64 "\n",
        index, width, snapshot->gpr[index], index + 1U, width,
        snapshot->gpr[index + 1U], index + 2U, width, snapshot->gpr[index + 2U],
        index + 3U, width, snapshot->gpr[index + 3U]);
  }

  libcrashdiag_log_write_tagged(NULL,
                                "    hi0 %0*" PRIx64 "  lo0 %0*" PRIx64
                                "  pc  %0*" PRIx64 "  epc %0*" PRIx64 "\n",
                                width, snapshot->hi0, width, snapshot->lo0,
                                width, snapshot->pc, width, snapshot->epc);
  libcrashdiag_log_write_tagged(NULL,
                                "    sp  %0*" PRIx64 "  fp  %0*" PRIx64
                                "  ra  %0*" PRIx64 "  sr  %0*" PRIx32 "\n",
                                width, snapshot->sp, width, snapshot->fp, width,
                                snapshot->lr, width, snapshot->status);
}

static void libcrashdiag_log_ppc_registers_internal(
    const libcrashdiag_register_snapshot* snapshot) {
  size_t index;
  int width = libcrashdiag_register_width(snapshot);

  for (index = 0; index < 32; index += 4) {
    libcrashdiag_log_write_tagged(
        NULL,
        "    r%-2zu %0*" PRIx64 "  r%-2zu %0*" PRIx64 "  r%-2zu %0*" PRIx64
        "  r%-2zu %0*" PRIx64 "\n",
        index, width, snapshot->gpr[index], index + 1U, width,
        snapshot->gpr[index + 1U], index + 2U, width, snapshot->gpr[index + 2U],
        index + 3U, width, snapshot->gpr[index + 3U]);
  }

  libcrashdiag_log_write_tagged(NULL,
                                "    lr  %0*" PRIx64 "  ctr %0*" PRIx64
                                "  nip %0*" PRIx64 "  msr %0*" PRIx64 "\n",
                                width, snapshot->lr, width, snapshot->ctr,
                                width, snapshot->pc, width, snapshot->msr);
  libcrashdiag_log_write_tagged(NULL,
                                "    xer %0*" PRIx64 "  cr0 %08" PRIx32
                                "  cr1 %08" PRIx32 "  cr2 %08" PRIx32 "\n",
                                width, snapshot->xer, snapshot->crf[0],
                                snapshot->crf[1], snapshot->crf[2]);
  libcrashdiag_log_write_tagged(
      NULL,
      "    cr3 %08" PRIx32 "  cr4 %08" PRIx32 "  cr5 %08" PRIx32
      "  cr6 %08" PRIx32 "  cr7 %08" PRIx32 "\n",
      snapshot->crf[3], snapshot->crf[4], snapshot->crf[5], snapshot->crf[6],
      snapshot->crf[7]);
}

void libcrashdiag_log_registers(
    const libcrashdiag_register_snapshot* snapshot) {
  if (!snapshot) {
    return;
  }

  switch (snapshot->arch) {
    case LIBCRASHDIAG_ARCH_AARCH64:
      libcrashdiag_log_aarch64_registers_internal(snapshot);
      break;
    case LIBCRASHDIAG_ARCH_ARM32:
      libcrashdiag_log_arm32_registers_internal(snapshot);
      break;
    case LIBCRASHDIAG_ARCH_X86_64:
      libcrashdiag_log_x86_64_registers_internal(snapshot);
      break;
    case LIBCRASHDIAG_ARCH_I386:
      libcrashdiag_log_i386_registers_internal(snapshot);
      break;
    case LIBCRASHDIAG_ARCH_MIPS:
    case LIBCRASHDIAG_ARCH_MIPS64:
      libcrashdiag_log_mips_registers_internal(snapshot);
      break;
    case LIBCRASHDIAG_ARCH_PPC:
    case LIBCRASHDIAG_ARCH_PPC64:
      libcrashdiag_log_ppc_registers_internal(snapshot);
      break;
    case LIBCRASHDIAG_ARCH_UNKNOWN:
    default:
      break;
  }
}

void libcrashdiag_log_newline(void) { libcrashdiag_log_write_raw("\n", 1U); }

void libcrashdiag_log_on_demand_start(int signal_number) {
  libcrashdiag_log_write_tagged(NULL, "on-demand dump signal received (%s)\n",
                                libcrashdiag_signal_name(signal_number));
}

void libcrashdiag_log_on_demand_complete(void) {
  libcrashdiag_log_write_tagged(NULL, "on-demand dump complete\n");
}
