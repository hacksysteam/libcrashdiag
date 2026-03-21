#ifndef LIBCRASHDIAG_LIBCRASHDIAG_H
#define LIBCRASHDIAG_LIBCRASHDIAG_H

#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef LIBCRASHDIAG_SYMBOL_NAME_MAX
#define LIBCRASHDIAG_SYMBOL_NAME_MAX 512
#endif

#ifndef LIBCRASHDIAG_DEMANGLED_NAME_MAX
#define LIBCRASHDIAG_DEMANGLED_NAME_MAX 1024
#endif

#ifndef LIBCRASHDIAG_MAX_TRACKED_SIGNALS
#define LIBCRASHDIAG_MAX_TRACKED_SIGNALS 16
#endif

typedef struct libcrashdiag_frame {
  uintptr_t pc;
  uintptr_t module_offset;
  uintptr_t symbol_offset;
  char module_path[PATH_MAX];
  char symbol_name[LIBCRASHDIAG_SYMBOL_NAME_MAX];
  char demangled_name[LIBCRASHDIAG_DEMANGLED_NAME_MAX];
  bool have_module;
  bool have_symbol;
  bool have_demangled;
} libcrashdiag_frame;

typedef struct libcrashdiag_log_config {
  int fd;
  bool log_to_stderr;
  const char* project_tag;
  const char* component_tag;
} libcrashdiag_log_config;

typedef struct libcrashdiag_register_entry {
  const char* name;
  uint64_t value;
} libcrashdiag_register_entry;

typedef enum libcrashdiag_arch {
  LIBCRASHDIAG_ARCH_UNKNOWN = 0,
  LIBCRASHDIAG_ARCH_AARCH64 = 1,
  LIBCRASHDIAG_ARCH_ARM32 = 2,
  LIBCRASHDIAG_ARCH_X86_64 = 3,
  LIBCRASHDIAG_ARCH_I386 = 4,
  LIBCRASHDIAG_ARCH_MIPS = 5,
  LIBCRASHDIAG_ARCH_MIPS64 = 6,
  LIBCRASHDIAG_ARCH_PPC = 7,
  LIBCRASHDIAG_ARCH_PPC64 = 8,
} libcrashdiag_arch;

/*
 * Canonical register snapshot shared by all consumers.
 *
 * Field usage by architecture:
 * - AARCH64: gpr[0..30] = x0..x30, sp, pc, pstate.
 * - ARM32:   gpr[0..15] = r0..r15, cpsr.
 * - X86_64:  gpr order is rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8..r15,
 *            plus pc (rip) and eflags.
 * - I386:    gpr order is eax, ebx, ecx, edx, esi, edi, ebp, esp,
 *            plus pc (eip) and eflags.
 * - MIPS*:   gpr[0..31], hi0, lo0, pc, epc, status, sp, fp, lr(ra).
 * - PPC*:    gpr[0..31], lr, ctr, pc(nip), msr, xer, crf[0..7], sp.
 */
typedef struct libcrashdiag_register_snapshot {
  libcrashdiag_arch arch;
  int value_hex_width;
  uint64_t gpr[32];
  uint32_t crf[8];
  uint64_t pc;
  uint64_t sp;
  uint64_t fp;
  uint64_t lr;
  uint64_t ctr;
  uint64_t pstate;
  uint64_t msr;
  uint64_t xer;
  uint64_t hi0;
  uint64_t lo0;
  uint64_t epc;
  uint64_t eflags;
  uint32_t cpsr;
  uint32_t status;
} libcrashdiag_register_snapshot;

typedef void (*libcrashdiag_signal_handler_fn)(int signal_number,
                                               siginfo_t* info, void* ucontext);

typedef struct libcrashdiag_signal_handler_config {
  const int* fatal_signals;
  size_t fatal_signal_count;
  int on_demand_signal;
  libcrashdiag_signal_handler_fn fatal_handler;
  libcrashdiag_signal_handler_fn on_demand_handler;
  bool use_alt_stack;
  void* alt_stack_memory;
  size_t alt_stack_size;
} libcrashdiag_signal_handler_config;

typedef struct libcrashdiag_signal_handler_state {
  int fatal_signals[LIBCRASHDIAG_MAX_TRACKED_SIGNALS];
  struct sigaction previous_fatal[LIBCRASHDIAG_MAX_TRACKED_SIGNALS];
  size_t fatal_signal_count;
  int on_demand_signal;
  struct sigaction previous_on_demand;
  bool have_on_demand;
  bool alt_stack_installed;
  stack_t previous_alt_stack;
} libcrashdiag_signal_handler_state;

bool libcrashdiag_symbolize(uintptr_t pc, libcrashdiag_frame* out);
bool libcrashdiag_symbolize_module_offset(const char* module_path,
                                          uintptr_t module_offset,
                                          libcrashdiag_frame* out);
size_t libcrashdiag_symbolize_backtrace(const uintptr_t* pcs, size_t pcs_count,
                                        libcrashdiag_frame* frames,
                                        size_t frames_capacity);
bool libcrashdiag_demangle(const char* mangled, char* out, size_t out_size);
bool libcrashdiag_capture_register_snapshot(
    void* ucontext, libcrashdiag_register_snapshot* out);
size_t libcrashdiag_collect_backtrace_from_ucontext(
    void* ucontext, uintptr_t* pcs, size_t pcs_capacity,
    uintptr_t max_frame_chain_span);

const char* libcrashdiag_signal_name(int signal_number);
const char* libcrashdiag_signal_code_name(int signal_number, int signal_code);
bool libcrashdiag_install_signal_handlers(
    const libcrashdiag_signal_handler_config* config,
    libcrashdiag_signal_handler_state* state);
bool libcrashdiag_restore_signal_handlers(
    const libcrashdiag_signal_handler_state* state);

void libcrashdiag_log_init(const libcrashdiag_log_config* config);
void libcrashdiag_log_set_tag(const char* tag);
void libcrashdiag_log_set_component(const char* component);
void libcrashdiag_log_set_fd(int fd);
void libcrashdiag_log_set_stderr(bool enabled);
void libcrashdiag_log_write_raw(const char* data, size_t length);
void libcrashdiag_log_vwrite_tagged(const char* component, const char* format,
                                    va_list args);
void libcrashdiag_log_write_tagged(const char* component, const char* format,
                                   ...);
void libcrashdiag_log_vwrite_plain(const char* format, va_list args);

void libcrashdiag_log_signal_summary(int signal_number, int signal_code,
                                     uintptr_t fault_address);
void libcrashdiag_log_note(const char* note_text);
void libcrashdiag_log_backtrace_header(void);
void libcrashdiag_log_frame_plain(size_t frame_index, uintptr_t pc);
void libcrashdiag_log_frame_symbolized(size_t frame_index,
                                       const libcrashdiag_frame* frame);
void libcrashdiag_log_frame_chain_stop(const char* reason,
                                       uintptr_t frame_pointer);
void libcrashdiag_log_register_group(const libcrashdiag_register_entry* entries,
                                     size_t entry_count, int value_hex_width);
void libcrashdiag_log_registers(const libcrashdiag_register_snapshot* snapshot);
void libcrashdiag_log_newline(void);
void libcrashdiag_log_on_demand_start(int signal_number);
void libcrashdiag_log_on_demand_complete(void);

#ifdef __cplusplus
}
#endif

#endif  // LIBCRASHDIAG_LIBCRASHDIAG_H
