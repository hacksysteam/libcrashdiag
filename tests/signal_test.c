#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

#include "libcrashdiag/libcrashdiag.h"

typedef struct signal_test_result {
  uintptr_t pc;
  uintptr_t backtrace_pc0;
  uintptr_t module_offset;
  size_t frame_count;
  bool capture_registers_ok;
  bool symbolize_ok;
  bool have_module;
  bool have_symbol;
  bool have_demangled;
  char module_path[PATH_MAX];
  char symbol_name[LIBCRASHDIAG_SYMBOL_NAME_MAX];
  char demangled_name[LIBCRASHDIAG_DEMANGLED_NAME_MAX];
} signal_test_result;

static int g_result_fd = -1;

static void write_all_or_exit(int fd, const void* data, size_t size) {
  const unsigned char* bytes = (const unsigned char*)data;
  size_t written = 0U;

  while (written < size) {
    ssize_t rc = write(fd, bytes + written, size - written);
    if (rc <= 0) {
      _exit(201);
    }
    written += (size_t)rc;
  }
}

static void crash_handler(int sig, siginfo_t* info, void* ucontext) {
  signal_test_result result;
  libcrashdiag_register_snapshot snapshot;
  uintptr_t pcs[16];
  libcrashdiag_frame frame;

  (void)sig;
  (void)info;
  memset(&result, 0, sizeof(result));
  memset(&snapshot, 0, sizeof(snapshot));
  memset(pcs, 0, sizeof(pcs));
  memset(&frame, 0, sizeof(frame));

  result.capture_registers_ok =
      libcrashdiag_capture_register_snapshot(ucontext, &snapshot);
  if (result.capture_registers_ok) {
    result.pc = (uintptr_t)snapshot.pc;
  }

  result.frame_count = libcrashdiag_collect_backtrace_from_ucontext(
      ucontext, pcs, sizeof(pcs) / sizeof(pcs[0]),
      (uintptr_t)(16U * 1024U * 1024U));
  if (result.frame_count > 0U) {
    result.backtrace_pc0 = pcs[0];
  }
  if (result.pc == 0U) {
    result.pc = result.backtrace_pc0;
  }

  result.symbolize_ok = libcrashdiag_symbolize(result.pc, &frame);
  result.module_offset = frame.module_offset;
  result.have_module = frame.have_module;
  result.have_symbol = frame.have_symbol;
  result.have_demangled = frame.have_demangled;
  memcpy(result.module_path, frame.module_path, sizeof(result.module_path));
  memcpy(result.symbol_name, frame.symbol_name, sizeof(result.symbol_name));
  memcpy(result.demangled_name, frame.demangled_name,
         sizeof(result.demangled_name));
  write_all_or_exit(g_result_fd, &result, sizeof(result));
  _exit(0);
}

static void noop_handler(int sig, siginfo_t* info, void* ucontext) {
  (void)sig;
  (void)info;
  (void)ucontext;
}

static int run_install_validation_tests(void) {
  libcrashdiag_signal_handler_config config;
  libcrashdiag_signal_handler_state state;
  int fatal_signals[1];

  memset(&config, 0, sizeof(config));
  memset(&state, 0, sizeof(state));
  memset(fatal_signals, 0, sizeof(fatal_signals));

  config.on_demand_signal = SIGUSR2;
  config.on_demand_handler = noop_handler;
  if (!libcrashdiag_install_signal_handlers(&config, &state)) {
    fprintf(stderr, "signal_test: on-demand-only install failed\n");
    return 21;
  }
  if (state.fatal_signal_count != 0U || !state.have_on_demand ||
      state.on_demand_signal != SIGUSR2) {
    fprintf(stderr, "signal_test: on-demand-only state mismatch\n");
    return 22;
  }
  if (!libcrashdiag_restore_signal_handlers(&state)) {
    fprintf(stderr, "signal_test: on-demand-only restore failed\n");
    return 23;
  }

  memset(&config, 0, sizeof(config));
  memset(&state, 0, sizeof(state));
  if (libcrashdiag_install_signal_handlers(&config, &state)) {
    fprintf(stderr,
            "signal_test: empty signal config unexpectedly succeeded\n");
    return 24;
  }

  memset(&config, 0, sizeof(config));
  memset(&state, 0, sizeof(state));
  config.on_demand_signal = SIGUSR2;
  if (libcrashdiag_install_signal_handlers(&config, &state)) {
    fprintf(stderr,
            "signal_test: missing on-demand handler unexpectedly succeeded\n");
    return 25;
  }

  memset(&config, 0, sizeof(config));
  memset(&state, 0, sizeof(state));
  fatal_signals[0] = SIGSEGV;
  config.fatal_signals = fatal_signals;
  config.fatal_signal_count = 1U;
  if (libcrashdiag_install_signal_handlers(&config, &state)) {
    fprintf(stderr,
            "signal_test: missing fatal handler unexpectedly succeeded\n");
    return 26;
  }

  return 0;
}

__attribute__((noinline)) static void trigger_segv(void) {
  long page_size = sysconf(_SC_PAGESIZE);
  size_t map_size = page_size > 0 ? (size_t)page_size : 4096U;
  void* page =
      mmap(NULL, map_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  volatile int* ptr;

  if (page == MAP_FAILED) {
    _exit(103);
  }

  ptr = (volatile int*)page;
  *ptr = 1;
  _exit(104);
}

int main(void) {
  int pipe_fds[2];
  pid_t child;
  signal_test_result result;
  int fatal_signals[1];
  libcrashdiag_signal_handler_config config;
  libcrashdiag_signal_handler_state install_state;
  ssize_t read_count;
  int wait_status = 0;

  memset(&result, 0, sizeof(result));
  memset(fatal_signals, 0, sizeof(fatal_signals));
  memset(&config, 0, sizeof(config));
  memset(&install_state, 0, sizeof(install_state));
  {
    int validation_rc = run_install_validation_tests();
    if (validation_rc != 0) {
      return validation_rc;
    }
  }

  if (pipe(pipe_fds) != 0) {
    perror("pipe");
    return 1;
  }

  child = fork();
  if (child < 0) {
    perror("fork");
    return 2;
  }

  if (child == 0) {
    close(pipe_fds[0]);
    g_result_fd = pipe_fds[1];

    fatal_signals[0] = SIGSEGV;
    config.fatal_signals = fatal_signals;
    config.fatal_signal_count = 1U;
    config.on_demand_signal = 0;
    config.fatal_handler = crash_handler;
    config.on_demand_handler = NULL;
    config.use_alt_stack = false;
    config.alt_stack_memory = NULL;
    config.alt_stack_size = 0U;
    if (!libcrashdiag_install_signal_handlers(&config, &install_state)) {
      _exit(101);
    }
    trigger_segv();
    _exit(102);
  }

  close(pipe_fds[1]);
  read_count = read(pipe_fds[0], &result, sizeof(result));
  close(pipe_fds[0]);

  if (waitpid(child, &wait_status, 0) < 0) {
    perror("waitpid");
    return 3;
  }

  if (read_count != (ssize_t)sizeof(result)) {
    fprintf(stderr, "signal_test: expected %zu bytes, got %zd\n",
            sizeof(result), read_count);
    return 4;
  }
  if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0) {
    fprintf(stderr, "signal_test: child did not exit cleanly (status=%d)\n",
            wait_status);
    return 5;
  }

  if (result.pc == 0U) {
    fprintf(stderr, "signal_test: missing pc\n");
    return 6;
  }
  if (!result.capture_registers_ok) {
    fprintf(stderr, "signal_test: register capture failed\n");
    return 9;
  }
  if (result.frame_count == 0U) {
    fprintf(stderr, "signal_test: no backtrace frames\n");
    return 10;
  }
  if (result.backtrace_pc0 == 0U) {
    fprintf(stderr, "signal_test: missing first backtrace pc\n");
    return 11;
  }
  if (!result.have_module) {
    fprintf(stderr, "signal_test: missing module\n");
    return 7;
  }
  if (!result.have_symbol) {
    fprintf(stderr, "signal_test: missing symbol\n");
    return 8;
  }
  if (strstr(result.symbol_name, "trigger_segv") == NULL) {
    fprintf(stderr, "signal_test: unexpected symbol name '%s'\n",
            result.symbol_name);
    return 12;
  }

  return 0;
}
