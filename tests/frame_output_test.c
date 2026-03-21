#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "libcrashdiag/libcrashdiag.h"

static int read_all(int fd, char* out, size_t out_size) {
  size_t total = 0;

  if (!out || out_size == 0U) {
    return -1;
  }

  while (total + 1U < out_size) {
    ssize_t rc = read(fd, out + total, out_size - total - 1U);

    if (rc > 0) {
      total += (size_t)rc;
      continue;
    }
    if (rc == 0) {
      break;
    }
    return -1;
  }

  out[total] = '\0';
  return (int)total;
}

static void write_plainf(const char* format, ...) {
  va_list args;
  va_start(args, format);
  libcrashdiag_log_vwrite_plain(format, args);
  va_end(args);
}

int main(void) {
  int pipe1[2];
  int pipe2[2];
  int stderr_pipe[2];
  int old_stderr = -1;
  char out1[8192];
  char out2[4096];
  char stderr_out[4096];
  char long_message[5001];
  libcrashdiag_log_config config;
  libcrashdiag_frame frame;
  size_t i;
  size_t a_count = 0U;
  int n1;
  int n2;
  int nerr;

  memset(out1, 0, sizeof(out1));
  memset(out2, 0, sizeof(out2));
  memset(stderr_out, 0, sizeof(stderr_out));
  memset(long_message, 0, sizeof(long_message));
  memset(&config, 0, sizeof(config));
  memset(&frame, 0, sizeof(frame));

  if (pipe(pipe1) != 0) {
    perror("pipe1");
    return 1;
  }
  if (pipe(pipe2) != 0) {
    perror("pipe2");
    close(pipe1[0]);
    close(pipe1[1]);
    return 1;
  }
  if (pipe(stderr_pipe) != 0) {
    perror("stderr_pipe");
    close(pipe1[0]);
    close(pipe1[1]);
    close(pipe2[0]);
    close(pipe2[1]);
    return 1;
  }
  old_stderr = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 0);
  if (old_stderr < 0 || dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
    perror("dup2(stderr)");
    close(pipe1[0]);
    close(pipe1[1]);
    close(pipe2[0]);
    close(pipe2[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);
    if (old_stderr >= 0) {
      close(old_stderr);
    }
    return 1;
  }

  config.fd = pipe1[1];
  config.log_to_stderr = false;
  config.project_tag = "tproj";
  config.component_tag = "tcomp";
  libcrashdiag_log_init(&config);
  libcrashdiag_log_set_stderr(true);
  libcrashdiag_log_write_tagged(NULL, "stderr enabled\n");
  libcrashdiag_log_set_stderr(false);
  libcrashdiag_log_write_tagged(NULL, "stderr disabled\n");

  write_plainf("plain %d %s 0x%x\n", 7, "msg", 0xab);
  libcrashdiag_log_write_tagged(NULL, "fmt %*d %-4s %.3s %llx %X %% %c\n", 4,
                                12, "ab", "hello", 0x123ULL, 0xABCD, 'Z');
  libcrashdiag_log_backtrace_header();

  frame.pc = (uintptr_t)0x1234U;
  frame.module_offset = (uintptr_t)0x234U;
  frame.symbol_offset = (uintptr_t)0x10U;
  frame.have_module = true;
  frame.have_symbol = true;
  frame.have_demangled = true;
  strcpy(frame.module_path, "/tmp/frame_output_test");
  strcpy(frame.symbol_name, "_Z3foov");
  strcpy(frame.demangled_name, "foo()");
  libcrashdiag_log_frame_symbolized(0U, &frame);

  frame.have_demangled = false;
  frame.have_symbol = false;
  frame.demangled_name[0] = '\0';
  frame.symbol_name[0] = '\0';
  libcrashdiag_log_frame_symbolized(1U, &frame);

  memset(&frame, 0, sizeof(frame));
  frame.pc = (uintptr_t)0x9999U;
  libcrashdiag_log_frame_symbolized(2U, &frame);
  libcrashdiag_log_frame_chain_stop("misaligned", (uintptr_t)0x1000U);

  libcrashdiag_log_set_fd(pipe2[1]);
  libcrashdiag_log_set_tag("proj2");
  libcrashdiag_log_set_component("comp2");
  libcrashdiag_log_write_tagged(NULL, "fd switched\n");

  for (i = 0; i < sizeof(long_message) - 1U; ++i) {
    long_message[i] = 'A';
  }
  long_message[sizeof(long_message) - 1U] = '\0';
  libcrashdiag_log_set_fd(pipe1[1]);
  libcrashdiag_log_set_tag("tproj");
  libcrashdiag_log_set_component("tcomp");
  libcrashdiag_log_write_tagged(NULL, "long %s\n", long_message);

  if (dup2(old_stderr, STDERR_FILENO) < 0) {
    perror("restore stderr");
    return 1;
  }
  close(old_stderr);

  close(pipe1[1]);
  close(pipe2[1]);
  close(stderr_pipe[1]);
  n1 = read_all(pipe1[0], out1, sizeof(out1));
  n2 = read_all(pipe2[0], out2, sizeof(out2));
  nerr = read_all(stderr_pipe[0], stderr_out, sizeof(stderr_out));
  close(pipe1[0]);
  close(pipe2[0]);
  close(stderr_pipe[0]);

  if (n1 <= 0 || n2 <= 0 || nerr <= 0) {
    fprintf(stderr, "frame_output_test: missing captured output\n");
    return 2;
  }
  if (!strstr(stderr_out, "[tproj][tcomp] stderr enabled")) {
    fprintf(stderr, "frame_output_test: stderr enabled line missing\n");
    return 12;
  }
  if (strstr(stderr_out, "stderr disabled")) {
    fprintf(stderr, "frame_output_test: stderr disable toggle not respected\n");
    return 13;
  }
  if (!strstr(out1, "plain 7 msg 0xab")) {
    fprintf(stderr, "frame_output_test: missing plain formatter output\n");
    return 3;
  }
  if (!strstr(out1, "fmt   12 ab")) {
    fprintf(stderr,
            "frame_output_test: missing width/alignment formatter output\n");
    return 4;
  }
  if (!strstr(out1, "hel 123 ABCD % Z")) {
    fprintf(stderr,
            "frame_output_test: missing precision/hex/%%X/percent formatter "
            "output\n");
    return 5;
  }
  if (!strstr(out1, "[tproj][tcomp] backtrace:")) {
    fprintf(stderr, "frame_output_test: missing backtrace header\n");
    return 6;
  }
  if (!strstr(out1, "/tmp/frame_output_test+0x234 (foo()+0x10)")) {
    fprintf(stderr,
            "frame_output_test: missing full symbolized frame output\n");
    return 7;
  }
  if (!strstr(out1, "#01 pc ") ||
      !strstr(out1, "/tmp/frame_output_test+0x234")) {
    fprintf(stderr, "frame_output_test: missing module-only frame output\n");
    return 8;
  }
  if (!strstr(out1, "#02 pc 0000000000009999")) {
    fprintf(stderr, "frame_output_test: missing plain fallback frame output\n");
    return 9;
  }
  if (!strstr(out1, "frame-chain stop: misaligned fp=0x0000000000001000")) {
    fprintf(stderr, "frame_output_test: missing frame chain stop output\n");
    return 10;
  }
  if (!strstr(out2, "[proj2][comp2] fd switched")) {
    fprintf(stderr,
            "frame_output_test: missing set_fd/set_tag/set_component output\n");
    return 11;
  }
  for (i = 0; i < (size_t)n1; ++i) {
    if (out1[i] == 'A') {
      ++a_count;
    }
  }
  if (a_count == 0U || a_count >= 3000U) {
    fprintf(stderr,
            "frame_output_test: long formatter truncation not observed (A "
            "count=%zu)\n",
            a_count);
    return 14;
  }

  return 0;
}
