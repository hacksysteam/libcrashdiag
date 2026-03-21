#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "libcrashdiag/libcrashdiag.h"

#define TEST_PROJECT_TAG "testproj"
#define TEST_COMPONENT_TAG "crashdiag"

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

int main(void) {
  int pipe_fds[2];
  char out[32768];
  libcrashdiag_log_config config;
  libcrashdiag_register_entry regs[4];
  libcrashdiag_register_snapshot snapshot;
  size_t i;
  int read_count;

  memset(out, 0, sizeof(out));
  memset(&config, 0, sizeof(config));
  memset(regs, 0, sizeof(regs));
  memset(&snapshot, 0, sizeof(snapshot));

  if (pipe(pipe_fds) != 0) {
    perror("pipe");
    return 1;
  }

  config.fd = pipe_fds[1];
  config.log_to_stderr = false;
  config.project_tag = TEST_PROJECT_TAG;
  config.component_tag = TEST_COMPONENT_TAG;
  libcrashdiag_log_init(&config);

  libcrashdiag_log_signal_summary(SIGSEGV, SEGV_MAPERR, (uintptr_t)0x1234U);
  libcrashdiag_log_note("generic test note");
  libcrashdiag_log_write_tagged(NULL, "ptr format %p\n",
                                (void*)(uintptr_t)0x1234U);

  regs[0].name = "rax";
  regs[0].value = UINT64_C(0x1111);
  regs[1].name = "rbx";
  regs[1].value = UINT64_C(0x2222);
  regs[2].name = "rip";
  regs[2].value = UINT64_C(0x3333);
  regs[3].name = "efl";
  regs[3].value = UINT64_C(0x4444);
  libcrashdiag_log_register_group(regs, 4U, 16);

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_AARCH64;
  for (i = 0; i < 31; ++i) {
    snapshot.gpr[i] = UINT64_C(0x1000) + (uint64_t)i;
  }
  snapshot.sp = UINT64_C(0x2000);
  snapshot.pc = UINT64_C(0x3000);
  snapshot.lr = snapshot.gpr[30];
  snapshot.pstate = UINT64_C(0x3c5);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_ARM32;
  for (i = 0; i < 16; ++i) {
    snapshot.gpr[i] = UINT64_C(0x200) + (uint64_t)i;
  }
  snapshot.sp = snapshot.gpr[13];
  snapshot.lr = snapshot.gpr[14];
  snapshot.pc = snapshot.gpr[15];
  snapshot.cpsr = UINT32_C(0x600001d3);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_X86_64;
  snapshot.gpr[0] = UINT64_C(0x101);
  snapshot.gpr[1] = UINT64_C(0x102);
  snapshot.gpr[2] = UINT64_C(0x103);
  snapshot.gpr[3] = UINT64_C(0x104);
  snapshot.gpr[4] = UINT64_C(0x105);
  snapshot.gpr[5] = UINT64_C(0x106);
  snapshot.gpr[6] = UINT64_C(0x107);
  snapshot.gpr[7] = UINT64_C(0x108);
  snapshot.gpr[8] = UINT64_C(0x109);
  snapshot.gpr[9] = UINT64_C(0x10a);
  snapshot.gpr[10] = UINT64_C(0x10b);
  snapshot.gpr[11] = UINT64_C(0x10c);
  snapshot.gpr[12] = UINT64_C(0x10d);
  snapshot.gpr[13] = UINT64_C(0x10e);
  snapshot.gpr[14] = UINT64_C(0x10f);
  snapshot.gpr[15] = UINT64_C(0x110);
  snapshot.pc = UINT64_C(0x401000);
  snapshot.eflags = UINT64_C(0x202);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_I386;
  snapshot.gpr[0] = UINT64_C(0x201);
  snapshot.gpr[1] = UINT64_C(0x202);
  snapshot.gpr[2] = UINT64_C(0x203);
  snapshot.gpr[3] = UINT64_C(0x204);
  snapshot.gpr[4] = UINT64_C(0x205);
  snapshot.gpr[5] = UINT64_C(0x206);
  snapshot.gpr[6] = UINT64_C(0x207);
  snapshot.gpr[7] = UINT64_C(0x208);
  snapshot.pc = UINT64_C(0x8049000);
  snapshot.eflags = UINT64_C(0x286);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_MIPS;
  for (i = 0; i < 32; ++i) {
    snapshot.gpr[i] = UINT64_C(0x00a1b2c3) + (uint64_t)i;
  }
  snapshot.hi0 = UINT64_C(0x11);
  snapshot.lo0 = UINT64_C(0x22);
  snapshot.pc = UINT64_C(0x33);
  snapshot.epc = UINT64_C(0x44);
  snapshot.sp = snapshot.gpr[29];
  snapshot.fp = snapshot.gpr[30];
  snapshot.lr = snapshot.gpr[31];
  snapshot.status = UINT32_C(0x55);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_MIPS64;
  for (i = 0; i < 32; ++i) {
    snapshot.gpr[i] = UINT64_C(0x1122334455667788) + (uint64_t)i;
  }
  snapshot.hi0 = UINT64_C(0x1111);
  snapshot.lo0 = UINT64_C(0x2222);
  snapshot.pc = UINT64_C(0x3333);
  snapshot.epc = UINT64_C(0x4444);
  snapshot.sp = snapshot.gpr[29];
  snapshot.fp = snapshot.gpr[30];
  snapshot.lr = snapshot.gpr[31];
  snapshot.status = UINT32_C(0x7777);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_PPC;
  for (i = 0; i < 32; ++i) {
    snapshot.gpr[i] = UINT64_C(0x00dead00) + (uint64_t)i;
  }
  snapshot.lr = UINT64_C(0x11110000);
  snapshot.ctr = UINT64_C(0x22220000);
  snapshot.pc = UINT64_C(0x33330000);
  snapshot.msr = UINT64_C(0x44440000);
  snapshot.xer = UINT64_C(0x55550000);
  snapshot.crf[0] = UINT32_C(0xaa00);
  snapshot.crf[1] = UINT32_C(0xbb01);
  snapshot.crf[2] = UINT32_C(0xcc02);
  snapshot.crf[3] = UINT32_C(0xdd03);
  snapshot.crf[4] = UINT32_C(0xee04);
  snapshot.crf[5] = UINT32_C(0xff05);
  snapshot.crf[6] = UINT32_C(0x6606);
  snapshot.crf[7] = UINT32_C(0x7707);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.arch = LIBCRASHDIAG_ARCH_PPC64;
  for (i = 0; i < 32; ++i) {
    snapshot.gpr[i] = UINT64_C(0x8877665544332200) + (uint64_t)i;
  }
  snapshot.lr = UINT64_C(0x1111222233334444);
  snapshot.ctr = UINT64_C(0x2222333344445555);
  snapshot.pc = UINT64_C(0x3333444455556666);
  snapshot.msr = UINT64_C(0x4444555566667777);
  snapshot.xer = UINT64_C(0x5555666677778888);
  snapshot.crf[0] = UINT32_C(0x1000);
  snapshot.crf[1] = UINT32_C(0x1001);
  snapshot.crf[2] = UINT32_C(0x1002);
  snapshot.crf[3] = UINT32_C(0x1003);
  snapshot.crf[4] = UINT32_C(0x1004);
  snapshot.crf[5] = UINT32_C(0x1005);
  snapshot.crf[6] = UINT32_C(0x1006);
  snapshot.crf[7] = UINT32_C(0x1007);
  libcrashdiag_log_registers(&snapshot);
  libcrashdiag_log_newline();

  libcrashdiag_log_frame_plain(0U, (uintptr_t)0x4000U);
  libcrashdiag_log_on_demand_start(SIGUSR1);
  libcrashdiag_log_on_demand_complete();

  close(pipe_fds[1]);
  read_count = read_all(pipe_fds[0], out, sizeof(out));
  close(pipe_fds[0]);

  if (read_count <= 0) {
    fprintf(stderr, "format_test: no output captured\n");
    return 2;
  }

  if (strcmp(libcrashdiag_signal_name(SIGBUS), "SIGBUS") != 0) {
    fprintf(stderr, "format_test: unexpected SIGBUS name\n");
    return 19;
  }
  if (strcmp(libcrashdiag_signal_name(0x7fff), "UNKNOWN") != 0) {
    fprintf(stderr, "format_test: unexpected unknown signal name fallback\n");
    return 20;
  }
  if (strcmp(libcrashdiag_signal_code_name(SIGSEGV, SEGV_MAPERR),
             "SEGV_MAPERR") != 0) {
    fprintf(stderr, "format_test: unexpected SEGV_MAPERR code name\n");
    return 21;
  }
  if (strcmp(libcrashdiag_signal_code_name(SIGSEGV, 12345), "SEGV_UNKNOWN") !=
      0) {
    fprintf(stderr, "format_test: unexpected SEGV unknown code fallback\n");
    return 22;
  }
  if (strcmp(libcrashdiag_signal_code_name(0x7fff, 12345), "SI_UNKNOWN") != 0) {
    fprintf(stderr, "format_test: unexpected generic unknown code fallback\n");
    return 23;
  }

  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "] signal")) {
    fprintf(stderr, "format_test: missing signal line\n");
    return 3;
  }
  if (!strstr(out, "SEGV_MAPERR")) {
    fprintf(stderr, "format_test: missing signal code\n");
    return 4;
  }
  if (!strstr(out, "fault addr 0x")) {
    fprintf(stderr, "format_test: missing fault address format\n");
    return 5;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG
                   "] note: generic test note")) {
    fprintf(stderr, "format_test: missing generic note line\n");
    return 17;
  }
  if (!strstr(out, "ptr format 0x")) {
    fprintf(stderr, "format_test: missing pointer formatter output\n");
    return 18;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     rax")) {
    fprintf(stderr, "format_test: missing register line\n");
    return 6;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     x0")) {
    fprintf(stderr, "format_test: missing aarch64 register output\n");
    return 10;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     cpsr")) {
    fprintf(stderr, "format_test: missing arm32 register output\n");
    return 11;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     rip")) {
    fprintf(stderr, "format_test: missing x86_64 register output\n");
    return 12;
  }
  if (!strstr(out, "rax 0000000000000101  rcx 0000000000000103")) {
    fprintf(stderr, "format_test: x86_64 register value mapping mismatch\n");
    return 24;
  }
  if (!strstr(out, "rdx 0000000000000104  rbx 0000000000000102")) {
    fprintf(stderr, "format_test: x86_64 register value ordering mismatch\n");
    return 25;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     eip")) {
    fprintf(stderr, "format_test: missing i386 register output\n");
    return 13;
  }
  if (!strstr(out, "eax 00000201  ecx 00000203  edx 00000204  ebx 00000202")) {
    fprintf(stderr, "format_test: i386 register value mapping mismatch\n");
    return 26;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     hi0")) {
    fprintf(stderr, "format_test: missing mips register output\n");
    return 14;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG
                   "]     lr  1111222233334444")) {
    fprintf(stderr, "format_test: missing ppc64 register output\n");
    return 15;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "]     cr3")) {
    fprintf(stderr, "format_test: missing ppc register output\n");
    return 16;
  }
  if (!strstr(out, "[" TEST_PROJECT_TAG "][" TEST_COMPONENT_TAG "] #00 pc")) {
    fprintf(stderr, "format_test: missing frame line\n");
    return 7;
  }
  if (!strstr(out, "on-demand dump signal received (SIGUSR1)")) {
    fprintf(stderr, "format_test: missing on-demand start line\n");
    return 8;
  }
  if (!strstr(out, "on-demand dump complete")) {
    fprintf(stderr, "format_test: missing on-demand complete line\n");
    return 9;
  }

  return 0;
}
