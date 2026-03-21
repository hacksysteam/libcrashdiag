#include <stdio.h>
#include <string.h>

#include "libcrashdiag/libcrashdiag.h"

static int expect_success(const char* mangled, const char* expected) {
  char out[512];

  memset(out, 0, sizeof(out));
  if (!libcrashdiag_demangle(mangled, out, sizeof(out))) {
    fprintf(stderr, "demangle_test: expected success for '%s'\n", mangled);
    return 0;
  }
  if (strcmp(out, expected) != 0) {
    fprintf(stderr, "demangle_test: got '%s' want '%s' for '%s'\n", out,
            expected, mangled);
    return 0;
  }
  return 1;
}

static int expect_failure(const char* mangled, size_t out_size) {
  char out[32];

  memset(out, 0xA5, sizeof(out));
  return !libcrashdiag_demangle(mangled, out, out_size);
}

int main(void) {
  char out[256];

  memset(out, 0, sizeof(out));
  if (!libcrashdiag_demangle("_Z1fv", out, sizeof(out))) {
    fprintf(stderr, "demangle_test: basic demangle failed\n");
    return 1;
  }
  if (strcmp(out, "f()") != 0) {
    fprintf(stderr, "demangle_test: basic demangle mismatch '%s'\n", out);
    return 1;
  }

  if (!expect_success("_Z1fv", "f()")) {
    return 1;
  }
  if (!expect_success("_Z3fooIiEiT_", "foo<>()")) {
    return 1;
  }
  if (!expect_success("_ZN3Foo3BarEv", "Foo::Bar()")) {
    return 1;
  }
  if (!expect_success("_Zrm1XS_", "operator%()")) {
    return 1;
  }
  if (!expect_success("_ZN3FooC1Ev", "Foo::Foo()")) {
    return 1;
  }
  if (!expect_success("_RNvC8my_crate7my_func", "my_crate::my_func")) {
    return 1;
  }

  if (!expect_failure("malloc", sizeof(out))) {
    fprintf(stderr, "demangle_test: plain symbol unexpectedly succeeded\n");
    return 1;
  }
  if (!expect_failure("?", sizeof(out))) {
    fprintf(stderr, "demangle_test: invalid symbol unexpectedly succeeded\n");
    return 1;
  }
  if (!expect_failure("_Z1000000", sizeof(out))) {
    fprintf(stderr, "demangle_test: malformed symbol unexpectedly succeeded\n");
    return 1;
  }
  if (!expect_failure("_Z6foobarv", 0)) {
    fprintf(stderr, "demangle_test: zero output size unexpectedly succeeded\n");
    return 1;
  }
  if (!expect_failure("_Z6foobarv", 1)) {
    fprintf(stderr,
            "demangle_test: one-byte output buffer unexpectedly succeeded\n");
    return 1;
  }
  if (!expect_failure("_Z6foobarv", 8)) {
    fprintf(stderr,
            "demangle_test: short output buffer unexpectedly succeeded\n");
    return 1;
  }
  if (libcrashdiag_demangle(NULL, out, sizeof(out))) {
    fprintf(stderr, "demangle_test: null input unexpectedly succeeded\n");
    return 1;
  }
  if (libcrashdiag_demangle("_Z1fv", NULL, sizeof(out))) {
    fprintf(stderr, "demangle_test: null output unexpectedly succeeded\n");
    return 1;
  }
  if (libcrashdiag_demangle("_Z1fv", out, 0U)) {
    fprintf(stderr, "demangle_test: zero out_size unexpectedly succeeded\n");
    return 1;
  }

  return 0;
}
