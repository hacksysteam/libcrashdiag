#include <cstddef>

#include "demangle.h"
#include "libcrashdiag/libcrashdiag.h"

extern "C" bool libcrashdiag_demangle(const char* mangled, char* out,
                                      size_t out_size) {
  return libdemangle::debugging_internal::Demangle(mangled, out, out_size);
}
