#ifndef LIBDEMANGLE_DEMANGLE_H
#define LIBDEMANGLE_DEMANGLE_H

#include <cstddef>

namespace libdemangle {
namespace debugging_internal {

// Demangles an Itanium C++ symbol (and Rust _R symbols via delegation).
// Returns true on success. `out` may be modified even on failure.
bool Demangle(const char* mangled, char* out, size_t out_size);

}  // namespace debugging_internal
}  // namespace libdemangle

#endif  // LIBDEMANGLE_DEMANGLE_H
