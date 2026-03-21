#ifndef LIBDEMANGLE_DEMANGLE_RUST_H
#define LIBDEMANGLE_DEMANGLE_RUST_H

#include <cstddef>

namespace libdemangle {
namespace debugging_internal {

bool DemangleRustSymbolEncoding(const char* mangled, char* out,
                                size_t out_size);

}  // namespace debugging_internal
}  // namespace libdemangle

#endif  // LIBDEMANGLE_DEMANGLE_RUST_H
