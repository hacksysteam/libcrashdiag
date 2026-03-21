#ifndef LIBDEMANGLE_DECODE_RUST_PUNYCODE_H
#define LIBDEMANGLE_DECODE_RUST_PUNYCODE_H

namespace libdemangle {
namespace debugging_internal {

struct DecodeRustPunycodeOptions {
  const char* punycode_begin;
  const char* punycode_end;
  char* out_begin;
  char* out_end;
};

char* DecodeRustPunycode(DecodeRustPunycodeOptions options);

}  // namespace debugging_internal
}  // namespace libdemangle

#endif  // LIBDEMANGLE_DECODE_RUST_PUNYCODE_H
