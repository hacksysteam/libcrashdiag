#ifndef LIBDEMANGLE_UTF8_FOR_CODE_POINT_H
#define LIBDEMANGLE_UTF8_FOR_CODE_POINT_H

#include <cstdint>

namespace libdemangle {
namespace debugging_internal {

struct Utf8ForCodePoint {
  explicit Utf8ForCodePoint(uint64_t code_point);

  bool ok() const { return length != 0; }

  char bytes[4] = {};
  uint32_t length = 0;
};

}  // namespace debugging_internal
}  // namespace libdemangle

#endif  // LIBDEMANGLE_UTF8_FOR_CODE_POINT_H
