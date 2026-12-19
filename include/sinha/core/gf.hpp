#pragma once

#include <cstdint>

namespace sinha::core {

// GF(2^8) arithmetic with irreducible polynomial x^8+x^4+x^3+x^2+1 (0x11D).
uint8_t gfmul(uint8_t a, uint8_t b);
uint8_t gfinv(uint8_t a);

} // namespace sinha::core
