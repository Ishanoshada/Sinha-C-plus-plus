#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "sinha/common.hpp"

namespace sinha::core {

// Sinha sponge extendable-output function (rate 128 / capacity 384).
// Absorbs data[0..data_len) and squeezes out_len bytes under `domain`.
Bytes xof(const uint8_t* data, size_t data_len, size_t out_len, uint8_t domain);
Bytes xof(const Bytes& data, size_t out_len, uint8_t domain);

} // namespace sinha::core
