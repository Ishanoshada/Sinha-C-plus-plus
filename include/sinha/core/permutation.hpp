#pragma once

#include <array>
#include <cstdint>

#include "sinha/core/constants.hpp"

namespace sinha::core {

using Cols = std::array<uint64_t, 8>;

const std::array<uint8_t, 256>& sbox();
const std::array<std::array<uint8_t, 8>, 8>& mds();
const std::array<std::array<uint64_t, 256>, 8>& ttables();
const std::array<Cols, ROUNDS>& round_constants();

// Apply the 12-round 512-bit permutation to eight 64-bit columns.
Cols perm(const Cols& cols);
Cols perm_reference(const Cols& cols);

// Apply the permutation to a 64-byte little-endian state in place.
void p(uint8_t* state);
std::array<uint8_t, 64> perm_bytes(const uint8_t* state);

// XOR data into state starting at offset (caller guarantees bounds).
void xor_into(uint8_t* state, int offset, const uint8_t* data, int len);

} // namespace sinha::core
