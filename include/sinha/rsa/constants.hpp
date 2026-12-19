#pragma once

// SinhaRSA constants (sponge domains 11..15, matching Python sinha.rsa.constants).
//
// TODO_VERIFY: all constants below were confirmed against Python sinha 1.2.0
// (sinha/rsa/constants.py) and the verified wire formats of the Go/Rust ports.

#include <cstddef>
#include <cstdint>

namespace sinha::rsa {

inline constexpr uint8_t D_LABEL = 11;
inline constexpr uint8_t D_MASK = 12;
inline constexpr uint8_t D_MSG = 13;
inline constexpr uint8_t D_PSS = 14;
inline constexpr uint8_t D_KEYCHK = 15;
inline constexpr size_t HLEN = 32;
inline constexpr size_t SALT_LEN = 32;
inline constexpr uint32_t E = 65537;
inline constexpr int MIN_BITS = 2048;
inline constexpr int HARD_MIN_BITS = 1024;
inline constexpr const char* WIRE = "SINHA-PK1";

} // namespace sinha::rsa
