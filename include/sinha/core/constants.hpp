#pragma once

#include <cstdint>

namespace sinha::core {

inline constexpr int ROUNDS = 12;
inline constexpr int RATE = 16;
inline constexpr int TAG_LEN = 16;
inline constexpr uint64_t M64 = UINT64_MAX;

// Sponge domain separation values used across the Sinha toolkit.
inline constexpr uint8_t DOM_KEY_CHECK = 4;
inline constexpr uint8_t DOM_KDF_SEED = 5;
inline constexpr uint8_t DOM_KDF_OUT = 6;
inline constexpr uint8_t DOM_DUAL = 7;
inline constexpr uint8_t DOM_HASH = 8;
inline constexpr uint8_t DOM_MAC = 9;
inline constexpr uint8_t DOM_ROLL = 10;
inline constexpr uint8_t DOM_RSA_LABEL = 11;
inline constexpr uint8_t DOM_RSA_MASK = 12;
inline constexpr uint8_t DOM_RSA_MSG = 13;
inline constexpr uint8_t DOM_RSA_PSS = 14;
inline constexpr uint8_t DOM_RSA_KEYCHK = 15;

// JWT-specific domains.
inline constexpr uint8_t DOM_JWT_MAC = 16;
inline constexpr uint8_t DOM_JWT_ENC = 17;
inline constexpr uint8_t DOM_JWT_EXPAND = 18;
inline constexpr uint8_t DOM_JWT_KID = 19;
inline constexpr uint8_t DOM_JWT_DERIVE = 20;

} // namespace sinha::core
