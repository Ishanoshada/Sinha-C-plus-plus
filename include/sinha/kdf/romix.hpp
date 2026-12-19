#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>

#include "sinha/common.hpp"

namespace sinha::kdf {

inline constexpr int MIN_LOGN = 20;
inline constexpr int MAX_LOGN = 22;
inline constexpr int MAX_PASSES = 8;

// Memory-hard key derivation (ROMix) over the Sinha permutation.
Bytes derive_key(const Bytes& password, const Bytes& salt, int logn, int passes);

// Choose a KDF cost near the requested runtime for this machine.
std::pair<int, int> calibrate(double seconds = 2.0);

} // namespace sinha::kdf
