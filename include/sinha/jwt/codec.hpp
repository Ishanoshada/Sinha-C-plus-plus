#pragma once

#include <string>
#include <string_view>

#include "sinha/common.hpp"

namespace sinha::jwt {

inline constexpr const char* ENCODING_SINHALA = "sinhala";
inline constexpr const char* ENCODING_B64 = "b64";

// Validate an encoding name and return it. Throws ValidationError.
std::string check_encoding(std::string_view name);

// Infer the wire encoding from the first character of a token.
std::string detect_encoding(std::string_view token);

// Encode one segment. `exact` requires len(data) % 3 == 0 and omits the
// Sinhala pad counter.
std::string seg_encode(const Bytes& data, std::string_view encoding, bool exact = false);
std::string seg_encode(std::string_view data, std::string_view encoding, bool exact = false);

// Strictly decode one segment; throws DecodeError on anything odd.
Bytes seg_decode(std::string_view segment, std::string_view encoding, bool exact = false);

} // namespace sinha::jwt
