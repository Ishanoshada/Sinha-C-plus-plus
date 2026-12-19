#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "sinha/common.hpp"

namespace sinha::util {

bool utf8_valid(std::string_view s);
std::vector<uint32_t> utf8_decode(std::string_view s, bool strict = true);
std::string utf8_encode(const std::vector<uint32_t>& cps);
std::string utf8_encode(uint32_t cp);
size_t utf8_codepoint_count(std::string_view s);

// Unicode whitespace (covers Python str.isspace for Sinhala/key input).
bool is_unicode_space(uint32_t cp);

// Strict UTF-8 decode helper: throws FormatError on invalid sequences.
std::u32string utf8_decode_strict(std::string_view s);
std::string utf8_encode_u32(std::u32string_view s);

} // namespace sinha::util
