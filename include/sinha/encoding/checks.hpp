#pragma once

#include <string>
#include <string_view>

namespace sinha::encoding {

// Single-symbol error detection and correction over GF(2^6).
std::string check_letters(std::string_view text);
std::string with_check(std::string_view text);
bool verify_check(std::string_view text);
// Returns (fixed_text, status) where status is "ok", "uncorrectable" or
// "corrected@<location>".
std::pair<std::string, std::string> correct_check(std::string_view text);

} // namespace sinha::encoding
