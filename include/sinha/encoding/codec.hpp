#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

#include "sinha/common.hpp"

namespace sinha::encoding {

// 64-letter canonical Sinhala alphabet.
const std::array<uint32_t, 64>& alphabet_codepoints();
const std::string& alphabet_utf8();

// Return 0..63 index for a code point, or -1.
int symbol_index(uint32_t cp);
bool is_space(uint32_t cp);

// Encode bytes (length must be a multiple of 3) as Sinhala letters.
std::string to_letters(ByteView data, size_t len);
std::string to_letters(const Bytes& data);

// Decode Sinhala letters, ignoring Unicode whitespace.
Bytes from_letters(std::string_view text);

// Insert spaces every size letters (<=0 disables grouping).
std::string group(std::string_view text, int size);

// Generate a 256-bit key as 44 Sinhala letters (grouped by `group`).
std::string generate_key(int group = 11);

// Parse and checksum-verify a 44-letter key, returning 32 raw bytes.
Bytes parse_key(std::string_view text);

// Constant-time comparison of byte strings.
bool ct_eq(ByteView a, size_t alen, ByteView b, size_t blen);
bool ct_eq(const Bytes& a, const Bytes& b);

} // namespace sinha::encoding
