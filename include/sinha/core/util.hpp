#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "sinha/common.hpp"

namespace sinha::core {

// OS CSPRNG (BCryptGenRandom on Windows, getrandom//dev/urandom elsewhere).
Bytes random_bytes(size_t n);
void random_fill(uint8_t* out, size_t n);

// Constant-time equality (time depends only on length).
bool constant_time_equal(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen);
bool constant_time_equal(const Bytes& a, const Bytes& b);
bool constant_time_equal_str(std::string_view a, std::string_view b);

bool all_zero(const uint8_t* data, size_t len);
bool all_zero(const Bytes& data);

Bytes u32be(uint32_t n);
void append_u32be(Bytes& out, uint32_t n);
void append_u64le(Bytes& out, uint64_t n);
uint64_t load_u64le(const uint8_t* p);
uint64_t load_u64be(const uint8_t* p);
void store_u64be(uint8_t* p, uint64_t v);

// padme length bucketing: returns a length in [length, 2*length).
size_t padme(size_t length);

// Convert text (UTF-8, optionally NFC-normalized) or raw bytes into bytes.
Bytes text_bytes(std::string_view text, bool normalize = true);
Bytes bytes_of_bytes(const Bytes& raw);

std::string ascii_lower(std::string_view s);
std::string trim_space(std::string_view s);

} // namespace sinha::core
