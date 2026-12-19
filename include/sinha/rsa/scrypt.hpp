#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "sinha/common.hpp"

namespace sinha::rsa {

// Internal self-contained SHA-256 / HMAC / PBKDF2 / scrypt (RFC 7914).
// Used for Python-compatible scrypt-sealed private keys ("SKS1").
std::vector<uint8_t> sha256(const uint8_t* data, size_t len);
std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t len);
std::vector<uint8_t> pbkdf2_sha256(const std::vector<uint8_t>& password, const std::vector<uint8_t>& salt,
                                   int iterations, size_t key_len);
std::vector<uint8_t> scrypt_key(const std::vector<uint8_t>& password, const std::vector<uint8_t>& salt,
                                int log_n, int r, int p, size_t key_len);

} // namespace sinha::rsa
