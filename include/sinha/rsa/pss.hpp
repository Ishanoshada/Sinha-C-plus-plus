#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/rsa/keys.hpp"

namespace sinha::rsa {

// RSA-PSS using the Sinha sponge (message hash domain 13, H domain 14, mask domain 12).
std::string sign(std::string_view message, const PrivateKey& private_key, int group = 8);
std::string sign(const Bytes& message, const PrivateKey& private_key, int group = 8);

// Returns true/false; never throws on malformed input.
bool verify(std::string_view message, std::string_view signature, const PublicKey& public_key) noexcept;
bool verify(const Bytes& message, std::string_view signature, const PublicKey& public_key) noexcept;

} // namespace sinha::rsa
