#pragma once

#include <optional>

#include "sinha/common.hpp"
#include "sinha/rsa/keys.hpp"

namespace sinha::rsa {

// EME-OAEP using the Sinha sponge (label hash domain 11, mask domain 12).
Bytes oaep_encode(const Bytes& message, size_t k, const Bytes& label = {});
std::optional<Bytes> oaep_decode(const Bytes& block, const Bytes& label = {});

// Textbook RSA over an OAEP block. Used to wrap session keys.
Bytes rsa_encrypt_key(const PublicKey& public_key, const Bytes& message, const Bytes& label = {});
std::optional<Bytes> rsa_decrypt_key(const PrivateKey& private_key, const Bytes& ciphertext,
                                     const Bytes& label = {});

} // namespace sinha::rsa
