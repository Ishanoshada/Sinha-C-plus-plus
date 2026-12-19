#pragma once

#include <string>
#include <string_view>

#include "sinha/common.hpp"
#include "sinha/rsa/keys.hpp"

namespace sinha::rsa {

// Hybrid public-key encryption:
// RSA-OAEP(session key) || nonce || Sinha AEAD ciphertext || tag.
std::string encrypt_pk(std::string_view plaintext, const PublicKey& public_key, int group = 8);
std::string encrypt_pk(const Bytes& plaintext, const PublicKey& public_key, int group = 8);

// Every decryption failure throws the same RSAError("Decryption fail").
Bytes decrypt_pk(std::string_view text, const PrivateKey& private_key);
std::string decrypt_pk_string(std::string_view text, const PrivateKey& private_key);

} // namespace sinha::rsa
