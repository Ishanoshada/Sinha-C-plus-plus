#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "sinha/common.hpp"
#include "sinha/rsa/bigint.hpp"
#include "sinha/rsa/constants.hpp"

namespace sinha::rsa {

struct PublicKey {
    bigint::BigInt n;
    uint32_t e = E;
    size_t size = 0;

    PublicKey() = default;
    PublicKey(const bigint::BigInt& modulus, uint32_t exponent = E);
    size_t bits() const { return n.bit_length(); }
    std::string str() const;
};

struct PrivateKey {
    bigint::BigInt p, q, d, dp, dq, qinv;
    PublicKey pub;

    std::string str() const;
    // c^d mod n via CRT with base blinding and Bellcore fault check.
    bigint::BigInt raw(const bigint::BigInt& c) const;
};

PrivateKey new_private_key(bigint::BigInt p, bigint::BigInt q, uint32_t e = E);

// Generate an RSA keypair. `bits` must be a multiple of 16; unsafe_small
// allows >= HARD_MIN_BITS for tests only.
std::pair<PublicKey, PrivateKey> generate_keypair(int bits = MIN_BITS, bool unsafe_small = false);
std::pair<PublicKey, PrivateKey> generate_keypair_default();

// Sinhala-letter key encoding / decoding.
std::string export_public(const PublicKey& public_key, int group = 8);
PublicKey import_public(std::string_view text);

struct ExportPrivateConfig {
    int group = 8;
    std::string kdf = "auto"; // "auto" | "scrypt" | "sinha"
    int scrypt_logn = 17;
    int logn = 20;
    int passes = 1;
    bool allow_weak = false;
    bool unsafe_low_cost = false;
};

struct ImportPrivateConfig {
    std::string kdf = "auto";
    int logn = 20;
    int passes = 1;
    bool unsafe_low_cost = false;
};

std::string export_private(const PrivateKey& private_key, std::optional<std::string> password = std::nullopt,
                           const ExportPrivateConfig& cfg = ExportPrivateConfig{});
PrivateKey import_private(std::string_view text, std::optional<std::string> password = std::nullopt,
                          const ImportPrivateConfig& cfg = ImportPrivateConfig{});

std::string key_fingerprint(const PublicKey& public_key, int letters = 16, int group = 4);

// Raw key blob packing (used by key encoding and fingerprinting).
Bytes pack_public(const PublicKey& public_key);
Bytes pack_private(const PrivateKey& private_key);

} // namespace sinha::rsa
