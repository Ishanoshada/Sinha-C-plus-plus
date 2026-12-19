#pragma once

// Minimal arbitrary-precision unsigned integer support for SinhaRSA.
// This is an internal implementation detail of the RSA module and is not a
// constant-time bignum library; see SECURITY.md.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sinha::bigint {

struct BigInt {
    // Little-endian base-2^32 limbs, no leading zero limbs.
    std::vector<uint32_t> d;

    BigInt() = default;
    BigInt(uint64_t v); // NOLINT(google-explicit-constructor)
    static BigInt from_bytes_be(const uint8_t* data, size_t len);
    static BigInt from_bytes_be(const std::vector<uint8_t>& bytes);

    bool is_zero() const { return d.empty(); }
    bool is_odd() const { return !d.empty() && (d[0] & 1u); }
    size_t bit_length() const;
    size_t byte_length() const { return (bit_length() + 7) / 8; }

    // Big-endian fixed-length encoding; returns empty vector if value doesn't fit.
    std::vector<uint8_t> to_bytes_be(size_t size) const;
    std::vector<uint8_t> to_bytes_be_min() const;
    std::string to_dec_string() const;

    int cmp(const BigInt& o) const;
    bool operator==(const BigInt& o) const { return cmp(o) == 0; }
    bool operator!=(const BigInt& o) const { return cmp(o) != 0; }
    bool operator<(const BigInt& o) const { return cmp(o) < 0; }
    bool operator<=(const BigInt& o) const { return cmp(o) <= 0; }
    bool operator>(const BigInt& o) const { return cmp(o) > 0; }
    bool operator>=(const BigInt& o) const { return cmp(o) >= 0; }

    void trim();
    bool bit(size_t i) const;
    uint32_t mod_small(uint32_t m) const;
};

BigInt add(const BigInt& a, const BigInt& b);
// Requires a >= b.
BigInt sub(const BigInt& a, const BigInt& b);
BigInt mul(const BigInt& a, const BigInt& b);
void divmod(const BigInt& a, const BigInt& b, BigInt& q, BigInt& r);
BigInt mod(const BigInt& a, const BigInt& b);
BigInt gcd(BigInt a, BigInt b);
// Modular inverse in [0, m); throws std::runtime_error if not invertible.
BigInt mod_inv(const BigInt& a, const BigInt& m);

BigInt shl_bits(const BigInt& a, size_t bits);
BigInt shr_bits(const BigInt& a, size_t bits);

// Modular exponentiation base^exp mod modulus (modulus > 0).
BigInt pow_mod(BigInt base, const BigInt& exp, const BigInt& modulus);

// Uniform-ish random integer in [0, 2^bits).
BigInt rand_bits(size_t bits);
// Uniform random integer in [0, n).
BigInt rand_below(const BigInt& n);

bool is_probable_prime(const BigInt& n, int rounds = 40);
BigInt gen_prime(int bits);

} // namespace sinha::bigint
