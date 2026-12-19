#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "sinha/common.hpp"

namespace sinha::hashing {

// Non-cryptographic universal polynomial rolling hash mod (2^61 - 1).
class SinhaRoll {
public:
    // Default constructor picks a random 16-byte seed from the OS CSPRNG.
    SinhaRoll();
    explicit SinhaRoll(const Bytes& seed, bool normalize = true);
    explicit SinhaRoll(std::string_view seed, bool normalize = true);

    uint64_t base() const { return base_; }

    uint64_t hash(std::string_view value) const;
    uint64_t hash(const Bytes& value) const;

    // Map a hash value into [0, count). Throws ValidationError if count < 0.
    static uint64_t bucket_of(uint64_t value, int count);
    int bucket(std::string_view value, int count) const;
    int bucket(const Bytes& value, int count) const;

    // Every code-point index where pattern occurs in text.
    std::vector<int> find_all(std::string_view text, std::string_view pattern) const;

private:
    uint64_t base_;
    bool norm_;
};

} // namespace sinha::hashing
