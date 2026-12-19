#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "sinha/common.hpp"

namespace sinha::hashing {

inline constexpr int HASH_LETTERS = 43;
inline constexpr uint64_t P61 = (uint64_t(1) << 61) - 1;

// Streaming sponge hash; domain 8 is hash and domain 9 is MAC.
class SinhaHash {
public:
    explicit SinhaHash(int domain = 8, bool normalize = true, const uint8_t* init_data = nullptr,
                       size_t init_len = 0);
    SinhaHash& update(ByteView data, size_t len);
    SinhaHash& update(const Bytes& data);
    // Strings are UTF-8 encoded and NFC-normalized when normalize=true.
    SinhaHash& update(std::string_view text);
    SinhaHash copy() const;
    Bytes digest(size_t nbytes = 32) const;
    std::string letters(int n = HASH_LETTERS, int group = 0, size_t nbytes = 0) const;

private:
    uint8_t st_[64]{};
    Bytes buf_;
    bool norm_;
    void absorb();
};

// Convert raw bytes to `count` Sinhala letters (zero-padding the last group).
std::string bytes_to_letters(const uint8_t* raw, size_t len, int count);
std::string bytes_to_letters(const Bytes& raw, int count);

std::string sinha_hash(std::string_view data, int letters = HASH_LETTERS, int group = 0,
                       bool normalize = true);
std::string sinha_hash(const Bytes& data, int letters = HASH_LETTERS, int group = 0,
                       bool normalize = true);
std::string fingerprint(std::string_view data, int letters = 8);
std::string fingerprint(const Bytes& data, int letters = 8);

// Sponge-based MAC. Key may be text or raw bytes; key bytes are not normalized.
std::string sinha_mac(std::string_view key, std::string_view data, int letters = 22);
std::string sinha_mac(std::string_view key, const Bytes& data, int letters = 22);
std::string sinha_mac(const Bytes& key, std::string_view data, int letters = 22);
std::string sinha_mac(const Bytes& key, const Bytes& data, int letters = 22);
std::string sinha_mac_bytes(const Bytes& key, const Bytes& data, int letters = 22);
bool mac_verify(const Bytes& key, const Bytes& data, std::string_view tag, int letters = 22);
bool mac_verify(std::string_view key, std::string_view data, std::string_view tag,
                int letters = 22);

} // namespace sinha::hashing
