#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "sinha/common.hpp"
#include "sinha/kdf/romix.hpp"

namespace sinha::cipher {

inline constexpr const char* LABEL = "SINHA3.1";
inline constexpr int MIN_BITS = 64;
inline constexpr size_t MIN_PAYLOAD = 64;
inline constexpr const char* WRAP_IV = "SINHA-WRAP-v2";

// Duplex AEAD core: encrypt or decrypt data with ad, 32-byte key, 16-byte nonce.
std::pair<Bytes, Bytes> wrap(const Bytes& key, const Bytes& nonce, const Bytes& ad,
                             const Bytes& data, bool decrypt);

size_t payload_len(size_t plaintext_length);

void check_cost(const std::optional<std::string>& password, int logn, int passes,
                bool unsafe_low_cost);

Bytes secret(const std::optional<std::string>& password, const std::optional<std::string>& key,
             const Bytes& salt, int logn, int passes, bool enforce, bool allow_weak);

Bytes ad_bytes(const std::optional<std::string>& password, const std::optional<std::string>& key,
               int logn, int passes, const Bytes& salt, const Bytes& nonce);

struct Config {
    std::optional<std::string> password;
    std::optional<std::string> key;
    int logn = kdf::MIN_LOGN;
    int passes = 1;
    int group = 8;
    bool allow_weak = false;
    bool unsafe_low_cost = false;
};

Config default_config();

std::string encrypt(std::string_view plaintext, const Config& cfg = Config{});
std::string encrypt(const Bytes& plaintext, const Config& cfg = Config{});
Bytes decrypt(std::string_view text, const Config& cfg = Config{});
std::string decrypt_string(std::string_view text, const Config& cfg = Config{});

// Reusable credential holder mirroring sinha.cipher.SinhaCipher.
class SinhaCipher {
public:
    explicit SinhaCipher(std::optional<std::string> password, const Config& cfg = Config{});
    std::string encrypt(std::string_view plaintext, int group = 8) const;
    std::string encrypt(const Bytes& plaintext, int group = 8) const;
    Bytes decrypt(std::string_view ciphertext) const;
    std::string decrypt_string(std::string_view ciphertext) const;

private:
    Config cfg_;
    Config config_for(int group) const;
};

} // namespace sinha::cipher
