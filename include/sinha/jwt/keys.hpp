#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/hashing/sponge_hash.hpp"
#include "sinha/jwt/json.hpp"

namespace sinha::jwt {

class KeyRing;

// One 256-bit master secret plus an optional public key id ("kid").
class SinhaKey {
public:
    // Construct from raw master secret (32 bytes). Throws InvalidKeyError.
    SinhaKey(const Bytes& master, std::optional<std::string> kid = std::nullopt);

    // Fresh random 256-bit key.
    static SinhaKey generate(std::optional<std::string> kid = std::nullopt);
    // Parse a 44-letter Sinhala key produced by sinha.generate_key().
    static SinhaKey from_sinha_key(std::string_view text, std::optional<std::string> kid = std::nullopt);
    // Use >= 32 bytes of high-entropy material (expanded via the sponge).
    static SinhaKey from_bytes(const Bytes& raw, std::optional<std::string> kid = std::nullopt);
    // Derive a key from a password with Sinha's memory-hard ROMix KDF.
    static SinhaKey from_password(std::string_view password, const Bytes& salt,
                                  int logn = 20, int passes = 1,
                                  std::optional<std::string> kid = std::nullopt,
                                  bool unsafe_low_cost = false);

    // Application-bound sub-key.
    SinhaKey derive(std::string_view context, std::optional<std::string> kid = std::nullopt) const;
    SinhaKey derive(const Bytes& context, std::optional<std::string> kid = std::nullopt) const;

    const std::optional<std::string>& kid() const noexcept { return kid_; }
    const Bytes& master() const noexcept { return master_; }
    const Bytes& mac_key() const noexcept { return mac_; }
    const Bytes& enc_key() const noexcept { return enc_; }

    // Keyed sponge-MAC state with `label` already absorbed (returns a copy).
    hashing::SinhaHash mac_prefix(std::string_view label) const;

    // Public, non-reversible 8-letter id.
    std::string fingerprint() const;
    std::string key_id() const;

    // Export as the standard 44-letter Sinhala key text (SECRET!).
    std::string to_sinha_key(int group = 11) const;

    std::string str() const;
    bool equal(const SinhaKey& other) const;
    bool operator==(const SinhaKey& other) const { return equal(other); }
    bool operator!=(const SinhaKey& other) const { return !equal(other); }

private:
    struct PrefixCache {
        std::mutex mu;
        std::vector<std::pair<std::string, hashing::SinhaHash>> entries;
    };
    Bytes master_;
    std::optional<std::string> kid_;
    Bytes mac_;
    Bytes enc_;
    std::shared_ptr<PrefixCache> prefix_cache_;
};

using KeyResolver = std::function<SinhaKey(const Json& header)>;

// KeyLike union: SinhaKey, KeyRing, Sinhala key text, raw key bytes or a
// header callback.
class KeySource {
public:
    enum class Kind { Empty, Key, Ring, Resolver };

    KeySource() = default;
    KeySource(const SinhaKey& key);
    KeySource(const std::string& text);
    KeySource(std::string_view text);
    KeySource(const char* text);
    KeySource(const Bytes& raw);
    KeySource(std::shared_ptr<KeyRing> ring);
    KeySource(KeyResolver resolver);

    Kind kind() const noexcept { return kind_; }

    // Turn into one SinhaKey for signing/encrypting (primary for rings).
    SinhaKey single() const;
    // Candidate verification keys for a parsed header (kid-aware).
    std::vector<SinhaKey> resolve(const Json& header) const;

private:
    Kind kind_ = Kind::Empty;
    std::optional<SinhaKey> key_;
    std::shared_ptr<KeyRing> ring_;
    KeyResolver resolver_;
};

// A set of keys addressed by kid with one primary signing key.
class KeyRing {
public:
    KeyRing() = default;

    // Returns the key id used.
    std::string add(const KeySource& key, bool primary = false);
    std::string add(const SinhaKey& key, bool primary = false) { return add(KeySource(key), primary); }

    void remove(const std::string& kid);
    void set_primary(const std::string& kid);

    // Throws InvalidKeyError when the ring is empty.
    SinhaKey primary() const;
    std::optional<SinhaKey> get(const std::string& kid) const;
    std::vector<SinhaKey> all() const;
    std::vector<std::string> kids() const;
    size_t size() const;
    bool contains(const std::string& kid) const;
    std::string str() const;

private:
    mutable std::mutex mutex_;
    std::vector<std::string> order_;
    std::vector<std::pair<std::string, SinhaKey>> keys_;
    std::optional<std::string> primary_;

    const SinhaKey* find_locked(const std::string& kid) const noexcept;
};

// Alias for SinhaKey::generate.
SinhaKey generate_key(std::optional<std::string> kid = std::nullopt);

// Coerce a KeyLike into one SinhaKey.
SinhaKey coerce_key(const KeySource& key);

// Candidate verification keys for a parsed header.
std::vector<SinhaKey> resolve_keys(const KeySource& key, const Json& header);

} // namespace sinha::jwt
