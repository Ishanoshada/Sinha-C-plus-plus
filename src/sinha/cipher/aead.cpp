#include "sinha/cipher/aead.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

#include "sinha/core/constants.hpp"
#include "sinha/core/permutation.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/kdf/passwords.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::cipher {
namespace {

size_t out_max_size() {
    return std::min<size_t>(std::numeric_limits<size_t>::max(),
                            std::numeric_limits<uint32_t>::max());
}

Bytes iv_bytes() {
    Bytes iv(WRAP_IV, WRAP_IV + 13); // "SINHA-WRAP-v2"
    iv.resize(16, 0);
    return iv;
}

} // namespace

std::pair<Bytes, Bytes> wrap(const Bytes& key, const Bytes& nonce, const Bytes& ad,
                             const Bytes& data, bool decrypt) {
    if (key.size() != 32 || nonce.size() != 16)
        throw ValidationError("Wrap requires a 32-byte key and 16-byte nonce");
    if (ad.size() > std::numeric_limits<size_t>::max() - core::RATE)
        throw ValidationError("associated data too large");
    uint8_t state[64]{};
    std::memcpy(state, nonce.data(), 16);
    std::memcpy(state + 16, key.data(), 32);
    Bytes iv = iv_bytes();
    std::memcpy(state + 48, iv.data(), 16);
    core::p(state);
    core::xor_into(state, 32, key.data(), 32);

    Bytes adp;
    adp.reserve(ad.size() + 1 + (core::RATE - 1));
    adp = ad;
    adp.push_back(0x80);
    while (adp.size() % core::RATE) adp.push_back(0);
    for (size_t i = 0; i < adp.size(); i += core::RATE) {
        core::xor_into(state, 0, adp.data() + i, core::RATE);
        core::p(state);
    }
    state[63] ^= 1;

    if (data.size() > out_max_size()) throw ValidationError("data too large");
    Bytes out;
    out.reserve(data.size());
    size_t full = data.size() - (data.size() % core::RATE);
    for (size_t i = 0; i < full; i += core::RATE) {
        const uint8_t* block = data.data() + i;
        uint8_t encrypted[16];
        for (int j = 0; j < core::RATE; ++j) encrypted[j] = block[j] ^ state[j];
        out.insert(out.end(), encrypted, encrypted + core::RATE);
        std::memcpy(state, decrypt ? block : encrypted, core::RATE);
        core::p(state);
    }
    size_t size = data.size() - full;
    uint8_t tailEnc[16]{};
    for (size_t j = 0; j < size; ++j) tailEnc[j] = data[full + j] ^ state[j];
    out.insert(out.end(), tailEnc, tailEnc + size);
    if (size > 0)
        std::memcpy(state, decrypt ? data.data() + full : tailEnc, size);
    state[size] ^= 0x80;
    core::xor_into(state, 16, key.data(), 32);
    core::p(state);
    Bytes tag(16);
    for (int i = 0; i < 16; ++i) tag[static_cast<size_t>(i)] = state[48 + i] ^ key[static_cast<size_t>(16 + i)];
    return {out, tag};
}

size_t payload_len(size_t plaintext_length) {
    if (plaintext_length > std::numeric_limits<size_t>::max() - 4)
        throw ValidationError("plaintext too large");
    size_t payload = std::max<size_t>(MIN_PAYLOAD, core::padme(4 + plaintext_length));
    size_t pad = (3 - payload % 3) % 3;
    if (payload > std::numeric_limits<size_t>::max() - pad)
        throw ValidationError("plaintext too large");
    return payload + pad;
}

void check_cost(const std::optional<std::string>& password, int logn, int passes,
                bool unsafe_low_cost) {
    if (!password.has_value()) return;
    int minimum = unsafe_low_cost ? 8 : kdf::MIN_LOGN;
    if (!(minimum <= logn && logn <= kdf::MAX_LOGN && 1 <= passes && passes <= kdf::MAX_PASSES)) {
        throw ValidationError("KDF cost පරාසයෙන් පිටත: logn " + std::to_string(minimum) + ".." +
                              std::to_string(kdf::MAX_LOGN) + ", passes 1.." +
                              std::to_string(kdf::MAX_PASSES));
    }
}

Bytes secret(const std::optional<std::string>& password, const std::optional<std::string>& key,
             const Bytes& salt, int logn, int passes, bool enforce, bool allow_weak) {
    if (!password.has_value() && !key.has_value())
        throw ValidationError("password හෝ key (හෝ දෙකම) දෙන්න");
    std::optional<Bytes> keyfile;
    if (key.has_value()) keyfile = sinha::encoding::parse_key(*key);
    if (!password.has_value()) return *keyfile;
    if (!keyfile.has_value() && enforce && !allow_weak) {
        double bits = kdf::estimate_entropy(*password);
        if (bits < MIN_BITS)
            throw WeakPasswordError("Password එක දුර්වලයි (≈" + std::to_string(static_cast<long long>(bits)) +
                                    " bits < " + std::to_string(MIN_BITS) + ")");
    }
    Bytes derived = kdf::derive_key(Bytes(password->begin(), password->end()), salt, logn, passes);
    if (!keyfile.has_value()) return derived;
    Bytes combined = derived;
    combined.insert(combined.end(), keyfile->begin(), keyfile->end());
    return core::xof(combined, 32, core::DOM_DUAL);
}

Bytes ad_bytes(const std::optional<std::string>& password, const std::optional<std::string>& key,
               int logn, int passes, const Bytes& salt, const Bytes& nonce) {
    uint8_t mode = static_cast<uint8_t>((password.has_value() ? 1 : 0) + (key.has_value() ? 2 : 0));
    uint8_t costLog = 0, costPasses = 0;
    if (password.has_value()) {
        if (logn < 0 || logn > 255 || passes < 0 || passes > 255)
            throw ValidationError("KDF cost out of range");
        costLog = static_cast<uint8_t>(logn);
        costPasses = static_cast<uint8_t>(passes);
    }
    Bytes out;
    out.insert(out.end(), LABEL, LABEL + 8);
    out.push_back(mode);
    out.push_back(costLog);
    out.push_back(costPasses);
    out.insert(out.end(), salt.begin(), salt.end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    return out;
}

Config default_config() { return Config{}; }

std::string encrypt(std::string_view plaintext, const Config& cfg_in) {
    Config cfg = cfg_in;
    check_cost(cfg.password, cfg.logn, cfg.passes, cfg.unsafe_low_cost);
    if (plaintext.size() > out_max_size()) throw ValidationError("plaintext too large");
    Bytes data(plaintext.begin(), plaintext.end());
    Bytes salt = core::random_bytes(16);
    Bytes nonce = core::random_bytes(16);
    Bytes sec = secret(cfg.password, cfg.key, salt, cfg.logn, cfg.passes, true, cfg.allow_weak);
    size_t plen = payload_len(data.size());
    Bytes payload;
    payload.reserve(plen);
    core::append_u32be(payload, static_cast<uint32_t>(data.size()));
    payload.insert(payload.end(), data.begin(), data.end());
    payload.resize(plen, 0);
    Bytes ad = ad_bytes(cfg.password, cfg.key, cfg.logn, cfg.passes, salt, nonce);
    auto [ct, tag] = wrap(sec, nonce, ad, payload, false);
    Bytes raw;
    raw.reserve(16 + 16 + ct.size() + 16);
    raw.insert(raw.end(), salt.begin(), salt.end());
    raw.insert(raw.end(), nonce.begin(), nonce.end());
    raw.insert(raw.end(), ct.begin(), ct.end());
    raw.insert(raw.end(), tag.begin(), tag.end());
    return sinha::encoding::group(sinha::encoding::to_letters(raw), cfg.group);
}

std::string encrypt(const Bytes& plaintext, const Config& cfg) {
    return encrypt(std::string_view(reinterpret_cast<const char*>(plaintext.data()), plaintext.size()), cfg);
}

Bytes decrypt(std::string_view text, const Config& cfg_in) {
    Config cfg = cfg_in;
    check_cost(cfg.password, cfg.logn, cfg.passes, cfg.unsafe_low_cost);
    Bytes raw = sinha::encoding::from_letters(text);
    if (raw.size() < 48 + MIN_PAYLOAD) throw ValidationError("Sinha ciphertext එකක් නොවේ (දිග)");
    Bytes salt(raw.begin(), raw.begin() + 16);
    Bytes nonce(raw.begin() + 16, raw.begin() + 32);
    Bytes ct(raw.begin() + 32, raw.end() - core::TAG_LEN);
    Bytes tag(raw.end() - core::TAG_LEN, raw.end());
    Bytes sec = secret(cfg.password, cfg.key, salt, cfg.logn, cfg.passes, false, true);
    Bytes ad = ad_bytes(cfg.password, cfg.key, cfg.logn, cfg.passes, salt, nonce);
    auto [payload, expected] = wrap(sec, nonce, ad, ct, true);
    if (!core::constant_time_equal(tag, expected))
        throw CryptoError("Decryption fail - password/key/cost වැරදියි හෝ data වෙනස් කර ඇත");
    if (payload.size() < 4) throw CryptoError("Decryption fail - payload format වැරදියි");
    uint32_t size = (static_cast<uint32_t>(payload[0]) << 24) | (static_cast<uint32_t>(payload[1]) << 16) |
                    (static_cast<uint32_t>(payload[2]) << 8) | payload[3];
    uint64_t end = static_cast<uint64_t>(4) + static_cast<uint64_t>(size);
    if (end > payload.size() ||
        !core::all_zero(payload.data() + static_cast<size_t>(end),
                        payload.size() - static_cast<size_t>(end)) ||
        static_cast<uint64_t>(raw.size()) != 48ull + static_cast<uint64_t>(payload_len(size)))
        throw CryptoError("Decryption fail - payload format වැරදියි");
    return Bytes(payload.begin() + 4, payload.begin() + static_cast<std::ptrdiff_t>(end));
}

std::string decrypt_string(std::string_view text, const Config& cfg) {
    Bytes plain = decrypt(text, cfg);
    if (!sinha::util::utf8_valid(std::string_view(reinterpret_cast<const char*>(plain.data()), plain.size())))
        throw FormatError("invalid UTF-8");
    return std::string(plain.begin(), plain.end());
}

SinhaCipher::SinhaCipher(std::optional<std::string> password, const Config& cfg) : cfg_(cfg) {
    cfg_.password = std::move(password);
    if (cfg_.password.has_value()) {
        if (cfg_.logn == 0) cfg_.logn = kdf::MIN_LOGN;
        if (cfg_.passes == 0) cfg_.passes = 1;
        check_cost(cfg_.password, cfg_.logn, cfg_.passes, cfg_.unsafe_low_cost);
    }
}

Config SinhaCipher::config_for(int group_size) const {
    Config c = cfg_;
    c.group = group_size;
    return c;
}

std::string SinhaCipher::encrypt(std::string_view plaintext, int group_size) const {
    return sinha::cipher::encrypt(plaintext, config_for(group_size));
}
std::string SinhaCipher::encrypt(const Bytes& plaintext, int group_size) const {
    return sinha::cipher::encrypt(plaintext, config_for(group_size));
}
Bytes SinhaCipher::decrypt(std::string_view ciphertext) const {
    return sinha::cipher::decrypt(ciphertext, config_for(8));
}
std::string SinhaCipher::decrypt_string(std::string_view ciphertext) const {
    return sinha::cipher::decrypt_string(ciphertext, config_for(8));
}

} // namespace sinha::cipher
