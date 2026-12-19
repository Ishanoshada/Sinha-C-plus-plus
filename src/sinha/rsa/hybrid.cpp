#include "sinha/rsa/hybrid.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

#include "sinha/cipher/aead.hpp"
#include "sinha/core/constants.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/rsa/oaep.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::rsa {
namespace {

size_t pk_payload_len(size_t plaintext_length, size_t key_size) {
    constexpr size_t kMax = std::numeric_limits<size_t>::max();
    if (plaintext_length > kMax - 4 || key_size > kMax - 16 - core::TAG_LEN)
        throw ValidationError("plaintext too large");
    size_t payload = std::max<size_t>(cipher::MIN_PAYLOAD, core::padme(4 + plaintext_length));
    size_t fixed = key_size + 16 + core::TAG_LEN;
    if (payload > kMax - fixed) throw ValidationError("plaintext too large");
    size_t total = fixed + payload;
    size_t pad = (3 - total % 3) % 3;
    if (payload > kMax - pad) throw ValidationError("plaintext too large");
    return payload + pad;
}

std::string encrypt_data(const Bytes& data, const PublicKey& public_key, int group) {
    if (data.size() > std::numeric_limits<uint32_t>::max())
        throw ValidationError("plaintext too large");
    if (public_key.size == 0) throw RSAError("invalid public key");
    Bytes session_key = core::random_bytes(32);
    Bytes nonce = core::random_bytes(16);
    Bytes wire_label(WIRE, WIRE + std::strlen(WIRE));
    Bytes wrapped = rsa_encrypt_key(public_key, session_key, wire_label);
    size_t plen = pk_payload_len(data.size(), public_key.size);
    if (plen < 4 + data.size()) throw ValidationError("payload length overflow");
    Bytes payload;
    payload.reserve(plen);
    core::append_u32be(payload, static_cast<uint32_t>(data.size()));
    payload.insert(payload.end(), data.begin(), data.end());
    payload.resize(plen, 0);
    Bytes ad = wire_label;
    ad.insert(ad.end(), wrapped.begin(), wrapped.end());
    ad.insert(ad.end(), nonce.begin(), nonce.end());
    auto [ct, tag] = cipher::wrap(session_key, nonce, ad, payload, false);
    if (wrapped.size() > std::numeric_limits<size_t>::max() - nonce.size() - ct.size() - tag.size())
        throw ValidationError("ciphertext too large");
    Bytes raw;
    raw.reserve(wrapped.size() + nonce.size() + ct.size() + tag.size());
    raw.insert(raw.end(), wrapped.begin(), wrapped.end());
    raw.insert(raw.end(), nonce.begin(), nonce.end());
    raw.insert(raw.end(), ct.begin(), ct.end());
    raw.insert(raw.end(), tag.begin(), tag.end());
    return encoding::group(encoding::to_letters(raw), group);
}

} // namespace

std::string encrypt_pk(std::string_view plaintext, const PublicKey& public_key, int group) {
    Bytes data(plaintext.begin(), plaintext.end());
    return encrypt_data(data, public_key, group);
}

std::string encrypt_pk(const Bytes& plaintext, const PublicKey& public_key, int group) {
    return encrypt_data(plaintext, public_key, group);
}

Bytes decrypt_pk(std::string_view text, const PrivateKey& private_key) {
    const size_t size = private_key.pub.size;
    RSAError fail("Decryption fail");
    Bytes wire_label(WIRE, WIRE + std::strlen(WIRE));
    try {
        Bytes raw = encoding::from_letters(text);
        if (size == 0 || size > raw.size() ||
            raw.size() - size < 16 + cipher::MIN_PAYLOAD + core::TAG_LEN)
            throw fail;
        const size_t min_len = size + 16 + cipher::MIN_PAYLOAD + core::TAG_LEN;
        if (raw.size() < min_len) throw fail;
        Bytes wrapped(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(size));
        Bytes nonce(raw.begin() + static_cast<std::ptrdiff_t>(size),
                    raw.begin() + static_cast<std::ptrdiff_t>(size + 16));
        Bytes ct(raw.begin() + static_cast<std::ptrdiff_t>(size + 16), raw.end() - core::TAG_LEN);
        Bytes tag(raw.end() - core::TAG_LEN, raw.end());
        auto session_opt = rsa_decrypt_key(private_key, wrapped, wire_label);
        bool bad = !session_opt.has_value() || session_opt->size() != 32;
        Bytes session_key;
        if (bad) session_key = core::random_bytes(32);
        else session_key = *session_opt;
        Bytes ad = wire_label;
        ad.insert(ad.end(), wrapped.begin(), wrapped.end());
        ad.insert(ad.end(), nonce.begin(), nonce.end());
        auto [payload, expected] = cipher::wrap(session_key, nonce, ad, ct, true);
        if (bad || !core::constant_time_equal(tag, expected)) throw fail;
        if (payload.size() < 4) throw fail;
        uint32_t length = (static_cast<uint32_t>(payload[0]) << 24) | (static_cast<uint32_t>(payload[1]) << 16) |
                          (static_cast<uint32_t>(payload[2]) << 8) | payload[3];
        uint64_t end = static_cast<uint64_t>(4) + static_cast<uint64_t>(length);
        if (end > payload.size()) throw fail;
        for (size_t i = static_cast<size_t>(end); i < payload.size(); ++i)
            if (payload[i] != 0) throw fail;
        if (size > std::numeric_limits<size_t>::max() - 16 - core::TAG_LEN) throw fail;
        size_t expected_len = size + 16 + pk_payload_len(length, size) + core::TAG_LEN;
        if (raw.size() != expected_len) throw fail;
        return Bytes(payload.begin() + 4, payload.begin() + static_cast<std::ptrdiff_t>(end));
    } catch (const RSAError&) {
        throw;
    } catch (...) {
        throw fail;
    }
}

std::string decrypt_pk_string(std::string_view text, const PrivateKey& private_key) {
    Bytes plain = decrypt_pk(text, private_key);
    if (!sinha::util::utf8_valid(std::string_view(reinterpret_cast<const char*>(plain.data()), plain.size())))
        throw RSAError("Decryption fail");
    return std::string(plain.begin(), plain.end());
}

} // namespace sinha::rsa
