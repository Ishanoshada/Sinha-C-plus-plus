#include "sinha/rsa/pss.hpp"

#include <cstring>
#include <limits>

#include "sinha/core/constants.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/rsa/bigint.hpp"

namespace sinha::rsa {
namespace {

Bytes message_hash(const Bytes& message) { return core::xof(message, HLEN, D_MSG); }

} // namespace

std::string sign(std::string_view message, const PrivateKey& private_key, int group) {
    Bytes data(message.begin(), message.end());
    return sign(data, private_key, group);
}

std::string sign(const Bytes& message, const PrivateKey& private_key, int group) {
    const PublicKey& pub = private_key.pub;
    size_t em_len = pub.size;
    if (em_len == 0 || em_len > (size_t(1) << 20)) throw RSAError("invalid RSA key size");
    if (em_len < SALT_LEN + HLEN + 2) throw RSAError("key too small for PSS");
    Bytes mh = message_hash(message);
    Bytes salt = core::random_bytes(SALT_LEN);
    Bytes h_in(8, 0);
    h_in.insert(h_in.end(), mh.begin(), mh.end());
    h_in.insert(h_in.end(), salt.begin(), salt.end());
    Bytes h = core::xof(h_in, HLEN, D_PSS);
    size_t zeros = em_len - SALT_LEN - HLEN - 2;
    Bytes db(zeros, 0);
    db.push_back(0x01);
    db.insert(db.end(), salt.begin(), salt.end());
    Bytes mask = core::xof(h.data(), h.size(), db.size(), D_MASK);
    for (size_t i = 0; i < db.size(); ++i) db[i] = static_cast<uint8_t>(db[i] ^ mask[i]);
    db[0] &= 0x7F;
    Bytes block = db;
    block.insert(block.end(), h.begin(), h.end());
    block.push_back(0xbc);
    bigint::BigInt sig_int = private_key.raw(bigint::BigInt::from_bytes_be(block));
    Bytes sig = sig_int.to_bytes_be(pub.size);
    if (sig.empty() && !sig_int.is_zero()) throw RSAError("signature overflow");
    if (sig.empty()) sig.assign(pub.size, 0);
    while (sig.size() % 3) sig.push_back(0);
    return encoding::group(encoding::to_letters(sig), group);
}

bool verify(std::string_view message, std::string_view signature, const PublicKey& public_key) noexcept {
    try {
        Bytes data(message.begin(), message.end());
        return verify(data, signature, public_key);
    } catch (...) {
        return false;
    }
}

bool verify(const Bytes& message, std::string_view signature, const PublicKey& public_key) noexcept {
    try {
        size_t k = public_key.size;
        if (k == 0 || k > (size_t(1) << 20) || k < SALT_LEN + HLEN + 2) return false;
        size_t pad = (3 - k % 3) % 3;
        if (k > std::numeric_limits<size_t>::max() - pad) return false;
        size_t padded_len = k + pad;
        if (signature.size() > padded_len * 8 + 64) return false;
        Bytes raw = encoding::from_letters(signature);
        if (raw.size() != padded_len) return false;
        for (size_t i = k; i < raw.size(); ++i)
            if (raw[i] != 0) return false;
        bigint::BigInt value = bigint::BigInt::from_bytes_be(raw.data(), k);
        if (value >= public_key.n) return false;
        bigint::BigInt block_int = bigint::pow_mod(value, bigint::BigInt(public_key.e), public_key.n);
        Bytes block = block_int.to_bytes_be(k);
        if (block.empty() && !block_int.is_zero()) return false;
        if (block.empty()) block.assign(k, 0);
        if (block[k - 1] != 0xbc || (block[0] & 0x80) != 0) return false;
        size_t mlen = k - HLEN - 1;
        Bytes masked(block.begin(), block.begin() + static_cast<std::ptrdiff_t>(mlen));
        Bytes h(block.begin() + static_cast<std::ptrdiff_t>(k - HLEN - 1),
                block.begin() + static_cast<std::ptrdiff_t>(k - 1));
        Bytes mask = core::xof(h.data(), h.size(), masked.size(), D_MASK);
        for (size_t i = 0; i < masked.size(); ++i) masked[i] = static_cast<uint8_t>(masked[i] ^ mask[i]);
        masked[0] &= 0x7F;
        size_t zeros = k - SALT_LEN - HLEN - 2;
        for (size_t i = 0; i < zeros; ++i)
            if (masked[i] != 0) return false;
        if (masked[zeros] != 1) return false;
        Bytes salt(masked.begin() + static_cast<std::ptrdiff_t>(zeros + 1), masked.end());
        Bytes mh = message_hash(message);
        Bytes input(8, 0);
        input.insert(input.end(), mh.begin(), mh.end());
        input.insert(input.end(), salt.begin(), salt.end());
        Bytes expected = core::xof(input, HLEN, D_PSS);
        return core::constant_time_equal(h, expected);
    } catch (...) {
        return false;
    }
}

} // namespace sinha::rsa
