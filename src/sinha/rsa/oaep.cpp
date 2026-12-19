#include "sinha/rsa/oaep.hpp"

#include <algorithm>

#include "sinha/core/constants.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/rsa/bigint.hpp"

namespace sinha::rsa {

Bytes oaep_encode(const Bytes& message, size_t k, const Bytes& label) {
    if (k > (size_t(1) << 20)) throw ValidationError("RSA key too large for OAEP");
    if (k < 2 * HLEN + 2 || message.size() > k - 2 * HLEN - 2)
        throw ValidationError("message too long for OAEP");
    Bytes db = core::xof(label.empty() ? nullptr : label.data(), label.size(), HLEN, D_LABEL);
    size_t zeros = k - message.size() - 2 * HLEN - 2;
    db.insert(db.end(), zeros, 0);
    db.push_back(0x01);
    db.insert(db.end(), message.begin(), message.end());
    Bytes seed = core::random_bytes(HLEN);
    Bytes mask_db = core::xof(seed.data(), seed.size(), db.size(), D_MASK);
    Bytes masked_db(db.size());
    for (size_t i = 0; i < db.size(); ++i) masked_db[i] = static_cast<uint8_t>(db[i] ^ mask_db[i]);
    Bytes mask_seed = core::xof(masked_db.data(), masked_db.size(), HLEN, D_MASK);
    Bytes masked_seed(HLEN);
    for (size_t i = 0; i < HLEN; ++i) masked_seed[i] = static_cast<uint8_t>(seed[i] ^ mask_seed[i]);
    Bytes out;
    out.reserve(k);
    out.push_back(0x00);
    out.insert(out.end(), masked_seed.begin(), masked_seed.end());
    out.insert(out.end(), masked_db.begin(), masked_db.end());
    return out;
}

std::optional<Bytes> oaep_decode(const Bytes& block, const Bytes& label) {
    if (block.size() > (size_t(1) << 20)) return std::nullopt;
    if (block.size() < 1 + 2 * HLEN) return std::nullopt;
    uint8_t first = block[0];
    const uint8_t* masked_seed = block.data() + 1;
    const uint8_t* masked_db = block.data() + 1 + HLEN;
    size_t mdb_len = block.size() - 1 - HLEN;
    Bytes mask_seed = core::xof(masked_db, mdb_len, HLEN, D_MASK);
    Bytes seed(HLEN);
    for (size_t i = 0; i < HLEN; ++i) seed[i] = static_cast<uint8_t>(masked_seed[i] ^ mask_seed[i]);
    Bytes mask_db = core::xof(seed.data(), seed.size(), mdb_len, D_MASK);
    Bytes db(mdb_len);
    for (size_t i = 0; i < mdb_len; ++i) db[i] = static_cast<uint8_t>(masked_db[i] ^ mask_db[i]);
    Bytes lhash = core::xof(label.empty() ? nullptr : label.data(), label.size(), HLEN, D_LABEL);
    bool ok = (first == 0) && core::constant_time_equal(db.data(), HLEN, lhash.data(), HLEN);
    size_t rest_len = mdb_len - HLEN;
    const uint8_t* rest = db.data() + HLEN;
    size_t index = 0;
    bool found = false;
    for (size_t i = 0; i < rest_len; ++i) {
        uint8_t byte = rest[i];
        bool is_one = (byte == 1) && !found;
        if (is_one) index = i;
        found = found || is_one;
        if (!found && byte != 0) ok = false;
    }
    if (!found) ok = false;
    if (!ok) return std::nullopt;
    return Bytes(rest + index + 1, rest + rest_len);
}

Bytes rsa_encrypt_key(const PublicKey& public_key, const Bytes& message, const Bytes& label) {
    Bytes block = oaep_encode(message, public_key.size, label);
    bigint::BigInt m = bigint::BigInt::from_bytes_be(block);
    bigint::BigInt c = bigint::pow_mod(m, bigint::BigInt(public_key.e), public_key.n);
    Bytes out = c.to_bytes_be(public_key.size);
    if (out.empty() && !c.is_zero()) throw RSAError("RSA encryption overflow");
    if (out.empty()) out.assign(public_key.size, 0);
    return out;
}

std::optional<Bytes> rsa_decrypt_key(const PrivateKey& private_key, const Bytes& ciphertext,
                                     const Bytes& label) {
    size_t size = private_key.pub.size;
    if (ciphertext.size() != size) return std::nullopt;
    bigint::BigInt value = bigint::BigInt::from_bytes_be(ciphertext);
    if (value >= private_key.pub.n) return std::nullopt;
    try {
        bigint::BigInt raw = private_key.raw(value);
        Bytes block = raw.to_bytes_be(size);
        if (block.empty() && !raw.is_zero()) return std::nullopt;
        if (block.empty()) block.assign(size, 0);
        return oaep_decode(block, label);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

} // namespace sinha::rsa
