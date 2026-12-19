#include "sinha/rsa/keys.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "sinha/cipher/aead.hpp"
#include "sinha/core/constants.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/hashing/sponge_hash.hpp"
#include "sinha/kdf/passwords.hpp"
#include "sinha/rsa/scrypt.hpp"

namespace sinha::rsa {
namespace {

constexpr const char* SEAL_TAG = "SKS1";
constexpr int SCRYPT_LOGN = 17;
constexpr int SCRYPT_MIN_LOGN = 15;
constexpr int SCRYPT_MAX_LOGN = 20;
constexpr int SCRYPT_R = 8;
// Upper bound on RSA modulus size accepted/generated. Keeps big-integer and
// primality operations bounded when importing hostile key blobs.
constexpr size_t MAX_RSA_BITS = 4096;
constexpr size_t MAX_KEY_INT_BYTES = MAX_RSA_BITS / 8;
constexpr size_t MAX_KEY_INT_COUNT = 16;

Bytes i2b(const bigint::BigInt& value) {
    Bytes raw = value.to_bytes_be_min();
    if (static_cast<size_t>(raw.size()) > 65535) throw ValidationError("integer too large for key blob");
    Bytes out;
    out.reserve(2 + raw.size());
    out.push_back(static_cast<uint8_t>(raw.size() >> 8));
    out.push_back(static_cast<uint8_t>(raw.size()));
    out.insert(out.end(), raw.begin(), raw.end());
    return out;
}

Bytes pack_key(const char* tag, const std::vector<bigint::BigInt>& ints) {
    Bytes body(tag, tag + std::strlen(tag));
    for (const auto& v : ints) {
        Bytes enc = i2b(v);
        body.insert(body.end(), enc.begin(), enc.end());
    }
    Bytes raw;
    if (body.size() > std::numeric_limits<uint32_t>::max())
        throw ValidationError("key blob too large");
    raw.reserve(4 + body.size() + 4 + 3);
    core::append_u32be(raw, static_cast<uint32_t>(body.size()));
    raw.insert(raw.end(), body.begin(), body.end());
    Bytes check = core::xof(body, 4, D_KEYCHK);
    raw.insert(raw.end(), check.begin(), check.end());
    while (raw.size() % 3) raw.push_back(0);
    return raw;
}

std::vector<bigint::BigInt> unpack_key(const Bytes& raw, const char* tag) {
    const std::string fail = "Key එක වැරදියි (format/checksum)";
    if (raw.size() < 4) throw ValidationError(fail);
    uint32_t length = (static_cast<uint32_t>(raw[0]) << 24) | (static_cast<uint32_t>(raw[1]) << 16) |
                      (static_cast<uint32_t>(raw[2]) << 8) | raw[3];
    if (static_cast<uint64_t>(4) + length + 4 > raw.size()) throw ValidationError(fail);
    Bytes body(raw.begin() + 4, raw.begin() + 4 + static_cast<std::ptrdiff_t>(length));
    for (uint64_t i = 4ull + length + 4ull; i < raw.size(); ++i)
        if (raw[i] != 0) throw ValidationError(fail);
    Bytes check(raw.begin() + 4 + static_cast<std::ptrdiff_t>(length),
                raw.begin() + 8 + static_cast<std::ptrdiff_t>(length));
    Bytes expected = core::xof(body, 4, D_KEYCHK);
    if (!core::constant_time_equal(check, expected)) throw ValidationError(fail);
    size_t tlen = std::strlen(tag);
    if (body.size() < tlen || std::memcmp(body.data(), tag, tlen) != 0) throw ValidationError(fail);
    std::vector<bigint::BigInt> ints;
    size_t i = tlen;
    while (i < body.size()) {
        if (ints.size() >= MAX_KEY_INT_COUNT) throw ValidationError(fail);
        if (i + 2 > body.size()) throw ValidationError(fail);
        size_t size = (static_cast<size_t>(body[i]) << 8) | body[i + 1];
        i += 2;
        if (size > MAX_KEY_INT_BYTES) throw ValidationError("key integer too large");
        if (i + size > body.size()) throw ValidationError(fail);
        ints.push_back(bigint::BigInt::from_bytes_be(body.data() + i, size));
        i += size;
    }
    return ints;
}

void check_scrypt_logn(int log_n) {
    if (log_n < SCRYPT_MIN_LOGN || log_n > SCRYPT_MAX_LOGN)
        throw ValidationError("scrypt logn must be 15.." + std::to_string(SCRYPT_MAX_LOGN));
}

std::string resolve_kdf(const std::string& kdf) {
    if (kdf.empty() || kdf == "auto") return "scrypt";
    if (kdf != "scrypt" && kdf != "sinha") throw ValidationError("kdf must be 'auto', 'scrypt' or 'sinha'");
    return kdf;
}

Bytes seal_scrypt(Bytes raw, const std::string& password, int log_n, bool allow_weak) {
    check_scrypt_logn(log_n);
    if (!allow_weak) {
        double bits = kdf::estimate_entropy(password);
        if (bits < cipher::MIN_BITS)
            throw WeakPasswordError("Password එක දුර්වලයි (≈" +
                                    std::to_string(static_cast<long long>(bits)) + " bits < " +
                                    std::to_string(cipher::MIN_BITS) + "). generate_passphrase() භාවිතා කරන්න.");
    }
    Bytes head(SEAL_TAG, SEAL_TAG + 4);
    head.push_back(static_cast<uint8_t>(log_n));
    Bytes salt = core::random_bytes(16);
    Bytes nonce = core::random_bytes(16);
    if (raw.size() > std::numeric_limits<size_t>::max() - 64)
        throw ValidationError("key blob too large");
    while ((head.size() + 32 + raw.size() + core::TAG_LEN) % 3) raw.push_back(0);
    Bytes pw(password.begin(), password.end());
    Bytes key = scrypt_key(pw, salt, log_n, SCRYPT_R, 1, 32);
    Bytes ad = head;
    ad.insert(ad.end(), salt.begin(), salt.end());
    ad.insert(ad.end(), nonce.begin(), nonce.end());
    auto [ct, tag] = cipher::wrap(key, nonce, ad, raw, false);
    Bytes out = ad;
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

Bytes unseal_scrypt(const Bytes& blob, const std::string& password) {
    if (blob.size() < 5 + 32 + core::TAG_LEN + 3) throw ValidationError("Private key එක වැරදියි");
    if (std::memcmp(blob.data(), SEAL_TAG, 4) != 0) throw ValidationError("Private key එක වැරදියි");
    Bytes head(blob.begin(), blob.begin() + 5);
    Bytes salt(blob.begin() + 5, blob.begin() + 21);
    Bytes nonce(blob.begin() + 21, blob.begin() + 37);
    Bytes ct(blob.begin() + 37, blob.end() - core::TAG_LEN);
    Bytes tag(blob.end() - core::TAG_LEN, blob.end());
    int log_n = head[4];
    check_scrypt_logn(log_n);
    Bytes pw(password.begin(), password.end());
    Bytes key = scrypt_key(pw, salt, log_n, SCRYPT_R, 1, 32);
    Bytes ad = head;
    ad.insert(ad.end(), salt.begin(), salt.end());
    ad.insert(ad.end(), nonce.begin(), nonce.end());
    auto [plain, expected] = cipher::wrap(key, nonce, ad, ct, true);
    if (!core::constant_time_equal(tag, expected))
        throw ValidationError("Decryption fail - password වැරදියි හෝ key file වෙනස් කර ඇත");
    return plain;
}

} // namespace

PublicKey::PublicKey(const bigint::BigInt& modulus, uint32_t exponent)
    : n(modulus), e(exponent), size((modulus.bit_length() + 7) / 8) {}

std::string PublicKey::str() const {
    return "<SinhaRSA PublicKey " + std::to_string(bits()) + " bits>";
}

std::string PrivateKey::str() const {
    return "<SinhaRSA PrivateKey " + std::to_string(pub.bits()) + " bits (secret hidden)>";
}

PrivateKey new_private_key(bigint::BigInt p, bigint::BigInt q, uint32_t e) {
    if (e < 3 || (e & 1u) == 0) throw RSAError("invalid RSA public exponent");
    if (p <= bigint::BigInt(1) || q <= bigint::BigInt(1))
        throw RSAError("invalid RSA primes");
    if (p == q) throw RSAError("p and q must be distinct");
    if (!p.is_odd() || !q.is_odd()) throw RSAError("RSA primes must be odd");
    if (p.bit_length() > MAX_RSA_BITS || q.bit_length() > MAX_RSA_BITS ||
        p.bit_length() + q.bit_length() > MAX_RSA_BITS + 1)
        throw RSAError("RSA key size out of range");
    if (p < q) std::swap(p, q);
    bigint::BigInt p_minus_1 = bigint::sub(p, bigint::BigInt(1));
    bigint::BigInt q_minus_1 = bigint::sub(q, bigint::BigInt(1));
    bigint::BigInt g = bigint::gcd(p_minus_1, q_minus_1);
    if (g.is_zero()) throw RSAError("invalid RSA primes");
    bigint::BigInt lam = bigint::mul(p_minus_1, q_minus_1);
    bigint::BigInt tmpq, tmpr;
    bigint::divmod(lam, g, tmpq, tmpr);
    lam = tmpq;
    if (lam.is_zero()) throw RSAError("invalid RSA primes");
    bigint::BigInt d;
    try {
        d = bigint::mod_inv(bigint::BigInt(e), lam);
    } catch (const std::exception&) {
        throw RSAError("e is not invertible modulo lambda(n)");
    }
    // Throw away malformed lambda edge cases cleanly.
    PrivateKey key;
    key.p = p;
    key.q = q;
    key.d = d;
    key.dp = bigint::mod(d, p_minus_1);
    key.dq = bigint::mod(d, q_minus_1);
    try {
        key.qinv = bigint::mod_inv(q, p);
    } catch (const std::exception&) {
        throw RSAError("q is not invertible modulo p");
    }
    key.pub = PublicKey(bigint::mul(p, q), e);
    return key;
}

bigint::BigInt PrivateKey::raw(const bigint::BigInt& c) const {
    const bigint::BigInt& n = pub.n;
    if (pub.size == 0 || n.is_zero()) throw RSAError("invalid private key");
    bigint::BigInt r;
    for (;;) {
        r = bigint::rand_bits(pub.size * 8);
        // rand_bits may exceed n; reduce then check.
        if (r >= n) r = bigint::mod(r, n);
        if (r > bigint::BigInt(1) && bigint::gcd(r, n) == bigint::BigInt(1)) break;
    }
    bigint::BigInt re = bigint::pow_mod(r, bigint::BigInt(pub.e), n);
    bigint::BigInt blinded = bigint::mod(bigint::mul(c, re), n);
    bigint::BigInt m1 = bigint::pow_mod(bigint::mod(blinded, p), dp, p);
    bigint::BigInt m2 = bigint::pow_mod(bigint::mod(blinded, q), dq, q);
    bigint::BigInt raw_diff = (m1 >= m2) ? bigint::sub(m1, m2) : bigint::sub(p, bigint::sub(m2, m1));
    bigint::BigInt h = bigint::mod(bigint::mul(qinv, raw_diff), p);
    bigint::BigInt m = bigint::mod(bigint::add(bigint::mul(h, q), m2), n);
    bigint::BigInt check = bigint::pow_mod(m, bigint::BigInt(pub.e), n);
    if (check != blinded) throw RSAError("internal fault");
    bigint::BigInt rinv;
    try {
        rinv = bigint::mod_inv(r, n);
    } catch (const std::exception&) {
        throw RSAError("internal fault");
    }
    return bigint::mod(bigint::mul(m, rinv), n);
}

std::pair<PublicKey, PrivateKey> generate_keypair(int bits, bool unsafe_small) {
    if (bits <= 0 || bits % 16 != 0) throw ValidationError("bits must be a multiple of 16");
    if (static_cast<size_t>(bits) > MAX_RSA_BITS)
        throw ValidationError("bits must be <= " + std::to_string(MAX_RSA_BITS));
    if (bits < HARD_MIN_BITS || (bits < MIN_BITS && !unsafe_small))
        throw ValidationError("bits must be >= " + std::to_string(MIN_BITS) +
                              " (unsafe_small=True allows >= " + std::to_string(HARD_MIN_BITS) + ", tests only)");
    int half = bits / 2;
    for (;;) {
        bigint::BigInt p = bigint::gen_prime(half);
        bigint::BigInt q = bigint::gen_prime(half);
        if (p == q) continue;
        bigint::BigInt diff = bigint::sub(p > q ? p : q, p > q ? q : p);
        if (diff.bit_length() + 100 > static_cast<size_t>(half)) {
            PrivateKey priv = new_private_key(p, q, E);
            return {priv.pub, priv};
        }
    }
}

std::pair<PublicKey, PrivateKey> generate_keypair_default() { return generate_keypair(MIN_BITS, false); }

Bytes pack_public(const PublicKey& public_key) {
    return pack_key("SPUB1", {public_key.n, bigint::BigInt(public_key.e)});
}

Bytes pack_private(const PrivateKey& private_key) {
    return pack_key("SPRV1", {private_key.p, private_key.q});
}

std::string export_public(const PublicKey& public_key, int group) {
    return encoding::group(encoding::to_letters(pack_public(public_key)), group);
}

PublicKey import_public(std::string_view text) {
    Bytes raw = encoding::from_letters(text);
    auto ints = unpack_key(raw, "SPUB1");
    if (ints.size() != 2) throw ValidationError("Public key එක වැරදියි");
    const bigint::BigInt& n = ints[0];
    const bigint::BigInt& e = ints[1];
    if (e != bigint::BigInt(E) || n.bit_length() % 16 != 0 ||
        n.bit_length() < static_cast<size_t>(HARD_MIN_BITS) ||
        n.bit_length() > MAX_RSA_BITS || !n.is_odd())
        throw ValidationError("Public key එක වැරදියි");
    return PublicKey(n, E);
}

std::string export_private(const PrivateKey& private_key, std::optional<std::string> password,
                           const ExportPrivateConfig& cfg_in) {
    ExportPrivateConfig cfg = cfg_in;
    if (cfg.kdf.empty()) cfg.kdf = "auto";
    if (cfg.scrypt_logn == 0) cfg.scrypt_logn = SCRYPT_LOGN;
    if (cfg.logn == 0) cfg.logn = 20;
    if (cfg.passes == 0) cfg.passes = 1;
    Bytes raw = pack_private(private_key);
    if (!password.has_value()) return encoding::group(encoding::to_letters(raw), cfg.group);
    std::string resolved = resolve_kdf(cfg.kdf);
    if (resolved == "scrypt") {
        Bytes sealed = seal_scrypt(raw, *password, cfg.scrypt_logn, cfg.allow_weak);
        return encoding::group(encoding::to_letters(sealed), cfg.group);
    }
    cipher::Config cc;
    cc.password = *password;
    cc.logn = cfg.logn;
    cc.passes = cfg.passes;
    cc.group = cfg.group;
    cc.allow_weak = cfg.allow_weak;
    cc.unsafe_low_cost = cfg.unsafe_low_cost;
    return cipher::encrypt(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()), cc);
}

PrivateKey import_private(std::string_view text, std::optional<std::string> password,
                          const ImportPrivateConfig& cfg_in) {
    ImportPrivateConfig cfg = cfg_in;
    if (cfg.kdf.empty()) cfg.kdf = "auto";
    if (cfg.logn == 0) cfg.logn = 20;
    if (cfg.passes == 0) cfg.passes = 1;
    if (cfg.kdf != "auto" && cfg.kdf != "scrypt" && cfg.kdf != "sinha")
        throw ValidationError("kdf must be 'auto', 'scrypt' or 'sinha'");
    Bytes blob = encoding::from_letters(text);
    bool sealed = blob.size() >= 4 && std::memcmp(blob.data(), SEAL_TAG, 4) == 0;
    Bytes raw;
    if (!password.has_value()) {
        if (sealed) throw ValidationError("Private key එක password-protected (password දෙන්න)");
        raw = blob;
    } else if (cfg.kdf == "scrypt" || (cfg.kdf == "auto" && sealed)) {
        raw = unseal_scrypt(blob, *password);
    } else {
        if (cfg.kdf == "auto") {
            try {
                (void)unpack_key(blob, "SPRV1");
            } catch (const Error&) {
                throw ValidationError(
                    "scrypt-sealed key එකක් නොවේ (header වැරදියි / file වෙනස් වී ඇත). "
                    "Sinha ROMix වලින් seal කළ key එකක් නම් kdf='sinha' (--kdf sinha) සහ "
                    "එම logn/passes දෙන්න.");
            }
            throw ValidationError("Key file එක password-protected නොවේ (-p ඉවත් කරන්න)");
        }
        cipher::Config cc;
        cc.password = *password;
        cc.logn = cfg.logn;
        cc.passes = cfg.passes;
        cc.unsafe_low_cost = cfg.unsafe_low_cost;
        raw = cipher::decrypt(text, cc);
    }
    auto ints = unpack_key(raw, "SPRV1");
    if (ints.size() != 2) throw ValidationError("Private key එක වැරදියි");
    const bigint::BigInt& p = ints[0];
    const bigint::BigInt& q = ints[1];
    bool basic_bad = (p == q) || p <= bigint::BigInt(1) || q <= bigint::BigInt(1) ||
                     p.bit_length() > MAX_RSA_BITS || q.bit_length() > MAX_RSA_BITS;
    size_t bits = basic_bad ? 0 : bigint::mul(p, q).bit_length();
    bool bad = basic_bad || bits % 16 != 0 || bits < static_cast<size_t>(HARD_MIN_BITS) ||
               bits > MAX_RSA_BITS ||
               bigint::gcd(bigint::sub(p, bigint::BigInt(1)), bigint::BigInt(E)) != bigint::BigInt(1) ||
               bigint::gcd(bigint::sub(q, bigint::BigInt(1)), bigint::BigInt(E)) != bigint::BigInt(1) ||
               !bigint::is_probable_prime(p, 8) || !bigint::is_probable_prime(q, 8);
    if (bad) throw ValidationError("Private key එක වැරදියි");
    return new_private_key(p, q, E);
}

std::string key_fingerprint(const PublicKey& public_key, int letters, int group) {
    return hashing::sinha_hash(pack_public(public_key), letters, group, false);
}

} // namespace sinha::rsa
