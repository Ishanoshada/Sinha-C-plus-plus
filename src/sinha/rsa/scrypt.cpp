#include "sinha/rsa/scrypt.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace sinha::rsa {
namespace {

inline uint32_t rotr32(uint32_t v, int n) { return (v >> n) | (v << (32 - n)); }
inline uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

struct Sha256Ctx {
    uint32_t h[8];
    uint8_t buf[64];
    size_t buflen = 0;
    uint64_t total = 0;

    Sha256Ctx() {
        h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
    }

    static void compress(uint32_t state[8], const uint8_t block[64]) {
        static const uint32_t K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
            0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
            0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
            0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
            0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
            0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) | block[i * 4 + 3];
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], hh = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += hh;
    }

    void update(const uint8_t* data, size_t len) {
        if (len == 0) return;
        if (data == nullptr) throw ValidationError("sha256: null input buffer");
        if (len > std::numeric_limits<uint64_t>::max() - total)
            throw ValidationError("sha256: input too large");
        total += len;
        while (len > 0) {
            size_t take = std::min<size_t>(64 - buflen, len);
            std::memcpy(buf + buflen, data, take);
            buflen += take;
            data += take;
            len -= take;
            if (buflen == 64) {
                compress(h, buf);
                buflen = 0;
            }
        }
    }

    std::array<uint8_t, 32> finish() {
        if (total > std::numeric_limits<uint64_t>::max() / 8)
            throw ValidationError("sha256: input too large");
        uint64_t bitlen = total * 8;
        uint8_t pad[72] = {0x80};
        size_t padlen = (buflen < 56) ? (56 - buflen) : (120 - buflen);
        update(pad, padlen);
        uint8_t lenbuf[8];
        for (int i = 0; i < 8; ++i) lenbuf[7 - i] = static_cast<uint8_t>(bitlen >> (8 * i));
        update(lenbuf, 8);
        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 8; ++i) {
            out[i * 4] = static_cast<uint8_t>(h[i] >> 24);
            out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
            out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
            out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
        }
        return out;
    }
};

void salsa208(std::array<uint32_t, 16>& x) {
    std::array<uint32_t, 16> in = x;
    for (int i = 0; i < 4; ++i) {
        x[4] ^= rotl32(x[0] + x[12], 7);
        x[8] ^= rotl32(x[4] + x[0], 9);
        x[12] ^= rotl32(x[8] + x[4], 13);
        x[0] ^= rotl32(x[12] + x[8], 18);
        x[9] ^= rotl32(x[5] + x[1], 7);
        x[13] ^= rotl32(x[9] + x[5], 9);
        x[1] ^= rotl32(x[13] + x[9], 13);
        x[5] ^= rotl32(x[1] + x[13], 18);
        x[14] ^= rotl32(x[10] + x[6], 7);
        x[2] ^= rotl32(x[14] + x[10], 9);
        x[6] ^= rotl32(x[2] + x[14], 13);
        x[10] ^= rotl32(x[6] + x[2], 18);
        x[3] ^= rotl32(x[15] + x[11], 7);
        x[7] ^= rotl32(x[3] + x[15], 9);
        x[11] ^= rotl32(x[7] + x[3], 13);
        x[15] ^= rotl32(x[11] + x[7], 18);

        x[1] ^= rotl32(x[0] + x[3], 7);
        x[2] ^= rotl32(x[1] + x[0], 9);
        x[3] ^= rotl32(x[2] + x[1], 13);
        x[0] ^= rotl32(x[3] + x[2], 18);
        x[6] ^= rotl32(x[5] + x[4], 7);
        x[7] ^= rotl32(x[6] + x[5], 9);
        x[4] ^= rotl32(x[7] + x[6], 13);
        x[5] ^= rotl32(x[4] + x[7], 18);
        x[11] ^= rotl32(x[10] + x[9], 7);
        x[8] ^= rotl32(x[11] + x[10], 9);
        x[9] ^= rotl32(x[8] + x[11], 13);
        x[10] ^= rotl32(x[9] + x[8], 18);
        x[12] ^= rotl32(x[15] + x[14], 7);
        x[13] ^= rotl32(x[12] + x[15], 9);
        x[14] ^= rotl32(x[13] + x[12], 13);
        x[15] ^= rotl32(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) x[i] += in[i];
}

inline uint32_t load32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void store32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

inline uint64_t load64le(const uint8_t* p) {
    return static_cast<uint64_t>(load32le(p)) | (static_cast<uint64_t>(load32le(p + 4)) << 32);
}

void block_mix(const uint8_t* src, uint8_t* dst, int r) {
    std::array<uint32_t, 16> x{};
    const uint8_t* last = src + static_cast<size_t>(2 * r - 1) * 64;
    for (int i = 0; i < 16; ++i) x[i] = load32le(last + i * 4);
    for (int i = 0; i < 2 * r; ++i) {
        const uint8_t* block = src + static_cast<size_t>(i) * 64;
        for (int j = 0; j < 16; ++j) x[j] ^= load32le(block + j * 4);
        salsa208(x);
        size_t pos = (i % 2 == 0) ? static_cast<size_t>(i / 2) : static_cast<size_t>(r + i / 2);
        uint8_t* out = dst + pos * 64;
        for (int j = 0; j < 16; ++j) store32le(out + j * 4, x[j]);
    }
}

void smix(std::vector<uint8_t>& b, uint32_t n, int r) {
    size_t block_len = static_cast<size_t>(128) * r;
    std::vector<uint8_t> x(block_len);
    std::vector<uint8_t> y(block_len);
    std::memcpy(x.data(), b.data(), block_len);
    std::vector<uint8_t> v(static_cast<size_t>(n) * block_len);
    for (uint32_t i = 0; i < n; ++i) {
        std::memcpy(v.data() + static_cast<size_t>(i) * block_len, x.data(), block_len);
        block_mix(x.data(), y.data(), r);
        x.swap(y);
    }
    for (uint32_t i = 0; i < n; ++i) {
        uint64_t idx = load64le(x.data() + static_cast<size_t>(2 * r - 1) * 64) & (n - 1);
        const uint8_t* vj = v.data() + static_cast<size_t>(idx) * block_len;
        for (size_t k = 0; k < block_len; ++k) x[k] ^= vj[k];
        block_mix(x.data(), y.data(), r);
        x.swap(y);
    }
    std::memcpy(b.data(), x.data(), block_len);
}

} // namespace

std::vector<uint8_t> sha256(const uint8_t* data, size_t len) {
    Sha256Ctx ctx;
    ctx.update(data, len);
    auto out = ctx.finish();
    return std::vector<uint8_t>(out.begin(), out.end());
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t len) {
    std::vector<uint8_t> k = key;
    if (k.size() > 64) k = sha256(k.data(), k.size());
    k.resize(64, 0);
    std::vector<uint8_t> ipad(64), opad(64);
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(k[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(k[i] ^ 0x5c);
    }
    Sha256Ctx inner;
    inner.update(ipad.data(), 64);
    inner.update(data, len);
    auto inner_hash = inner.finish();
    Sha256Ctx outer;
    outer.update(opad.data(), 64);
    outer.update(inner_hash.data(), 32);
    auto out = outer.finish();
    return std::vector<uint8_t>(out.begin(), out.end());
}

std::vector<uint8_t> pbkdf2_sha256(const std::vector<uint8_t>& password, const std::vector<uint8_t>& salt,
                                   int iterations, size_t key_len) {
    constexpr int kMaxIterations = 10'000'000;
    constexpr size_t kMaxKeyLen = size_t(1) << 20; // 1 MiB
    if (iterations < 1 || iterations > kMaxIterations)
        throw ValidationError("PBKDF2 iterations out of range");
    if (key_len > kMaxKeyLen) throw ValidationError("PBKDF2 key length too large");
    if (key_len == 0) return {};
    if (salt.size() > std::numeric_limits<size_t>::max() - 4)
        throw ValidationError("PBKDF2 salt too large");
    std::vector<uint8_t> out;
    out.reserve(((key_len + 31) / 32) * 32);
    std::vector<uint8_t> msg(salt.size() + 4);
    std::memcpy(msg.data(), salt.data(), salt.size());
    for (uint32_t block = 1; out.size() < key_len; ++block) {
        if (block == 0) throw ValidationError("PBKDF2 output too large");
        msg[salt.size()] = static_cast<uint8_t>(block >> 24);
        msg[salt.size() + 1] = static_cast<uint8_t>(block >> 16);
        msg[salt.size() + 2] = static_cast<uint8_t>(block >> 8);
        msg[salt.size() + 3] = static_cast<uint8_t>(block);
        std::vector<uint8_t> u = hmac_sha256(password, msg.data(), msg.size());
        std::vector<uint8_t> t = u;
        for (int i = 1; i < iterations; ++i) {
            u = hmac_sha256(password, u.data(), u.size());
            for (size_t j = 0; j < t.size(); ++j) t[j] ^= u[j];
        }
        out.insert(out.end(), t.begin(), t.end());
    }
    out.resize(key_len);
    return out;
}

std::vector<uint8_t> scrypt_key(const std::vector<uint8_t>& password, const std::vector<uint8_t>& salt,
                                int log_n, int r, int p, size_t key_len) {
    // Keep parameters inside sane resource bounds: this routine derives keys
    // from untrusted sealed-key/token inputs and must not be a memory/CPU DoS.
    constexpr int kMaxLogN = 24;
    constexpr int kMaxR = 64;
    constexpr int kMaxP = 64;
    constexpr uint64_t kMaxMemory = uint64_t(1) << 30; // 1 GiB for V
    constexpr uint64_t kMaxB = uint64_t(1) << 23;      // 8 MiB for B
    constexpr size_t kMaxKeyLen = size_t(1) << 20;     // 1 MiB
    if (log_n < 1 || log_n > kMaxLogN) throw ValidationError("invalid scrypt logN");
    if (r <= 0 || r > kMaxR || p <= 0 || p > kMaxP)
        throw ValidationError("invalid scrypt parameters");
    if (key_len > kMaxKeyLen) throw ValidationError("invalid scrypt key length");
    uint32_t n = uint32_t(1) << log_n;
    uint64_t block_len = static_cast<uint64_t>(128) * static_cast<uint64_t>(r);
    uint64_t total_b = block_len * static_cast<uint64_t>(p);
    if (total_b > kMaxB) throw ValidationError("scrypt parameters too large");
    uint64_t memory = static_cast<uint64_t>(n) * block_len;
    if (memory > kMaxMemory) throw ValidationError("scrypt parameters require too much memory");
    // RFC 7914: p <= (2^32 - 1) / (128 * r)
    if (static_cast<uint64_t>(p) > 0xFFFFFFFFull / block_len)
        throw ValidationError("invalid scrypt parameters");
    std::vector<uint8_t> b = pbkdf2_sha256(password, salt, 1, static_cast<size_t>(total_b));
    size_t bl = static_cast<size_t>(block_len);
    std::vector<uint8_t> part(bl);
    for (int i = 0; i < p; ++i) {
        size_t off = static_cast<size_t>(i) * bl;
        std::memcpy(part.data(), b.data() + off, bl);
        smix(part, n, r);
        std::memcpy(b.data() + off, part.data(), bl);
    }
    return pbkdf2_sha256(password, b, 1, key_len);
}

} // namespace sinha::rsa
