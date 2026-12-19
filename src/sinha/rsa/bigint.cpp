#include "sinha/rsa/bigint.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <limits>
#include <stdexcept>

#include "sinha/common.hpp"
#include "sinha/core/util.hpp"
#include "sinha/rsa/constants.hpp"

namespace sinha::bigint {
namespace {

constexpr uint64_t MASK32 = 0xFFFFFFFFULL;

} // namespace

BigInt::BigInt(uint64_t v) {
    while (v) {
        d.push_back(static_cast<uint32_t>(v & MASK32));
        v >>= 32;
    }
}

BigInt BigInt::from_bytes_be(const uint8_t* data, size_t len) {
    if (len > 0 && data == nullptr) throw ValidationError("BigInt::from_bytes_be: null input");
    BigInt out;
    while (len > 0 && *data == 0) { ++data; --len; }
    size_t nlimbs = (len + 3) / 4;
    out.d.assign(nlimbs, 0);
    for (size_t i = 0; i < len; ++i) {
        size_t pos = len - 1 - i;
        out.d[i / 4] |= static_cast<uint32_t>(data[pos]) << (8 * (i % 4));
    }
    out.trim();
    return out;
}

BigInt BigInt::from_bytes_be(const std::vector<uint8_t>& bytes) {
    return from_bytes_be(bytes.data(), bytes.size());
}

void BigInt::trim() {
    while (!d.empty() && d.back() == 0) d.pop_back();
}

size_t BigInt::bit_length() const {
    if (d.empty()) return 0;
    uint32_t top = d.back();
    size_t bits = (d.size() - 1) * 32;
    while (top) { ++bits; top >>= 1; }
    return bits;
}

bool BigInt::bit(size_t i) const {
    size_t limb = i / 32;
    if (limb >= d.size()) return false;
    return (d[limb] >> (i % 32)) & 1u;
}

uint32_t BigInt::mod_small(uint32_t m) const {
    uint64_t rem = 0;
    for (size_t i = d.size(); i-- > 0;) rem = ((rem << 32) | d[i]) % m;
    return static_cast<uint32_t>(rem);
}

std::vector<uint8_t> BigInt::to_bytes_be(size_t size) const {
    if (byte_length() > size) return {};
    std::vector<uint8_t> out(size, 0);
    for (size_t i = 0; i < size; ++i) {
        size_t limb = i / 4;
        if (limb < d.size()) out[size - 1 - i] = static_cast<uint8_t>(d[limb] >> (8 * (i % 4)));
    }
    return out;
}

std::vector<uint8_t> BigInt::to_bytes_be_min() const {
    if (is_zero()) return {0};
    return to_bytes_be(byte_length());
}

std::string BigInt::to_dec_string() const {
    if (is_zero()) return "0";
    BigInt v = *this;
    std::string out;
    std::vector<uint32_t> chunks;
    while (!v.is_zero()) {
        // Divide by 1e9.
        uint64_t rem = 0;
        for (size_t i = v.d.size(); i-- > 0;) {
            uint64_t cur = (rem << 32) | v.d[i];
            v.d[i] = static_cast<uint32_t>(cur / 1000000000ULL);
            rem = cur % 1000000000ULL;
        }
        v.trim();
        chunks.push_back(static_cast<uint32_t>(rem));
    }
    out = std::to_string(chunks.back());
    for (size_t i = chunks.size() - 1; i-- > 0;) {
        std::string s = std::to_string(chunks[i]);
        out += std::string(9 - s.size(), '0') + s;
    }
    return out;
}

int BigInt::cmp(const BigInt& o) const {
    if (d.size() != o.d.size()) return d.size() < o.d.size() ? -1 : 1;
    for (size_t i = d.size(); i-- > 0;) {
        if (d[i] != o.d[i]) return d[i] < o.d[i] ? -1 : 1;
    }
    return 0;
}

BigInt add(const BigInt& a, const BigInt& b) {
    BigInt r;
    size_t n = std::max(a.d.size(), b.d.size());
    r.d.resize(n + 1, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < n; ++i) {
        uint64_t av = i < a.d.size() ? a.d[i] : 0;
        uint64_t bv = i < b.d.size() ? b.d[i] : 0;
        uint64_t s = av + bv + carry;
        r.d[i] = static_cast<uint32_t>(s & MASK32);
        carry = s >> 32;
    }
    r.d[n] = static_cast<uint32_t>(carry);
    r.trim();
    return r;
}

BigInt sub(const BigInt& a, const BigInt& b) {
    if (a.cmp(b) < 0) throw std::logic_error("bigint sub underflow");
    BigInt r;
    r.d.resize(a.d.size(), 0);
    int64_t borrow = 0;
    for (size_t i = 0; i < a.d.size(); ++i) {
        int64_t av = a.d[i];
        int64_t bv = i < b.d.size() ? b.d[i] : 0;
        int64_t t = av - bv - borrow;
        if (t < 0) { t += (int64_t(1) << 32); borrow = 1; }
        else borrow = 0;
        r.d[i] = static_cast<uint32_t>(t);
    }
    r.trim();
    return r;
}

BigInt mul(const BigInt& a, const BigInt& b) {
    if (a.is_zero() || b.is_zero()) return BigInt();
    BigInt r;
    r.d.assign(a.d.size() + b.d.size(), 0);
    for (size_t i = 0; i < a.d.size(); ++i) {
        uint64_t carry = 0;
        uint64_t av = a.d[i];
        for (size_t j = 0; j < b.d.size(); ++j) {
            uint64_t cur = r.d[i + j] + av * b.d[j] + carry;
            r.d[i + j] = static_cast<uint32_t>(cur & MASK32);
            carry = cur >> 32;
        }
        size_t pos = i + b.d.size();
        while (carry) {
            uint64_t cur = r.d[pos] + carry;
            r.d[pos] = static_cast<uint32_t>(cur & MASK32);
            carry = cur >> 32;
            ++pos;
        }
    }
    r.trim();
    return r;
}

BigInt shl_bits(const BigInt& a, size_t bits) {
    if (a.is_zero() || bits == 0) return a;
    size_t limbs = bits / 32, rem = bits % 32;
    if (limbs > std::numeric_limits<size_t>::max() - a.d.size() - 1)
        throw ValidationError("BigInt shift too large");
    BigInt r;
    r.d.assign(a.d.size() + limbs + 1, 0);
    uint64_t carry = 0;
    for (size_t i = 0; i < a.d.size(); ++i) {
        uint64_t cur = (static_cast<uint64_t>(a.d[i]) << rem) | carry;
        r.d[i + limbs] = static_cast<uint32_t>(cur & MASK32);
        carry = cur >> 32;
    }
    r.d[a.d.size() + limbs] = static_cast<uint32_t>(carry);
    r.trim();
    return r;
}

BigInt shr_bits(const BigInt& a, size_t bits) {
    size_t limbs = bits / 32, rem = bits % 32;
    if (limbs >= a.d.size()) return BigInt();
    BigInt r;
    r.d.resize(a.d.size() - limbs, 0);
    for (size_t i = 0; i < r.d.size(); ++i) {
        uint64_t lo = a.d[i + limbs] >> rem;
        uint64_t hi = (rem && i + limbs + 1 < a.d.size()) ? (static_cast<uint64_t>(a.d[i + limbs + 1]) << (32 - rem)) : 0;
        r.d[i] = static_cast<uint32_t>(lo | hi);
    }
    r.trim();
    return r;
}

// Knuth Algorithm D, base 2^32.
void divmod(const BigInt& a, const BigInt& b, BigInt& q, BigInt& r) {
    if (b.is_zero()) throw std::domain_error("division by zero");
    if (a.cmp(b) < 0) { q = BigInt(); r = a; return; }
    if (b.d.size() == 1) {
        uint64_t divisor = b.d[0];
        q.d.assign(a.d.size(), 0);
        uint64_t rem = 0;
        for (size_t i = a.d.size(); i-- > 0;) {
            uint64_t cur = (rem << 32) | a.d[i];
            q.d[i] = static_cast<uint32_t>(cur / divisor);
            rem = cur % divisor;
        }
        q.trim();
        r = BigInt(rem);
        return;
    }
    size_t n = b.d.size();
    size_t m = a.d.size() - n;
    unsigned shift = 0;
    uint32_t top = b.d.back();
    while ((top & 0x80000000u) == 0) { top <<= 1; ++shift; }
    // Normalize v and u by shift bits.
    std::vector<uint32_t> vn(n, 0);
    if (shift == 0) {
        vn = b.d;
    } else {
        uint32_t carry = 0;
        for (size_t i = 0; i < n; ++i) {
            uint32_t cur = b.d[i];
            vn[i] = (cur << shift) | carry;
            carry = cur >> (32 - shift);
        }
    }
    std::vector<uint32_t> un(a.d.size() + 1, 0);
    if (shift == 0) {
        std::copy(a.d.begin(), a.d.end(), un.begin());
    } else {
        uint32_t carry = 0;
        for (size_t i = 0; i < a.d.size(); ++i) {
            uint32_t cur = a.d[i];
            un[i] = (cur << shift) | carry;
            carry = cur >> (32 - shift);
        }
        un[a.d.size()] = carry;
    }
    q.d.assign(m + 1, 0);
    for (size_t jj = m + 1; jj-- > 0;) {
        size_t j = jj;
        uint64_t num = (static_cast<uint64_t>(un[j + n]) << 32) | un[j + n - 1];
        uint64_t qhat = num / vn[n - 1];
        uint64_t rhat = num % vn[n - 1];
        while (qhat > MASK32 || qhat * vn[n - 2] > ((rhat << 32) | un[j + n - 2])) {
            --qhat;
            rhat += vn[n - 1];
            if (rhat > MASK32) break;
        }
        // Multiply and subtract (Knuth D4). All products fit in uint64.
        uint64_t k = 0;
        for (size_t i = 0; i < n; ++i) {
            uint64_t p = qhat * static_cast<uint64_t>(vn[i]);
            uint64_t pLo = p & MASK32;
            uint64_t pHi = p >> 32;
            uint64_t s = pLo + k;
            uint64_t sLo = s & MASK32;
            uint64_t sHi = pHi + (s >> 32);
            uint64_t ui = un[j + i];
            uint64_t borrow = ui < sLo ? 1 : 0;
            un[j + i] = static_cast<uint32_t>(ui - sLo);
            k = sHi + borrow;
        }
        bool negative = false;
        uint64_t top = un[j + n];
        if (top < k) {
            un[j + n] = static_cast<uint32_t>(top + (uint64_t(1) << 32) - k);
            negative = true;
        } else {
            un[j + n] = static_cast<uint32_t>(top - k);
        }
        if (negative) {
            // Add vn back.
            --qhat;
            uint64_t carry = 0;
            for (size_t i = 0; i < n; ++i) {
                uint64_t sum = static_cast<uint64_t>(un[j + i]) + vn[i] + carry;
                un[j + i] = static_cast<uint32_t>(sum & MASK32);
                carry = sum >> 32;
            }
            un[j + n] = static_cast<uint32_t>(un[j + n] + carry);
        }
        q.d[j] = static_cast<uint32_t>(qhat);
    }
    q.trim();
    // Denormalize remainder.
    std::vector<uint32_t> rn(n, 0);
    if (shift == 0) {
        for (size_t i = 0; i < n; ++i) rn[i] = un[i];
    } else {
        for (size_t i = 0; i < n; ++i) {
            uint32_t hi = (i + 1 < un.size()) ? un[i + 1] : 0;
            rn[i] = (un[i] >> shift) | (hi << (32 - shift));
        }
    }
    r.d = rn;
    r.trim();
}

BigInt mod(const BigInt& a, const BigInt& b) {
    BigInt q, r;
    divmod(a, b, q, r);
    return r;
}

BigInt gcd(BigInt a, BigInt b) {
    while (!b.is_zero()) {
        BigInt r = mod(a, b);
        a = b;
        b = r;
    }
    return a;
}

BigInt mod_inv(const BigInt& a_in, const BigInt& m) {
    if (m.is_zero()) throw std::runtime_error("mod_inv by zero");
    if (m == BigInt(1)) return BigInt();
    BigInt a = mod(a_in, m);
    if (a.is_zero()) throw std::runtime_error("not invertible");
    // Extended Euclidean algorithm with signed coefficients.
    BigInt old_r = a, r = m;
    // Coefficients can be negative; keep sign separately.
    struct SBig { BigInt mag; bool neg; };
    auto sadd = [](const SBig& x, const SBig& y) -> SBig {
        if (x.neg == y.neg) return {add(x.mag, y.mag), x.neg};
        int c = x.mag.cmp(y.mag);
        if (c == 0) return {BigInt(), false};
        if (c > 0) return {sub(x.mag, y.mag), x.neg};
        return {sub(y.mag, x.mag), y.neg};
    };
    SBig old_s{BigInt(1), false}, s{BigInt(), false};
    while (!r.is_zero()) {
        BigInt q, rem;
        divmod(old_r, r, q, rem);
        old_r = r;
        r = rem;
        SBig qs{mul(q, s.mag), s.neg};
        SBig next = sadd(old_s, {qs.mag, !qs.neg}); // old_s - q*s (neg of qs)
        // Handle zero magnitude sign cleanly.
        if (qs.mag.is_zero()) next = old_s;
        old_s = s;
        s = next;
    }
    if (!(old_r == BigInt(1))) throw std::runtime_error("not invertible");
    BigInt res = old_s.mag;
    if (old_s.neg && !res.is_zero()) res = sub(m, mod(res, m));
    else res = mod(res, m);
    return res;
}

namespace {

struct Mont {
    BigInt n;
    size_t k;
    uint32_t n0inv; // -n[0]^{-1} mod 2^32
    BigInt r2;      // R^2 mod n

    explicit Mont(const BigInt& modulus) : n(modulus), k(modulus.d.size()) {
        uint32_t x = 1;
        for (int i = 0; i < 6; ++i) x = x * (2u - n.d[0] * x);
        n0inv = static_cast<uint32_t>(0u - x);
        BigInt v(1);
        // R = 2^(32k) mod n; R^2 = 2^(64k) mod n by repeated doubling.
        for (size_t i = 0; i < 64 * k; ++i) {
            v = add(v, v);
            if (v.cmp(n) >= 0) v = sub(v, n);
        }
        r2 = v;
    }

    BigInt mont_mul(const BigInt& a, const BigInt& b) const {
        std::vector<uint32_t> t(2 * k + 2, 0);
        // product
        for (size_t i = 0; i < a.d.size() && i < k; ++i) {
            uint64_t carry = 0;
            uint64_t av = a.d[i];
            for (size_t j = 0; j < b.d.size() && j < k; ++j) {
                uint64_t cur = static_cast<uint64_t>(t[i + j]) + av * b.d[j] + carry;
                t[i + j] = static_cast<uint32_t>(cur & MASK32);
                carry = cur >> 32;
            }
            size_t pos = i + std::min(k, b.d.size());
            while (carry) {
                uint64_t cur = static_cast<uint64_t>(t[pos]) + carry;
                t[pos] = static_cast<uint32_t>(cur & MASK32);
                carry = cur >> 32;
                ++pos;
            }
        }
        // Montgomery reduction
        for (size_t i = 0; i < k; ++i) {
            uint32_t m = static_cast<uint32_t>(t[i] * n0inv);
            uint64_t carry = 0;
            for (size_t j = 0; j < k; ++j) {
                uint64_t cur = static_cast<uint64_t>(t[i + j]) + static_cast<uint64_t>(m) * n.d[j] + carry;
                t[i + j] = static_cast<uint32_t>(cur & MASK32);
                carry = cur >> 32;
            }
            size_t pos = i + k;
            while (carry) {
                uint64_t cur = static_cast<uint64_t>(t[pos]) + carry;
                t[pos] = static_cast<uint32_t>(cur & MASK32);
                carry = cur >> 32;
                ++pos;
            }
        }
        BigInt res;
        res.d.assign(t.begin() + static_cast<std::ptrdiff_t>(k), t.end());
        res.trim();
        if (res.cmp(n) >= 0) res = sub(res, n);
        return res;
    }
};

} // namespace

BigInt pow_mod(BigInt base, const BigInt& exp, const BigInt& modulus) {
    if (modulus.is_zero()) throw std::domain_error("pow_mod modulus zero");
    if (modulus == BigInt(1)) return BigInt();
    base = mod(base, modulus);
    if (exp.is_zero()) return BigInt(1);
    if (!modulus.is_odd()) {
        BigInt result(1);
        for (size_t i = exp.bit_length(); i-- > 0;) {
            result = mod(mul(result, result), modulus);
            if (exp.bit(i)) result = mod(mul(result, base), modulus);
        }
        return result;
    }
    Mont mont(modulus);
    BigInt oneM = mont.mont_mul(BigInt(1), mont.r2);
    BigInt baseM = mont.mont_mul(base, mont.r2);
    BigInt result = oneM;
    for (size_t i = exp.bit_length(); i-- > 0;) {
        result = mont.mont_mul(result, result);
        if (exp.bit(i)) result = mont.mont_mul(result, baseM);
    }
    return mont.mont_mul(result, BigInt(1));
}

BigInt rand_bits(size_t bits) {
    if (bits == 0) return BigInt();
    size_t nbytes = (bits + 7) / 8;
    Bytes buf = core::random_bytes(nbytes);
    BigInt v = BigInt::from_bytes_be(buf);
    size_t extra = nbytes * 8 - bits;
    if (extra) v = shr_bits(v, extra);
    return v;
}

BigInt rand_below(const BigInt& n) {
    if (n.is_zero()) throw std::domain_error("rand_below zero");
    if (n == BigInt(1)) return BigInt();
    size_t bits = n.bit_length();
    for (;;) {
        BigInt v = rand_bits(bits);
        if (v.cmp(n) < 0) return v;
    }
}

namespace {

const std::vector<uint32_t>& small_primes() {
    static const std::vector<uint32_t> primes = [] {
        std::vector<uint32_t> out;
        for (uint32_t p = 3; p < 2000; p += 2) {
            bool prime = true;
            for (uint32_t q = 3; q * q <= p; q += 2) {
                if (p % q == 0) { prime = false; break; }
            }
            if (prime) out.push_back(p);
        }
        return out;
    }();
    return primes;
}

} // namespace

bool is_probable_prime(const BigInt& n_in, int rounds) {
    if (rounds < 1) throw ValidationError("rounds must be >= 1");
    if (n_in.cmp(BigInt(2)) < 0) return false;
    if (!n_in.is_odd()) return n_in == BigInt(2);
    for (uint32_t p : small_primes()) {
        if (n_in == BigInt(p)) return true;
        if (n_in.mod_small(p) == 0) return false;
    }
    BigInt n_minus_1 = sub(n_in, BigInt(1));
    BigInt d = n_minus_1;
    int s = 0;
    while (!d.is_odd()) { d = shr_bits(d, 1); ++s; }
    BigInt n_minus_3 = sub(n_in, BigInt(3));
    for (int r = 0; r < rounds; ++r) {
        BigInt a = add(rand_below(n_minus_3), BigInt(2));
        BigInt x = pow_mod(a, d, n_in);
        if (x == BigInt(1) || x == n_minus_1) continue;
        bool witness = true;
        for (int i = 0; i < s - 1; ++i) {
            x = mod(mul(x, x), n_in);
            if (x == n_minus_1) { witness = false; break; }
        }
        if (witness) return false;
    }
    return true;
}

BigInt gen_prime(int bits) {
    if (bits < 2) throw ValidationError("bits must be >= 2");
    if (bits > 8192) throw ValidationError("bits is too large");
    for (;;) {
        BigInt c = rand_bits(static_cast<size_t>(bits));
        c.d.resize(static_cast<size_t>((bits + 31) / 32), 0);
        c.d[static_cast<size_t>((bits - 1) / 32)] |= 1u << ((bits - 1) % 32);
        c.d[static_cast<size_t>((bits - 2) / 32)] |= 1u << ((bits - 2) % 32);
        c.d[0] |= 1u;
        c.trim();
        BigInt p_minus_1 = sub(c, BigInt(1));
        if (p_minus_1.mod_small(rsa::E) == 0) continue;
        // gcd(p-1, E)==1 equivalent to p-1 not divisible by E (E prime).
        if (is_probable_prime(c, 40)) return c;
    }
}

} // namespace sinha::bigint
