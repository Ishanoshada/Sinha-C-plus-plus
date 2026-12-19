#include "sinha/hashing/rolling.hpp"

#include <limits>

#include "sinha/core/constants.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/util/nfc.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::hashing {
namespace {

constexpr uint64_t P61 = (uint64_t(1) << 61) - 1;
constexpr uint64_t KNOUTH = 0x9E3779B97F4A7C15ULL;

#if defined(__SIZEOF_INT128__)
__extension__ using u128 = unsigned __int128;

uint64_t mul_mod_p61(uint64_t a, uint64_t b) {
    return static_cast<uint64_t>((u128(a) * b) % P61);
}

uint64_t hash_step(uint64_t acc, uint64_t base, uint64_t value) {
    return static_cast<uint64_t>((u128(acc) * base + value) % P61);
}

uint64_t mul_high_u64(uint64_t a, uint64_t b) {
    return static_cast<uint64_t>((u128(a) * b) >> 64);
}
#else
// Portable 64-bit fallback used on 32-bit targets (e.g. 32-bit Windows) where
// __int128 is unavailable. All intermediates fit in 64 bits.
uint64_t reduce_p61(uint64_t x) {
    // 2^61 == 1 (mod 2^61 - 1).
    x = (x & P61) + (x >> 61);
    x = (x & P61) + (x >> 61);
    if (x >= P61) x -= P61;
    return x;
}

uint64_t add_mod_p61(uint64_t a, uint64_t b) { return reduce_p61(a + b); }

uint64_t shift32_mod_p61(uint64_t x) {
    // x * 2^32 mod P61, with x < 2^64.
    uint64_t lo = x & 0xFFFFFFFFULL;
    uint64_t hi = x >> 32;
    // x*2^32 = hi*2^64 + lo*2^32 == hi*8 + lo*2^32 (mod P61).
    return reduce_p61(reduce_p61(lo << 32) + reduce_p61(hi * 8ULL));
}

uint64_t mul_mod_p61(uint64_t a, uint64_t b) {
    uint64_t al = a & 0xFFFFFFFFULL, ah = a >> 32;
    uint64_t bl = b & 0xFFFFFFFFULL, bh = b >> 32;
    uint64_t low = reduce_p61(al * bl);
    uint64_t high = reduce_p61(reduce_p61(ah * bh) * 8ULL);
    uint64_t cross =
        reduce_p61(shift32_mod_p61(al * bh) + shift32_mod_p61(ah * bl));
    return add_mod_p61(add_mod_p61(low, high), cross);
}

uint64_t hash_step(uint64_t acc, uint64_t base, uint64_t value) {
    return add_mod_p61(mul_mod_p61(acc, base), value % P61);
}

uint64_t mul_high_u64(uint64_t a, uint64_t b) {
    uint64_t al = static_cast<uint32_t>(a), ah = a >> 32;
    uint64_t bl = static_cast<uint32_t>(b), bh = b >> 32;
    uint64_t p0 = al * bl;
    uint64_t p1 = al * bh;
    uint64_t p2 = ah * bl;
    uint64_t p3 = ah * bh;
    uint64_t middle = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    return p3 + (p1 >> 32) + (p2 >> 32) + (middle >> 32);
}
#endif

} // namespace

SinhaRoll::SinhaRoll() : norm_(true) {
    Bytes raw = core::random_bytes(16);
    Bytes expanded = core::xof(raw, 8, core::DOM_ROLL);
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | expanded[static_cast<size_t>(i)];
    base_ = value % (P61 - 1024) + 512;
}

SinhaRoll::SinhaRoll(const Bytes& seed, bool normalize) : norm_(normalize) {
    Bytes expanded = core::xof(seed, 8, core::DOM_ROLL);
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | expanded[static_cast<size_t>(i)];
    base_ = value % (P61 - 1024) + 512;
}

SinhaRoll::SinhaRoll(std::string_view seed, bool normalize) : norm_(normalize) {
    Bytes raw(seed.begin(), seed.end());
    Bytes expanded = core::xof(raw, 8, core::DOM_ROLL);
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | expanded[static_cast<size_t>(i)];
    base_ = value % (P61 - 1024) + 512;
}

uint64_t SinhaRoll::hash(std::string_view value) const {
    std::string s = norm_ ? sinha::util::nfc_normalize(value) : std::string(value);
    auto cps = sinha::util::utf8_decode(s, true);
    uint64_t result = 0;
    for (uint32_t cp : cps)
        result = hash_step(result, base_, static_cast<uint64_t>(cp) + 1);
    return result;
}

uint64_t SinhaRoll::hash(const Bytes& value) const {
    uint64_t result = 0;
    for (uint8_t b : value)
        result = hash_step(result, base_, static_cast<uint64_t>(b) + 1);
    return result;
}

uint64_t SinhaRoll::bucket_of(uint64_t value, int count) {
    if (count < 0) throw ValidationError("bucket count must be non-negative");
    if (count == 0) return 0;
    uint64_t scaled = value * KNOUTH;
    return mul_high_u64(scaled, static_cast<uint64_t>(count));
}

int SinhaRoll::bucket(std::string_view value, int count) const {
    return static_cast<int>(bucket_of(hash(value), count));
}
int SinhaRoll::bucket(const Bytes& value, int count) const {
    return static_cast<int>(bucket_of(hash(value), count));
}

std::vector<int> SinhaRoll::find_all(std::string_view text, std::string_view pattern) const {
    auto tcps = sinha::util::utf8_decode(text, true);
    auto pcps = sinha::util::utf8_decode(pattern, true);
    size_t tn = tcps.size(), pn = pcps.size();
    if (tn > static_cast<size_t>(std::numeric_limits<int>::max()))
        throw ValidationError("text too long for find_all");
    std::vector<int> hits;
    if (pn == 0 || pn > tn) return hits;
    auto tv = [&](size_t i) { return static_cast<uint64_t>(tcps[i]) + 1; };
    auto pv = [&](size_t i) { return static_cast<uint64_t>(pcps[i]) + 1; };
    uint64_t ph = 0, wh = 0;
    for (size_t i = 0; i < pn; ++i) {
        ph = hash_step(ph, base_, pv(i));
        wh = hash_step(wh, base_, tv(i));
    }
    uint64_t leading = 1;
    for (size_t i = 1; i < pn; ++i) leading = mul_mod_p61(leading, base_);
    const size_t last_start = tn - pn;
    for (size_t i = 0; i <= last_start; ++i) {
        if (wh == ph) {
            bool equal = true;
            for (size_t j = 0; j < pn; ++j) {
                if (tcps[i + j] != pcps[j]) { equal = false; break; }
            }
            if (equal) hits.push_back(static_cast<int>(i));
        }
        if (i < last_start) {
            uint64_t removed = mul_mod_p61(tv(i), leading);
            uint64_t diff = (wh >= removed) ? (wh - removed) : (wh + P61 - removed);
            wh = hash_step(diff, base_, tv(i + pn));
        }
    }
    return hits;
}

} // namespace sinha::hashing
