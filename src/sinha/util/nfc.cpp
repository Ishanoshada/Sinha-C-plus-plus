#include "sinha/util/nfc.hpp"
#include "sinha/util/utf8.hpp"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace sinha::util {

struct DecompEntry { uint32_t cp; uint32_t offset; uint8_t len; };
struct CccEntry { uint32_t cp; uint8_t ccc; };
struct ComposeEntry { uint32_t a; uint32_t b; uint32_t c; };

extern const DecompEntry kDecomp[];
extern const size_t kDecompCount;
extern const uint32_t kDecompData[];
extern const CccEntry kCcc[];
extern const size_t kCccCount;
extern const ComposeEntry kCompose[];
extern const size_t kComposeCount;

namespace {

constexpr uint32_t SBase = 0xAC00;
constexpr uint32_t LBase = 0x1100;
constexpr uint32_t VBase = 0x1161;
constexpr uint32_t TBase = 0x11A7;
constexpr uint32_t LCount = 19;
constexpr uint32_t VCount = 21;
constexpr uint32_t TCount = 28;
constexpr uint32_t NCount = VCount * TCount;
constexpr uint32_t SCount = LCount * NCount;

uint8_t combining_class(uint32_t cp) {
    size_t lo = 0, hi = kCccCount;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (kCcc[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    if (lo < kCccCount && kCcc[lo].cp == cp) return kCcc[lo].ccc;
    return 0;
}

bool compose_pair(uint32_t a, uint32_t b, uint32_t& out) {
    // Hangul L + V -> LV syllable
    if (a >= LBase && a < LBase + LCount && b >= VBase && b < VBase + VCount) {
        out = SBase + ((a - LBase) * VCount + (b - VBase)) * TCount;
        return true;
    }
    // Hangul LV + T -> LVT syllable
    if (a >= SBase && a < SBase + SCount && (a - SBase) % TCount == 0 &&
        b > TBase && b < TBase + TCount) {
        out = a + (b - TBase);
        return true;
    }
    size_t lo = 0, hi = kComposeCount;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const auto& e = kCompose[mid];
        if (e.a < a || (e.a == a && e.b < b)) lo = mid + 1;
        else hi = mid;
    }
    if (lo < kComposeCount && kCompose[lo].a == a && kCompose[lo].b == b) {
        out = kCompose[lo].c;
        return true;
    }
    return false;
}

void decompose_cp(uint32_t cp, std::vector<uint32_t>& out) {
    if (cp >= SBase && cp < SBase + SCount) {
        uint32_t index = cp - SBase;
        uint32_t l = LBase + index / NCount;
        uint32_t v = VBase + (index % NCount) / TCount;
        uint32_t t = TBase + index % TCount;
        out.push_back(l);
        out.push_back(v);
        if (t != TBase) out.push_back(t);
        return;
    }
    size_t lo = 0, hi = kDecompCount;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (kDecomp[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    if (lo < kDecompCount && kDecomp[lo].cp == cp) {
        const auto& e = kDecomp[lo];
        for (uint8_t i = 0; i < e.len; ++i) out.push_back(kDecompData[e.offset + i]);
        return;
    }
    out.push_back(cp);
}

void reorder(std::vector<uint32_t>& rs) {
    for (size_t i = 1; i < rs.size(); ++i) {
        uint8_t cc = combining_class(rs[i]);
        if (cc == 0) continue;
        size_t j = i;
        while (j > 0) {
            uint8_t prev = combining_class(rs[j - 1]);
            if (prev <= cc || prev == 0) break;
            std::swap(rs[j], rs[j - 1]);
            --j;
        }
    }
}

std::vector<uint32_t> compose(const std::vector<uint32_t>& rs) {
    if (rs.empty()) return {};
    std::vector<uint32_t> out;
    out.reserve(rs.size());
    int64_t starter_pos = -1;
    uint32_t starter = 0;
    uint8_t last_cc = 0;
    for (uint32_t cp : rs) {
        uint8_t cc = combining_class(cp);
        if (starter_pos >= 0 && (last_cc < cc || last_cc == 0)) {
            uint32_t composite = 0;
            if (compose_pair(starter, cp, composite)) {
                out[static_cast<size_t>(starter_pos)] = composite;
                starter = composite;
                continue;
            }
        }
        if (cc == 0) {
            starter_pos = static_cast<int64_t>(out.size());
            starter = cp;
        }
        last_cc = cc;
        out.push_back(cp);
    }
    return out;
}

} // namespace

std::string nfc_normalize(std::string_view s) {
    if (s.empty()) return std::string();
    bool ascii = true;
    for (unsigned char c : s) {
        if (c >= 0x80) { ascii = false; break; }
    }
    if (ascii) return std::string(s);
    auto cps = utf8_decode(s, true);
    std::vector<uint32_t> decomposed;
    decomposed.reserve(cps.size() + 8);
    for (uint32_t cp : cps) decompose_cp(cp, decomposed);
    reorder(decomposed);
    auto composed = compose(decomposed);
    return utf8_encode(composed);
}

} // namespace sinha::util
