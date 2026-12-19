#include "sinha/encoding/codec.hpp"

#include <algorithm>
#include <limits>
#include <vector>

#include "sinha/core/constants.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::encoding {
namespace {

struct AlphabetData {
    std::array<uint32_t, 64> cps{};
    std::string utf8;
    std::array<int16_t, 65536> index{};

    AlphabetData() {
        static const uint32_t list[64] = {
            0x0D85, 0x0D86, 0x0D87, 0x0D88, 0x0D89, 0x0D8A, 0x0D8B, 0x0D8C,
            0x0D8D, 0x0D8E, 0x0D8F, 0x0D90, 0x0D91, 0x0D92, 0x0D93, 0x0D94,
            0x0D95, 0x0D96, 0x0D9A, 0x0D9B, 0x0D9C, 0x0D9D, 0x0D9E, 0x0D9F,
            0x0DA0, 0x0DA1, 0x0DA2, 0x0DA3, 0x0DA4, 0x0DA5, 0x0DA6, 0x0DA7,
            0x0DA8, 0x0DA9, 0x0DAA, 0x0DAB, 0x0DAC, 0x0DAD, 0x0DAE, 0x0DAF,
            0x0DB0, 0x0DB1, 0x0DB3, 0x0DB4, 0x0DB5, 0x0DB6, 0x0DB7, 0x0DB8,
            0x0DB9, 0x0DBA, 0x0DBB, 0x0DBD, 0x0DC0, 0x0DC1, 0x0DC2, 0x0DC3,
            0x0DC4, 0x0DC5, 0x0DC6, 0x0DE6, 0x0DE7, 0x0DE8, 0x0DE9, 0x0DEA
        };
        index.fill(-1);
        for (int i = 0; i < 64; ++i) {
            cps[i] = list[i];
            utf8 += sinha::util::utf8_encode(list[i]);
            index[list[i]] = static_cast<int16_t>(i);
        }
    }
};

const AlphabetData& alpha() {
    static const AlphabetData a;
    return a;
}

} // namespace

const std::array<uint32_t, 64>& alphabet_codepoints() { return alpha().cps; }
const std::string& alphabet_utf8() { return alpha().utf8; }

int symbol_index(uint32_t cp) {
    if (cp >= 65536) return -1;
    return alpha().index[cp];
}

bool is_space(uint32_t cp) {
    if (cp == 0x20 || (cp >= 0x09 && cp <= 0x0D) || (cp >= 0x1C && cp <= 0x1F)) return true;
    if (cp == 0x85 || cp == 0xA0 || cp == 0x1680 || cp == 0x2028 || cp == 0x2029 ||
        cp == 0x202F || cp == 0x205F || cp == 0x3000) return true;
    if (cp >= 0x2000 && cp <= 0x200A) return true;
    return false;
}

std::string to_letters(ByteView data, size_t len) {
    if (len % 3 != 0) throw ValidationError("Encoded data length must be divisible by 3");
    if (len > 0 && data == nullptr) throw ValidationError("to_letters: null input buffer");
    const auto& a = alpha();
    std::string out;
    size_t groups = len / 3;
    if (groups > std::numeric_limits<size_t>::max() / 12)
        throw ValidationError("input too large");
    out.reserve(groups * 12);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t value = (static_cast<uint32_t>(data[i]) << 16) |
                         (static_cast<uint32_t>(data[i + 1]) << 8) | data[i + 2];
        for (int shift : {18, 12, 6, 0}) out += sinha::util::utf8_encode(a.cps[(value >> shift) & 63]);
    }
    return out;
}

std::string to_letters(const Bytes& data) { return to_letters(data.data(), data.size()); }

Bytes from_letters(std::string_view text) {
    auto cps = sinha::util::utf8_decode(text, true);
    std::vector<uint8_t> symbols;
    symbols.reserve(cps.size());
    for (uint32_t cp : cps) {
        if (is_space(cp)) continue;
        int idx = symbol_index(cp);
        if (idx < 0) throw ValidationError("Sinha alphabet එකට අයිති නැති අකුරක්");
        symbols.push_back(static_cast<uint8_t>(idx));
    }
    if (symbols.size() % 4 != 0) throw ValidationError("අකුරු ගණන වැරදියි");
    Bytes out;
    out.reserve(symbols.size() / 4 * 3);
    for (size_t i = 0; i < symbols.size(); i += 4) {
        uint32_t value = (static_cast<uint32_t>(symbols[i]) << 18) |
                         (static_cast<uint32_t>(symbols[i + 1]) << 12) |
                         (static_cast<uint32_t>(symbols[i + 2]) << 6) | symbols[i + 3];
        out.push_back(static_cast<uint8_t>(value >> 16));
        out.push_back(static_cast<uint8_t>(value >> 8));
        out.push_back(static_cast<uint8_t>(value));
    }
    return out;
}

std::string group(std::string_view text, int size) {
    if (size <= 0 || size == 1) return std::string(text);
    auto cps = sinha::util::utf8_decode(text, true);
    const size_t step = static_cast<size_t>(size);
    if (cps.size() <= step) return std::string(text);
    std::string out;
    for (size_t i = 0; i < cps.size();) {
        if (i) out.push_back(' ');
        size_t end = (step > cps.size() - i) ? cps.size() : i + step;
        for (size_t j = i; j < end; ++j) out += sinha::util::utf8_encode(cps[j]);
        i = end;
    }
    return out;
}

std::string generate_key(int group_size) {
    Bytes key = core::random_bytes(32);
    Bytes raw = key;
    Bytes check = core::xof(key, 1, core::DOM_KEY_CHECK);
    raw.insert(raw.end(), check.begin(), check.end());
    return group(to_letters(raw), group_size);
}

bool ct_eq(ByteView a, size_t alen, ByteView b, size_t blen) {
    return core::constant_time_equal(a, alen, b, blen);
}
bool ct_eq(const Bytes& a, const Bytes& b) { return core::constant_time_equal(a, b); }

Bytes parse_key(std::string_view text) {
    Bytes raw = from_letters(text);
    if (raw.size() != 33) throw ValidationError("Key එක වැරදියි (checksum mismatch)");
    Bytes check = core::xof(raw.data(), static_cast<size_t>(32), static_cast<size_t>(1), core::DOM_KEY_CHECK);
    if (!ct_eq(raw.data() + 32, 1, check.data(), 1))
        throw ValidationError("Key එක වැරදියි (checksum mismatch)");
    return Bytes(raw.begin(), raw.begin() + 32);
}

} // namespace sinha::encoding
