#include "sinha/encoding/checks.hpp"

#include <array>
#include <string>
#include <utility>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::encoding {
namespace {

struct Tables6 {
    std::array<uint8_t, 126> exp{};
    std::array<uint8_t, 64> log{};
    Tables6() {
        unsigned x = 1;
        for (int i = 0; i < 63; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 64u) x ^= 0x43u;
        }
        for (int i = 63; i < 126; ++i) exp[i] = exp[i - 63];
    }
};

const Tables6& t6() {
    static const Tables6 t;
    return t;
}

uint8_t gm6(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    const auto& t = t6();
    return t.exp[static_cast<int>(t.log[a]) + static_cast<int>(t.log[b])];
}

std::vector<uint8_t> symbols_of(std::string_view text) {
    auto cps = sinha::util::utf8_decode(text, true);
    std::vector<uint8_t> out;
    out.reserve(cps.size());
    for (uint32_t cp : cps) {
        if (is_space(cp)) continue;
        int idx = symbol_index(cp);
        if (idx < 0) {
            // Match Python's KeyError text: Sinha alphabet ...: '<char>'
            std::string repr = "'";
            if (cp == '\'') repr += "\\'";
            else if (cp == '\\') repr += "\\\\";
            else if (cp == '\n') repr += "\\n";
            else if (cp == '\r') repr += "\\r";
            else if (cp == '\t') repr += "\\t";
            else repr += sinha::util::utf8_encode(cp);
            repr += "'";
            throw ValidationError("Sinha alphabet එකට අයිති නැති අකුරක්: " + repr);
        }
        out.push_back(static_cast<uint8_t>(idx));
    }
    return out;
}

std::pair<uint8_t, uint8_t> parity(const uint8_t* symbols, size_t n) {
    const auto& t = t6();
    uint8_t p0 = 0, p1 = 0;
    for (size_t i = 0; i < n; ++i) {
        p0 ^= symbols[i];
        p1 ^= gm6(symbols[i], t.exp[i % 63]);
    }
    return {p0, p1};
}

std::string letters_from_symbols(const std::vector<uint8_t>& symbols) {
    std::string out;
    for (uint8_t v : symbols) out += sinha::util::utf8_encode(alphabet_codepoints()[v]);
    return out;
}

} // namespace

std::string check_letters(std::string_view text) {
    auto symbols = symbols_of(text);
    auto [p0, p1] = parity(symbols.data(), symbols.size());
    std::string out;
    out += sinha::util::utf8_encode(alphabet_codepoints()[p0]);
    out += sinha::util::utf8_encode(alphabet_codepoints()[p1]);
    return out;
}

std::string with_check(std::string_view text) {
    return std::string(text) + check_letters(text);
}

bool verify_check(std::string_view text) {
    auto symbols = symbols_of(text);
    if (symbols.size() < 2) return false;
    auto [p0, p1] = parity(symbols.data(), symbols.size() - 2);
    return p0 == symbols[symbols.size() - 2] && p1 == symbols[symbols.size() - 1];
}

std::pair<std::string, std::string> correct_check(std::string_view text) {
    auto symbols = symbols_of(text);
    if (symbols.size() < 3 || symbols.size() - 2 > 63) return {std::string(text), "uncorrectable"};
    size_t data_len = symbols.size() - 2;
    uint8_t check0 = symbols[data_len], check1 = symbols[data_len + 1];
    auto [p0, p1] = parity(symbols.data(), data_len);
    uint8_t s0 = p0 ^ check0, s1 = p1 ^ check1;
    if (s0 == 0 && s1 == 0) return {std::string(text), "ok"};
    const auto& t = t6();
    std::vector<uint8_t> fixed = symbols;
    std::string location;
    if (s1 == 0) {
        fixed[fixed.size() - 2] ^= s0;
        location = "check0";
    } else if (s0 == 0) {
        fixed[fixed.size() - 1] ^= s1;
        location = "check1";
    } else {
        int index = (static_cast<int>(t.log[s1]) - static_cast<int>(t.log[s0]) + 63) % 63;
        if (static_cast<size_t>(index) >= data_len) return {std::string(text), "uncorrectable"};
        fixed[static_cast<size_t>(index)] ^= s0;
        location = std::to_string(index);
    }
    return {letters_from_symbols(fixed), "corrected@" + location};
}

} // namespace sinha::encoding
