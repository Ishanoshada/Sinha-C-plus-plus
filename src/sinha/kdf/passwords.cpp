#include "sinha/kdf/passwords.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cctype>
#include <cstdio>
#include <string>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::kdf {
namespace {

const std::vector<std::string>& common_words() {
    static const std::vector<std::string> words = {
        "password", "passw0rd", "qwerty", "letmein", "admin", "welcome", "login", "iloveyou",
        "monkey", "dragon", "master", "sinha", "sinhala", "ishan", "srilanka", "colombo",
        "kandy", "hello", "world", "secret", "krishto", "abc", "test", "user", "root",
        "troubador", "correct", "horse", "battery", "staple", "football", "cricket",
        "freedom", "whatever", "shadow", "sunshine", "princess",
        "1234", "0000", "1111", "2024", "2025", "2026", "love", "asdf", "zxcv"};
    return words;
}

const std::vector<std::string>& syllables() {
    static const std::vector<std::string> syl = [] {
        std::vector<std::string> out;
        const std::string cons = "bdghjklmnprstvyz", vow = "aeiou";
        for (char c : cons)
            for (char v : vow) out.push_back(std::string{c, v});
        return out;
    }();
    return syl;
}

std::u32string lower_u32(const std::u32string& s) {
    std::u32string out;
    out.reserve(s.size());
    for (char32_t c : s) {
        if (c >= U'A' && c <= U'Z') out.push_back(c + 32);
        else if (c < 128) out.push_back(c);
        else out.push_back(c); // non-ASCII letters (Sinhala etc.) have no simple case fold
    }
    return out;
}

char32_t leet(char32_t c) {
    static const std::string from = "013457@$!";
    static const std::string to = "oleastasi";
    size_t pos = from.find(static_cast<char>(c));
    if (c < 128 && pos != std::string::npos) return static_cast<char32_t>(to[pos]);
    return c;
}

bool kbd_adjacent(char32_t a, char32_t b) {
    static const std::array<std::string, 4> rows = {"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"};
    for (const auto& row : rows) {
        size_t ia = row.find(static_cast<char>(a));
        size_t ib = row.find(static_cast<char>(b));
        if (a < 128 && b < 128 && ia != std::string::npos && ib != std::string::npos) {
            long diff = static_cast<long>(ia) - static_cast<long>(ib);
            if (diff == 1 || diff == -1) return true;
        }
    }
    return false;
}

std::string format_g3(double x) {
    if (std::isnan(x)) return "nan";
    if (std::isinf(x)) return x < 0 ? "-inf" : "inf";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.3g", x);
    return buf;
}

std::string format_e1(double x) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1e", x);
    // Python formats exponent as e+12 (at least two digits) - C printf does too on Windows/MSVC? normalize.
    std::string s(buf);
    size_t e = s.find('e');
    if (e != std::string::npos && e + 2 < s.size()) {
        // ensure exponent sign and at least 2 digits
        if (s[e + 1] != '+' && s[e + 1] != '-') s.insert(e + 1, "+");
        size_t digits = s.size() - (e + 2);
        if (digits < 2) s.insert(e + 2, 2 - digits, '0');
    }
    return s;
}

void append_grouped(std::string& out, const std::string& fixed) {
    // Add commas to the integer part of a fixed-point decimal string.
    size_t dot = fixed.find('.');
    std::string ip = fixed.substr(0, dot);
    bool neg = !ip.empty() && ip[0] == '-';
    if (neg) ip.erase(0, 1);
    std::string grouped;
    for (size_t i = 0; i < ip.size(); ++i) {
        if (i && (ip.size() - i) % 3 == 0) grouped.push_back(',');
        grouped.push_back(ip[i]);
    }
    if (neg) grouped.insert(grouped.begin(), '-');
    out += grouped;
    if (dot != std::string::npos) out += fixed.substr(dot);
}

} // namespace

double estimate_entropy(std::string_view password) {
    if (password.empty()) return 0.0;
    std::u32string pwd = sinha::util::utf8_decode_strict(password);
    std::u32string lowered = lower_u32(pwd);
    std::u32string flat;
    for (char32_t r : lowered) {
        if (sinha::encoding::is_space(static_cast<uint32_t>(r)) || r == '-') continue;
        flat.push_back(r);
    }
    const std::string cons = "bdghjklmnprstvyz", vow = "aeiou";
    bool syllable_ok = flat.size() >= 6 && flat.size() % 2 == 0;
    if (syllable_ok) {
        for (size_t i = 0; i < flat.size(); ++i) {
            char ch = static_cast<char>(flat[i]);
            if (i % 2 == 0) {
                if (flat[i] >= 128 || cons.find(ch) == std::string::npos) { syllable_ok = false; break; }
            } else {
                if (flat[i] >= 128 || vow.find(ch) == std::string::npos) { syllable_ok = false; break; }
            }
        }
    }
    double syl_bits = std::log2(static_cast<double>(syllables().size()));
    if (syllable_ok) {
        std::vector<std::u32string> parts;
        for (size_t i = 0; i < flat.size(); i += 2) parts.push_back(flat.substr(i, 2));
        std::sort(parts.begin(), parts.end());
        size_t distinct = static_cast<size_t>(std::unique(parts.begin(), parts.end()) - parts.begin());
        size_t count = parts.size();
        return static_cast<double>(distinct) * syl_bits + static_cast<double>(count - distinct) * 0.5;
    }
    std::u32string low = lowered;
    for (auto& c : low) c = leet(c);
    std::vector<std::string> words = common_words();
    std::stable_sort(words.begin(), words.end(), [](const std::string& a, const std::string& b) {
        return a.size() > b.size();
    });
    double bits = 0;
    for (const auto& word : words) {
        std::u32string w(word.begin(), word.end());
        while (true) {
            auto it = std::search(low.begin(), low.end(), w.begin(), w.end());
            if (it == low.end()) break;
            size_t at = static_cast<size_t>(it - low.begin());
            for (size_t j = 0; j < w.size(); ++j) low[at + j] = 0;
            bits += 7;
        }
    }
    int pool = 0;
    bool lower = false, upper = false, digit = false, punct = false, nonascii = false;
    for (char32_t r : pwd) {
        if (r >= 'a' && r <= 'z') lower = true;
        else if (r >= 'A' && r <= 'Z') upper = true;
        else if (r >= '0' && r <= '9') digit = true;
        if (r < 128) {
            bool alnum = (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9');
            if (!alnum) punct = true;
        } else nonascii = true;
    }
    if (lower) pool += 26;
    if (upper) pool += 26;
    if (digit) pool += 10;
    if (punct) pool += 33;
    if (nonascii) pool += 64;
    if (pool < 2) pool = 2;
    double base = std::log2(static_cast<double>(pool));
    std::vector<char32_t> seen;
    for (size_t i = 0; i < pwd.size(); ++i) {
        if (low[i] == 0) continue;
        double bpc = base;
        char32_t cur = static_cast<char32_t>(std::tolower(static_cast<unsigned char>(pwd[i] < 128 ? pwd[i] : '?')));
        if (!(pwd[i] < 128)) cur = pwd[i];
        if (i > 0) {
            char32_t prev_raw = pwd[i - 1];
            char32_t prev = prev_raw < 128 ? static_cast<char32_t>(std::tolower(static_cast<unsigned char>(prev_raw))) : prev_raw;
            if (cur == prev) bpc = 0.3;
            else if (std::llabs(static_cast<long long>(cur) - static_cast<long long>(prev)) == 1 || kbd_adjacent(cur, prev)) bpc = 1.5;
            else if (std::find(seen.begin(), seen.end(), pwd[i]) != seen.end()) bpc = base * 0.5;
        } else if (std::find(seen.begin(), seen.end(), pwd[i]) != seen.end()) {
            bpc = base * 0.5;
        }
        seen.push_back(pwd[i]);
        bits += bpc;
    }
    return bits;
}

std::string crack_time(double bits, double guesses_per_sec) {
    if (!std::isfinite(bits) || bits < 0)
        throw ValidationError("bits must be a non-negative finite number");
    if (!std::isfinite(guesses_per_sec) || guesses_per_sec <= 0)
        throw ValidationError("guesses_per_second must be a positive finite number");
    double shift = bits - 1;
    if (shift < 0) shift = 0;
    double seconds = std::exp2(shift) / guesses_per_sec;
    struct Unit { const char* name; double size; };
    static const Unit units[] = {{"years", 31557600.0}, {"days", 86400.0}, {"hours", 3600.0}, {"minutes", 60.0}};
    for (const auto& u : units) {
        if (seconds >= u.size) {
            double amount = seconds / u.size;
            if (amount < 1e12) {
                std::string fixed = format_g3(amount);
                std::string out;
                if (fixed.find('e') == std::string::npos && fixed.find('E') == std::string::npos) append_grouped(out, fixed);
                else out = fixed;
                return out + " " + u.name;
            }
            return format_e1(amount) + " " + u.name;
        }
    }
    return format_g3(seconds) + " seconds";
}

std::string generate_passphrase(int bits, int per_word) {
    if (per_word < 1) throw ValidationError("perWord must be a positive integer");
    if (bits <= 0) return "";
    double syl_bits = std::log2(static_cast<double>(syllables().size()));
    double count_d = std::ceil(static_cast<double>(bits) / syl_bits);
    if (!std::isfinite(count_d) || count_d > 100000.0)
        throw ValidationError("bits is too large");
    size_t count = static_cast<size_t>(count_d);
    std::vector<std::string> chosen;
    chosen.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        uint8_t b;
        size_t limit = 256 - 256 % syllables().size();
        do { core::random_fill(&b, 1); } while (b >= limit);
        chosen.push_back(syllables()[b % syllables().size()]);
    }
    const size_t step = static_cast<size_t>(per_word) > count ? count
                                                               : static_cast<size_t>(per_word);
    std::string out;
    for (size_t i = 0; i < count; i += step) {
        if (i) out.push_back(' ');
        size_t end = std::min(count, i + step);
        for (size_t j = i; j < end; ++j) out += chosen[j];
    }
    return out;
}

} // namespace sinha::kdf
