#include "sinha/util/utf8.hpp"

namespace sinha::util {

bool utf8_valid(std::string_view s) {
    size_t i = 0, n = s.size();
    while (i < n) {
        uint8_t c = static_cast<uint8_t>(s[i]);
        if (c < 0x80) { i += 1; continue; }
        size_t len;
        uint32_t cp;
        if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; if (cp == 0) return false; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
        else return false;
        if (i + len > n) return false;
        for (size_t k = 1; k < len; ++k) {
            uint8_t cc = static_cast<uint8_t>(s[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (len == 2 && cp < 0x80) return false;
        if (len == 3 && cp < 0x800) return false;
        if (len == 4 && cp < 0x10000) return false;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += len;
    }
    return true;
}

std::vector<uint32_t> utf8_decode(std::string_view s, bool strict) {
    std::vector<uint32_t> out;
    out.reserve(s.size());
    size_t i = 0, n = s.size();
    while (i < n) {
        uint8_t c = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0;
        size_t len = 0;
        if (c < 0x80) { cp = c; len = 1; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; len = 2; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; len = 3; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; len = 4; }
        else {
            if (strict) throw FormatError("invalid UTF-8");
            out.push_back(0xFFFD); ++i; continue;
        }
        if (i + len > n) {
            if (strict) throw FormatError("truncated UTF-8");
            out.push_back(0xFFFD); ++i; continue;
        }
        bool ok = true;
        for (size_t k = 1; k < len; ++k) {
            uint8_t cc = static_cast<uint8_t>(s[i + k]);
            if ((cc & 0xC0) != 0x80) { ok = false; break; }
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (ok && ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) ||
                   (len == 4 && cp < 0x10000) || cp > 0x10FFFF ||
                   (cp >= 0xD800 && cp <= 0xDFFF))) {
            ok = false;
        }
        if (!ok) {
            if (strict) throw FormatError("invalid UTF-8");
            out.push_back(0xFFFD); ++i; continue;
        }
        out.push_back(cp);
        i += len;
    }
    return out;
}

std::string utf8_encode(uint32_t cp) {
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        throw FormatError("cannot encode invalid Unicode scalar value");
    std::string out;
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    return out;
}

std::string utf8_encode(const std::vector<uint32_t>& cps) {
    if (cps.size() > std::string().max_size() / 4)
        throw ValidationError("utf8_encode: input too large");
    std::string out;
    out.reserve(cps.size() * 4);
    for (uint32_t cp : cps) out += utf8_encode(cp);
    return out;
}

size_t utf8_codepoint_count(std::string_view s) {
    // Counts code points only for well-formed UTF-8; invalid bytes are counted
    // conservatively as one code point each so callers using this for limits
    // cannot be tricked into under-counting hostile input.
    if (!utf8_valid(s)) return s.size();
    size_t count = 0;
    for (unsigned char c : s) {
        if ((c & 0xC0) != 0x80) ++count;
    }
    return count;
}

bool is_unicode_space(uint32_t cp) {
    if (cp == 0x20 || cp == 0x09 || cp == 0x0A || cp == 0x0D || cp == 0x0B || cp == 0x0C) return true;
    if (cp >= 0x1C && cp <= 0x1F) return true;
    if (cp == 0x85 || cp == 0xA0 || cp == 0x1680 || cp == 0x2028 || cp == 0x2029 ||
        cp == 0x202F || cp == 0x205F || cp == 0x3000) return true;
    if (cp >= 0x2000 && cp <= 0x200A) return true;
    return false;
}

std::u32string utf8_decode_strict(std::string_view s) {
    auto cps = utf8_decode(s, true);
    std::u32string out;
    out.reserve(cps.size());
    for (uint32_t cp : cps) out.push_back(static_cast<char32_t>(cp));
    return out;
}

std::string utf8_encode_u32(std::u32string_view s) {
    if (s.size() > std::string().max_size() / 4)
        throw ValidationError("utf8_encode_u32: input too large");
    std::string out;
    out.reserve(s.size() * 4);
    for (char32_t cp : s) out += utf8_encode(static_cast<uint32_t>(cp));
    return out;
}

} // namespace sinha::util
