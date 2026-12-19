#include "sinha/jwt/codec.hpp"

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "sinha/encoding/codec.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::jwt {
namespace {

const char* B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string b64url_encode(const uint8_t* data, size_t len) {
    if (len > std::numeric_limits<size_t>::max() - 2)
        throw ValidationError("segment too large");
    size_t groups = (len + 2) / 3;
    if (groups > std::numeric_limits<size_t>::max() / 4)
        throw ValidationError("segment too large");
    std::string out;
    out.reserve(groups * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) | data[i + 2];
        out.push_back(B64URL[(v >> 18) & 63]);
        out.push_back(B64URL[(v >> 12) & 63]);
        out.push_back(B64URL[(v >> 6) & 63]);
        out.push_back(B64URL[v & 63]);
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(B64URL[(v >> 18) & 63]);
        out.push_back(B64URL[(v >> 12) & 63]);
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(B64URL[(v >> 18) & 63]);
        out.push_back(B64URL[(v >> 12) & 63]);
        out.push_back(B64URL[(v >> 6) & 63]);
    }
    return out;
}

int b64val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

std::string bytes_to_letters_exact(const Bytes& data) {
    if (data.size() % 3 != 0) throw ValidationError("Encoded data length must be divisible by 3");
    return encoding::to_letters(data);
}

Bytes letters_to_bytes_strict(std::string_view text) {
    std::vector<uint32_t> cps;
    try {
        cps = util::utf8_decode(text, true);
    } catch (const std::exception&) {
        throw DecodeError("invalid Sinhala segment");
    }
    if (cps.size() % 4 != 0) throw DecodeError("invalid Sinhala segment length");
    std::vector<uint8_t> symbols;
    symbols.reserve(cps.size());
    for (uint32_t cp : cps) {
        int idx = encoding::symbol_index(cp);
        if (idx < 0) throw DecodeError("invalid Sinhala segment");
        symbols.push_back(static_cast<uint8_t>(idx));
    }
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

} // namespace

std::string check_encoding(std::string_view name) {
    if (name != ENCODING_SINHALA && name != ENCODING_B64) {
        throw ValidationError("encoding must be one of ('sinhala', 'b64'), got '" +
                              std::string(name) + "'");
    }
    return std::string(name);
}

std::string detect_encoding(std::string_view token) {
    if (token.empty()) throw DecodeError("empty token");
    uint32_t first = 0;
    try {
        auto cps = util::utf8_decode(token, true);
        if (cps.empty()) throw DecodeError("empty token");
        first = cps[0];
    } catch (const DecodeError&) {
        throw;
    } catch (const std::exception&) {
        throw DecodeError("token does not start with a Sinha or base64url character");
    }
    if (encoding::symbol_index(first) >= 0) return "sinhala";
    if ((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
        (first >= '0' && first <= '9') || first == '-' || first == '_') {
        return "b64";
    }
    throw DecodeError("token does not start with a Sinha or base64url character");
}

std::string seg_encode(const Bytes& data, std::string_view encoding_name, bool exact) {
    if (encoding_name == "b64") return b64url_encode(data.size() ? data.data() : nullptr, data.size());
    if (encoding_name == "sinhala") {
        if (exact) {
            if (data.size() % 3 != 0) {
                throw ValidationError("exact segment length must be a multiple of 3");
            }
            return bytes_to_letters_exact(data);
        }
        if (data.size() > std::numeric_limits<size_t>::max() - 4)
            throw ValidationError("segment too large");
        size_t pad = (3 - ((1 + data.size()) % 3)) % 3;
        Bytes raw;
        raw.reserve(1 + data.size() + pad);
        raw.push_back(static_cast<uint8_t>(pad));
        raw.insert(raw.end(), data.begin(), data.end());
        raw.insert(raw.end(), pad, 0);
        return bytes_to_letters_exact(raw);
    }
    check_encoding(encoding_name);
    return std::string();
}

std::string seg_encode(std::string_view data, std::string_view encoding_name, bool exact) {
    Bytes raw(data.begin(), data.end());
    return seg_encode(raw, encoding_name, exact);
}

Bytes seg_decode(std::string_view segment, std::string_view encoding_name, bool exact) {
    if (encoding_name == "b64") {
        if (segment.size() % 4 == 1) throw DecodeError("invalid base64url segment");
        if (segment.size() > std::numeric_limits<size_t>::max() / 2)
            throw DecodeError("base64url segment too large");
        std::vector<int> vals;
        vals.reserve(segment.size());
        for (unsigned char c : segment) {
            int v = b64val(c);
            if (v < 0) throw DecodeError("invalid base64url segment");
            vals.push_back(v);
        }
        Bytes raw;
        raw.reserve(vals.size() / 4 * 3 + 2);
        size_t i = 0;
        while (i + 4 <= vals.size()) {
            uint32_t v = (static_cast<uint32_t>(vals[i]) << 18) |
                         (static_cast<uint32_t>(vals[i + 1]) << 12) |
                         (static_cast<uint32_t>(vals[i + 2]) << 6) | static_cast<uint32_t>(vals[i + 3]);
            raw.push_back(static_cast<uint8_t>(v >> 16));
            raw.push_back(static_cast<uint8_t>(v >> 8));
            raw.push_back(static_cast<uint8_t>(v));
            i += 4;
        }
        size_t rem = vals.size() - i;
        if (rem == 2) {
            uint32_t v = (static_cast<uint32_t>(vals[i]) << 18) |
                         (static_cast<uint32_t>(vals[i + 1]) << 12);
            raw.push_back(static_cast<uint8_t>(v >> 16));
        } else if (rem == 3) {
            uint32_t v = (static_cast<uint32_t>(vals[i]) << 18) |
                         (static_cast<uint32_t>(vals[i + 1]) << 12) |
                         (static_cast<uint32_t>(vals[i + 2]) << 6);
            raw.push_back(static_cast<uint8_t>(v >> 16));
            raw.push_back(static_cast<uint8_t>(v >> 8));
        }
        if (b64url_encode(raw.data(), raw.size()) != segment) {
            throw DecodeError("non-canonical base64url segment");
        }
        return raw;
    }
    if (encoding_name != "sinhala") {
        check_encoding(encoding_name);
    }
    if (segment.empty()) throw DecodeError("empty Sinhala segment");
    Bytes raw = letters_to_bytes_strict(segment);
    if (exact) return raw;
    if (raw.empty()) throw DecodeError("invalid Sinhala segment padding");
    uint8_t pad = raw[0];
    if (pad > 2 || raw.size() < static_cast<size_t>(1 + pad)) {
        throw DecodeError("invalid Sinhala segment padding");
    }
    if (pad) {
        for (size_t i = raw.size() - pad; i < raw.size(); ++i) {
            if (raw[i] != 0) throw DecodeError("invalid Sinhala segment padding");
        }
    }
    Bytes out(raw.begin() + 1, raw.end() - pad);
    return out;
}

} // namespace sinha::jwt
