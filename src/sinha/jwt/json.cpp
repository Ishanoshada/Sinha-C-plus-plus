#include "sinha/jwt/json.hpp"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <unordered_set>

#include "sinha/util/utf8.hpp"

namespace sinha::jwt {

struct JsonParserAccess {
    static void append_member(Json& object, std::string key, Json value) {
        if (object.type_ != Json::Type::Object) throw ValidationError("JSON value is not an object");
        object.keys_.push_back(std::move(key));
        object.vals_.push_back(std::move(value));
    }
};

namespace {

constexpr int kMaxJsonDepth = 512;
constexpr size_t kMaxJsonInputBytes = size_t(16) << 20;  // 16 MiB
constexpr size_t kMaxJsonOutputBytes = size_t(16) << 20; // 16 MiB
constexpr size_t kMaxJsonNumberChars = 8192;

bool is_finite(double d) { return std::isfinite(d); }

std::string format_python_float(double v) {
    if (!is_finite(v)) throw ValidationError("Out of range float values are not JSON compliant");
    if (v == 0.0) return std::signbit(v) ? "-0.0" : "0.0";
    // Shortest round-tripping scientific representation.
    char buf[64];
    auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::scientific);
    if (res.ec != std::errc()) throw ValidationError("float formatting failed");
    std::string sci(buf, res.ptr);
    size_t epos = sci.find('e');
    int exp = 0;
    if (epos != std::string::npos) {
        // Normalize exponent to sign + at least two digits (Python style e+05).
        std::string mant = sci.substr(0, epos);
        std::string exp_part = sci.substr(epos + 1);
        char sign = '+';
        size_t p = 0;
        if (!exp_part.empty() && (exp_part[0] == '+' || exp_part[0] == '-')) {
            sign = exp_part[0];
            p = 1;
        }
        while (p + 1 < exp_part.size() && exp_part[p] == '0') ++p;
        std::string digits = exp_part.substr(p);
        while (digits.size() < 2) digits.insert(digits.begin(), '0');
        exp = std::atoi(exp_part.c_str());
        sci = mant + "e" + sign + digits;
    }
    if (exp < -4 || exp >= 16) return sci;
    auto fres = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::fixed);
    if (fres.ec != std::errc()) throw ValidationError("float formatting failed");
    std::string fixed(buf, fres.ptr);
    if (fixed.find('.') == std::string::npos) fixed += ".0";
    return fixed;
}

void quote_string(std::string& out, std::string_view s) {
    static const char* HEX = "0123456789abcdef";
    if (!util::utf8_valid(s)) throw ValidationError("invalid UTF-8 in JSON string");
    if (s.size() > (kMaxJsonOutputBytes - std::min(out.size(), kMaxJsonOutputBytes)) / 6)
        throw ValidationError("JSON output too large");
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(HEX[(c >> 4) & 0xF]);
                    out.push_back(HEX[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

void serialize_into(std::string& out, const Json& value, int depth) {
    if (depth > kMaxJsonDepth) throw ValidationError("JSON nesting too deep");
    if (out.size() > kMaxJsonOutputBytes) throw ValidationError("JSON output too large");
    switch (value.type()) {
        case Json::Type::Null: out += "null"; break;
        case Json::Type::Bool: out += value.as_bool() ? "true" : "false"; break;
        case Json::Type::Int: out += std::to_string(value.as_int64()); break;
        case Json::Type::BigInt: out += value.bigint_digits(); break;
        case Json::Type::Double: out += format_python_float(value.as_double()); break;
        case Json::Type::String: quote_string(out, value.as_string()); break;
        case Json::Type::Array: {
            out.push_back('[');
            for (size_t i = 0; i < value.items().size(); ++i) {
                if (i) out.push_back(',');
                serialize_into(out, value.items()[i], depth + 1);
            }
            out.push_back(']');
            break;
        }
        case Json::Type::Object: {
            out.push_back('{');
            const auto& keys = value.keys();
            const auto& vals = value.values();
            for (size_t i = 0; i < keys.size(); ++i) {
                if (i) out.push_back(',');
                quote_string(out, keys[i]);
                out.push_back(':');
                serialize_into(out, vals[i], depth + 1);
            }
            out.push_back('}');
            break;
        }
    }
    if (out.size() > kMaxJsonOutputBytes) throw ValidationError("JSON output too large");
}

struct Parser {
    std::string_view text;
    size_t i = 0;

    [[noreturn]] void fail(const std::string& msg) const {
        throw ValidationError(msg + " at position " + std::to_string(i));
    }

    void skip_ws() {
        while (i < text.size()) {
            char c = text[i];
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') ++i;
            else break;
        }
    }

    static int hexval(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    uint32_t parse_hex4() {
        if (i + 4 > text.size()) fail("invalid \\uXXXX escape");
        uint32_t v = 0;
        for (int k = 0; k < 4; ++k) {
            int h = hexval(text[i + static_cast<size_t>(k)]);
            if (h < 0) fail("invalid \\uXXXX escape");
            v = (v << 4) | static_cast<uint32_t>(h);
        }
        i += 4;
        return v;
    }

    std::string parse_string() {
        if (i >= text.size() || text[i] != '"') fail("expected string");
        ++i;
        std::string out;
        while (i < text.size()) {
            unsigned char c = static_cast<unsigned char>(text[i]);
            if (c == '"') {
                ++i;
                return out;
            }
            if (c < 0x20) fail("invalid control character in string");
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                ++i;
                continue;
            }
            ++i;
            if (i >= text.size()) fail("unterminated escape");
            char esc = text[i++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = parse_hex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= text.size() && text[i] == '\\' &&
                        text[i + 1] == 'u') {
                        size_t save = i;
                        i += 2;
                        uint32_t low = parse_hex4();
                        if (low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        } else {
                            i = save;
                        }
                    }
                    if (cp >= 0xD800 && cp <= 0xDFFF) fail("lone surrogate in JSON string");
                    out += util::utf8_encode(cp);
                    break;
                }
                default: fail("invalid escape character");
            }
        }
        fail("unterminated string");
    }

    Json parse_number() {
        size_t start = i;
        if (i < text.size() && text[i] == '-') ++i;
        if (i >= text.size()) fail("invalid number");
        if (text[i] == '0') {
            ++i;
        } else if (text[i] >= '1' && text[i] <= '9') {
            while (i < text.size() && text[i] >= '0' && text[i] <= '9') ++i;
        } else {
            fail("invalid number");
        }
        bool is_float = false;
        if (i < text.size() && text[i] == '.') {
            is_float = true;
            ++i;
            if (i >= text.size() || text[i] < '0' || text[i] > '9') fail("invalid number");
            while (i < text.size() && text[i] >= '0' && text[i] <= '9') ++i;
        }
        if (i < text.size() && (text[i] == 'e' || text[i] == 'E')) {
            is_float = true;
            ++i;
            if (i < text.size() && (text[i] == '+' || text[i] == '-')) ++i;
            if (i >= text.size() || text[i] < '0' || text[i] > '9') fail("invalid number");
            while (i < text.size() && text[i] >= '0' && text[i] <= '9') ++i;
        }
        if (i - start > kMaxJsonNumberChars) fail("JSON number too long");
        std::string raw(text.substr(start, i - start));
        if (is_float) {
            char* end = nullptr;
            double d = std::strtod(raw.c_str(), &end);
            if (end != raw.c_str() + raw.size() || !std::isfinite(d))
                fail("non-finite JSON number " + raw + " is not allowed");
            return Json(d);
        }
        int64_t v = 0;
        auto res = std::from_chars(raw.data(), raw.data() + raw.size(), v);
        if (res.ec == std::errc() && res.ptr == raw.data() + raw.size()) return Json(v);
        // Canonical arbitrary-precision decimal integer.
        bool neg = !raw.empty() && raw[0] == '-';
        std::string digits = neg ? raw.substr(1) : raw;
        size_t nz = digits.find_first_not_of('0');
        if (nz == std::string::npos) digits = "0";
        else digits = digits.substr(nz);
        if (digits == "0") neg = false;
        return Json::bigint((neg ? "-" : "") + digits);
    }

    Json parse_value(int depth) {
        if (depth > kMaxJsonDepth) fail("maximum recursion depth exceeded");
        skip_ws();
        if (i >= text.size()) fail("unexpected end of JSON");
        char c = text[i];
        if (c == '"') return Json::string(parse_string());
        if (c == '{') {
            ++i;
            Json out = Json::object();
            std::unordered_set<std::string> seen;
            skip_ws();
            if (i < text.size() && text[i] == '}') {
                ++i;
                return out;
            }
            for (;;) {
                skip_ws();
                if (i >= text.size() || text[i] != '"') fail("expected object key string");
                std::string key = parse_string();
                if (!seen.insert(key).second) fail("duplicate JSON key");
                skip_ws();
                if (i >= text.size() || text[i] != ':') fail("expected ':'");
                ++i;
                Json val = parse_value(depth + 1);
                JsonParserAccess::append_member(out, std::move(key), std::move(val));
                skip_ws();
                if (i < text.size() && text[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < text.size() && text[i] == '}') {
                    ++i;
                    return out;
                }
                fail("expected ',' or '}'");
            }
        }
        if (c == '[') {
            ++i;
            Json out = Json::array();
            skip_ws();
            if (i < text.size() && text[i] == ']') {
                ++i;
                return out;
            }
            for (;;) {
                Json val = parse_value(depth + 1);
                out.push_back(std::move(val));
                skip_ws();
                if (i < text.size() && text[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < text.size() && text[i] == ']') {
                    ++i;
                    return out;
                }
                fail("expected ',' or ']'");
            }
        }
        std::string_view rest = text.substr(i);
        if (rest.substr(0, 4) == "true") { i += 4; return Json(true); }
        if (rest.substr(0, 5) == "false") { i += 5; return Json(false); }
        if (rest.substr(0, 4) == "null") { i += 4; return Json(); }
        if (rest.substr(0, 3) == "NaN" || rest.substr(0, 8) == "Infinity" ||
            rest.substr(0, 9) == "-Infinity") {
            fail("non-finite JSON number");
        }
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        fail("unexpected character");
    }
};

} // namespace

Json::Json() : type_(Type::Null) {}
Json::Json(std::nullptr_t) : type_(Type::Null) {}
Json::Json(bool v) : type_(Type::Bool), bool_(v) {}
Json::Json(double v) : type_(Type::Double), double_(v) {
    if (!is_finite(v)) throw ValidationError("non-finite number is not JSON compliant");
}
Json::Json(const char* v) : type_(Type::String), str_(v ? v : "") {}
Json::Json(std::string v) : type_(Type::String), str_(std::move(v)) {}
Json::Json(std::string_view v) : type_(Type::String), str_(v) {}

Json Json::array() { Json j; j.type_ = Type::Array; return j; }
Json Json::array(std::initializer_list<Json> items) {
    Json j = array();
    j.vals_.reserve(items.size());
    for (const auto& it : items) j.vals_.push_back(it);
    return j;
}
Json Json::object() { Json j; j.type_ = Type::Object; return j; }

Json Json::bigint(std::string decimal) {
    if (decimal.empty() || decimal.size() > kMaxJsonNumberChars)
        throw ValidationError("invalid big integer");
    size_t pos = 0;
    bool neg = false;
    if (decimal[0] == '-') {
        neg = true;
        pos = 1;
        if (decimal.size() == 1) throw ValidationError("invalid big integer");
    }
    if (decimal[pos] < '0' || decimal[pos] > '9') throw ValidationError("invalid big integer");
    if (decimal[pos] == '0' && (decimal.size() != pos + 1 || neg))
        throw ValidationError("invalid big integer");
    for (size_t i = pos; i < decimal.size(); ++i)
        if (decimal[i] < '0' || decimal[i] > '9') throw ValidationError("invalid big integer");
    Json j;
    j.type_ = Type::BigInt;
    j.str_ = std::move(decimal);
    return j;
}

bool Json::as_bool() const {
    if (type_ != Type::Bool) throw ValidationError("JSON value is not a boolean");
    return bool_;
}
const std::string& Json::as_string() const {
    if (type_ != Type::String) throw ValidationError("JSON value is not a string");
    return str_;
}
bool Json::try_as_int64(int64_t& out) const noexcept {
    if (type_ == Type::Int) {
        out = int_;
        return true;
    }
    if (type_ == Type::BigInt) {
        int64_t v = 0;
        auto res = std::from_chars(str_.data(), str_.data() + str_.size(), v);
        if (res.ec == std::errc() && res.ptr == str_.data() + str_.size()) {
            out = v;
            return true;
        }
    }
    return false;
}
int64_t Json::as_int64() const {
    int64_t out = 0;
    if (!try_as_int64(out)) throw ValidationError("JSON value is not a 64-bit integer");
    return out;
}
double Json::as_double() const {
    if (type_ == Type::Double) return double_;
    if (type_ == Type::Int) return static_cast<double>(int_);
    if (type_ == Type::BigInt) {
        double d = std::strtod(str_.c_str(), nullptr);
        if (!std::isfinite(d)) throw ValidationError("JSON number is out of range for double");
        return d;
    }
    throw ValidationError("JSON value is not a number");
}

Json& Json::set(std::string_view key, Json value) {
    if (type_ != Type::Object) throw ValidationError("JSON value is not an object");
    for (size_t i = 0; i < keys_.size(); ++i) {
        if (keys_[i] == key) {
            vals_[i] = std::move(value);
            return *this;
        }
    }
    keys_.emplace_back(key);
    vals_.push_back(std::move(value));
    return *this;
}

bool Json::set_default(std::string_view key, Json value) {
    if (has(key)) return false;
    set(key, std::move(value));
    return true;
}

bool Json::has(std::string_view key) const noexcept {
    if (type_ != Type::Object) return false;
    for (const auto& k : keys_)
        if (k == key) return true;
    return false;
}

Json* Json::find(std::string_view key) noexcept {
    if (type_ != Type::Object) return nullptr;
    for (size_t i = 0; i < keys_.size(); ++i)
        if (keys_[i] == key) return &vals_[i];
    return nullptr;
}
const Json* Json::find(std::string_view key) const noexcept {
    if (type_ != Type::Object) return nullptr;
    for (size_t i = 0; i < keys_.size(); ++i)
        if (keys_[i] == key) return &vals_[i];
    return nullptr;
}

bool Json::erase(std::string_view key) {
    if (type_ != Type::Object) return false;
    for (size_t i = 0; i < keys_.size(); ++i) {
        if (keys_[i] == key) {
            keys_.erase(keys_.begin() + static_cast<long>(i));
            vals_.erase(vals_.begin() + static_cast<long>(i));
            return true;
        }
    }
    return false;
}

Json& Json::push_back(Json value) {
    if (type_ != Type::Array) throw ValidationError("JSON value is not an array");
    vals_.push_back(std::move(value));
    return *this;
}

const Json& Json::at(size_t index) const {
    if (type_ != Type::Array && type_ != Type::Object) throw ValidationError("JSON value is not a container");
    return vals_.at(index);
}

std::string json_dumps_text(const Json& value) {
    std::string out;
    serialize_into(out, value, 0);
    return out;
}

Bytes json_dumps(const Json& value) {
    std::string text = json_dumps_text(value);
    return Bytes(text.begin(), text.end());
}

Json json_parse(std::string_view raw, bool* ok) {
    try {
        if (raw.size() > kMaxJsonInputBytes) throw ValidationError("JSON input too large");
        if (!util::utf8_valid(raw)) throw ValidationError("invalid UTF-8");
        Parser p{raw, 0};
        Json value = p.parse_value(0);
        p.skip_ws();
        if (p.i != raw.size()) p.fail("trailing data");
        if (ok) *ok = true;
        return value;
    } catch (const std::exception&) {
        if (ok) *ok = false;
        throw;
    }
}

Json json_loads_object(std::string_view raw, const std::string& what) {
    try {
        if (raw.size() > kMaxJsonInputBytes) throw ValidationError("JSON input too large");
        if (!util::utf8_valid(raw)) throw ValidationError("invalid UTF-8");
        Parser p{raw, 0};
        Json value = p.parse_value(0);
        p.skip_ws();
        if (p.i != raw.size()) p.fail("trailing data");
        if (!value.is_object()) throw ValidationError("value is not a JSON object");
        return value;
    } catch (const std::exception& exc) {
        throw DecodeError(what + " is not valid JSON: " + exc.what());
    }
}

} // namespace sinha::jwt
