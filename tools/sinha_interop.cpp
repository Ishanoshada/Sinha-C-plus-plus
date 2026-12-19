// Line-oriented interoperability helper driven by scripts/interop.py.
//
// Protocol: one command per line, tokens separated by single spaces. Binary
// and text arguments/results are lowercase hex encoded; "-" means empty.
// Each command prints either "OK <result tokens>" or "ERR <ErrorType> <msg>".
#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "sinha/sinha.hpp"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

using namespace sinha;

constexpr size_t MAX_LINE_BYTES = 128ull * 1024 * 1024;
constexpr size_t MAX_HEX_CHARS = 64ull * 1024 * 1024;
constexpr size_t MAX_XOF_BYTES = size_t(1) << 30;

std::string to_hex(const uint8_t* data, size_t len) {
    static const char* H = "0123456789abcdef";
    if (len > (std::numeric_limits<size_t>::max() - 1) / 2)
        throw ValidationError("hex output too large");
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(H[data[i] >> 4]);
        out.push_back(H[data[i] & 0x0f]);
    }
    return out;
}

std::string to_hex(const Bytes& data) { return to_hex(data.data(), data.size()); }

std::string to_hex(const std::string& s) {
    return to_hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes from_hex(std::string_view text) {
    if (text == "-") return {};
    if (text.size() > MAX_HEX_CHARS) throw ValidationError("hex argument too large");
    if (text.size() % 2 != 0) throw ValidationError("invalid hex argument");
    Bytes out(text.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = hex_nibble(text[i * 2]), lo = hex_nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) throw ValidationError("invalid hex argument");
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

std::string unhex_text(std::string_view text) {
    Bytes b = from_hex(text);
    return std::string(b.begin(), b.end());
}

std::string hex_tok(const std::string& s) { return s.empty() ? "-" : to_hex(s); }
std::string hex_tok(const Bytes& b) { return b.empty() ? "-" : to_hex(b); }

std::optional<std::string> opt_text(std::string_view tok) {
    if (tok == "-") return std::nullopt;
    return unhex_text(tok);
}

int to_int(std::string_view tok) {
    if (tok.empty()) throw ValidationError("invalid integer: ");
    int v = 0;
    auto res = std::from_chars(tok.data(), tok.data() + tok.size(), v, 10);
    if (res.ec != std::errc() || res.ptr != tok.data() + tok.size())
        throw ValidationError("invalid integer: " + std::string(tok));
    return v;
}

int checked_int_from_double(double v, const char* name) {
    if (!std::isfinite(v) || v < -2147483648.0 || v > 2147483647.0)
        throw ValidationError(std::string(name) + " out of range");
    return static_cast<int>(v);
}

double to_double(std::string_view tok) {
    try {
        size_t pos = 0;
        double v = std::stod(std::string(tok), &pos);
        if (pos != tok.size() || !std::isfinite(v)) throw std::invalid_argument("bad");
        return v;
    } catch (...) {
        throw ValidationError("invalid number: " + std::string(tok));
    }
}

bool to_bool(std::string_view tok) { return to_int(tok) != 0; }

jwt::Json parse_json_arg(std::string_view tok, const std::string& fallback = "{}") {
    if (tok == "-") return jwt::json_parse(fallback);
    std::string raw = unhex_text(tok);
    try {
        return jwt::json_parse(raw);
    } catch (const std::exception& e) {
        throw ValidationError(std::string("invalid JSON argument: ") + e.what());
    }
}

jwt::Duration json_duration(const jwt::Json& v) {
    if (v.is_string()) return jwt::parse_duration(v.as_string());
    if (v.is_number()) return jwt::Duration(v.as_double());
    throw ValidationError("expected duration string or number");
}

std::optional<std::string> json_opt_string(const jwt::Json& obj, const char* key) {
    const jwt::Json* v = obj.find(key);
    if (!v || v->is_null()) return std::nullopt;
    if (!v->is_string()) throw ValidationError(std::string("option ") + key + " must be a string");
    return v->as_string();
}

std::optional<double> json_opt_number(const jwt::Json& obj, const char* key) {
    const jwt::Json* v = obj.find(key);
    if (!v || v->is_null()) return std::nullopt;
    if (!v->is_number()) throw ValidationError(std::string("option ") + key + " must be a number");
    return v->as_double();
}

bool json_bool(const jwt::Json& obj, const char* key, bool fallback) {
    const jwt::Json* v = obj.find(key);
    if (!v || v->is_null()) return fallback;
    if (!v->is_bool()) throw ValidationError(std::string("option ") + key + " must be a bool");
    return v->as_bool();
}

std::vector<std::string> json_string_list(const jwt::Json& obj, const char* key) {
    std::vector<std::string> out;
    const jwt::Json* v = obj.find(key);
    if (!v || v->is_null()) return out;
    if (v->is_string()) {
        out.push_back(v->as_string());
    } else if (v->is_array()) {
        for (const auto& item : v->items()) {
            if (!item.is_string()) throw ValidationError(std::string("option ") + key + " must contain strings");
            out.push_back(item.as_string());
        }
    } else {
        throw ValidationError(std::string("option ") + key + " must be a string or array");
    }
    return out;
}

std::optional<jwt::AudienceValue> json_audience(const jwt::Json& obj, const char* key) {
    const jwt::Json* v = obj.find(key);
    if (!v || v->is_null()) return std::nullopt;
    if (v->is_string()) return jwt::audience_of(v->as_string());
    if (v->is_array()) {
        std::vector<std::string> values;
        for (const auto& item : v->items()) {
            if (!item.is_string()) throw ValidationError(std::string("option ") + key + " must contain strings");
            values.push_back(item.as_string());
        }
        return jwt::audience_of(values);
    }
    throw ValidationError(std::string("option ") + key + " must be a string or array");
}

jwt::JtiOption json_jti(const jwt::Json& obj, const char* key, jwt::JtiOption fallback) {
    const jwt::Json* v = obj.find(key);
    if (!v || v->is_null()) return fallback;
    if (v->is_bool()) return v->as_bool() ? jwt::JtiOption::generate() : jwt::JtiOption::off();
    if (v->is_string()) return jwt::JtiOption::literal(v->as_string());
    throw ValidationError(std::string("option ") + key + " must be a bool or string");
}

jwt::SinhaKey key_from_arg(std::string_view keyhex, std::string_view kidhex) {
    std::string text = unhex_text(keyhex);
    auto kid = opt_text(kidhex);
    return jwt::SinhaKey::from_sinha_key(text, kid);
}

jwt::EncodeOptions encode_options_from_json(const jwt::Json& o) {
    jwt::EncodeOptions eo;
    if (const auto* v = o.find("expires_in"); v && !v->is_null()) eo.expires_in = json_duration(*v);
    if (const auto* v = o.find("expires_in_null"); v && v->is_bool() && v->as_bool()) eo.expires_in = std::nullopt;
    if (const auto* v = o.find("not_before"); v && !v->is_null()) eo.not_before = json_duration(*v);
    eo.issued_at = json_bool(o, "issued_at", true);
    eo.issuer = json_opt_string(o, "issuer");
    eo.audience = json_audience(o, "audience");
    eo.subject = json_opt_string(o, "subject");
    eo.jti = json_jti(o, "jti", jwt::JtiOption::off());
    if (auto now = json_opt_number(o, "now")) eo.now = now;
    if (auto mode = json_opt_string(o, "mode")) eo.mode = *mode;
    if (auto enc = json_opt_string(o, "encoding")) eo.encoding = *enc;
    if (auto alg = json_opt_string(o, "alg")) eo.alg = *alg;
    if (const auto* h = o.find("headers"); h && h->is_object()) eo.headers = *h;
    if (auto ek = json_opt_string(o, "encryption_key")) {
        eo.encryption_key = jwt::KeySource(
            jwt::SinhaKey::from_sinha_key(*ek, json_opt_string(o, "enc_key_kid")));
    }
    return eo;
}

jwt::DecodeOptions decode_options_from_json(const jwt::Json& o) {
    jwt::DecodeOptions d;
    if (auto now = json_opt_number(o, "now")) d.now = now;
    d.require_exp = json_bool(o, "require_exp", true);
    if (o.find("issuer")) d.issuer = json_string_list(o, "issuer");
    if (o.find("audience")) d.audience = json_string_list(o, "audience");
    d.subject = json_opt_string(o, "subject");
    if (o.find("required")) d.required = json_string_list(o, "required");
    if (const auto* v = o.find("max_age"); v && !v->is_null()) d.max_age = json_duration(*v);
    if (const auto* v = o.find("leeway"); v && !v->is_null()) d.leeway = json_duration(*v);
    if (o.find("accept")) d.accept = json_string_list(o, "accept");
    if (o.find("algorithms")) d.algorithms = json_string_list(o, "algorithms");
    if (auto ek = json_opt_string(o, "encryption_key")) {
        d.encryption_key = jwt::KeySource(jwt::SinhaKey::from_sinha_key(*ek));
    }
    return d;
}

jwt::JWTOptions issuer_options_from_json(const jwt::Json& o) {
    jwt::JWTOptions jo;
    if (auto mode = json_opt_string(o, "mode")) jo.mode = *mode;
    jo.issuer = json_opt_string(o, "issuer");
    jo.audience = json_opt_string(o, "audience");
    if (const auto* v = o.find("leeway"); v && !v->is_null()) jo.leeway = json_duration(*v);
    if (const auto* v = o.find("access_ttl"); v && !v->is_null()) jo.access_ttl = json_duration(*v);
    if (const auto* v = o.find("refresh_ttl"); v && !v->is_null()) jo.refresh_ttl = json_duration(*v);
    if (const auto* v = o.find("family_ttl"); v && !v->is_null()) jo.family_ttl = json_duration(*v);
    if (auto alg = json_opt_string(o, "algorithm")) jo.algorithm = *alg;
    if (auto enc = json_opt_string(o, "encoding")) jo.encoding = *enc;
    if (auto ek = json_opt_string(o, "encryption_key")) {
        jo.encryption_key = jwt::KeySource(jwt::SinhaKey::from_sinha_key(*ek));
    }
    if (auto now = json_opt_number(o, "now")) {
        double fixed = *now;
        jo.clock = [fixed]() { return fixed; };
    }
    return jo;
}

jwt::Json token_to_json(const jwt::Token& tok) {
    jwt::Json out = jwt::Json::object();
    out.set("kind", jwt::Json::string(tok.kind));
    out.set("header", tok.header);
    out.set("claims", tok.claims);
    if (tok.inner_header) out.set("inner_header", *tok.inner_header);
    if (tok.key_id) out.set("key_id", jwt::Json::string(*tok.key_id));
    return out;
}

// Returns result tokens joined by spaces.
std::vector<std::string> dispatch(const std::vector<std::string>& a) {
    if (a.empty()) throw ValidationError("empty command");
    const std::string& cmd = a[0];
    auto require_args = [&](size_t n) {
        if (a.size() < n + 1) throw ValidationError("too few arguments for " + cmd);
    };

    if (cmd == "hash") {
        require_args(1);
        std::string text = unhex_text(a[1]);
        int letters = a.size() > 2 ? to_int(a[2]) : hashing::HASH_LETTERS;
        int group = a.size() > 3 ? to_int(a[3]) : 0;
        bool norm = a.size() > 4 ? to_bool(a[4]) : true;
        return {hex_tok(hashing::sinha_hash(text, letters, group, norm))};
    }
    if (cmd == "hash-bytes") {
        require_args(1);
        Bytes data = from_hex(a[1]);
        int letters = a.size() > 2 ? to_int(a[2]) : hashing::HASH_LETTERS;
        int group = a.size() > 3 ? to_int(a[3]) : 0;
        return {hex_tok(hashing::sinha_hash(data, letters, group, false))};
    }
    if (cmd == "fingerprint") {
        require_args(1);
        int letters = a.size() > 2 ? to_int(a[2]) : 8;
        return {hex_tok(hashing::fingerprint(unhex_text(a[1]), letters))};
    }
    if (cmd == "mac") {
        require_args(2);
        Bytes key = from_hex(a[1]);
        Bytes data = from_hex(a[2]);
        int letters = a.size() > 3 ? to_int(a[3]) : 22;
        return {hex_tok(hashing::sinha_mac(key, data, letters))};
    }
    if (cmd == "xof") {
        require_args(3);
        Bytes data = from_hex(a[1]);
        int len = to_int(a[2]);
        int domain = to_int(a[3]);
        if (len < 0 || static_cast<size_t>(len) > MAX_XOF_BYTES)
            throw ValidationError("invalid XOF output length");
        if (domain < 0 || domain > 255) throw ValidationError("invalid XOF domain");
        return {hex_tok(core::xof(data, static_cast<size_t>(len), static_cast<uint8_t>(domain)))};
    }
    if (cmd == "encode") {
        require_args(1);
        return {hex_tok(encoding::to_letters(from_hex(a[1])))};
    }
    if (cmd == "decode") {
        require_args(1);
        return {hex_tok(encoding::from_letters(unhex_text(a[1])))};
    }
    if (cmd == "keygen") {
        int group = a.size() > 1 ? to_int(a[1]) : 11;
        return {hex_tok(encoding::generate_key(group))};
    }
    if (cmd == "parse-key") {
        require_args(1);
        return {hex_tok(encoding::parse_key(unhex_text(a[1])))};
    }
    if (cmd == "key-group") {
        require_args(2);
        return {hex_tok(encoding::group(unhex_text(a[1]), to_int(a[2])))};
    }
    if (cmd == "check-add") {
        require_args(1);
        return {hex_tok(encoding::with_check(unhex_text(a[1])))};
    }
    if (cmd == "check-verify") {
        require_args(1);
        return {encoding::verify_check(unhex_text(a[1])) ? "1" : "0"};
    }
    if (cmd == "check-correct") {
        require_args(1);
        auto [fixed, status] = encoding::correct_check(unhex_text(a[1]));
        return {hex_tok(fixed), hex_tok(status)};
    }
    if (cmd == "roll") {
        require_args(2);
        std::string seed = unhex_text(a[1]);
        std::string text = unhex_text(a[2]);
        int buckets = a.size() > 3 ? to_int(a[3]) : 128;
        hashing::SinhaRoll roll(seed, true);
        uint64_t h = roll.hash(text);
        return {std::to_string(roll.base()), std::to_string(h),
                std::to_string(hashing::SinhaRoll::bucket_of(h, buckets))};
    }
    if (cmd == "roll-find-all") {
        require_args(3);
        hashing::SinhaRoll roll(unhex_text(a[1]), true);
        auto positions = roll.find_all(unhex_text(a[2]), unhex_text(a[3]));
        if (positions.empty()) return {"-"};
        std::string joined;
        for (size_t i = 0; i < positions.size(); ++i) {
            if (i) joined.push_back(',');
            joined += std::to_string(positions[i]);
        }
        return {joined};
    }
    if (cmd == "kdf") {
        require_args(4);
        Bytes pw = from_hex(a[1]);
        Bytes salt = from_hex(a[2]);
        return {to_hex(kdf::derive_key(pw, salt, to_int(a[3]), to_int(a[4])))};
    }
    if (cmd == "scrypt") {
        require_args(5);
        Bytes pw = from_hex(a[1]);
        Bytes salt = from_hex(a[2]);
        return {to_hex(rsa::scrypt_key(pw, salt, to_int(a[3]), to_int(a[4]), to_int(a[5]), 32))};
    }
    if (cmd == "entropy") {
        require_args(1);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.6f", kdf::estimate_entropy(unhex_text(a[1])));
        return {buf};
    }
    if (cmd == "crack-time") {
        require_args(2);
        return {hex_tok(kdf::crack_time(to_double(a[1]), to_double(a[2])))};
    }
    if (cmd == "wrap") {
        require_args(5);
        Bytes key = from_hex(a[1]);
        Bytes nonce = from_hex(a[2]);
        Bytes ad = from_hex(a[3]);
        Bytes data = from_hex(a[4]);
        bool dec = to_bool(a[5]);
        auto [out, tag] = cipher::wrap(key, nonce, ad, data, dec);
        return {hex_tok(out), hex_tok(tag)};
    }
    if (cmd == "cipher-encrypt") {
        require_args(7);
        cipher::Config cfg;
        cfg.password = opt_text(a[1]);
        cfg.key = opt_text(a[2]);
        Bytes plain = from_hex(a[3]);
        cfg.logn = to_int(a[4]);
        cfg.passes = to_int(a[5]);
        cfg.group = to_int(a[6]);
        cfg.allow_weak = to_bool(a[7]);
        cfg.unsafe_low_cost = a.size() > 8 ? to_bool(a[8]) : false;
        return {hex_tok(cipher::encrypt(plain, cfg))};
    }
    if (cmd == "cipher-decrypt") {
        require_args(7);
        cipher::Config cfg;
        cfg.password = opt_text(a[1]);
        cfg.key = opt_text(a[2]);
        std::string token = unhex_text(a[3]);
        cfg.logn = to_int(a[4]);
        cfg.passes = to_int(a[5]);
        cfg.group = to_int(a[6]);
        cfg.unsafe_low_cost = to_bool(a[7]);
        return {hex_tok(cipher::decrypt(token, cfg))};
    }
    if (cmd == "rsa-keygen") {
        require_args(2);
        auto [pub, prv] = rsa::generate_keypair(to_int(a[1]), to_bool(a[2]));
        return {hex_tok(rsa::export_public(pub)), hex_tok(rsa::export_private(prv)),
                hex_tok(rsa::key_fingerprint(pub))};
    }
    if (cmd == "rsa-public-export") {
        require_args(1);
        auto pub = rsa::import_public(unhex_text(a[1]));
        return {hex_tok(rsa::export_public(pub))};
    }
    if (cmd == "rsa-public-fingerprint") {
        require_args(1);
        auto pub = rsa::import_public(unhex_text(a[1]));
        int letters = a.size() > 2 ? to_int(a[2]) : 16;
        int group = a.size() > 3 ? to_int(a[3]) : 4;
        return {hex_tok(rsa::key_fingerprint(pub, letters, group))};
    }
    if (cmd == "rsa-private-to-public" || cmd == "rsa-export-private") {
        require_args(2);
        rsa::ImportPrivateConfig in;
        std::string in_text = unhex_text(a[1]);
        auto in_pass = opt_text(a[2]);
        if (cmd == "rsa-private-to-public") {
            if (a.size() > 3) in.kdf = unhex_text(a[3]);
            if (a.size() > 4) in.logn = to_int(a[4]);
            if (a.size() > 5) in.passes = to_int(a[5]);
            if (a.size() > 6) in.unsafe_low_cost = to_bool(a[6]);
            auto prv = rsa::import_private(in_text, in_pass, in);
            return {hex_tok(rsa::export_public(prv.pub))};
        }
        require_args(4);
        auto out_pass = opt_text(a[3]);
        jwt::Json o = parse_json_arg(a[4]);
        rsa::ExportPrivateConfig ec;
        if (auto v = json_opt_number(o, "group")) ec.group = checked_int_from_double(*v, "group");
        if (auto v = json_opt_string(o, "kdf")) ec.kdf = *v;
        if (auto v = json_opt_number(o, "scrypt_logn"))
            ec.scrypt_logn = checked_int_from_double(*v, "scrypt_logn");
        if (auto v = json_opt_number(o, "logn")) ec.logn = checked_int_from_double(*v, "logn");
        if (auto v = json_opt_number(o, "passes"))
            ec.passes = checked_int_from_double(*v, "passes");
        ec.allow_weak = json_bool(o, "allow_weak", false);
        ec.unsafe_low_cost = json_bool(o, "unsafe_low_cost", false);
        if (auto v = json_opt_string(o, "in_kdf")) in.kdf = *v;
        if (auto v = json_opt_number(o, "in_logn"))
            in.logn = checked_int_from_double(*v, "in_logn");
        if (auto v = json_opt_number(o, "in_passes"))
            in.passes = checked_int_from_double(*v, "in_passes");
        in.unsafe_low_cost = json_bool(o, "in_unsafe_low_cost", false);
        auto prv = rsa::import_private(in_text, in_pass, in);
        return {hex_tok(rsa::export_private(prv, out_pass, ec))};
    }
    if (cmd == "rsa-encrypt") {
        require_args(2);
        auto pub = rsa::import_public(unhex_text(a[1]));
        int group = a.size() > 3 ? to_int(a[3]) : 8;
        return {hex_tok(rsa::encrypt_pk(from_hex(a[2]), pub, group))};
    }
    if (cmd == "rsa-decrypt") {
        require_args(7);
        rsa::ImportPrivateConfig in;
        in.kdf = unhex_text(a[4]);
        in.logn = to_int(a[5]);
        in.passes = to_int(a[6]);
        in.unsafe_low_cost = to_bool(a[7]);
        auto prv = rsa::import_private(unhex_text(a[1]), opt_text(a[2]), in);
        return {hex_tok(rsa::decrypt_pk(unhex_text(a[3]), prv))};
    }
    if (cmd == "rsa-sign") {
        require_args(7);
        rsa::ImportPrivateConfig in;
        in.kdf = unhex_text(a[5]);
        in.logn = to_int(a[6]);
        in.passes = to_int(a[7]);
        in.unsafe_low_cost = a.size() > 8 ? to_bool(a[8]) : false;
        // Always import with the requested config (auto accepts unsealed too).
        std::optional<std::string> pass = opt_text(a[2]);
        auto prv = rsa::import_private(unhex_text(a[1]), pass, in);
        Bytes msg = from_hex(a[3]);
        int group = to_int(a[4]);
        return {hex_tok(rsa::sign(msg, prv, group))};
    }
    if (cmd == "rsa-verify") {
        require_args(3);
        auto pub = rsa::import_public(unhex_text(a[1]));
        Bytes msg = from_hex(a[2]);
        bool ok = rsa::verify(msg, unhex_text(a[3]), pub);
        return {ok ? "1" : "0"};
    }
    if (cmd == "jwt-key-fingerprint") {
        require_args(1);
        auto key = key_from_arg(a[1], a.size() > 2 ? a[2] : "-");
        return {hex_tok(key.fingerprint())};
    }
    if (cmd == "jwt-key-export") {
        require_args(2);
        int group = a.size() > 3 ? to_int(a[3]) : 11;
        std::string text = unhex_text(a[1]);
        jwt::SinhaKey key = jwt::SinhaKey::from_sinha_key(text, opt_text(a[2]));
        return {hex_tok(key.to_sinha_key(group))};
    }
    if (cmd == "jwt-key-derive") {
        require_args(2);
        jwt::SinhaKey key = key_from_arg(a[1], "-");
        std::string ctx = unhex_text(a[2]);
        auto kid = a.size() > 3 ? opt_text(a[3]) : std::nullopt;
        jwt::SinhaKey derived = key.derive(ctx, kid);
        return {hex_tok(derived.to_sinha_key(11)), hex_tok(derived.fingerprint())};
    }
    if (cmd == "jwt-key-from-bytes") {
        require_args(1);
        Bytes raw = from_hex(a[1]);
        auto kid = a.size() > 2 ? opt_text(a[2]) : std::nullopt;
        jwt::SinhaKey key = jwt::SinhaKey::from_bytes(raw, kid);
        return {hex_tok(key.to_sinha_key(11)), hex_tok(key.fingerprint())};
    }
    if (cmd == "jwt-key-from-password") {
        require_args(5);
        std::string pw = unhex_text(a[1]);
        Bytes salt = from_hex(a[2]);
        auto kid = opt_text(a[5]);
        jwt::SinhaKey key = jwt::SinhaKey::from_password(
            pw, salt, to_int(a[3]), to_int(a[4]), kid, a.size() > 6 && to_bool(a[6]));
        return {hex_tok(key.to_sinha_key(11)), hex_tok(key.fingerprint())};
    }
    if (cmd == "jwt-sign" || cmd == "jwt-sign-bytes") {
        require_args(4);
        jwt::SinhaKey key = key_from_arg(a[1], a[2]);
        jwt::SignOptions so;
        so.alg = unhex_text(a[4]);
        so.encoding = a.size() > 5 ? unhex_text(a[5]) : "sinhala";
        if (cmd == "jwt-sign") {
            jwt::Json payload = parse_json_arg(a[3]);
            return {hex_tok(jwt::sign(payload, jwt::KeySource(key), so))};
        }
        return {hex_tok(jwt::sign(from_hex(a[3]), jwt::KeySource(key), so))};
    }
    if (cmd == "jwt-verify") {
        require_args(2);
        std::string token = unhex_text(a[1]);
        auto key = key_from_arg(a[2], a.size() > 3 ? a[3] : "-");
        auto [header, payload] = jwt::verify_signature(token, jwt::KeySource(key));
        return {hex_tok(payload), hex_tok(jwt::json_dumps_text(header))};
    }
    if (cmd == "jwt-encrypt" || cmd == "jwt-encrypt-bytes") {
        require_args(3);
        jwt::SinhaKey key = key_from_arg(a[1], a[2]);
        jwt::EncryptOptions eo;
        eo.encoding = a.size() > 4 ? unhex_text(a[4]) : "sinhala";
        if (cmd == "jwt-encrypt") {
            jwt::Json payload = parse_json_arg(a[3]);
            return {hex_tok(jwt::encrypt(payload, jwt::KeySource(key), eo))};
        }
        return {hex_tok(jwt::encrypt(from_hex(a[3]), jwt::KeySource(key), eo))};
    }
    if (cmd == "jwt-decrypt") {
        require_args(2);
        auto key = jwt::SinhaKey::from_sinha_key(unhex_text(a[2]));
        auto [header, plain] = jwt::decrypt(unhex_text(a[1]), jwt::KeySource(key));
        return {hex_tok(jwt::json_dumps_text(header)), hex_tok(plain)};
    }
    if (cmd == "jwt-encode") {
        require_args(3);
        jwt::SinhaKey key = key_from_arg(a[1], "-");
        jwt::Json claims = parse_json_arg(a[2]);
        jwt::Json opts = parse_json_arg(a[3]);
        jwt::EncodeOptions eo = encode_options_from_json(opts);
        return {hex_tok(jwt::encode(claims, jwt::KeySource(key), eo))};
    }
    if (cmd == "jwt-decode-complete") {
        require_args(3);
        jwt::SinhaKey key = key_from_arg(a[1], "-");
        jwt::Json opts = parse_json_arg(a[2]);
        jwt::DecodeOptions d = decode_options_from_json(opts);
        jwt::Token tok = jwt::decode_complete(unhex_text(a[3]), jwt::KeySource(key), d);
        return {hex_tok(jwt::json_dumps_text(token_to_json(tok)))};
    }
    if (cmd == "jwt-inspect") {
        require_args(1);
        return {hex_tok(jwt::json_dumps_text(jwt::inspect_unverified(unhex_text(a[1]))))};
    }
    if (cmd == "jwt-recode") {
        require_args(2);
        return {hex_tok(jwt::recode(unhex_text(a[1]), unhex_text(a[2])))};
    }
    if (cmd == "jwt-token-type") {
        require_args(1);
        return {hex_tok(jwt::token_type(unhex_text(a[1])))};
    }
    if (cmd == "jwt-extract-bearer") {
        require_args(1);
        return {hex_tok(jwt::extract_bearer(unhex_text(a[1])))};
    }
    if (cmd == "jwt-issuer-issue") {
        require_args(4);
        jwt::SinhaKey key = key_from_arg(a[1], "-");
        jwt::Json opts = parse_json_arg(a[2]);
        jwt::JWTOptions jo = issuer_options_from_json(opts);
        jwt::SinhaJWT issuer(jwt::KeySource(key), jo);
        auto subject = opt_text(a[3]);
        jwt::Json claims = parse_json_arg(a[4]);
        jwt::IssueOptions io;
        if (a.size() > 5) {
            jwt::Json io_json = parse_json_arg(a[5]);
            if (const auto* v = io_json.find("ttl"); v && !v->is_null()) io.ttl = json_duration(*v);
            if (const auto* v = io_json.find("not_before"); v && !v->is_null()) io.not_before = json_duration(*v);
            io.token_use = json_opt_string(io_json, "token_use");
            io.audience = json_audience(io_json, "audience");
            io.jti = json_jti(io_json, "jti", jwt::JtiOption::generate());
            if (const auto* h = io_json.find("headers"); h && h->is_object()) io.headers = *h;
        }
        return {hex_tok(issuer.issue(subject, claims, io))};
    }
    if (cmd == "jwt-issuer-issue-pair") {
        require_args(4);
        jwt::SinhaKey key = key_from_arg(a[1], "-");
        jwt::Json opts = parse_json_arg(a[2]);
        jwt::JWTOptions jo = issuer_options_from_json(opts);
        jwt::SinhaJWT issuer(jwt::KeySource(key), jo);
        std::string subject = unhex_text(a[3]);
        jwt::Json claims = parse_json_arg(a[4]);
        jwt::IssuePairOptions po;
        if (a.size() > 5) {
            jwt::Json p = parse_json_arg(a[5]);
            po.family = json_opt_string(p, "family");
            if (const auto* v = p.find("family_start"); v && v->is_number()) po.family_start = v->as_double();
        }
        jwt::TokenPair pair = issuer.issue_pair(subject, claims, po);
        jwt::Json out = jwt::Json::object();
        out.set("access", jwt::Json::string(pair.access));
        out.set("refresh", jwt::Json::string(pair.refresh));
        out.set("family", jwt::Json::string(pair.family));
        out.set("access_expires_at", jwt::Json::integer(pair.access_expires_at));
        out.set("refresh_expires_at", jwt::Json::integer(pair.refresh_expires_at));
        return {hex_tok(jwt::json_dumps_text(out))};
    }
    if (cmd == "jwt-issuer-verify") {
        require_args(4);
        jwt::SinhaKey key = key_from_arg(a[1], "-");
        jwt::Json opts = parse_json_arg(a[2]);
        jwt::JWTOptions jo = issuer_options_from_json(opts);
        jwt::SinhaJWT issuer(jwt::KeySource(key), jo);
        jwt::Json vo = parse_json_arg(a[4]);
        jwt::VerifyOptions v;
        if (const auto* x = vo.find("audience"); x && !x->is_null()) v.audience = json_string_list(vo, "audience");
        v.subject = json_opt_string(vo, "subject");
        v.token_use = json_opt_string(vo, "token_use");
        if (vo.find("required")) v.required = json_string_list(vo, "required");
        if (const auto* x = vo.find("max_age"); x && !x->is_null()) v.max_age = json_duration(*x);
        v.once = json_bool(vo, "once", false);
        v.check_revocation = json_bool(vo, "check_revocation", true);
        if (vo.find("accept")) v.accept = json_string_list(vo, "accept");
        jwt::Token tok = issuer.verify_complete(unhex_text(a[3]), v);
        return {hex_tok(jwt::json_dumps_text(token_to_json(tok)))};
    }
    if (cmd == "jwt-apply-encode-recode") {
        // recode roundtrip convenience: already covered above.
    }
    throw ValidationError("unknown command: " + cmd);
}

} // namespace

bool read_line_bounded(std::string& line, bool& too_long) {
    line.clear();
    too_long = false;
    int c = 0;
    bool any = false;
    while ((c = std::cin.get()) != std::char_traits<char>::eof()) {
        any = true;
        if (c == '\n') break;
        if (line.size() >= MAX_LINE_BYTES) {
            too_long = true;
        } else {
            line.push_back(static_cast<char>(c));
        }
    }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return any;
}

int main() {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    std::ios::sync_with_stdio(false);
    std::string line;
    while (true) {
        bool too_long = false;
        if (!read_line_bounded(line, too_long)) break;
        if (too_long) {
            std::cout << "ERR ValidationError "
                      << to_hex(std::string("input line exceeds maximum size")) << "\n";
            std::cout.flush();
            continue;
        }
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> tokens;
        std::string cur;
        for (char c : line) {
            if (c == ' ') {
                tokens.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        tokens.push_back(cur);
        try {
            std::vector<std::string> out = dispatch(tokens);
            std::string joined;
            for (size_t i = 0; i < out.size(); ++i) {
                if (i) joined.push_back(' ');
                joined += out[i].empty() ? "-" : out[i];
            }
            std::cout << "OK " << joined << "\n";
        } catch (const Error& e) {
            std::string msg;
            try { msg = to_hex(std::string(e.what())); } catch (...) { msg = "-"; }
            std::cout << "ERR " << e.type() << " " << (msg.empty() ? "-" : msg) << "\n";
        } catch (const std::exception& e) {
            std::string msg;
            try { msg = to_hex(std::string(e.what())); } catch (...) { msg = "-"; }
            std::cout << "ERR Exception " << (msg.empty() ? "-" : msg) << "\n";
        }
        std::cout.flush();
    }
    return 0;
}
