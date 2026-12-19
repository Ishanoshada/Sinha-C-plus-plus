#include "sinha/jwt/tokens.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>
#include <set>
#include <string>

#include "sinha/cipher/aead.hpp"
#include "sinha/core/constants.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/hashing/sponge_hash.hpp"
#include "sinha/jwt/codec.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::jwt {
namespace {

constexpr const char* MAC_LABEL = "SINHA-JWT-v1";
constexpr size_t MAC_LABEL_LEN = 13; // includes trailing NUL
constexpr const char* AD_LABEL = "SINHA-JWE-v1";
constexpr size_t AD_LABEL_LEN = 13;

double current_time() {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

double clock_now(const std::optional<double>& now) { return now ? *now : current_time(); }

bool is_reserved_header(std::string_view name) {
    return name == "alg" || name == "typ" || name == "enc" || name == "kid" || name == "cty";
}

Bytes payload_bytes(const Json& payload) { return json_dumps(payload); }
Bytes payload_bytes(const Bytes& payload) { return payload; }
Bytes payload_bytes(std::string_view payload) { return Bytes(payload.begin(), payload.end()); }

Bytes mac_tag(const SinhaKey& key, const std::string& alg, const Bytes& header_raw,
              const Bytes& payload_raw) {
    if (header_raw.size() > std::numeric_limits<uint32_t>::max())
        throw ValidationError("header too large");
    std::string label(MAC_LABEL, MAC_LABEL_LEN);
    label += alg;
    label.push_back('\0');
    auto it = mac_algs().find(alg);
    if (it == mac_algs().end()) throw UnsupportedAlgorithmError("unknown MAC algorithm");
    hashing::SinhaHash h = key.mac_prefix(label).copy();
    h.update(core::u32be(static_cast<uint32_t>(header_raw.size())));
    h.update(header_raw);
    h.update(payload_raw);
    return h.digest(static_cast<size_t>(3 * it->second / 4));
}

int64_t checked_time_int64(double value, const char* label) {
    constexpr double kMaxExclusive = 9223372036854775808.0;
    constexpr double kMinInclusive = -9223372036854775808.0;
    if (!std::isfinite(value) || value >= kMaxExclusive || value < kMinInclusive)
        throw ValidationError(std::string(label) + " is out of range");
    return static_cast<int64_t>(value);
}

// Header key ordering matches Python: base keys, kid, custom headers, cty.
Json build_header_ordered(Json base, const SinhaKey& key, const std::optional<Json>& headers,
                          const std::optional<std::string>& cty) {
    if (key.kid()) base.set("kid", Json::string(*key.kid()));
    if (headers) {
        if (!headers->is_object()) throw ValidationError("custom headers must be a JSON object");
        if (!headers->empty()) {
            std::vector<std::string> bad;
            for (const auto& name : headers->keys()) {
                if (is_reserved_header(name)) bad.push_back(name);
            }
            if (!bad.empty()) {
                std::sort(bad.begin(), bad.end());
                std::string rendered = "[";
                for (size_t i = 0; i < bad.size(); ++i) {
                    if (i) rendered += ", ";
                    rendered += "'" + bad[i] + "'";
                }
                rendered += "]";
                throw ValidationError("custom headers may not set reserved names: " + rendered);
            }
            for (size_t i = 0; i < headers->keys().size(); ++i) {
                base.set(headers->keys()[i], headers->values()[i]);
            }
        }
    }
    if (cty && !cty->empty()) base.set("cty", Json::string(*cty));
    return base;
}

std::pair<std::string, std::vector<std::string>> split_token(const std::string& token,
                                                              const std::vector<int>& counts,
                                                              size_t max_size) {
    if (!util::utf8_valid(token)) throw DecodeError("token is not valid UTF-8");
    size_t char_count = util::utf8_codepoint_count(token);
    if (char_count > max_size) throw DecodeError("token exceeds maximum size");
    std::string enc = detect_encoding(token);
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t pos = token.find('.', start);
        if (pos == std::string::npos) {
            parts.push_back(token.substr(start));
            break;
        }
        parts.push_back(token.substr(start, pos - start));
        start = pos + 1;
    }
    bool accepted = false;
    for (int c : counts) {
        if (parts.size() == static_cast<size_t>(c)) accepted = true;
    }
    if (!accepted) {
        std::string expected;
        for (size_t i = 0; i < counts.size(); ++i) {
            if (i) expected += " or ";
            expected += std::to_string(counts[i]);
        }
        throw DecodeError("expected " + expected + " segments, got " +
                          std::to_string(parts.size()));
    }
    for (const auto& part : parts) {
        if (part.empty()) throw DecodeError("empty token segment");
    }
    return {enc, parts};
}

Json parse_header_raw(const Bytes& raw) {
    if (raw.size() > MAX_HEADER_SIZE) throw DecodeError("header too large");
    std::string_view view(reinterpret_cast<const char*>(raw.data()), raw.size());
    Json header = json_loads_object(view, "header");
    if (header.has("crit")) {
        throw UnsupportedAlgorithmError("critical header extensions are not supported");
    }
    return header;
}

Json parse_header(const std::string& seg, const std::string& enc) {
    return parse_header_raw(seg_decode(seg, enc));
}

std::string new_jti() {
    return encoding::to_letters(core::random_bytes(12));
}

std::set<std::string> name_set(const std::vector<std::string>& values) {
    return std::set<std::string>(values.begin(), values.end());
}

std::string escape_repr(std::string_view s) {
    return "'" + std::string(s) + "'";
}

template <typename Payload>
std::string sign_impl(const Payload& payload, const KeySource& key, const SignOptions& options) {
    if (!mac_algs().count(options.alg)) {
        throw UnsupportedAlgorithmError("unknown MAC algorithm " + escape_repr(options.alg));
    }
    check_encoding(options.encoding);
    SinhaKey k = key.single();
    Bytes payload_raw = payload_bytes(payload);
    if (payload_raw.empty()) throw ValidationError("payload must not be empty");
    if (payload_raw.size() > std::numeric_limits<uint32_t>::max())
        throw ValidationError("payload too large");
    Json base = Json::object();
    base.set("alg", Json::string(options.alg));
    base.set("typ", Json::string(TYP_SIGNED));
    Json header = build_header_ordered(base, k, options.headers, options.cty);
    Bytes header_raw = json_dumps(header);
    Bytes tag = mac_tag(k, options.alg, header_raw, payload_raw);
    return seg_encode(header_raw, options.encoding) + "." +
           seg_encode(payload_raw, options.encoding) + "." +
           seg_encode(tag, options.encoding, true);
}

template <typename Payload>
std::string encrypt_impl(const Payload& payload, const KeySource& key, const EncryptOptions& options) {
    check_encoding(options.encoding);
    SinhaKey k = key.single();
    Json base = Json::object();
    base.set("alg", Json::string("dir"));
    base.set("enc", Json::string(ENC_ALG));
    base.set("typ", Json::string(TYP_ENCRYPTED));
    Json header = build_header_ordered(base, k, options.headers, options.cty);
    Bytes header_raw = json_dumps(header);
    Bytes data = payload_bytes(payload);
    if (data.size() > std::numeric_limits<uint32_t>::max())
        throw ValidationError("payload too large");
    Bytes framed = core::u32be(static_cast<uint32_t>(data.size()));
    framed.insert(framed.end(), data.begin(), data.end());
    size_t target = cipher::payload_len(data.size());
    if (framed.size() < target) framed.insert(framed.end(), target - framed.size(), 0);
    else if (framed.size() > target) throw ValidationError("payload framing overflow");
    Bytes nonce = core::random_bytes(16);
    Bytes ad(AD_LABEL, AD_LABEL + AD_LABEL_LEN);
    ad.insert(ad.end(), header_raw.begin(), header_raw.end());
    auto [ct, tag] = cipher::wrap(k.enc_key(), nonce, ad, framed, false);
    return seg_encode(header_raw, options.encoding) + "." +
           seg_encode(nonce, options.encoding) + "." +
           seg_encode(ct, options.encoding, true) + "." +
           seg_encode(tag, options.encoding, false);
}

} // namespace

const std::map<std::string, int>& mac_algs() {
    static const std::map<std::string, int> algs = {{"SMAC144", 24}, {"SMAC240", 40}};
    return algs;
}

std::vector<std::string> mac_algorithms() { return {"SMAC144", "SMAC240"}; }

std::string extract_bearer(std::string_view header_value) {
    std::vector<std::string_view> parts;
    size_t start = 0;
    while (true) {
        size_t pos = header_value.find(' ', start);
        if (pos == std::string_view::npos) {
            parts.push_back(header_value.substr(start));
            break;
        }
        parts.push_back(header_value.substr(start, pos - start));
        start = pos + 1;
    }
    if (parts.size() != 2 || parts[0].empty() || parts[1].empty()) {
        throw DecodeError("malformed Authorization header");
    }
    if (core::ascii_lower(parts[0]) != "bearer") {
        throw DecodeError("malformed Authorization header");
    }
    return std::string(parts[1]);
}

std::string extract_bearer_optional(const std::optional<std::string>& header_value) {
    if (!header_value) throw DecodeError("missing Authorization header");
    return extract_bearer(std::string_view(*header_value));
}

std::string token_type(std::string_view token) {
    size_t count = 1;
    for (char c : token) {
        if (c == '.') ++count;
    }
    if (count == 3) return "signed";
    if (count == 4) return "encrypted";
    throw DecodeError("not a Sinhala-JWT (segment count)");
}

std::string sign(const Json& payload, const KeySource& key, const SignOptions& options) {
    return sign_impl(payload, key, options);
}
std::string sign(const Bytes& payload, const KeySource& key, const SignOptions& options) {
    return sign_impl(payload, key, options);
}
std::string sign(std::string_view payload, const KeySource& key, const SignOptions& options) {
    return sign_impl(payload, key, options);
}

std::pair<Json, Bytes> verify_signature(const std::string& token, const KeySource& key,
                                        const VerifySignatureOptions& options) {
    auto split = split_token(token, {3}, options.max_size);
    const std::string& enc = split.first;
    const auto& parts = split.second;
    Bytes header_raw = seg_decode(parts[0], enc);
    Json header = parse_header_raw(header_raw);
    const Json* typ = header.find("typ");
    if (!typ || !typ->is_string() || typ->as_string() != TYP_SIGNED) {
        throw UnsupportedAlgorithmError("not a signed Sinhala-JWT (typ)");
    }
    std::set<std::string> allowed = name_set(options.algorithms);
    const Json* alg_value = header.find("alg");
    if (!alg_value || !alg_value->is_string()) {
        throw UnsupportedAlgorithmError("algorithm not accepted");
    }
    const std::string alg = alg_value->as_string();
    if (!mac_algs().count(alg) || !allowed.count(alg)) {
        throw UnsupportedAlgorithmError("algorithm not accepted");
    }
    Bytes tag = seg_decode(parts[2], enc, true);
    size_t expected_len = static_cast<size_t>(3 * mac_algs().at(alg) / 4);
    if (tag.size() != expected_len) throw InvalidSignatureError("bad tag length");
    Bytes payload_raw = seg_decode(parts[1], enc);
    bool ok = false;
    for (const SinhaKey& candidate : resolve_keys(key, header)) {
        Bytes expected = mac_tag(candidate, alg, header_raw, payload_raw);
        bool match = core::constant_time_equal(expected, tag);
        ok = ok || match;
    }
    if (!ok) throw InvalidSignatureError("signature verification failed");
    return {header, payload_raw};
}

std::string encrypt(const Json& payload, const KeySource& key, const EncryptOptions& options) {
    return encrypt_impl(payload, key, options);
}
std::string encrypt(const Bytes& payload, const KeySource& key, const EncryptOptions& options) {
    return encrypt_impl(payload, key, options);
}
std::string encrypt(std::string_view payload, const KeySource& key, const EncryptOptions& options) {
    return encrypt_impl(payload, key, options);
}

std::pair<Json, Bytes> decrypt(const std::string& token, const KeySource& key,
                               const DecryptOptions& options) {
    auto split = split_token(token, {4}, options.max_size);
    const std::string& enc = split.first;
    const auto& parts = split.second;
    Bytes header_raw = seg_decode(parts[0], enc);
    Json header = parse_header_raw(header_raw);
    const Json* typ = header.find("typ");
    const Json* encv = header.find("enc");
    const Json* algv = header.find("alg");
    if (!typ || !typ->is_string() || typ->as_string() != TYP_ENCRYPTED ||
        !encv || !encv->is_string() || encv->as_string() != ENC_ALG ||
        !algv || !algv->is_string() || algv->as_string() != "dir") {
        throw UnsupportedAlgorithmError("not an encrypted Sinhala-JWT (typ/enc/alg)");
    }
    Bytes nonce = seg_decode(parts[1], enc);
    Bytes ct = seg_decode(parts[2], enc, true);
    Bytes tag = seg_decode(parts[3], enc);
    if (nonce.size() != 16 || tag.size() != 16 || ct.size() < 64 || ct.size() % 3 != 0) {
        throw DecodeError("bad nonce/tag/ciphertext length");
    }
    Bytes ad(AD_LABEL, AD_LABEL + AD_LABEL_LEN);
    ad.insert(ad.end(), header_raw.begin(), header_raw.end());
    bool ok = false;
    Bytes result;
    for (const SinhaKey& candidate : resolve_keys(key, header)) {
        auto wrapped = cipher::wrap(candidate.enc_key(), nonce, ad, ct, true);
        if (core::constant_time_equal(tag, wrapped.second)) {
            ok = true;
            result = std::move(wrapped.first);
            break;
        }
    }
    if (!ok) throw DecryptionError("decryption failed (wrong key or tampered token)");
    if (result.size() < 4) throw DecryptionError("malformed plaintext frame");
    uint32_t size = static_cast<uint32_t>((static_cast<uint32_t>(result[0]) << 24) |
                                          (static_cast<uint32_t>(result[1]) << 16) |
                                          (static_cast<uint32_t>(result[2]) << 8) | result[3]);
    uint64_t end = static_cast<uint64_t>(4) + static_cast<uint64_t>(size);
    if (end > result.size()) {
        throw DecryptionError("malformed plaintext frame");
    }
    for (size_t i = static_cast<size_t>(end); i < result.size(); ++i) {
        if (result[i] != 0) throw DecryptionError("malformed plaintext frame");
    }
    if (ct.size() != cipher::payload_len(size)) {
        throw DecryptionError("malformed plaintext frame");
    }
    return {header, Bytes(result.begin() + 4,
                          result.begin() + static_cast<std::ptrdiff_t>(end))};
}

Json build_claims(Json claims, const BuildClaimsOptions& options) {
    Json out;
    if (claims.is_null()) {
        out = Json::object();
    } else if (claims.is_object()) {
        out = std::move(claims);
    } else {
        throw ValidationError("claims must be a JSON object");
    }
    double t = clock_now(options.now);
    if (!std::isfinite(t)) throw ValidationError("invalid clock value");
    if (options.issued_at) {
        out.set_default("iat", Json(checked_time_int64(t, "iat")));
    }
    if (options.expires_in) {
        if (!std::isfinite(options.expires_in->seconds))
            throw ValidationError("expires_in must be finite");
        out.set_default("exp", Json(checked_time_int64(t + options.expires_in->seconds, "exp")));
    }
    if (options.not_before) {
        if (!std::isfinite(options.not_before->seconds))
            throw ValidationError("not_before must be finite");
        out.set_default("nbf", Json(checked_time_int64(t + options.not_before->seconds, "nbf")));
    }
    if (options.issuer) out.set_default("iss", Json::string(*options.issuer));
    if (options.audience) out.set_default("aud", audience_to_json(*options.audience));
    if (options.subject) out.set_default("sub", Json::string(*options.subject));
    if (options.jti.mode == JtiOption::Mode::Generate) {
        out.set_default("jti", Json::string(new_jti()));
    } else if (options.jti.mode == JtiOption::Mode::Literal && !options.jti.value.empty()) {
        out.set_default("jti", Json::string(options.jti.value));
    }
    return out;
}

std::string encode(const Json& claims, const KeySource& key, const EncodeOptions& options) {
    if (options.mode != "sign" && options.mode != "encrypt" && options.mode != "nested") {
        throw ValidationError("mode must be 'sign', 'encrypt' or 'nested'");
    }
    Json body = build_claims(claims, static_cast<const BuildClaimsOptions&>(options));
    if (options.mode == "sign") {
        SignOptions s;
        s.alg = options.alg;
        s.headers = options.headers;
        s.encoding = options.encoding;
        return sign(body, key, s);
    }
    if (options.mode == "encrypt") {
        EncryptOptions e;
        e.headers = options.headers;
        e.encoding = options.encoding;
        return encrypt(body, key, e);
    }
    SignOptions inner;
    inner.alg = options.alg;
    inner.encoding = "b64";
    std::string inner_token = sign(body, key, inner);
    EncryptOptions e;
    e.headers = options.headers;
    e.encoding = options.encoding;
    e.cty = std::string(TYP_SIGNED);
    const KeySource& enc_key = options.encryption_key ? *options.encryption_key : key;
    return encrypt(inner_token, enc_key, e);
}

Token decode_complete(const std::string& token, const KeySource& key,
                      const DecodeOptions& options) {
    std::set<std::string> allowed = name_set(options.accept);
    if (options.max_size <= std::numeric_limits<size_t>::max() / 4 &&
        token.size() > options.max_size * 4)
        throw DecodeError("token exceeds maximum size");
    std::string kind_guess = token_type(token);
    std::optional<Json> inner_header;
    Json header;
    Bytes raw;
    std::string kind;

    if (kind_guess == "signed") {
        if (!allowed.count("signed")) {
            throw UnsupportedAlgorithmError("signed tokens are not accepted here");
        }
        VerifySignatureOptions vs;
        vs.algorithms = options.algorithms;
        vs.max_size = options.max_size;
        auto verified = verify_signature(token, key, vs);
        header = std::move(verified.first);
        raw = std::move(verified.second);
        kind = "signed";
    } else {
        if (!allowed.count("encrypted") && !allowed.count("nested")) {
            throw UnsupportedAlgorithmError("encrypted tokens are not accepted here");
        }
        DecryptOptions d;
        d.max_size = options.max_size;
        const KeySource& enc_key = options.encryption_key ? *options.encryption_key : key;
        auto decrypted = decrypt(token, enc_key, d);
        Json outer = std::move(decrypted.first);
        Bytes plain = std::move(decrypted.second);
        const Json* cty = outer.find("cty");
        bool nested = cty && cty->is_string() && cty->as_string() == TYP_SIGNED;
        if (nested) {
            if (!allowed.count("nested")) {
                throw UnsupportedAlgorithmError("nested tokens are not accepted here");
            }
            if (!util::utf8_valid(std::string_view(reinterpret_cast<const char*>(plain.data()),
                                                   plain.size()))) {
                throw DecodeError("nested token is not UTF-8");
            }
            std::string inner_token(reinterpret_cast<const char*>(plain.data()), plain.size());
            VerifySignatureOptions vs;
            vs.algorithms = options.algorithms;
            vs.max_size = options.max_size;
            auto verified = verify_signature(inner_token, key, vs);
            inner_header = std::move(verified.first);
            raw = std::move(verified.second);
            header = std::move(outer);
            kind = "nested";
        } else {
            if (!allowed.count("encrypted")) {
                throw UnsupportedAlgorithmError("encrypted-only tokens are not accepted here");
            }
            header = std::move(outer);
            raw = std::move(plain);
            kind = "encrypted";
        }
    }

    std::string_view raw_view(reinterpret_cast<const char*>(raw.data()), raw.size());
    Json claims = json_loads_object(raw_view, "claims");
    ValidateClaimsOptions vo;
    vo.now = clock_now(options.now);
    vo.leeway = options.leeway;
    vo.issuer = options.issuer;
    vo.audience = options.audience;
    vo.subject = options.subject;
    vo.required = options.required;
    vo.max_age = options.max_age;
    vo.require_exp = options.require_exp;
    validate_claims(claims, vo);
    if (options.revocations) {
        for (const char* name : {"jti", "fam"}) {
            const Json* ident = claims.find(name);
            if (ident && ident->is_string() && options.revocations->is_revoked(ident->as_string())) {
                throw RevokedTokenError("token has been revoked");
            }
        }
    }
    Token tok;
    tok.kind = kind;
    tok.header = std::move(header);
    tok.claims = std::move(claims);
    tok.inner_header = std::move(inner_header);
    const Json& kid_source = tok.inner_header ? *tok.inner_header : tok.header;
    const Json* kid = kid_source.find("kid");
    if (kid && kid->is_string()) tok.key_id = kid->as_string();
    return tok;
}

Json decode(const std::string& token, const KeySource& key, const DecodeOptions& options) {
    return decode_complete(token, key, options).claims;
}

Json inspect_unverified(const std::string& token) {
    auto split = split_token(token, {3, 4}, MAX_TOKEN_SIZE);
    const std::string& enc = split.first;
    const auto& parts = split.second;
    Json header = parse_header(parts[0], enc);
    Json info = Json::object();
    info.set("encoding", Json::string(enc));
    info.set("header", std::move(header));
    info.set("verified", Json(false));
    if (parts.size() == 3) {
        try {
            Bytes raw = seg_decode(parts[1], enc);
            Json claims = json_loads_object(
                std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()), "claims");
            info.set("claims", std::move(claims));
        } catch (const DecodeError&) {
            info.set("claims", Json());
        }
    }
    return info;
}

std::string recode(const std::string& token, std::string_view encoding) {
    check_encoding(encoding);
    auto split = split_token(token, {3, 4}, MAX_TOKEN_SIZE);
    const std::string& enc = split.first;
    const auto& parts = split.second;
    if (enc == encoding) return token;
    std::vector<bool> exact;
    if (parts.size() == 3) exact = {false, false, true};
    else exact = {false, false, true, false};
    std::vector<Bytes> raws;
    raws.reserve(parts.size());
    for (size_t i = 0; i < parts.size(); ++i) raws.push_back(seg_decode(parts[i], enc, exact[i]));
    std::string out;
    for (size_t i = 0; i < raws.size(); ++i) {
        if (i) out.push_back('.');
        out += seg_encode(raws[i], encoding, exact[i]);
    }
    return out;
}

} // namespace sinha::jwt
