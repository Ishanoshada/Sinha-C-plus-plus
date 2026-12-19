#include "sinha_api.h"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <initializer_list>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "sinha/sinha.hpp"

/* ------------------------------------------------------------------ */
/* Error state and small helpers                                       */
/* ------------------------------------------------------------------ */

namespace {

struct ErrorState {
    std::string message;
    std::string type;
    int code = 0;
};

thread_local ErrorState g_error;

void clear_error_state() {
    g_error.message.clear();
    g_error.type.clear();
    g_error.code = 0;
}

void set_error_state(int code, const std::string& type, const std::string& message) {
    g_error.code = code;
    g_error.type = type;
    g_error.message = message;
}

void capture_exception() {
    try {
        throw;
    } catch (const sinha::Error& e) {
        set_error_state(static_cast<int>(e.kind()), e.type(), e.what());
    } catch (const std::exception& e) {
        set_error_state(SINHA_ERR_UNKNOWN, "std::exception", e.what());
    } catch (...) {
        set_error_state(SINHA_ERR_UNKNOWN, "unknown", "unknown C++ exception");
    }
}

template <typename Fn>
auto guarded_ptr(Fn&& fn) -> decltype(fn()) {
    clear_error_state();
    try {
        return fn();
    } catch (...) {
        capture_exception();
        return nullptr;
    }
}

template <typename Fn>
int guarded_int(Fn&& fn) {
    clear_error_state();
    try {
        fn();
        return 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

template <typename Fn>
double guarded_double(Fn&& fn, double fallback) {
    clear_error_state();
    try {
        return fn();
    } catch (...) {
        capture_exception();
        return fallback;
    }
}

char* dup_text(std::string_view text) {
    if (text.size() == std::numeric_limits<size_t>::max())
        throw std::bad_alloc();
    char* out = static_cast<char*>(std::malloc(text.size() + 1));
    if (!out) throw std::bad_alloc();
    if (!text.empty()) std::memcpy(out, text.data(), text.size());
    out[text.size()] = '\0';
    return out;
}

void assign_text(const std::string& text, char** out) {
    if (!out) throw sinha::ValidationError("output pointer must not be null");
    *out = dup_text(text);
}

void assign_bytes(const sinha::Bytes& data, uint8_t** out, size_t* out_len) {
    if (!out || !out_len) throw sinha::ValidationError("output pointer must not be null");
    size_t n = data.size();
    uint8_t* buf = static_cast<uint8_t*>(std::malloc(n ? n : 1));
    if (!buf) throw std::bad_alloc();
    if (n) std::memcpy(buf, data.data(), n);
    *out = buf;
    *out_len = n;
}

sinha::Bytes bytes_from(const uint8_t* data, size_t len) {
    constexpr size_t kMaxInputBytes = size_t(1) << 30; // 1 GiB
    if (len > kMaxInputBytes) throw sinha::ValidationError("input length too large");
    if (len && !data) throw sinha::ValidationError("data pointer must not be null");
    if (!len) return {};
    sinha::Bytes out(len);
    std::memcpy(out.data(), data, len);
    return out;
}

const char* require_text(const char* text, const char* what) {
    if (!text) throw sinha::ValidationError(std::string(what) + " must not be null");
    return text;
}

std::optional<std::string> optional_text(const char* text) {
    if (!text) return std::nullopt;
    return std::string(text);
}

/* ------------------------------------------------------------------ */
/* JSON option parsing helpers                                         */
/* ------------------------------------------------------------------ */

sinha::jwt::Json parse_json_object(const char* text, const char* what, bool null_is_empty) {
    if (!text || !*text) {
        if (null_is_empty) return sinha::jwt::Json::object();
        throw sinha::ValidationError(std::string(what) + " must not be empty");
    }
    sinha::jwt::Json value = sinha::jwt::json_parse(text);
    if (!value.is_object()) throw sinha::ValidationError(std::string(what) + " must be a JSON object");
    return value;
}

void check_keys(const sinha::jwt::Json& obj, std::initializer_list<const char*> allowed) {
    for (const auto& key : obj.keys()) {
        bool ok = false;
        for (const char* name : allowed) {
            if (key == name) { ok = true; break; }
        }
        if (!ok) throw sinha::ValidationError("unknown option '" + key + "'");
    }
}

std::string json_string(const sinha::jwt::Json& value, const char* name) {
    if (!value.is_string()) throw sinha::ValidationError(std::string(name) + " must be a string");
    return value.as_string();
}

std::vector<std::string> json_string_list(const sinha::jwt::Json& value, const char* name) {
    if (!value.is_array()) throw sinha::ValidationError(std::string(name) + " must be an array of strings");
    std::vector<std::string> out;
    for (const auto& item : value.items()) out.push_back(json_string(item, name));
    return out;
}

double json_number(const sinha::jwt::Json& value, const char* name) {
    if (!value.is_number()) throw sinha::ValidationError(std::string(name) + " must be a number");
    double d = value.as_double();
    if (!std::isfinite(d)) throw sinha::ValidationError(std::string(name) + " must be finite");
    return d;
}

bool json_bool(const sinha::jwt::Json& value, const char* name) {
    if (!value.is_bool()) throw sinha::ValidationError(std::string(name) + " must be a boolean");
    return value.as_bool();
}

int64_t json_int(const sinha::jwt::Json& value, const char* name) {
    int64_t v = 0;
    if (!value.try_as_int64(v)) throw sinha::ValidationError(std::string(name) + " must be an integer");
    return v;
}

size_t json_size(const sinha::jwt::Json& value, const char* name) {
    int64_t n = json_int(value, name);
    if (n < 0) throw sinha::ValidationError(std::string(name) + " must be non-negative");
    const uint64_t un = static_cast<uint64_t>(n);
    if (un > static_cast<uint64_t>(std::numeric_limits<size_t>::max()))
        throw sinha::ValidationError(std::string(name) + " is too large for this platform");
    return static_cast<size_t>(un);
}

sinha::jwt::Json parse_headers_option(const sinha::jwt::Json& value) {
    if (!value.is_object()) throw sinha::ValidationError("headers must be an object");
    return value;
}

sinha::jwt::Duration parse_duration_option(const sinha::jwt::Json& value, const char* name) {
    try {
        return sinha::jwt::Duration::parse(value);
    } catch (const sinha::ValidationError&) {
        throw;
    } catch (const std::exception& e) {
        throw sinha::ValidationError(std::string("invalid ") + name + ": " + e.what());
    }
}

sinha::jwt::AudienceValue parse_audience_value(const sinha::jwt::Json& value, const char* name) {
    if (value.is_string()) return sinha::jwt::audience_of(value.as_string());
    if (value.is_array()) return sinha::jwt::audience_of(json_string_list(value, name));
    throw sinha::ValidationError(std::string(name) + " must be a string or array of strings");
}

sinha::jwt::JtiOption parse_jti_option(const sinha::jwt::Json& value) {
    if (value.is_bool()) return value.as_bool() ? sinha::jwt::JtiOption::generate()
                                                : sinha::jwt::JtiOption::off();
    if (value.is_string()) return sinha::jwt::JtiOption::literal(value.as_string());
    throw sinha::ValidationError("jti must be a boolean or string");
}

/* ------------------------------------------------------------------ */
/* JWT option parsers                                                  */
/* ------------------------------------------------------------------ */

sinha::jwt::SignOptions parse_sign_options(const char* options_json) {
    sinha::jwt::SignOptions o;
    if (!options_json) return o;
    if (!*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"alg", "headers", "encoding", "cty"});
    if (auto* v = j.find("alg")) o.alg = json_string(*v, "alg");
    if (auto* v = j.find("headers")) o.headers = parse_headers_option(*v);
    if (auto* v = j.find("encoding")) o.encoding = json_string(*v, "encoding");
    if (auto* v = j.find("cty")) {
        if (v->is_null()) o.cty = std::nullopt;
        else o.cty = json_string(*v, "cty");
    }
    return o;
}

sinha::jwt::VerifySignatureOptions parse_verify_signature_options(const char* options_json) {
    sinha::jwt::VerifySignatureOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"algorithms", "max_size"});
    if (auto* v = j.find("algorithms")) o.algorithms = json_string_list(*v, "algorithms");
    if (auto* v = j.find("max_size")) o.max_size = json_size(*v, "max_size");
    return o;
}

sinha::jwt::EncryptOptions parse_encrypt_options(const char* options_json) {
    sinha::jwt::EncryptOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"headers", "encoding", "cty"});
    if (auto* v = j.find("headers")) o.headers = parse_headers_option(*v);
    if (auto* v = j.find("encoding")) o.encoding = json_string(*v, "encoding");
    if (auto* v = j.find("cty")) {
        if (v->is_null()) o.cty = std::nullopt;
        else o.cty = json_string(*v, "cty");
    }
    return o;
}

sinha::jwt::DecryptOptions parse_decrypt_options(const char* options_json) {
    sinha::jwt::DecryptOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"max_size"});
    if (auto* v = j.find("max_size")) o.max_size = json_size(*v, "max_size");
    return o;
}

sinha::jwt::EncodeOptions parse_encode_options(const char* options_json) {
    sinha::jwt::EncodeOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"mode", "encryption_key", "headers", "alg", "encoding",
                   "expires_in", "not_before", "issued_at", "issuer", "audience",
                   "subject", "jti", "now"});
    if (auto* v = j.find("mode")) o.mode = json_string(*v, "mode");
    if (auto* v = j.find("encryption_key")) {
        if (v->is_null()) o.encryption_key = std::nullopt;
        else o.encryption_key = sinha::jwt::KeySource(json_string(*v, "encryption_key"));
    }
    if (auto* v = j.find("headers")) o.headers = parse_headers_option(*v);
    if (auto* v = j.find("alg")) o.alg = json_string(*v, "alg");
    if (auto* v = j.find("encoding")) o.encoding = json_string(*v, "encoding");
    if (auto* v = j.find("expires_in")) {
        if (v->is_null()) o.expires_in = std::nullopt;
        else o.expires_in = parse_duration_option(*v, "expires_in");
    }
    if (auto* v = j.find("not_before")) {
        if (v->is_null()) o.not_before = std::nullopt;
        else o.not_before = parse_duration_option(*v, "not_before");
    }
    if (auto* v = j.find("issued_at")) o.issued_at = json_bool(*v, "issued_at");
    if (auto* v = j.find("issuer")) {
        if (v->is_null()) o.issuer = std::nullopt;
        else o.issuer = json_string(*v, "issuer");
    }
    if (auto* v = j.find("audience")) {
        if (v->is_null()) o.audience = std::nullopt;
        else o.audience = parse_audience_value(*v, "audience");
    }
    if (auto* v = j.find("subject")) {
        if (v->is_null()) o.subject = std::nullopt;
        else o.subject = json_string(*v, "subject");
    }
    if (auto* v = j.find("jti")) o.jti = parse_jti_option(*v);
    if (auto* v = j.find("now")) {
        if (v->is_null()) o.now = std::nullopt;
        else o.now = json_number(*v, "now");
    }
    return o;
}

sinha::jwt::DecodeOptions parse_decode_options(const char* options_json,
                                               std::shared_ptr<sinha::jwt::RevocationList>* rev = nullptr) {
    sinha::jwt::DecodeOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"encryption_key", "accept", "algorithms", "issuer", "audience",
                   "subject", "required", "require_exp", "leeway", "max_age", "now",
                   "max_size"});
    if (auto* v = j.find("encryption_key")) {
        if (v->is_null()) o.encryption_key = std::nullopt;
        else o.encryption_key = sinha::jwt::KeySource(json_string(*v, "encryption_key"));
    }
    if (auto* v = j.find("accept")) o.accept = json_string_list(*v, "accept");
    if (auto* v = j.find("algorithms")) o.algorithms = json_string_list(*v, "algorithms");
    if (auto* v = j.find("issuer")) {
        if (v->is_string()) o.issuer = std::vector<std::string>{v->as_string()};
        else if (v->is_array()) o.issuer = json_string_list(*v, "issuer");
        else throw sinha::ValidationError("issuer must be a string or array of strings");
    }
    if (auto* v = j.find("audience")) {
        if (v->is_string()) o.audience = std::vector<std::string>{v->as_string()};
        else if (v->is_array()) o.audience = json_string_list(*v, "audience");
        else throw sinha::ValidationError("audience must be a string or array of strings");
    }
    if (auto* v = j.find("subject")) o.subject = json_string(*v, "subject");
    if (auto* v = j.find("required")) o.required = json_string_list(*v, "required");
    if (auto* v = j.find("require_exp")) o.require_exp = json_bool(*v, "require_exp");
    if (auto* v = j.find("leeway")) o.leeway = parse_duration_option(*v, "leeway");
    if (auto* v = j.find("max_age")) {
        if (v->is_null()) o.max_age = std::nullopt;
        else o.max_age = parse_duration_option(*v, "max_age");
    }
    if (auto* v = j.find("now")) {
        if (v->is_null()) o.now = std::nullopt;
        else o.now = json_number(*v, "now");
    }
    if (auto* v = j.find("max_size")) o.max_size = json_size(*v, "max_size");
    (void)rev;
    return o;
}

sinha::jwt::JWTOptions parse_jwt_options(const char* options_json) {
    sinha::jwt::JWTOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"mode", "issuer", "audience", "leeway", "access_ttl", "refresh_ttl",
                   "family_ttl", "algorithm", "encoding", "encryption_key", "now"});
    if (auto* v = j.find("mode")) o.mode = json_string(*v, "mode");
    if (auto* v = j.find("issuer")) {
        if (v->is_null()) o.issuer = std::nullopt;
        else o.issuer = json_string(*v, "issuer");
    }
    if (auto* v = j.find("audience")) {
        if (v->is_null()) o.audience = std::nullopt;
        else o.audience = json_string(*v, "audience");
    }
    if (auto* v = j.find("leeway")) o.leeway = parse_duration_option(*v, "leeway");
    if (auto* v = j.find("access_ttl")) o.access_ttl = parse_duration_option(*v, "access_ttl");
    if (auto* v = j.find("refresh_ttl")) o.refresh_ttl = parse_duration_option(*v, "refresh_ttl");
    if (auto* v = j.find("family_ttl")) o.family_ttl = parse_duration_option(*v, "family_ttl");
    if (auto* v = j.find("algorithm")) o.algorithm = json_string(*v, "algorithm");
    if (auto* v = j.find("encoding")) o.encoding = json_string(*v, "encoding");
    if (auto* v = j.find("encryption_key")) {
        if (v->is_null()) o.encryption_key = std::nullopt;
        else o.encryption_key = sinha::jwt::KeySource(json_string(*v, "encryption_key"));
    }
    if (auto* v = j.find("now")) {
        if (!v->is_null()) {
            double fixed = json_number(*v, "now");
            o.clock = [fixed] { return fixed; };
        }
    }
    return o;
}

sinha::jwt::IssueOptions parse_issue_options(const char* options_json) {
    sinha::jwt::IssueOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"ttl", "audience", "token_use", "not_before", "jti", "headers"});
    if (auto* v = j.find("ttl")) {
        if (v->is_null()) o.ttl = std::nullopt;
        else o.ttl = parse_duration_option(*v, "ttl");
    }
    if (auto* v = j.find("audience")) {
        if (v->is_null()) o.audience = std::nullopt;
        else o.audience = parse_audience_value(*v, "audience");
    }
    if (auto* v = j.find("token_use")) {
        if (v->is_null()) o.token_use = std::nullopt;
        else o.token_use = json_string(*v, "token_use");
    }
    if (auto* v = j.find("not_before")) {
        if (v->is_null()) o.not_before = std::nullopt;
        else o.not_before = parse_duration_option(*v, "not_before");
    }
    if (auto* v = j.find("jti")) o.jti = parse_jti_option(*v);
    if (auto* v = j.find("headers")) o.headers = parse_headers_option(*v);
    return o;
}

sinha::jwt::IssuePairOptions parse_issue_pair_options(const char* options_json) {
    sinha::jwt::IssuePairOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"family", "family_start"});
    if (auto* v = j.find("family")) {
        if (v->is_null()) o.family = std::nullopt;
        else o.family = json_string(*v, "family");
    }
    if (auto* v = j.find("family_start")) {
        if (v->is_null()) o.family_start = std::nullopt;
        else o.family_start = json_number(*v, "family_start");
    }
    return o;
}

sinha::jwt::VerifyOptions parse_issuer_verify_options(const char* options_json) {
    sinha::jwt::VerifyOptions o;
    if (!options_json || !*options_json) return o;
    auto j = parse_json_object(options_json, "options", true);
    check_keys(j, {"audience", "subject", "token_use", "required", "max_age", "once",
                   "check_revocation", "accept"});
    if (auto* v = j.find("audience")) {
        if (v->is_string()) o.audience = std::vector<std::string>{v->as_string()};
        else if (v->is_array()) o.audience = json_string_list(*v, "audience");
        else throw sinha::ValidationError("audience must be a string or array of strings");
    }
    if (auto* v = j.find("subject")) o.subject = json_string(*v, "subject");
    if (auto* v = j.find("token_use")) o.token_use = json_string(*v, "token_use");
    if (auto* v = j.find("required")) o.required = json_string_list(*v, "required");
    if (auto* v = j.find("max_age")) o.max_age = parse_duration_option(*v, "max_age");
    if (auto* v = j.find("once")) o.once = json_bool(*v, "once");
    if (auto* v = j.find("check_revocation")) o.check_revocation = json_bool(*v, "check_revocation");
    if (auto* v = j.find("accept")) o.accept = json_string_list(*v, "accept");
    return o;
}

sinha::jwt::Json token_to_json(const sinha::jwt::Token& token) {
    auto o = sinha::jwt::Json::object();
    o.set("kind", sinha::jwt::Json::string(token.kind));
    o.set("header", token.header);
    o.set("claims", token.claims);
    if (token.inner_header) o.set("inner_header", *token.inner_header);
    if (token.key_id) o.set("key_id", sinha::jwt::Json::string(*token.key_id));
    o.set("extra", token.extra);
    return o;
}

sinha::jwt::Json pair_to_json(const sinha::jwt::TokenPair& pair) {
    auto o = sinha::jwt::Json::object();
    o.set("access", sinha::jwt::Json::string(pair.access));
    o.set("refresh", sinha::jwt::Json::string(pair.refresh));
    o.set("family", sinha::jwt::Json::string(pair.family));
    o.set("access_expires_at", sinha::jwt::Json::integer(pair.access_expires_at));
    o.set("refresh_expires_at", sinha::jwt::Json::integer(pair.refresh_expires_at));
    return o;
}

} // namespace

/* ------------------------------------------------------------------ */
/* Opaque handle definitions                                           */
/* ------------------------------------------------------------------ */

struct SinhaRoll {
    sinha::hashing::SinhaRoll roll;
    explicit SinhaRoll(sinha::hashing::SinhaRoll&& r) : roll(std::move(r)) {}
};

struct SinhaCipher {
    sinha::cipher::SinhaCipher cipher;
    SinhaCipher(std::optional<std::string> password, const sinha::cipher::Config& cfg)
        : cipher(std::move(password), cfg) {}
};

struct SinhaPublicKey {
    sinha::rsa::PublicKey key;
};

struct SinhaPrivateKey {
    sinha::rsa::PrivateKey key;
};

struct SinhaJWTKey {
    sinha::jwt::SinhaKey key;
};

struct SinhaJWTKeyRing {
    std::shared_ptr<sinha::jwt::KeyRing> ring;
};

struct SinhaJWTKeySet {
    sinha::jwt::KeySource source;
};

struct SinhaJWTRevocation {
    std::shared_ptr<sinha::jwt::RevocationList> list;
};

struct SinhaJWT {
    std::unique_ptr<sinha::jwt::SinhaJWT> issuer;
};

/* ------------------------------------------------------------------ */
/* Library information and self-test                                   */
/* ------------------------------------------------------------------ */

extern "C" {

const char* sinha_version(void) { return sinha::VERSION; }

const char* sinha_last_error(void) { return g_error.message.c_str(); }
const char* sinha_last_error_type(void) { return g_error.type.c_str(); }
int sinha_last_error_code(void) { return g_error.code; }
void sinha_clear_error(void) { clear_error_state(); }

void sinha_free(void* ptr) { std::free(ptr); }
void sinha_free_bytes(uint8_t* ptr) { std::free(ptr); }

int sinha_self_test(int include_rsa, char** out_report) {
    clear_error_state();
    if (out_report) *out_report = nullptr;
    try {
        auto result = sinha::self_test(include_rsa != 0);
        std::string report = sinha::format_self_test_report(result);
        if (out_report) assign_text(report, out_report);
        if (!result.ok()) {
            set_error_state(SINHA_ERR_UNKNOWN, "SelfTestError", "self-test failed");
            return -1;
        }
        return 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

/* ------------------------------------------------------------------ */
/* Core, encoding, hashing, KDF                                        */
/* ------------------------------------------------------------------ */

int sinha_random_bytes(uint8_t* out, size_t n) {
    return guarded_int([&] {
        constexpr size_t kMaxRandomBytes = size_t(1) << 30; // 1 GiB
        if (n && !out) throw sinha::ValidationError("output pointer must not be null");
        if (n > kMaxRandomBytes)
            throw sinha::ValidationError("random_bytes: requested length too large");
        if (n) sinha::core::random_fill(out, n);
    });
}

int sinha_constant_time_equal(const uint8_t* a, size_t alen,
                              const uint8_t* b, size_t blen) {
    clear_error_state();
    try {
        return sinha::core::constant_time_equal(a, alen, b, blen) ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_xof(const uint8_t* data, size_t data_len,
              uint8_t* out, size_t out_len, uint8_t domain) {
    return guarded_int([&] {
        if (out_len && !out) throw sinha::ValidationError("output pointer must not be null");
        auto result = sinha::core::xof(bytes_from(data, data_len), out_len, domain);
        if (out_len) std::memcpy(out, result.data(), out_len);
    });
}

char* sinha_generate_key(int group) {
    return guarded_ptr([&] {
        return dup_text(sinha::encoding::generate_key(group <= 0 ? 0 : group));
    });
}

int sinha_parse_key(const char* text, uint8_t out[32]) {
    return guarded_int([&] {
        require_text(text, "text");
        if (!out) throw sinha::ValidationError("output pointer must not be null");
        auto raw = sinha::encoding::parse_key(text);
        std::memcpy(out, raw.data(), 32);
    });
}

char* sinha_to_letters(const uint8_t* data, size_t len) {
    return guarded_ptr([&] {
        if (len % 3 != 0) throw sinha::ValidationError("length must be a multiple of 3");
        return dup_text(sinha::encoding::to_letters(bytes_from(data, len)));
    });
}

int sinha_from_letters(const char* text, uint8_t** out, size_t* out_len) {
    clear_error_state();
    if (out) *out = nullptr;
    if (out_len) *out_len = 0;
    return guarded_int([&] {
        require_text(text, "text");
        auto raw = sinha::encoding::from_letters(text);
        assign_bytes(raw, out, out_len);
    });
}

char* sinha_group_text(const char* text, int size) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return dup_text(sinha::encoding::group(text, size));
    });
}

char* sinha_check_letters(const char* text) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return dup_text(sinha::encoding::check_letters(text));
    });
}

char* sinha_with_check(const char* text) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return dup_text(sinha::encoding::with_check(text));
    });
}

int sinha_verify_check(const char* text) {
    clear_error_state();
    try {
        require_text(text, "text");
        return sinha::encoding::verify_check(text) ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_correct_check(const char* text, char** out_fixed, char** out_status) {
    clear_error_state();
    if (out_fixed) *out_fixed = nullptr;
    if (out_status) *out_status = nullptr;
    return guarded_int([&] {
        require_text(text, "text");
        if (!out_fixed || !out_status)
            throw sinha::ValidationError("output pointer must not be null");
        auto result = sinha::encoding::correct_check(text);
        char* fixed = dup_text(result.first);
        char* status = nullptr;
        try {
            status = dup_text(result.second);
        } catch (...) {
            std::free(fixed);
            throw;
        }
        *out_fixed = fixed;
        *out_status = status;
    });
}

char* sinha_hash(const uint8_t* data, size_t len, int letters, int group, int normalize) {
    return guarded_ptr([&] {
        return dup_text(sinha::hashing::sinha_hash(bytes_from(data, len), letters, group,
                                                   normalize != 0));
    });
}

char* sinha_hash_text(const char* text, int letters, int group) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return dup_text(sinha::hashing::sinha_hash(std::string_view(text), letters, group, true));
    });
}

char* sinha_fingerprint(const uint8_t* data, size_t len, int letters) {
    return guarded_ptr([&] {
        return dup_text(sinha::hashing::fingerprint(bytes_from(data, len), letters));
    });
}

char* sinha_fingerprint_text(const char* text, int letters) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return dup_text(sinha::hashing::fingerprint(std::string_view(text), letters));
    });
}

char* sinha_mac(const uint8_t* key, size_t key_len,
                const uint8_t* data, size_t data_len, int letters) {
    return guarded_ptr([&] {
        return dup_text(sinha::hashing::sinha_mac(bytes_from(key, key_len),
                                                  bytes_from(data, data_len), letters));
    });
}

char* sinha_mac_text(const char* key, const char* data, int letters) {
    return guarded_ptr([&] {
        require_text(key, "key");
        require_text(data, "data");
        return dup_text(sinha::hashing::sinha_mac(std::string_view(key), std::string_view(data), letters));
    });
}

int sinha_mac_verify(const uint8_t* key, size_t key_len,
                     const uint8_t* data, size_t data_len,
                     const char* tag, int letters) {
    clear_error_state();
    try {
        require_text(tag, "tag");
        return sinha::hashing::mac_verify(bytes_from(key, key_len),
                                          bytes_from(data, data_len), tag, letters) ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_mac_verify_text(const char* key, const char* data, const char* tag, int letters) {
    clear_error_state();
    try {
        require_text(key, "key");
        require_text(data, "data");
        require_text(tag, "tag");
        return sinha::hashing::mac_verify(std::string_view(key), std::string_view(data), tag, letters)
                   ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_kdf_romix(const uint8_t* password, size_t password_len,
                    const uint8_t* salt, size_t salt_len,
                    int logn, int passes, uint8_t out[32]) {
    return guarded_int([&] {
        if (!out) throw sinha::ValidationError("output pointer must not be null");
        auto key = sinha::kdf::derive_key(bytes_from(password, password_len),
                                          bytes_from(salt, salt_len), logn, passes);
        std::memcpy(out, key.data(), 32);
    });
}

double sinha_password_entropy(const char* password) {
    return guarded_double([&] {
        require_text(password, "password");
        return sinha::kdf::estimate_entropy(password);
    }, 0.0);
}

char* sinha_generate_passphrase(int bits, int per_word) {
    return guarded_ptr([&] {
        return dup_text(sinha::kdf::generate_passphrase(bits, per_word));
    });
}

char* sinha_crack_time(double bits, double guesses_per_second) {
    return guarded_ptr([&] {
        return dup_text(sinha::kdf::crack_time(bits, guesses_per_second));
    });
}

/* Rolling hash */

SinhaRoll* sinha_roll_new(void) {
    return guarded_ptr([&] { return new SinhaRoll(sinha::hashing::SinhaRoll()); });
}

SinhaRoll* sinha_roll_from_bytes(const uint8_t* seed, size_t seed_len, int normalize) {
    return guarded_ptr([&] {
        return new SinhaRoll(sinha::hashing::SinhaRoll(bytes_from(seed, seed_len), normalize != 0));
    });
}

SinhaRoll* sinha_roll_from_text(const char* seed, int normalize) {
    return guarded_ptr([&] {
        require_text(seed, "seed");
        return new SinhaRoll(sinha::hashing::SinhaRoll(std::string_view(seed), normalize != 0));
    });
}

void sinha_roll_free(SinhaRoll* roll) { delete roll; }

uint64_t sinha_roll_base(const SinhaRoll* roll) {
    clear_error_state();
    try {
        if (!roll) throw sinha::ValidationError("roll handle must not be null");
        return roll->roll.base();
    } catch (...) {
        capture_exception();
        return 0;
    }
}

uint64_t sinha_roll_hash_bytes(const SinhaRoll* roll, const uint8_t* data, size_t len) {
    clear_error_state();
    try {
        if (!roll) throw sinha::ValidationError("roll handle must not be null");
        return roll->roll.hash(bytes_from(data, len));
    } catch (...) {
        capture_exception();
        return 0;
    }
}

uint64_t sinha_roll_hash_text(const SinhaRoll* roll, const char* text) {
    clear_error_state();
    try {
        if (!roll) throw sinha::ValidationError("roll handle must not be null");
        require_text(text, "text");
        return roll->roll.hash(std::string_view(text));
    } catch (...) {
        capture_exception();
        return 0;
    }
}

uint64_t sinha_roll_bucket_of(uint64_t value, int count) {
    clear_error_state();
    try {
        return sinha::hashing::SinhaRoll::bucket_of(value, count);
    } catch (...) {
        capture_exception();
        return 0;
    }
}

int sinha_roll_bucket_text(const SinhaRoll* roll, const char* text, int count) {
    clear_error_state();
    try {
        if (!roll) throw sinha::ValidationError("roll handle must not be null");
        require_text(text, "text");
        return roll->roll.bucket(std::string_view(text), count);
    } catch (...) {
        capture_exception();
        return -1;
    }
}

/* ------------------------------------------------------------------ */
/* AEAD / SinhaCipher                                                  */
/* ------------------------------------------------------------------ */

SinhaCipher* sinha_cipher_new(const SinhaCipherConfig* config) {
    return guarded_ptr([&] {
        sinha::cipher::Config cfg;
        std::optional<std::string> password;
        if (config) {
            if (config->password) password = std::string(config->password);
            if (config->key) cfg.key = std::string(config->key);
            if (config->logn > 0) cfg.logn = config->logn;
            if (config->passes > 0) cfg.passes = config->passes;
            if (config->group > 0) cfg.group = config->group;
            cfg.allow_weak = config->allow_weak != 0;
            cfg.unsafe_low_cost = config->unsafe_low_cost != 0;
        }
        return new SinhaCipher(std::move(password), cfg);
    });
}

void sinha_cipher_free(SinhaCipher* cipher) { delete cipher; }

int sinha_cipher_encrypt_text(const SinhaCipher* cipher, const char* text,
                              int group, char** out_text) {
    clear_error_state();
    if (out_text) *out_text = nullptr;
    return guarded_int([&] {
        if (!cipher) throw sinha::ValidationError("cipher handle must not be null");
        require_text(text, "text");
        assign_text(cipher->cipher.encrypt(std::string_view(text), group), out_text);
    });
}

int sinha_cipher_encrypt_bytes(const SinhaCipher* cipher, const uint8_t* data, size_t len,
                               int group, char** out_text) {
    clear_error_state();
    if (out_text) *out_text = nullptr;
    return guarded_int([&] {
        if (!cipher) throw sinha::ValidationError("cipher handle must not be null");
        assign_text(cipher->cipher.encrypt(bytes_from(data, len), group), out_text);
    });
}

int sinha_cipher_decrypt_bytes(const SinhaCipher* cipher, const char* text,
                               uint8_t** out, size_t* out_len) {
    clear_error_state();
    if (out) *out = nullptr;
    if (out_len) *out_len = 0;
    return guarded_int([&] {
        if (!cipher) throw sinha::ValidationError("cipher handle must not be null");
        require_text(text, "text");
        assign_bytes(cipher->cipher.decrypt(text), out, out_len);
    });
}

int sinha_cipher_decrypt_text(const SinhaCipher* cipher, const char* text, char** out_text) {
    clear_error_state();
    if (out_text) *out_text = nullptr;
    return guarded_int([&] {
        if (!cipher) throw sinha::ValidationError("cipher handle must not be null");
        require_text(text, "text");
        assign_text(cipher->cipher.decrypt_string(text), out_text);
    });
}

/* ------------------------------------------------------------------ */
/* RSA                                                                 */
/* ------------------------------------------------------------------ */

SinhaPrivateKey* sinha_rsa_generate(int32_t bits, int32_t unsafe_small) {
    return guarded_ptr([&] {
        auto generated = sinha::rsa::generate_keypair(
            bits <= 0 ? sinha::rsa::MIN_BITS : bits, unsafe_small != 0);
        auto key = std::make_unique<SinhaPrivateKey>();
        key->key = std::move(generated.second);
        return key.release();
    });
}

void sinha_rsa_private_free(SinhaPrivateKey* key) { delete key; }
void sinha_rsa_public_free(SinhaPublicKey* key) { delete key; }

SinhaPublicKey* sinha_rsa_public_from_private(const SinhaPrivateKey* key) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        auto pub = std::make_unique<SinhaPublicKey>();
        pub->key = key->key.pub;
        return pub.release();
    });
}

int sinha_rsa_bits(const SinhaPublicKey* key, size_t* out_bits) {
    clear_error_state();
    try {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        if (!out_bits) throw sinha::ValidationError("output pointer must not be null");
        *out_bits = key->key.bits();
        return 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

char* sinha_rsa_export_public(const SinhaPublicKey* key, int group) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return dup_text(sinha::rsa::export_public(key->key, group <= 0 ? 8 : group));
    });
}

SinhaPublicKey* sinha_rsa_import_public(const char* text) {
    return guarded_ptr([&] {
        require_text(text, "text");
        auto value = sinha::rsa::import_public(text);
        auto pub = std::make_unique<SinhaPublicKey>();
        pub->key = std::move(value);
        return pub.release();
    });
}

char* sinha_rsa_export_private(const SinhaPrivateKey* key, const char* password,
                               const SinhaExportPrivateConfig* config) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        sinha::rsa::ExportPrivateConfig cfg;
        if (config) {
            if (config->group > 0) cfg.group = config->group;
            if (config->kdf) cfg.kdf = config->kdf;
            if (config->scrypt_logn > 0) cfg.scrypt_logn = config->scrypt_logn;
            if (config->logn > 0) cfg.logn = config->logn;
            if (config->passes > 0) cfg.passes = config->passes;
            cfg.allow_weak = config->allow_weak != 0;
            cfg.unsafe_low_cost = config->unsafe_low_cost != 0;
        }
        return dup_text(sinha::rsa::export_private(key->key, optional_text(password), cfg));
    });
}

SinhaPrivateKey* sinha_rsa_import_private(const char* text, const char* password,
                                          const SinhaImportPrivateConfig* config) {
    return guarded_ptr([&] {
        require_text(text, "text");
        sinha::rsa::ImportPrivateConfig cfg;
        if (config) {
            if (config->kdf) cfg.kdf = config->kdf;
            if (config->logn > 0) cfg.logn = config->logn;
            if (config->passes > 0) cfg.passes = config->passes;
            cfg.unsafe_low_cost = config->unsafe_low_cost != 0;
        }
        auto value = sinha::rsa::import_private(text, optional_text(password), cfg);
        auto key = std::make_unique<SinhaPrivateKey>();
        key->key = std::move(value);
        return key.release();
    });
}

char* sinha_rsa_fingerprint(const SinhaPublicKey* key, int letters, int group) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return dup_text(sinha::rsa::key_fingerprint(key->key, letters <= 0 ? 16 : letters,
                                                    group <= 0 ? 4 : group));
    });
}

int sinha_rsa_sign_text(const SinhaPrivateKey* key, const char* message,
                        int group, char** out_signature) {
    clear_error_state();
    if (out_signature) *out_signature = nullptr;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(message, "message");
        assign_text(sinha::rsa::sign(std::string_view(message), key->key, group <= 0 ? 8 : group),
                    out_signature);
    });
}

int sinha_rsa_sign_bytes(const SinhaPrivateKey* key, const uint8_t* message, size_t len,
                         int group, char** out_signature) {
    clear_error_state();
    if (out_signature) *out_signature = nullptr;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        assign_text(sinha::rsa::sign(bytes_from(message, len), key->key, group <= 0 ? 8 : group),
                    out_signature);
    });
}

int sinha_rsa_verify_text(const SinhaPublicKey* key, const char* message, const char* signature) {
    clear_error_state();
    try {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(message, "message");
        require_text(signature, "signature");
        return sinha::rsa::verify(std::string_view(message), std::string_view(signature), key->key)
                   ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_rsa_verify_bytes(const SinhaPublicKey* key, const uint8_t* message, size_t len,
                           const char* signature) {
    clear_error_state();
    try {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(signature, "signature");
        return sinha::rsa::verify(bytes_from(message, len), std::string_view(signature), key->key)
                   ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_rsa_encrypt_text(const SinhaPublicKey* key, const char* plaintext,
                           int group, char** out_ciphertext) {
    clear_error_state();
    if (out_ciphertext) *out_ciphertext = nullptr;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(plaintext, "plaintext");
        assign_text(sinha::rsa::encrypt_pk(std::string_view(plaintext), key->key,
                                           group <= 0 ? 8 : group),
                    out_ciphertext);
    });
}

int sinha_rsa_encrypt_bytes(const SinhaPublicKey* key, const uint8_t* plaintext, size_t len,
                            int group, char** out_ciphertext) {
    clear_error_state();
    if (out_ciphertext) *out_ciphertext = nullptr;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        assign_text(sinha::rsa::encrypt_pk(bytes_from(plaintext, len), key->key,
                                           group <= 0 ? 8 : group),
                    out_ciphertext);
    });
}

int sinha_rsa_decrypt_bytes(const SinhaPrivateKey* key, const char* ciphertext,
                            uint8_t** out, size_t* out_len) {
    clear_error_state();
    if (out) *out = nullptr;
    if (out_len) *out_len = 0;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(ciphertext, "ciphertext");
        assign_bytes(sinha::rsa::decrypt_pk(std::string_view(ciphertext), key->key), out, out_len);
    });
}

int sinha_rsa_decrypt_text(const SinhaPrivateKey* key, const char* ciphertext, char** out_text) {
    clear_error_state();
    if (out_text) *out_text = nullptr;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(ciphertext, "ciphertext");
        assign_text(sinha::rsa::decrypt_pk_string(std::string_view(ciphertext), key->key), out_text);
    });
}

/* ------------------------------------------------------------------ */
/* JWT keys and rings                                                  */
/* ------------------------------------------------------------------ */

SinhaJWTKey* sinha_jwt_key_generate(const char* kid) {
    return guarded_ptr([&] {
        return new SinhaJWTKey{sinha::jwt::SinhaKey::generate(optional_text(kid))};
    });
}

SinhaJWTKey* sinha_jwt_key_from_sinha_key(const char* text, const char* kid) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return new SinhaJWTKey{sinha::jwt::SinhaKey::from_sinha_key(text, optional_text(kid))};
    });
}

SinhaJWTKey* sinha_jwt_key_from_bytes(const uint8_t* raw, size_t len, const char* kid) {
    return guarded_ptr([&] {
        return new SinhaJWTKey{sinha::jwt::SinhaKey::from_bytes(bytes_from(raw, len), optional_text(kid))};
    });
}

SinhaJWTKey* sinha_jwt_key_from_password(const char* password,
                                         const uint8_t* salt, size_t salt_len,
                                         int logn, int passes, const char* kid,
                                         int unsafe_low_cost) {
    return guarded_ptr([&] {
        require_text(password, "password");
        return new SinhaJWTKey{sinha::jwt::SinhaKey::from_password(
            password, bytes_from(salt, salt_len), logn, passes, optional_text(kid),
            unsafe_low_cost != 0)};
    });
}

SinhaJWTKey* sinha_jwt_key_derive(const SinhaJWTKey* key, const char* context, const char* kid) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(context, "context");
        return new SinhaJWTKey{key->key.derive(std::string_view(context), optional_text(kid))};
    });
}

SinhaJWTKey* sinha_jwt_key_derive_bytes(const SinhaJWTKey* key,
                                        const uint8_t* context, size_t len, const char* kid) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return new SinhaJWTKey{key->key.derive(bytes_from(context, len), optional_text(kid))};
    });
}

char* sinha_jwt_key_fingerprint(const SinhaJWTKey* key) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return dup_text(key->key.fingerprint());
    });
}

char* sinha_jwt_key_id(const SinhaJWTKey* key) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return dup_text(key->key.key_id());
    });
}

char* sinha_jwt_key_to_sinha_key(const SinhaJWTKey* key, int group) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return dup_text(key->key.to_sinha_key(group <= 0 ? 11 : group));
    });
}

void sinha_jwt_key_free(SinhaJWTKey* key) { delete key; }

SinhaJWTKeyRing* sinha_jwt_ring_new(void) {
    return guarded_ptr([&] {
        auto ring = std::make_unique<SinhaJWTKeyRing>();
        ring->ring = std::make_shared<sinha::jwt::KeyRing>();
        return ring.release();
    });
}

void sinha_jwt_ring_free(SinhaJWTKeyRing* ring) { delete ring; }

int sinha_jwt_ring_add(SinhaJWTKeyRing* ring, const SinhaJWTKey* key,
                       int primary, char** out_kid) {
    clear_error_state();
    if (out_kid) *out_kid = nullptr;
    return guarded_int([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        if (!key) throw sinha::ValidationError("key handle must not be null");
        std::string kid = ring->ring->add(key->key, primary != 0);
        if (out_kid) *out_kid = dup_text(kid);
    });
}

int sinha_jwt_ring_add_keyset(SinhaJWTKeyRing* ring, const SinhaJWTKeySet* set,
                              int primary, char** out_kid) {
    clear_error_state();
    if (out_kid) *out_kid = nullptr;
    return guarded_int([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        if (!set) throw sinha::ValidationError("key set handle must not be null");
        std::string kid = ring->ring->add(set->source, primary != 0);
        if (out_kid) *out_kid = dup_text(kid);
    });
}

int sinha_jwt_ring_remove(SinhaJWTKeyRing* ring, const char* kid) {
    return guarded_int([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        require_text(kid, "kid");
        ring->ring->remove(kid);
    });
}

int sinha_jwt_ring_set_primary(SinhaJWTKeyRing* ring, const char* kid) {
    return guarded_int([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        require_text(kid, "kid");
        ring->ring->set_primary(kid);
    });
}

int sinha_jwt_ring_get(const SinhaJWTKeyRing* ring, const char* kid, SinhaJWTKey** out_key) {
    clear_error_state();
    if (out_key) *out_key = nullptr;
    return guarded_int([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        require_text(kid, "kid");
        if (!out_key) throw sinha::ValidationError("output pointer must not be null");
        auto key = ring->ring->get(kid);
        if (!key) {
            throw sinha::InvalidKeyError(std::string("no key with kid '") + kid + "'");
        }
        *out_key = new SinhaJWTKey{*key};
    });
}

SinhaJWTKey* sinha_jwt_ring_primary(const SinhaJWTKeyRing* ring) {
    return guarded_ptr([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        return new SinhaJWTKey{ring->ring->primary()};
    });
}

int sinha_jwt_ring_contains(const SinhaJWTKeyRing* ring, const char* kid) {
    clear_error_state();
    try {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        require_text(kid, "kid");
        return ring->ring->contains(kid) ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_jwt_ring_size(const SinhaJWTKeyRing* ring, size_t* out_size) {
    clear_error_state();
    try {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        if (!out_size) throw sinha::ValidationError("output pointer must not be null");
        *out_size = ring->ring->size();
        return 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_jwt_ring_kids(const SinhaJWTKeyRing* ring, char*** out_kids, size_t* out_count) {
    clear_error_state();
    if (out_kids) *out_kids = nullptr;
    if (out_count) *out_count = 0;
    return guarded_int([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        if (!out_kids || !out_count) throw sinha::ValidationError("output pointer must not be null");
        auto kids = ring->ring->kids();
        if (kids.size() > std::numeric_limits<size_t>::max() / sizeof(char*))
            throw std::bad_alloc();
        char** list = kids.empty() ? nullptr
                                   : static_cast<char**>(std::malloc(kids.size() * sizeof(char*)));
        if (!kids.empty() && !list) throw std::bad_alloc();
        size_t filled = 0;
        try {
            for (const auto& kid : kids) list[filled++] = dup_text(kid);
        } catch (...) {
            for (size_t i = 0; i < filled; ++i) std::free(list[i]);
            std::free(list);
            throw;
        }
        *out_kids = list;
        *out_count = kids.size();
    });
}

void sinha_jwt_free_string_list(char** items, size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; ++i) std::free(items[i]);
    std::free(items);
}

/* ------------------------------------------------------------------ */
/* Key sources, revocation lists                                       */
/* ------------------------------------------------------------------ */

SinhaJWTKeySet* sinha_jwt_keyset_from_key(const SinhaJWTKey* key) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        return new SinhaJWTKeySet{sinha::jwt::KeySource(key->key)};
    });
}

SinhaJWTKeySet* sinha_jwt_keyset_from_ring(SinhaJWTKeyRing* ring) {
    return guarded_ptr([&] {
        if (!ring || !ring->ring) throw sinha::ValidationError("ring handle must not be null");
        return new SinhaJWTKeySet{sinha::jwt::KeySource(ring->ring)};
    });
}

SinhaJWTKeySet* sinha_jwt_keyset_from_sinha_key(const char* text) {
    return guarded_ptr([&] {
        require_text(text, "text");
        return new SinhaJWTKeySet{sinha::jwt::KeySource(std::string_view(text))};
    });
}

SinhaJWTKeySet* sinha_jwt_keyset_from_bytes(const uint8_t* raw, size_t len) {
    return guarded_ptr([&] {
        return new SinhaJWTKeySet{sinha::jwt::KeySource(bytes_from(raw, len))};
    });
}

void sinha_jwt_keyset_free(SinhaJWTKeySet* set) { delete set; }

SinhaJWTRevocation* sinha_jwt_revocation_new(size_t max_entries) {
    return guarded_ptr([&] {
        auto list = std::make_unique<SinhaJWTRevocation>();
        list->list = std::make_shared<sinha::jwt::RevocationList>(
            nullptr, max_entries == 0 ? 1000000 : max_entries);
        return list.release();
    });
}

void sinha_jwt_revocation_free(SinhaJWTRevocation* list) { delete list; }

int sinha_jwt_revocation_revoke(SinhaJWTRevocation* list, const char* ident, double until) {
    return guarded_int([&] {
        if (!list || !list->list) throw sinha::ValidationError("revocation handle must not be null");
        require_text(ident, "ident");
        std::optional<double> until_opt;
        if (!std::isnan(until)) until_opt = until;
        list->list->revoke(ident, until_opt);
    });
}

int sinha_jwt_revocation_consume(SinhaJWTRevocation* list, const char* ident, double until,
                                 int* out_first_use) {
    clear_error_state();
    try {
        if (!list || !list->list) throw sinha::ValidationError("revocation handle must not be null");
        require_text(ident, "ident");
        if (!out_first_use) throw sinha::ValidationError("output pointer must not be null");
        std::optional<double> until_opt;
        if (!std::isnan(until)) until_opt = until;
        *out_first_use = list->list->consume(ident, until_opt) ? 1 : 0;
        return 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

int sinha_jwt_revocation_is_revoked(const SinhaJWTRevocation* list, const char* ident) {
    clear_error_state();
    try {
        if (!list || !list->list) throw sinha::ValidationError("revocation handle must not be null");
        require_text(ident, "ident");
        return list->list->is_revoked(ident) ? 1 : 0;
    } catch (...) {
        capture_exception();
        return -1;
    }
}

size_t sinha_jwt_revocation_purge(SinhaJWTRevocation* list) {
    clear_error_state();
    try {
        if (!list || !list->list)
            throw sinha::ValidationError("revocation handle must not be null");
        return list->list->purge();
    } catch (...) {
        capture_exception();
        return 0;
    }
}

size_t sinha_jwt_revocation_size(const SinhaJWTRevocation* list) {
    clear_error_state();
    try {
        if (!list || !list->list)
            throw sinha::ValidationError("revocation handle must not be null");
        return list->list->size();
    } catch (...) {
        capture_exception();
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* JWT token primitives                                                */
/* ------------------------------------------------------------------ */

char* sinha_jwt_sign_json(const char* payload_json, const SinhaJWTKeySet* key,
                          const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(payload_json, "payload_json");
        auto payload = sinha::jwt::json_parse(payload_json);
        if (!payload.is_object()) throw sinha::ValidationError("payload_json must be a JSON object");
        auto options = parse_sign_options(options_json);
        return dup_text(sinha::jwt::sign(payload, key->source, options));
    });
}

char* sinha_jwt_sign_bytes(const uint8_t* payload, size_t len, const SinhaJWTKeySet* key,
                           const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        auto options = parse_sign_options(options_json);
        return dup_text(sinha::jwt::sign(bytes_from(payload, len), key->source, options));
    });
}

int sinha_jwt_verify_signature(const char* token, const SinhaJWTKeySet* key,
                               const char* options_json,
                               uint8_t** out_payload, size_t* out_len,
                               char** out_header_json) {
    clear_error_state();
    if (out_payload) *out_payload = nullptr;
    if (out_len) *out_len = 0;
    if (out_header_json) *out_header_json = nullptr;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(token, "token");
        if (!out_payload || !out_len) throw sinha::ValidationError("output pointer must not be null");
        auto options = parse_verify_signature_options(options_json);
        auto result = sinha::jwt::verify_signature(token, key->source, options);
        std::unique_ptr<char, void (*)(void*)> header(nullptr, &std::free);
        if (out_header_json) header.reset(dup_text(sinha::jwt::json_dumps_text(result.first)));
        size_t n = result.second.size();
        std::unique_ptr<uint8_t, void (*)(void*)> payload(
            static_cast<uint8_t*>(std::malloc(n ? n : 1)), &std::free);
        if (!payload) throw std::bad_alloc();
        if (n) std::memcpy(payload.get(), result.second.data(), n);
        *out_payload = payload.release();
        *out_len = n;
        if (out_header_json) *out_header_json = header.release();
    });
}

char* sinha_jwt_encrypt_json(const char* payload_json, const SinhaJWTKeySet* key,
                             const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(payload_json, "payload_json");
        auto payload = sinha::jwt::json_parse(payload_json);
        if (!payload.is_object()) throw sinha::ValidationError("payload_json must be a JSON object");
        auto options = parse_encrypt_options(options_json);
        return dup_text(sinha::jwt::encrypt(payload, key->source, options));
    });
}

char* sinha_jwt_encrypt_bytes(const uint8_t* payload, size_t len, const SinhaJWTKeySet* key,
                              const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        auto options = parse_encrypt_options(options_json);
        return dup_text(sinha::jwt::encrypt(bytes_from(payload, len), key->source, options));
    });
}

int sinha_jwt_decrypt(const char* token, const SinhaJWTKeySet* key, const char* options_json,
                      char** out_header_json, uint8_t** out_plaintext, size_t* out_plaintext_len) {
    clear_error_state();
    if (out_header_json) *out_header_json = nullptr;
    if (out_plaintext) *out_plaintext = nullptr;
    if (out_plaintext_len) *out_plaintext_len = 0;
    return guarded_int([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(token, "token");
        if (!out_header_json || !out_plaintext || !out_plaintext_len)
            throw sinha::ValidationError("output pointer must not be null");
        auto options = parse_decrypt_options(options_json);
        auto result = sinha::jwt::decrypt(token, key->source, options);
        std::unique_ptr<char, void (*)(void*)> header(
            dup_text(sinha::jwt::json_dumps_text(result.first)), &std::free);
        size_t n = result.second.size();
        std::unique_ptr<uint8_t, void (*)(void*)> plaintext(
            static_cast<uint8_t*>(std::malloc(n ? n : 1)), &std::free);
        if (!plaintext) throw std::bad_alloc();
        if (n) std::memcpy(plaintext.get(), result.second.data(), n);
        *out_header_json = header.release();
        *out_plaintext = plaintext.release();
        *out_plaintext_len = n;
    });
}

char* sinha_jwt_encode_json(const char* claims_json, const SinhaJWTKeySet* key,
                            const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        auto claims = parse_json_object(claims_json, "claims_json", true);
        auto options = parse_encode_options(options_json);
        return dup_text(sinha::jwt::encode(claims, key->source, options));
    });
}

char* sinha_jwt_decode_json(const char* token, const SinhaJWTKeySet* key,
                            const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(token, "token");
        auto options = parse_decode_options(options_json);
        auto claims = sinha::jwt::decode(token, key->source, options);
        return dup_text(sinha::jwt::json_dumps_text(claims));
    });
}

char* sinha_jwt_decode_complete_json(const char* token, const SinhaJWTKeySet* key,
                                     const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        require_text(token, "token");
        auto options = parse_decode_options(options_json);
        auto result = sinha::jwt::decode_complete(token, key->source, options);
        return dup_text(sinha::jwt::json_dumps_text(token_to_json(result)));
    });
}

char* sinha_jwt_inspect_json(const char* token) {
    return guarded_ptr([&] {
        require_text(token, "token");
        auto result = sinha::jwt::inspect_unverified(token);
        return dup_text(sinha::jwt::json_dumps_text(result));
    });
}

char* sinha_jwt_recode(const char* token, const char* encoding) {
    return guarded_ptr([&] {
        require_text(token, "token");
        require_text(encoding, "encoding");
        return dup_text(sinha::jwt::recode(token, std::string_view(encoding)));
    });
}

char* sinha_jwt_token_type(const char* token) {
    return guarded_ptr([&] {
        require_text(token, "token");
        return dup_text(sinha::jwt::token_type(token));
    });
}

char* sinha_jwt_extract_bearer(const char* header_value) {
    return guarded_ptr([&] {
        require_text(header_value, "header_value");
        return dup_text(sinha::jwt::extract_bearer(header_value));
    });
}

/* ------------------------------------------------------------------ */
/* High-level JWT issuer                                               */
/* ------------------------------------------------------------------ */

SinhaJWT* sinha_jwt_issuer_new(const SinhaJWTKeySet* key, const char* options_json) {
    return guarded_ptr([&] {
        if (!key) throw sinha::ValidationError("key handle must not be null");
        auto options = parse_jwt_options(options_json);
        auto issuer = std::make_unique<SinhaJWT>();
        issuer->issuer = std::make_unique<sinha::jwt::SinhaJWT>(key->source, options);
        return issuer.release();
    });
}

void sinha_jwt_issuer_free(SinhaJWT* issuer) { delete issuer; }

char* sinha_jwt_issuer_issue(SinhaJWT* issuer, const char* subject, const char* claims_json,
                             const char* options_json) {
    return guarded_ptr([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        auto claims = parse_json_object(claims_json, "claims_json", true);
        auto options = parse_issue_options(options_json);
        std::optional<std::string> sub = optional_text(subject);
        return dup_text(issuer->issuer->issue(sub, std::move(claims), options));
    });
}

char* sinha_jwt_issuer_issue_pair(SinhaJWT* issuer, const char* subject, const char* claims_json,
                                  const char* options_json) {
    return guarded_ptr([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        require_text(subject, "subject");
        auto claims = parse_json_object(claims_json, "claims_json", true);
        auto options = parse_issue_pair_options(options_json);
        auto pair = issuer->issuer->issue_pair(subject, std::move(claims), options);
        return dup_text(sinha::jwt::json_dumps_text(pair_to_json(pair)));
    });
}

char* sinha_jwt_issuer_verify(SinhaJWT* issuer, const char* token, const char* options_json) {
    return guarded_ptr([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        require_text(token, "token");
        auto options = parse_issuer_verify_options(options_json);
        auto claims = issuer->issuer->verify(token, options);
        return dup_text(sinha::jwt::json_dumps_text(claims));
    });
}

char* sinha_jwt_issuer_verify_complete(SinhaJWT* issuer, const char* token, const char* options_json) {
    return guarded_ptr([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        require_text(token, "token");
        auto options = parse_issuer_verify_options(options_json);
        auto result = issuer->issuer->verify_complete(token, options);
        return dup_text(sinha::jwt::json_dumps_text(token_to_json(result)));
    });
}

int sinha_jwt_issuer_revoke(SinhaJWT* issuer, const char* token_or_jti, int family) {
    return guarded_int([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        require_text(token_or_jti, "token_or_jti");
        issuer->issuer->revoke(token_or_jti, family != 0);
    });
}

char* sinha_jwt_issuer_refresh(SinhaJWT* issuer, const char* refresh_token, const char* claims_json) {
    return guarded_ptr([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        require_text(refresh_token, "refresh_token");
        auto claims = parse_json_object(claims_json, "claims_json", true);
        auto pair = issuer->issuer->refresh(refresh_token, std::move(claims));
        return dup_text(sinha::jwt::json_dumps_text(pair_to_json(pair)));
    });
}

int sinha_jwt_issuer_revoke_family(SinhaJWT* issuer, const char* family) {
    return guarded_int([&] {
        if (!issuer || !issuer->issuer) throw sinha::ValidationError("issuer handle must not be null");
        require_text(family, "family");
        issuer->issuer->revoke_family(family);
    });
}

} // extern "C"
