#pragma once

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/jwt/claims.hpp"
#include "sinha/jwt/json.hpp"
#include "sinha/jwt/keys.hpp"
#include "sinha/jwt/revocation.hpp"

namespace sinha::jwt {

inline constexpr const char* TYP_SIGNED = "SJWT";
inline constexpr const char* TYP_ENCRYPTED = "SJWE";
inline constexpr const char* ENC_ALG = "SAEAD";
inline constexpr const char* DEFAULT_ALG = "SMAC144";
inline constexpr size_t MAX_TOKEN_SIZE = 64 * 1024;
inline constexpr size_t MAX_HEADER_SIZE = 4 * 1024;

// MAC algorithms -> tag length in Sinhala letters (4 letters = 3 bytes).
const std::map<std::string, int>& mac_algs();
std::vector<std::string> mac_algorithms();

struct Token {
    std::string kind; // "signed" | "encrypted" | "nested"
    Json header;
    Json claims;
    std::optional<Json> inner_header;
    std::optional<std::string> key_id;
    Json extra = Json::object();
};

// jti option: False (off), True (generate) or a literal string.
struct JtiOption {
    enum class Mode { Off, Generate, Literal };
    Mode mode = Mode::Off;
    std::string value;

    static JtiOption off() { return JtiOption{}; }
    static JtiOption generate() { JtiOption j; j.mode = Mode::Generate; return j; }
    static JtiOption literal(std::string text) {
        JtiOption j;
        j.mode = Mode::Literal;
        j.value = std::move(text);
        return j;
    }
};

struct SignOptions {
    std::string alg = DEFAULT_ALG;
    std::optional<Json> headers;
    std::string encoding = "sinhala";
    std::optional<std::string> cty;
};

struct VerifySignatureOptions {
    std::vector<std::string> algorithms = mac_algorithms();
    size_t max_size = MAX_TOKEN_SIZE;
};

struct EncryptOptions {
    std::optional<Json> headers;
    std::string encoding = "sinhala";
    std::optional<std::string> cty;
};

struct DecryptOptions {
    size_t max_size = MAX_TOKEN_SIZE;
};

struct BuildClaimsOptions {
    std::optional<Duration> expires_in = Duration(3600.0);
    std::optional<Duration> not_before;
    bool issued_at = true;
    std::optional<std::string> issuer;
    std::optional<AudienceValue> audience;
    std::optional<std::string> subject;
    JtiOption jti;
    std::optional<double> now;
};

struct EncodeOptions : BuildClaimsOptions {
    std::string mode = "sign";
    std::optional<KeySource> encryption_key;
    std::optional<Json> headers;
    std::string alg = DEFAULT_ALG;
    std::string encoding = "sinhala";
};

struct DecodeOptions {
    std::optional<KeySource> encryption_key;
    std::vector<std::string> accept = {"signed", "encrypted", "nested"};
    std::vector<std::string> algorithms = mac_algorithms();
    std::optional<std::vector<std::string>> issuer;
    std::optional<std::vector<std::string>> audience;
    std::optional<std::string> subject;
    std::vector<std::string> required;
    bool require_exp = true;
    Duration leeway{0.0};
    std::optional<Duration> max_age;
    std::optional<double> now;
    const RevocationChecker* revocations = nullptr;
    size_t max_size = MAX_TOKEN_SIZE;
};

// Strictly pull the token out of an "Authorization: Bearer <token>" value.
std::string extract_bearer(std::string_view header_value);
std::string extract_bearer_optional(const std::optional<std::string>& header_value);

// "signed" (3 segments) or "encrypted" (4) without any crypto.
std::string token_type(std::string_view token);

// Signed tokens (SJWT).
std::string sign(const Json& payload, const KeySource& key, const SignOptions& options = SignOptions{});
std::string sign(const Bytes& payload, const KeySource& key, const SignOptions& options = SignOptions{});
std::string sign(std::string_view payload, const KeySource& key, const SignOptions& options = SignOptions{});

std::pair<Json, Bytes> verify_signature(const std::string& token, const KeySource& key,
                                        const VerifySignatureOptions& options = VerifySignatureOptions{});

// Encrypted tokens (SJWE).
std::string encrypt(const Json& payload, const KeySource& key, const EncryptOptions& options = EncryptOptions{});
std::string encrypt(const Bytes& payload, const KeySource& key, const EncryptOptions& options = EncryptOptions{});
std::string encrypt(std::string_view payload, const KeySource& key, const EncryptOptions& options = EncryptOptions{});

std::pair<Json, Bytes> decrypt(const std::string& token, const KeySource& key,
                               const DecryptOptions& options = DecryptOptions{});

// High-level API.
Json build_claims(Json claims = Json::object(), const BuildClaimsOptions& options = BuildClaimsOptions{});

std::string encode(const Json& claims, const KeySource& key, const EncodeOptions& options = EncodeOptions{});

Token decode_complete(const std::string& token, const KeySource& key,
                      const DecodeOptions& options = DecodeOptions{});
Json decode(const std::string& token, const KeySource& key, const DecodeOptions& options = DecodeOptions{});

Json inspect_unverified(const std::string& token);

std::string recode(const std::string& token, std::string_view encoding);

} // namespace sinha::jwt
