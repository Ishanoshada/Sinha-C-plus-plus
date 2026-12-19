#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/jwt/claims.hpp"
#include "sinha/jwt/keys.hpp"
#include "sinha/jwt/revocation.hpp"
#include "sinha/jwt/tokens.hpp"

namespace sinha::jwt {

struct TokenPair {
    std::string access;
    std::string refresh;
    std::string family;
    int64_t access_expires_at = 0;
    int64_t refresh_expires_at = 0;
};

struct JWTOptions {
    std::optional<KeySource> encryption_key;
    std::string mode = "sign";
    std::optional<std::string> issuer;
    std::optional<std::string> audience;
    Duration leeway{0.0};
    Duration access_ttl = Duration::from_string("15m");
    Duration refresh_ttl = Duration::from_string("7d");
    Duration family_ttl = Duration::from_string("30d");
    std::string algorithm = DEFAULT_ALG;
    std::string encoding = "sinhala";
    std::shared_ptr<RevocationList> revocations;
    std::function<double()> clock;
};

struct IssueOptions {
    std::optional<Duration> ttl;
    std::optional<AudienceValue> audience;
    std::optional<std::string> token_use;
    std::optional<Duration> not_before;
    JtiOption jti = JtiOption::generate();
    std::optional<Json> headers;
};

struct IssuePairOptions {
    std::optional<std::string> family;
    std::optional<double> family_start;
};

struct VerifyOptions {
    std::optional<std::vector<std::string>> audience;
    std::optional<std::string> subject;
    std::optional<std::string> token_use;
    std::vector<std::string> required;
    std::optional<Duration> max_age;
    bool once = false;
    bool check_revocation = true;
    std::optional<std::vector<std::string>> accept;
};

// High-level issuer: access/refresh pairs, rotation, reuse detection.
class SinhaJWT {
public:
    SinhaJWT(const KeySource& key, const JWTOptions& options = JWTOptions{});

    KeySource key;
    std::optional<KeySource> encryption_key;
    std::string mode;
    std::optional<std::string> issuer;
    std::optional<std::string> audience;
    Duration leeway;
    Duration access_ttl;
    Duration refresh_ttl;
    Duration family_ttl;
    std::string algorithm;
    std::string encoding;
    std::function<double()> clock;
    std::shared_ptr<RevocationList> revocations;

    std::string issue(std::optional<std::string> subject = std::nullopt,
                      Json claims = Json::object(), const IssueOptions& options = IssueOptions{});

    TokenPair issue_pair(const std::string& subject, Json claims = Json::object(),
                         const IssuePairOptions& options = IssuePairOptions{});

    Token verify_complete(const std::string& token, const VerifyOptions& options = VerifyOptions{});
    Json verify(const std::string& token, const VerifyOptions& options = VerifyOptions{});

    // Revoke a token (verified first) by jti, or its whole family.
    void revoke(const std::string& token_or_jti, bool family = false);
    void revoke_family(const std::string& family);

    TokenPair refresh(const std::string& refresh_token, Json claims = Json::object());

    static Json peek(const std::string& token) { return inspect_unverified(token); }

private:
    double now() const;
    std::optional<double> family_until(const Json& claims) const;
};

} // namespace sinha::jwt
