#include "sinha/jwt/issuer.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <set>

#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/jwt/codec.hpp"

namespace sinha::jwt {
namespace {

int64_t time_to_i64(double value, const char* label) {
    constexpr double kMaxExclusive = 9223372036854775808.0;
    constexpr double kMinInclusive = -9223372036854775808.0;
    if (!std::isfinite(value) || value >= kMaxExclusive || value < kMinInclusive)
        throw ValidationError(std::string(label) + " is out of range");
    return static_cast<int64_t>(value);
}

int64_t add_i64(int64_t a, int64_t b, const char* label) {
    if ((b > 0 && a > std::numeric_limits<int64_t>::max() - b) ||
        (b < 0 && a < std::numeric_limits<int64_t>::min() - b))
        throw ValidationError(std::string(label) + " is out of range");
    return a + b;
}

double system_clock_now() {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

const Json* find_string(const Json& claims, const std::string& name) {
    const Json* v = claims.find(name);
    if (v && v->is_string()) return v;
    return nullptr;
}

std::optional<double> find_number(const Json& claims, const std::string& name) {
    const Json* v = claims.find(name);
    if (!v || !v->is_number()) return std::nullopt;
    double d = 0.0;
    try {
        d = v->as_double();
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (!std::isfinite(d)) return std::nullopt;
    return d;
}

Json claims_copy(const Json& claims) {
    if (claims.is_null()) return Json::object();
    if (!claims.is_object()) throw ValidationError("claims must be a JSON object");
    return claims;
}

} // namespace

SinhaJWT::SinhaJWT(const KeySource& key_in, const JWTOptions& options) {
    coerce_key(key_in); // fail fast on a bad key
    if (options.mode != "sign" && options.mode != "encrypt" && options.mode != "nested")
        throw ValidationError("mode must be 'sign', 'encrypt' or 'nested'");
    check_encoding(options.encoding);
    if ((options.mode == "sign" || options.mode == "nested") && !mac_algs().count(options.algorithm))
        throw UnsupportedAlgorithmError("unknown MAC algorithm '" + options.algorithm + "'");
    for (const Duration* d : {&options.leeway, &options.access_ttl, &options.refresh_ttl,
                              &options.family_ttl}) {
        if (!std::isfinite(d->seconds)) throw ValidationError("duration must be finite");
    }
    key = key_in;
    encryption_key = options.encryption_key;
    mode = options.mode;
    issuer = options.issuer;
    audience = options.audience;
    leeway = options.leeway;
    access_ttl = options.access_ttl;
    refresh_ttl = options.refresh_ttl;
    family_ttl = options.family_ttl;
    algorithm = options.algorithm;
    encoding = options.encoding;
    clock = options.clock ? options.clock : std::function<double()>(system_clock_now);
    if (options.revocations) {
        revocations = options.revocations;
    } else {
        auto clk = clock;
        revocations = std::make_shared<RevocationList>([clk]() { return clk(); });
    }
}

double SinhaJWT::now() const { return clock(); }

std::string SinhaJWT::issue(std::optional<std::string> subject, Json claims, const IssueOptions& options) {
    Json body = claims_copy(claims);
    if (options.token_use) body.set_default("use", Json::string(*options.token_use));
    EncodeOptions eo;
    eo.mode = mode;
    eo.encryption_key = encryption_key;
    eo.expires_in = options.ttl ? options.ttl : std::optional<Duration>(access_ttl);
    eo.not_before = options.not_before;
    eo.issued_at = true;
    eo.issuer = issuer;
    if (options.audience) {
        eo.audience = *options.audience;
    } else if (audience) {
        eo.audience = AudienceValue(*audience);
    }
    eo.subject = subject;
    eo.jti = options.jti;
    eo.headers = options.headers;
    eo.alg = algorithm;
    eo.encoding = encoding;
    eo.now = clock();
    return encode(body, key, eo);
}

TokenPair SinhaJWT::issue_pair(const std::string& subject, Json claims, const IssuePairOptions& options) {
    std::string fam = (options.family && !options.family->empty())
                          ? *options.family
                          : encoding::to_letters(core::random_bytes(12));
    double clock_value = clock();
    int64_t now_int = time_to_i64(clock_value, "clock");
    Json base = claims_copy(claims);
    base.set("fam", Json::string(fam));
    double fiat_double = options.family_start ? *options.family_start : static_cast<double>(now_int);
    int64_t fiat_value = time_to_i64(fiat_double, "family_start");
    base.set("fiat", Json(fiat_value));
    IssueOptions access_opts;
    access_opts.ttl = access_ttl;
    access_opts.token_use = std::string("access");
    std::string access = issue(subject, base, access_opts);
    IssueOptions refresh_opts;
    refresh_opts.ttl = refresh_ttl;
    refresh_opts.token_use = std::string("refresh");
    std::string refresh = issue(subject, base, refresh_opts);
    TokenPair pair;
    pair.access = std::move(access);
    pair.refresh = std::move(refresh);
    pair.family = std::move(fam);
    pair.access_expires_at = add_i64(now_int, time_to_i64(access_ttl.seconds, "access_ttl"),
                                     "access expiry");
    pair.refresh_expires_at = add_i64(now_int, time_to_i64(refresh_ttl.seconds, "refresh_ttl"),
                                      "refresh expiry");
    return pair;
}

Token SinhaJWT::verify_complete(const std::string& token, const VerifyOptions& options) {
    DecodeOptions d;
    if (options.accept) {
        d.accept = *options.accept;
    } else if (mode == "sign") {
        d.accept = {"signed"};
    } else if (mode == "encrypt") {
        d.accept = {"encrypted"};
    } else if (mode == "nested") {
        d.accept = {"nested"};
    } else {
        d.accept = {"signed", "encrypted", "nested"};
    }
    d.encryption_key = encryption_key;
    if (issuer) d.issuer = std::vector<std::string>{*issuer};
    if (options.audience) {
        d.audience = *options.audience;
    } else if (audience) {
        d.audience = std::vector<std::string>{*audience};
    }
    d.subject = options.subject;
    d.required = options.required;
    if (options.once) d.required.push_back("jti");
    d.leeway = leeway;
    d.max_age = options.max_age;
    d.now = clock();
    d.revocations = options.check_revocation ? revocations.get() : nullptr;
    Token tok = decode_complete(token, key, d);
    if (options.once && options.check_revocation) {
        const Json* fam = find_string(tok.claims, "fam");
        if (fam && revocations->is_revoked(fam->as_string())) {
            throw RevokedTokenError("token has been revoked");
        }
    }
    const Json* use_value = find_string(tok.claims, "use");
    std::string use = use_value ? use_value->as_string() : std::string();
    if (!options.token_use) {
        if (use_value && use == "refresh") {
            throw InvalidClaimError("refresh tokens cannot be used here");
        }
    } else if (*options.token_use != "any") {
        if (!use_value || use != *options.token_use) {
            throw InvalidClaimError("token is not a '" + *options.token_use + "' token");
        }
    }
    if (options.once) {
        const Json* jti = find_string(tok.claims, "jti");
        if (!jti) throw MissingClaimError("missing required claim 'jti'");
        auto exp = find_number(tok.claims, "exp");
        if (!revocations->consume("once:" + jti->as_string(), exp)) {
            throw ReplayError("one-time token was already used");
        }
    }
    return tok;
}

Json SinhaJWT::verify(const std::string& token, const VerifyOptions& options) {
    return verify_complete(token, options).claims;
}

void SinhaJWT::revoke(const std::string& token_or_jti, bool family) {
    if (token_or_jti.find('.') != std::string::npos) {
        VerifyOptions vo;
        vo.token_use = std::string("any");
        vo.check_revocation = false;
        Token tok = verify_complete(token_or_jti, vo);
        const Json* ident = find_string(tok.claims, family ? "fam" : "jti");
        if (!ident) throw InvalidClaimError("token has no jti/fam to revoke");
        if (family) {
            revocations->revoke(ident->as_string(), family_until(tok.claims));
        } else {
            revocations->revoke(ident->as_string(), find_number(tok.claims, "exp"));
        }
    } else {
        revocations->revoke(token_or_jti);
    }
}

void SinhaJWT::revoke_family(const std::string& family) {
    double until = clock() + family_ttl.seconds + refresh_ttl.seconds + leeway.seconds;
    if (!std::isfinite(until)) throw ValidationError("invalid clock/ttl value");
    revocations->revoke(family, until);
}

std::optional<double> SinhaJWT::family_until(const Json& claims) const {
    auto fiat = find_number(claims, "fiat");
    if (!fiat) return std::nullopt;
    double until = *fiat + family_ttl.seconds + refresh_ttl.seconds + access_ttl.seconds + leeway.seconds;
    if (!std::isfinite(until)) return std::nullopt;
    return until;
}

TokenPair SinhaJWT::refresh(const std::string& refresh_token, Json claims) {
    VerifyOptions vo;
    vo.token_use = std::string("refresh");
    vo.check_revocation = false;
    Token tok = verify_complete(refresh_token, vo);
    const Json& c = tok.claims;
    const Json* jti = find_string(c, "jti");
    const Json* fam = find_string(c, "fam");
    const Json* sub = find_string(c, "sub");
    if (!jti || !fam || !sub) throw InvalidClaimError("refresh token lacks jti/fam/sub");
    if (revocations->is_revoked(fam->as_string())) {
        throw RevokedTokenError("token family has been revoked");
    }
    auto fiat = find_number(c, "fiat");
    if (!fiat) throw InvalidClaimError("refresh token lacks 'fiat'");
    double now_value = clock();
    if (!std::isfinite(now_value)) throw ValidationError("invalid clock value");
    if (now_value - *fiat >= family_ttl.seconds) {
        throw ExpiredTokenError("session lifetime exceeded; log in again");
    }
    auto exp = find_number(c, "exp");
    if (!revocations->consume(jti->as_string(), exp)) {
        revocations->revoke(fam->as_string(), family_until(c));
        throw ReplayError("refresh token reuse detected; family revoked");
    }
    static const std::set<std::string> reserved = {"iat", "exp", "nbf", "iss", "aud",
                                                   "sub", "jti", "use", "fam", "fiat"};
    Json carry = Json::object();
    for (const auto& k : c.keys()) {
        if (reserved.count(k)) continue;
        carry.set(k, *c.find(k));
    }
    Json extra = claims_copy(claims);
    for (const auto& k : extra.keys()) {
        carry.set(k, *extra.find(k));
    }
    IssuePairOptions po;
    po.family = fam->as_string();
    po.family_start = *fiat;
    return issue_pair(sub->as_string(), carry, po);
}

} // namespace sinha::jwt
