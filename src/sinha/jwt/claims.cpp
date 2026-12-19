#include "sinha/jwt/claims.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <exception>
#include <set>

#include "sinha/util/utf8.hpp"

namespace sinha::jwt {
namespace {

double unit_multiplier(char u) {
    switch (u) {
        case 's': return 1.0;
        case 'm': return 60.0;
        case 'h': return 3600.0;
        case 'd': return 86400.0;
        case 'w': return 604800.0;
        default: return 1.0;
    }
}

std::optional<double> claim_number(const Json& claims, const std::string& name) {
    if (!claims.has(name)) return std::nullopt;
    const Json* value = claims.find(name);
    if (!value || !value->is_number()) {
        throw InvalidClaimError("claim '" + name + "' must be a finite NumericDate");
    }
    double d = 0.0;
    try {
        d = value->as_double();
    } catch (const std::exception&) {
        throw InvalidClaimError("claim '" + name + "' must be a finite NumericDate");
    }
    if (!std::isfinite(d)) {
        throw InvalidClaimError("claim '" + name + "' must be a finite NumericDate");
    }
    return d;
}

std::optional<std::string> expect_string(const Json& claims, const std::string& name) {
    if (!claims.has(name)) return std::nullopt;
    const Json* value = claims.find(name);
    if (!value || !value->is_string()) {
        throw InvalidClaimError("claim '" + name + "' must be a string");
    }
    return value->as_string();
}

} // namespace

Duration::Duration(double s) : seconds(s) {
    if (!std::isfinite(seconds) || seconds < 0) {
        throw ValidationError("duration must be a finite, non-negative number");
    }
}

Duration parse_duration(std::string_view text) {
    // Mirror Python: text.strip().lower().replace(" ", "").
    std::string src(text);
    std::string cleaned;
    {
        std::vector<uint32_t> cps;
        try {
            cps = util::utf8_decode(text, true);
        } catch (const std::exception&) {
            throw ValidationError("invalid duration");
        }
        size_t start = 0, end = cps.size();
        while (start < end && util::is_unicode_space(cps[start])) ++start;
        while (end > start && util::is_unicode_space(cps[end - 1])) --end;
        for (size_t i = start; i < end; ++i) {
            uint32_t cp = cps[i];
            if (cp == ' ') continue;
            if (cp >= 'A' && cp <= 'Z') cp = cp - 'A' + 'a';
            if (cp < 0x80) {
                cleaned.push_back(static_cast<char>(cp));
            } else {
                cleaned += util::utf8_encode(cp);
            }
        }
    }
    if (cleaned.empty()) throw ValidationError("invalid duration '" + src + "'");

    double total = 0.0;
    size_t pos = 0;
    while (pos < cleaned.size()) {
        size_t num_start = pos;
        if (cleaned[pos] < '0' || cleaned[pos] > '9') {
            throw ValidationError("invalid duration '" + src + "'");
        }
        while (pos < cleaned.size() && cleaned[pos] >= '0' && cleaned[pos] <= '9') ++pos;
        if (pos + 1 < cleaned.size() && cleaned[pos] == '.' && cleaned[pos + 1] >= '0' &&
            cleaned[pos + 1] <= '9') {
            ++pos;
            while (pos < cleaned.size() && cleaned[pos] >= '0' && cleaned[pos] <= '9') ++pos;
        }
        std::string num_text = cleaned.substr(num_start, pos - num_start);
        char* endp = nullptr;
        double number = std::strtod(num_text.c_str(), &endp);
        if (endp != num_text.c_str() + num_text.size()) {
            throw ValidationError("invalid duration '" + src + "'");
        }
        char unit = 0;
        if (pos < cleaned.size() &&
            (cleaned[pos] == 's' || cleaned[pos] == 'm' || cleaned[pos] == 'h' ||
             cleaned[pos] == 'd' || cleaned[pos] == 'w')) {
            unit = cleaned[pos++];
        }
        total += number * unit_multiplier(unit);
    }
    if (!std::isfinite(total) || total < 0) {
        throw ValidationError("duration must be a finite, non-negative number");
    }
    return Duration(total);
}

Duration Duration::from_string(std::string_view text) { return parse_duration(text); }

Duration Duration::parse(const Json& value) {
    if (value.is_string()) return parse_duration(value.as_string());
    if (value.is_number()) {
        double d = value.as_double();
        if (!std::isfinite(d)) {
            throw ValidationError("duration must be a finite, non-negative number");
        }
        return Duration(d);
    }
    throw ValidationError("unsupported duration type");
}

AudienceValue audience_of(std::string value) { return AudienceValue(std::move(value)); }
AudienceValue audience_of(std::vector<std::string> values) { return AudienceValue(std::move(values)); }

Json audience_to_json(const AudienceValue& value) {
    if (std::holds_alternative<std::string>(value)) {
        return Json::string(std::get<std::string>(value));
    }
    Json arr = Json::array();
    for (const auto& item : std::get<std::vector<std::string>>(value)) {
        arr.push_back(Json::string(item));
    }
    return arr;
}

void validate_claims(const Json& claims, const ValidateClaimsOptions& options) {
    if (!claims.is_object()) throw InvalidClaimError("claims must be a JSON object");

    std::set<std::string> needed(options.required.begin(), options.required.end());
    if (options.require_exp) needed.insert("exp");
    for (const auto& name : needed) {
        if (!claims.has(name)) throw MissingClaimError("missing required claim '" + name + "'");
    }

    auto exp = claim_number(claims, "exp");
    auto nbf = claim_number(claims, "nbf");
    auto iat = claim_number(claims, "iat");
    double now = options.now;
    double leeway = options.leeway.seconds;
    if (!std::isfinite(now) || !std::isfinite(leeway)) {
        throw InvalidClaimError("validation time must be a finite NumericDate");
    }
    if (exp && now - leeway >= *exp) throw ExpiredTokenError("token has expired");
    if (nbf && now + leeway < *nbf) throw ImmatureTokenError("token is not valid yet (nbf)");
    if (iat && now + leeway < *iat) throw ImmatureTokenError("token was issued in the future (iat)");
    if (options.max_age) {
        if (!iat) throw MissingClaimError("max_age check requires an 'iat' claim");
        double age = now - leeway - *iat;
        if (age > options.max_age->seconds) {
            throw ExpiredTokenError("token is older than max_age");
        }
    }

    auto iss = expect_string(claims, "iss");
    expect_string(claims, "jti");
    auto sub = expect_string(claims, "sub");
    if (options.issuer) {
        if (!iss) throw MissingClaimError("missing required claim 'iss'");
        bool found = false;
        for (const auto& allowed : *options.issuer) {
            if (*iss == allowed) {
                found = true;
                break;
            }
        }
        if (!found) throw InvalidIssuerError("unexpected issuer");
    }
    if (options.subject) {
        if (!sub) throw MissingClaimError("missing required claim 'sub'");
        if (*sub != *options.subject) throw InvalidSubjectError("unexpected subject");
    }

    if (claims.has("aud")) {
        const Json* aud_value = claims.find("aud");
        std::set<std::string> aud_set;
        if (aud_value && aud_value->is_string()) {
            aud_set.insert(aud_value->as_string());
        } else if (aud_value && aud_value->is_array()) {
            for (size_t i = 0; i < aud_value->size(); ++i) {
                const Json& item = aud_value->at(i);
                if (!item.is_string()) {
                    throw InvalidClaimError("claim 'aud' must be a string or list of strings");
                }
                aud_set.insert(item.as_string());
            }
        } else {
            throw InvalidClaimError("claim 'aud' must be a string or list of strings");
        }
        if (!options.audience) {
            throw InvalidAudienceError("token has an audience but none was expected");
        }
        bool overlap = false;
        for (const auto& wanted : *options.audience) {
            if (aud_set.count(wanted)) {
                overlap = true;
                break;
            }
        }
        if (!overlap) throw InvalidAudienceError("unexpected audience");
    } else if (options.audience) {
        throw MissingClaimError("missing required claim 'aud'");
    }
}

} // namespace sinha::jwt
