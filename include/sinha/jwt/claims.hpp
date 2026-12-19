#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "sinha/common.hpp"
#include "sinha/jwt/json.hpp"

namespace sinha::jwt {

// Seconds, mirroring sinha.jwt.claims.parse_duration.
// Constructors validate that the value is finite and non-negative.
struct Duration {
    double seconds = 0.0;

    Duration() = default;
    Duration(double s);
    static Duration from_string(std::string_view text);
    // Parse a JSON number or duration string.
    static Duration parse(const Json& value);
};

// Seconds from 900, "15m", "1h30m", "7d".
Duration parse_duration(std::string_view text);

// A "str | list[str]" audience value, preserving the JSON shape it was given.
using AudienceValue = std::variant<std::string, std::vector<std::string>>;

AudienceValue audience_of(std::string value);
AudienceValue audience_of(std::vector<std::string> values);
Json audience_to_json(const AudienceValue& value);

struct ValidateClaimsOptions {
    double now = std::chrono::duration<double>(
                     std::chrono::system_clock::now().time_since_epoch())
                     .count();
    Duration leeway{0.0};
    std::optional<std::vector<std::string>> issuer;
    std::optional<std::vector<std::string>> audience;
    std::optional<std::string> subject;
    std::vector<std::string> required;
    std::optional<Duration> max_age;
    bool require_exp = false;
};

// Raise a specific InvalidClaimError subclass if claims fail validation.
void validate_claims(const Json& claims, const ValidateClaimsOptions& options);

} // namespace sinha::jwt
