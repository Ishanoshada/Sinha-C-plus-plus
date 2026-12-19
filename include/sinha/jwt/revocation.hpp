#pragma once

#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "sinha/common.hpp"

namespace sinha::jwt {

// Duck-typed revocation checker accepted by decode_complete.
class RevocationChecker {
public:
    virtual ~RevocationChecker() = default;
    virtual bool is_revoked(const std::string& ident) const = 0;
};

// Thread-safe in-memory revocation list / one-time-use (replay) guard.
class RevocationList : public RevocationChecker {
public:
    using Clock = std::function<double()>;

    explicit RevocationList(Clock clock = nullptr, size_t max_entries = 1000000);

    // Revoke ident; `until` (epoch secs, e.g. the token's exp) lets it be forgotten.
    void revoke(const std::string& ident, std::optional<double> until = std::nullopt);
    // Atomically mark ident used. True the first time, false on replay.
    bool consume(const std::string& ident, std::optional<double> until = std::nullopt);
    bool is_revoked(const std::string& ident) const override;
    size_t purge();
    size_t size() const;

private:
    mutable std::mutex mutex_;
    mutable std::map<std::string, std::optional<double>> items_;
    Clock clock_;
    size_t max_entries_;
    size_t ops_ = 0;

    double now() const;
    void purge_locked(double now);
};

} // namespace sinha::jwt
