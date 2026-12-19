#include "sinha/jwt/revocation.hpp"

#include <chrono>
#include <cmath>
#include <limits>
#include <stdexcept>

namespace sinha::jwt {
namespace {

double system_clock_now() {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace

RevocationList::RevocationList(Clock clock, size_t max_entries)
    : clock_(clock ? std::move(clock) : Clock(system_clock_now)), max_entries_(max_entries) {}

double RevocationList::now() const {
    double value = clock_();
    if (!std::isfinite(value)) throw ValidationError("revocation clock returned a non-finite time");
    return value;
}

void RevocationList::purge_locked(double now_value) {
    for (auto it = items_.begin(); it != items_.end();) {
        if (it->second.has_value() && *it->second <= now_value) {
            it = items_.erase(it);
        } else {
            ++it;
        }
    }
}

void RevocationList::revoke(const std::string& ident, std::optional<double> until) {
    if (until && std::isnan(*until)) until = std::nullopt;
    double now_value = now();
    std::lock_guard<std::mutex> lock(mutex_);
    ops_ = (ops_ == std::numeric_limits<size_t>::max()) ? 0 : ops_ + 1;
    if (ops_ % 256 == 0 || items_.size() >= max_entries_) purge_locked(now_value);
    auto it = items_.find(ident);
    if (it != items_.end()) {
        std::optional<double> cur = it->second;
        if (!cur.has_value() || !until.has_value()) {
            it->second = std::nullopt;
        } else {
            it->second = std::max(*cur, *until);
        }
        return;
    }
    if (items_.size() >= max_entries_) throw std::runtime_error("revocation list is full");
    items_[ident] = until;
}

bool RevocationList::consume(const std::string& ident, std::optional<double> until) {
    if (until && std::isnan(*until)) until = std::nullopt;
    double now_value = now();
    std::lock_guard<std::mutex> lock(mutex_);
    ops_ = (ops_ == std::numeric_limits<size_t>::max()) ? 0 : ops_ + 1;
    if (ops_ % 256 == 0) purge_locked(now_value);
    auto it = items_.find(ident);
    if (it != items_.end()) {
        std::optional<double> cur = it->second;
        if (!cur.has_value() || *cur > now_value) return false;
    } else if (items_.size() >= max_entries_) {
        purge_locked(now_value);
        if (items_.size() >= max_entries_) throw std::runtime_error("revocation list is full");
    }
    items_[ident] = until;
    return true;
}

bool RevocationList::is_revoked(const std::string& ident) const {
    double now_value = now();
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = items_.find(ident);
    if (it == items_.end()) return false;
    if (it->second.has_value() && *it->second <= now_value) {
        items_.erase(it);
        return false;
    }
    return true;
}

size_t RevocationList::purge() {
    double now_value = now(); // invoke user clock without holding the mutex
    std::lock_guard<std::mutex> lock(mutex_);
    size_t before = items_.size();
    purge_locked(now_value);
    return before - items_.size();
}

size_t RevocationList::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return items_.size();
}

} // namespace sinha::jwt
