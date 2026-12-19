#include "sinha/jwt/keys.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <mutex>

#include "sinha/core/constants.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/hashing/sponge_hash.hpp"
#include "sinha/kdf/romix.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::jwt {
namespace {

size_t distinct_bytes(const Bytes& data) {
    bool seen[256] = {};
    size_t count = 0;
    for (uint8_t b : data) {
        if (!seen[b]) {
            seen[b] = true;
            ++count;
        }
    }
    return count;
}

} // namespace

SinhaKey::SinhaKey(const Bytes& master, std::optional<std::string> kid)
    : master_(master), kid_(std::move(kid)) {
    if (master_.size() != 32) throw InvalidKeyError("master secret must be exactly 32 bytes");
    if (kid_) {
        bool bad_kid = kid_->empty() || kid_->find('.') != std::string::npos;
        if (!bad_kid) {
            bad_kid = !util::utf8_valid(*kid_) || util::utf8_codepoint_count(*kid_) > 64;
        }
        if (bad_kid) {
            throw InvalidKeyError("kid must be a non-empty string without '.', max 64 chars");
        }
    }
    if (distinct_bytes(master_) < 8) {
        throw InvalidKeyError("key material has far too little entropy");
    }
    prefix_cache_ = std::make_shared<PrefixCache>();
    mac_ = core::xof(master_, 32, core::DOM_JWT_MAC);
    enc_ = core::xof(master_, 32, core::DOM_JWT_ENC);
}

SinhaKey SinhaKey::generate(std::optional<std::string> kid) {
    return SinhaKey(core::random_bytes(32), std::move(kid));
}

SinhaKey SinhaKey::from_sinha_key(std::string_view text, std::optional<std::string> kid) {
    try {
        return SinhaKey(encoding::parse_key(text), std::move(kid));
    } catch (const InvalidKeyError&) {
        throw;
    } catch (const std::exception& exc) {
        throw InvalidKeyError(exc.what());
    }
}

SinhaKey SinhaKey::from_bytes(const Bytes& raw, std::optional<std::string> kid) {
    if (raw.size() < 32) throw InvalidKeyError("raw key material must be at least 32 bytes");
    if (distinct_bytes(raw) < 8) throw InvalidKeyError("key material has far too little entropy");
    if (raw.size() == 32) return SinhaKey(raw, std::move(kid));
    return SinhaKey(core::xof(raw, 32, core::DOM_JWT_EXPAND), std::move(kid));
}

SinhaKey SinhaKey::from_password(std::string_view password, const Bytes& salt, int logn, int passes,
                                 std::optional<std::string> kid, bool unsafe_low_cost) {
    if (salt.size() < 16) throw InvalidKeyError("salt must be at least 16 bytes");
    if (salt.size() > (size_t(1) << 20)) throw InvalidKeyError("salt is too large");
    if (password.size() > (size_t(1) << 30)) throw InvalidKeyError("password is too large");
    int minimum = unsafe_low_cost ? 8 : kdf::MIN_LOGN;
    if (logn < minimum || logn > kdf::MAX_LOGN) {
        throw InvalidKeyError("KDF cost logn=" + std::to_string(logn) +
                              " is outside the safe range " + std::to_string(minimum) + ".." +
                              std::to_string(kdf::MAX_LOGN) +
                              " (unsafe_low_cost=True is for tests only)");
    }
    if (passes < 1 || passes > kdf::MAX_PASSES) {
        throw InvalidKeyError("KDF cost passes=" + std::to_string(passes) +
                              " must be in 1.." + std::to_string(kdf::MAX_PASSES));
    }
    Bytes pw(password.begin(), password.end());
    Bytes derived = kdf::derive_key(pw, salt, logn, passes);
    return SinhaKey(derived, std::move(kid));
}

SinhaKey SinhaKey::derive(std::string_view context, std::optional<std::string> kid) const {
    if (context.size() > std::numeric_limits<uint32_t>::max())
        throw InvalidKeyError("context too large");
    Bytes ctx(context.begin(), context.end());
    return derive(ctx, std::move(kid));
}

SinhaKey SinhaKey::derive(const Bytes& context, std::optional<std::string> kid) const {
    if (context.empty()) throw InvalidKeyError("context must not be empty");
    if (context.size() > std::numeric_limits<uint32_t>::max())
        throw InvalidKeyError("context too large");
    Bytes input = core::u32be(static_cast<uint32_t>(context.size()));
    input.insert(input.end(), context.begin(), context.end());
    input.insert(input.end(), master_.begin(), master_.end());
    Bytes sub = core::xof(input, 32, core::DOM_JWT_DERIVE);
    return SinhaKey(sub, std::move(kid));
}

hashing::SinhaHash SinhaKey::mac_prefix(std::string_view label) const {
    if (label.size() > 4096) throw ValidationError("MAC label too large");
    std::string cache_key(label);
    {
        std::lock_guard<std::mutex> lock(prefix_cache_->mu);
        for (const auto& entry : prefix_cache_->entries) {
            if (entry.first == cache_key) return entry.second;
        }
    }
    Bytes schedule = core::u32be(static_cast<uint32_t>(mac_.size()));
    schedule.insert(schedule.end(), mac_.begin(), mac_.end());
    hashing::SinhaHash base(core::DOM_MAC, false, schedule.data(), schedule.size());
    base.update(reinterpret_cast<const uint8_t*>(cache_key.data()), cache_key.size());
    {
        std::lock_guard<std::mutex> lock(prefix_cache_->mu);
        for (const auto& entry : prefix_cache_->entries) {
            if (entry.first == cache_key) return entry.second;
        }
        constexpr size_t kMaxPrefixCacheEntries = 64;
        if (prefix_cache_->entries.size() >= kMaxPrefixCacheEntries)
            prefix_cache_->entries.erase(prefix_cache_->entries.begin());
        prefix_cache_->entries.emplace_back(cache_key, base);
    }
    return base;
}

std::string SinhaKey::fingerprint() const {
    Bytes kid_material = core::xof(master_, 16, core::DOM_JWT_KID);
    return hashing::sinha_hash(kid_material, 8);
}

std::string SinhaKey::key_id() const {
    if (kid_) return *kid_;
    return fingerprint();
}

std::string SinhaKey::to_sinha_key(int group_size) const {
    Bytes raw = master_;
    Bytes check = core::xof(master_, 1, core::DOM_KEY_CHECK);
    raw.insert(raw.end(), check.begin(), check.end());
    return encoding::group(encoding::to_letters(raw), group_size);
}

std::string SinhaKey::str() const {
    std::string kid_part = kid_ ? ("'" + *kid_ + "'") : "None";
    return "SinhaKey(kid=" + kid_part + ", fingerprint='" + fingerprint() + "')";
}

bool SinhaKey::equal(const SinhaKey& other) const {
    return core::constant_time_equal(master_, other.master_);
}

// ---------------------------------------------------------------------------
// KeySource
// ---------------------------------------------------------------------------
KeySource::KeySource(const SinhaKey& key) : kind_(Kind::Key), key_(key) {}
KeySource::KeySource(const std::string& text) : KeySource(std::string_view(text)) {}
KeySource::KeySource(std::string_view text)
    : kind_(Kind::Key), key_(SinhaKey::from_sinha_key(text)) {}
KeySource::KeySource(const char* text)
    : KeySource(std::string_view(text ? text : "")) {}
KeySource::KeySource(const Bytes& raw) : kind_(Kind::Key), key_(SinhaKey::from_bytes(raw)) {}
KeySource::KeySource(std::shared_ptr<KeyRing> ring)
    : kind_(ring ? Kind::Ring : Kind::Empty), ring_(std::move(ring)) {}
KeySource::KeySource(KeyResolver resolver)
    : kind_(resolver ? Kind::Resolver : Kind::Empty), resolver_(std::move(resolver)) {}

SinhaKey KeySource::single() const {
    switch (kind_) {
        case Kind::Key:
            if (key_) return *key_;
            break;
        case Kind::Ring:
            if (ring_) return ring_->primary();
            break;
        case Kind::Resolver:
            throw InvalidKeyError("unsupported key type function");
        case Kind::Empty:
            break;
    }
    throw InvalidKeyError("key is not set");
}

std::vector<SinhaKey> KeySource::resolve(const Json& header) const {
    switch (kind_) {
        case Kind::Key:
            if (key_) return {*key_};
            break;
        case Kind::Ring: {
            if (!ring_) break;
            const Json* kid = header.find("kid");
            if (kid && !kid->is_null()) {
                if (!kid->is_string()) throw UnknownKeyIdError("token key id is not trusted");
                auto found = ring_->get(kid->as_string());
                if (!found) throw UnknownKeyIdError("token key id is not trusted");
                return {*found};
            }
            return ring_->all();
        }
        case Kind::Resolver: {
            if (resolver_) {
                SinhaKey k = resolver_(header);
                return {k};
            }
            break;
        }
        case Kind::Empty:
            break;
    }
    throw InvalidKeyError("key is not set");
}

// ---------------------------------------------------------------------------
// KeyRing
// ---------------------------------------------------------------------------
const SinhaKey* KeyRing::find_locked(const std::string& kid) const noexcept {
    for (const auto& entry : keys_) {
        if (entry.first == kid) return &entry.second;
    }
    return nullptr;
}

std::string KeyRing::add(const KeySource& key, bool primary) {
    SinhaKey k = coerce_key(key);
    std::string kid = k.key_id();
    std::lock_guard<std::mutex> lock(mutex_);
    const SinhaKey* existing = find_locked(kid);
    if (existing) {
        if (!existing->equal(k)) {
            throw InvalidKeyError("a different key already uses kid '" + kid + "'");
        }
        for (auto& entry : keys_) {
            if (entry.first == kid) {
                entry.second = k;
                break;
            }
        }
    } else {
        keys_.emplace_back(kid, k);
        try {
            order_.push_back(kid);
        } catch (...) {
            keys_.pop_back();
            throw;
        }
    }
    if (primary || !primary_) primary_ = kid;
    return kid;
}

void KeyRing::remove(const std::string& kid) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!find_locked(kid)) throw ValidationError("key not found: " + kid);
    if (primary_ && *primary_ == kid && keys_.size() > 1) {
        throw InvalidKeyError("cannot remove the primary key; set another primary first");
    }
    order_.erase(std::remove(order_.begin(), order_.end(), kid), order_.end());
    keys_.erase(std::remove_if(keys_.begin(), keys_.end(),
                               [&](const auto& e) { return e.first == kid; }),
                keys_.end());
    if (keys_.empty()) primary_.reset();
}

void KeyRing::set_primary(const std::string& kid) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!find_locked(kid)) throw ValidationError("key not found: " + kid);
    primary_ = kid;
}

SinhaKey KeyRing::primary() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!primary_) throw InvalidKeyError("key ring is empty");
    const SinhaKey* found = find_locked(*primary_);
    if (!found) throw InvalidKeyError("key ring is empty");
    return *found;
}

std::optional<SinhaKey> KeyRing::get(const std::string& kid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const SinhaKey* found = find_locked(kid);
    if (!found) return std::nullopt;
    return *found;
}

std::vector<SinhaKey> KeyRing::all() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<SinhaKey> out;
    out.reserve(keys_.size());
    if (primary_) {
        const SinhaKey* found = find_locked(*primary_);
        if (found) out.push_back(*found);
    }
    for (const auto& kid : order_) {
        if (primary_ && kid == *primary_) continue;
        const SinhaKey* found = find_locked(kid);
        if (found) out.push_back(*found);
    }
    return out;
}

std::vector<std::string> KeyRing::kids() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return order_;
}

size_t KeyRing::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return keys_.size();
}

bool KeyRing::contains(const std::string& kid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return find_locked(kid) != nullptr;
}

std::string KeyRing::str() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string out = "KeyRing(kids=[";
    for (size_t i = 0; i < order_.size(); ++i) {
        if (i) out += ", ";
        out += "'" + order_[i] + "'";
    }
    out += "], primary=";
    out += primary_ ? ("'" + *primary_ + "'") : "None";
    out += ")";
    return out;
}

SinhaKey generate_key(std::optional<std::string> kid) { return SinhaKey::generate(std::move(kid)); }

SinhaKey coerce_key(const KeySource& key) { return key.single(); }

std::vector<SinhaKey> resolve_keys(const KeySource& key, const Json& header) {
    return key.resolve(header);
}

} // namespace sinha::jwt
