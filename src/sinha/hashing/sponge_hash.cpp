#include "sinha/hashing/sponge_hash.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

#include "sinha/core/constants.hpp"
#include "sinha/core/permutation.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha::hashing {

SinhaHash::SinhaHash(int domain, bool normalize, const uint8_t* init_data, size_t init_len)
    : norm_(normalize) {
    if (domain < 0 || domain > 255) throw ValidationError("domain must fit in a byte");
    std::memcpy(st_ + 48, "SINHA-v2", 8);
    st_[56] = static_cast<uint8_t>(domain);
    st_[57] = static_cast<uint8_t>(core::RATE);
    core::p(st_);
    if (init_data && init_len) update(init_data, init_len);
}

void SinhaHash::absorb() {
    size_t size = buf_.size() - (buf_.size() % core::RATE);
    for (size_t i = 0; i < size; i += core::RATE) {
        core::xor_into(st_, 0, buf_.data() + i, core::RATE);
        core::p(st_);
    }
    if (size) buf_.erase(buf_.begin(), buf_.begin() + static_cast<long>(size));
}

SinhaHash& SinhaHash::update(ByteView data, size_t len) {
    if (len > 0) {
        if (data == nullptr) throw ValidationError("SinhaHash::update: null input buffer");
        if (len > std::numeric_limits<size_t>::max() - buf_.size())
            throw ValidationError("SinhaHash::update: input too large");
        buf_.insert(buf_.end(), data, data + len);
    }
    absorb();
    return *this;
}

SinhaHash& SinhaHash::update(const Bytes& data) { return update(data.data(), data.size()); }

SinhaHash& SinhaHash::update(std::string_view text) {
    Bytes raw = core::text_bytes(text, norm_);
    return update(raw);
}

SinhaHash SinhaHash::copy() const {
    SinhaHash h;
    std::memcpy(h.st_, st_, 64);
    h.buf_ = buf_;
    h.norm_ = norm_;
    return h;
}

Bytes SinhaHash::digest(size_t nbytes) const {
    if (nbytes > (size_t(1) << 30)) throw ValidationError("digest length too large");
    uint8_t state[64];
    std::memcpy(state, st_, 64);
    Bytes last = buf_;
    last.push_back(0x80);
    while (last.size() % core::RATE) last.push_back(0);
    for (size_t i = 0; i < last.size(); i += core::RATE) {
        core::xor_into(state, 0, last.data() + i, core::RATE);
        core::p(state);
    }
    Bytes out;
    out.reserve(nbytes);
    while (out.size() < nbytes) {
        size_t take = std::min<size_t>(core::RATE, nbytes - out.size());
        out.insert(out.end(), state, state + take);
        core::p(state);
    }
    return out;
}

std::string bytes_to_letters(const uint8_t* raw, size_t len, int count) {
    if (count < 0) throw ValidationError("count must be non-negative");
    if (len > 0 && raw == nullptr) throw ValidationError("bytes_to_letters: null input buffer");
    Bytes padded;
    if (len) padded.insert(padded.end(), raw, raw + len);
    while (padded.size() % 3) padded.push_back(0);
    auto cps = sinha::util::utf8_decode(sinha::encoding::to_letters(padded), true);
    if (static_cast<size_t>(count) > cps.size()) count = static_cast<int>(cps.size());
    std::string out;
    for (int i = 0; i < count; ++i) out += sinha::util::utf8_encode(cps[static_cast<size_t>(i)]);
    return out;
}

std::string bytes_to_letters(const Bytes& raw, int count) {
    return bytes_to_letters(raw.data(), raw.size(), count);
}

std::string SinhaHash::letters(int n, int group_size, size_t /*nbytes*/) const {
    if (n < 0) throw ValidationError("n must be non-negative");
    if (group_size < 0) throw ValidationError("group_size must be non-negative");
    if (static_cast<size_t>(n) > (size_t(1) << 30)) throw ValidationError("too many letters requested");
    size_t nbytes = 3 * ((static_cast<size_t>(n) + 3) / 4);
    Bytes raw = digest(nbytes);
    return sinha::encoding::group(bytes_to_letters(raw, n), group_size);
}

std::string sinha_hash(std::string_view data, int letters, int group_size, bool normalize) {
    SinhaHash h(core::DOM_HASH, normalize);
    h.update(data);
    return h.letters(letters, group_size);
}

std::string sinha_hash(const Bytes& data, int letters, int group_size, bool /*normalize*/) {
    SinhaHash h(core::DOM_HASH, false);
    h.update(data);
    return h.letters(letters, group_size);
}

std::string fingerprint(std::string_view data, int letters) {
    return sinha_hash(data, letters, 0, true);
}
std::string fingerprint(const Bytes& data, int letters) {
    return sinha_hash(data, letters, 0, false);
}

std::string sinha_mac_bytes(const Bytes& key, const Bytes& data, int letters) {
    if (key.size() > std::numeric_limits<uint32_t>::max())
        throw ValidationError("key too large");
    SinhaHash h(core::DOM_MAC, false);
    Bytes prefix = core::u32be(static_cast<uint32_t>(key.size()));
    prefix.insert(prefix.end(), key.begin(), key.end());
    h.update(prefix);
    h.update(data);
    return h.letters(letters, 0);
}

std::string sinha_mac(std::string_view key, std::string_view data, int letters) {
    Bytes k(key.begin(), key.end());
    Bytes d = core::text_bytes(data, true);
    return sinha_mac_bytes(k, d, letters);
}
std::string sinha_mac(std::string_view key, const Bytes& data, int letters) {
    Bytes k(key.begin(), key.end());
    return sinha_mac_bytes(k, data, letters);
}
std::string sinha_mac(const Bytes& key, std::string_view data, int letters) {
    Bytes d = core::text_bytes(data, true);
    return sinha_mac_bytes(key, d, letters);
}
std::string sinha_mac(const Bytes& key, const Bytes& data, int letters) {
    return sinha_mac_bytes(key, data, letters);
}

bool mac_verify(const Bytes& key, const Bytes& data, std::string_view tag, int letters) {
    std::string expected = sinha_mac_bytes(key, data, letters);
    if (expected.size() != tag.size()) return false;
    return core::constant_time_equal_str(expected, tag);
}

bool mac_verify(std::string_view key, std::string_view data, std::string_view tag, int letters) {
    Bytes k(key.begin(), key.end());
    Bytes d = core::text_bytes(data, true);
    return mac_verify(k, d, tag, letters);
}

} // namespace sinha::hashing
