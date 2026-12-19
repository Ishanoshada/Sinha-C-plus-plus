#include "sinha/core/sponge.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

#include "sinha/core/constants.hpp"
#include "sinha/core/permutation.hpp"

namespace sinha::core {

Bytes xof(const uint8_t* data, size_t data_len, size_t out_len, uint8_t domain) {
    if (data == nullptr && data_len > 0) throw ValidationError("XOF: null input buffer");
    constexpr size_t kMaxXofOut = size_t(1) << 30; // 1 GiB
    if (out_len > kMaxXofOut) throw ValidationError("XOF output length is too large");
    std::array<uint8_t, 64> state{};
    std::memcpy(state.data() + 48, "SINHA-v2", 8);
    state[56] = domain;
    state[57] = static_cast<uint8_t>(RATE);
    p(state.data());

    if (data_len > std::numeric_limits<size_t>::max() - RATE) {
        throw ValidationError("XOF input is too large");
    }
    size_t padded_len = data_len + 1;
    size_t rem = padded_len % RATE;
    if (rem) {
        size_t extra = RATE - rem;
        if (padded_len > std::numeric_limits<size_t>::max() - extra)
            throw ValidationError("XOF input is too large");
        padded_len += extra;
    }
    std::vector<uint8_t> padded(padded_len, 0);
    if (data_len) std::memcpy(padded.data(), data, data_len);
    padded[data_len] = 0x80;
    for (size_t i = 0; i < padded_len; i += RATE) {
        xor_into(state.data(), 0, padded.data() + i, RATE);
        p(state.data());
    }
    Bytes out;
    out.reserve(out_len);
    while (out.size() < out_len) {
        size_t take = std::min<size_t>(RATE, out_len - out.size());
        out.insert(out.end(), state.begin(), state.begin() + static_cast<std::ptrdiff_t>(take));
        p(state.data());
    }
    return out;
}

Bytes xof(const Bytes& data, size_t out_len, uint8_t domain) {
    return xof(data.empty() ? nullptr : data.data(), data.size(), out_len, domain);
}

} // namespace sinha::core
