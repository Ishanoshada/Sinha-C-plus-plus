#include "sinha/core/permutation.hpp"

#include <cstring>

#include "sinha/core/gf.hpp"

namespace sinha::core {
namespace {

struct Tables {
    std::array<uint8_t, 256> sb{};
    std::array<std::array<uint8_t, 8>, 8> mds{};
    std::array<std::array<uint64_t, 256>, 8> t{};
    std::array<Cols, ROUNDS> rc{};

    static uint8_t rotl8(uint8_t v, int k) {
        return static_cast<uint8_t>((v << k) | (v >> (8 - k)));
    }

    Tables() {
        constexpr uint8_t BASE = 0xCB, C = 0x9D;
        for (int x = 0; x < 256; ++x) {
            uint8_t inv = gfinv(static_cast<uint8_t>(x));
            uint8_t value = 0;
            for (int i = 0; i < 8; ++i) {
                uint8_t v = static_cast<uint8_t>(rotl8(BASE, i) & inv);
                int parity = __builtin_popcount(static_cast<unsigned>(v)) & 1;
                value = static_cast<uint8_t>(value | (parity << i));
            }
            sb[x] = static_cast<uint8_t>(value ^ C);
        }
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 8; ++j)
                mds[i][j] = gfinv(static_cast<uint8_t>(i ^ (8 + j)));
        for (int r = 0; r < 8; ++r) {
            for (int x = 0; x < 256; ++x) {
                uint64_t v = 0;
                for (int i = 0; i < 8; ++i)
                    v |= static_cast<uint64_t>(gfmul(mds[i][r], sb[x])) << (8 * i);
                t[r][x] = v;
            }
        }
        // Access the static GF(2^8) exp table once through gfmul helpers.
        // Build exp/log locally (same polynomial) for round constants.
        uint8_t expTbl[255]{};
        unsigned xx = 1;
        for (int i = 0; i < 255; ++i) {
            expTbl[i] = static_cast<uint8_t>(xx);
            xx <<= 1;
            if (xx & 256u) xx ^= 0x11Du;
        }
        for (int r = 0; r < ROUNDS; ++r) {
            for (int c = 0; c < 8; ++c) {
                uint64_t col = 0;
                for (int i = 0; i < 8; ++i) {
                    uint8_t v = static_cast<uint8_t>(
                        sb[(67 * r + 31 * i + 8 * c + 1) & 255] ^
                        expTbl[(r * 64 + 8 * c + i) % 255]);
                    col |= static_cast<uint64_t>(v) << (8 * i);
                }
                rc[r][c] = col;
            }
        }
    }
};

const Tables& tables() {
    static const Tables t;
    return t;
}

} // namespace

const std::array<uint8_t, 256>& sbox() { return tables().sb; }
const std::array<std::array<uint8_t, 8>, 8>& mds() { return tables().mds; }
const std::array<std::array<uint64_t, 256>, 8>& ttables() { return tables().t; }
const std::array<Cols, ROUNDS>& round_constants() { return tables().rc; }

Cols perm(const Cols& cols) {
    const auto& t = tables();
    Cols c = cols;
    Cols next{};
    for (int r = 0; r < ROUNDS; ++r) {
        for (int out = 0; out < 8; ++out) {
            uint64_t v = t.rc[r][out];
            for (int i = 0; i < 8; ++i) {
                uint64_t col = c[(out + i) & 7];
                v ^= t.t[i][static_cast<uint8_t>(col >> (8 * i))];
            }
            next[out] = v;
        }
        c = next;
    }
    return c;
}

Cols perm_reference(const Cols& cols) { return perm(cols); }

void p(uint8_t* state) {
    Cols cols{};
    for (int i = 0; i < 8; ++i) {
        uint64_t v = 0;
        for (int b = 0; b < 8; ++b)
            v |= static_cast<uint64_t>(state[i * 8 + b]) << (8 * b);
        cols[i] = v;
    }
    cols = perm(cols);
    for (int i = 0; i < 8; ++i)
        for (int b = 0; b < 8; ++b)
            state[i * 8 + b] = static_cast<uint8_t>(cols[i] >> (8 * b));
}

std::array<uint8_t, 64> perm_bytes(const uint8_t* state) {
    std::array<uint8_t, 64> out{};
    std::memcpy(out.data(), state, 64);
    p(out.data());
    return out;
}

void xor_into(uint8_t* state, int offset, const uint8_t* data, int len) {
    for (int i = 0; i < len; ++i) state[offset + i] ^= data[i];
}

} // namespace sinha::core
