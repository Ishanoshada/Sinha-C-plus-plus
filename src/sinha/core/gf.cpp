#include "sinha/core/gf.hpp"

namespace sinha::core {
namespace {
struct Tables {
    uint8_t exp[510]{};
    uint8_t log[256]{};
    Tables() {
        unsigned x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 256u) x ^= 0x11Du;
        }
        for (int i = 255; i < 510; ++i) exp[i] = exp[i - 255];
    }
};
const Tables& tables() {
    static const Tables t;
    return t;
}
} // namespace

uint8_t gfmul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    const auto& t = tables();
    return t.exp[static_cast<int>(t.log[a]) + static_cast<int>(t.log[b])];
}

uint8_t gfinv(uint8_t a) {
    if (a == 0) return 0;
    const auto& t = tables();
    return t.exp[255 - static_cast<int>(t.log[a])];
}

} // namespace sinha::core
