#include "sinha/core/util.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <stdexcept>

#include "sinha/util/nfc.hpp"

#if defined(__EMSCRIPTEN__)
#include <emscripten.h>
EM_JS(int, sinha_emscripten_fill_random, (uint8_t* out, int len), {
    if (len <= 0) return 1;
    try {
        if (typeof crypto !== 'undefined' && crypto &&
            typeof crypto.getRandomValues === 'function') {
            var view = HEAPU8.subarray(out, out + len);
            for (var off = 0; off < len; off += 65536) {
                crypto.getRandomValues(view.subarray(off, Math.min(len, off + 65536)));
            }
            return 1;
        }
    } catch (e) {}
    try {
        if (typeof require === 'function') {
            var nodeCrypto = require('crypto');
            var buf = Buffer.from(HEAPU8.buffer, out, len);
            nodeCrypto.randomFillSync(buf);
            return 1;
        }
    } catch (e2) {}
    return 0;
});
#elif defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/random.h>
#endif
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <stdlib.h>
#endif
#endif

namespace sinha::core {

void random_fill(uint8_t* out, size_t n) {
    if (n == 0) return;
    if (out == nullptr) throw ValidationError("random_fill: null output buffer");
#if defined(__EMSCRIPTEN__)
    // Browser/Node Web Crypto CSPRNG via EM_JS (crypto.getRandomValues).
    size_t off = 0;
    while (off < n) {
        const size_t take = std::min<size_t>(65536, n - off);
        if (!sinha_emscripten_fill_random(out + off, static_cast<int>(take)))
            throw Error(ErrorKind::Crypto, "OS CSPRNG (Web Crypto) unavailable");
        off += take;
    }
#elif defined(_WIN32)
    // BCryptGenRandom is the documented OS CSPRNG on Windows Vista+.
    // Its length argument is ULONG, so fill in bounded chunks.
    size_t off = 0;
    constexpr size_t kMaxChunk = static_cast<size_t>(std::numeric_limits<ULONG>::max());
    while (off < n) {
        const size_t take = std::min<size_t>(kMaxChunk, n - off);
        NTSTATUS st = BCryptGenRandom(nullptr, out + off, static_cast<ULONG>(take),
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st < 0) throw Error(ErrorKind::Crypto, "OS CSPRNG (BCryptGenRandom) failed");
        off += take;
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, n);
#elif defined(__wasi__)
    size_t off = 0;
    while (off < n) {
        const size_t take = std::min<size_t>(256, n - off);
        if (getentropy(out + off, take) != 0)
            throw Error(ErrorKind::Crypto, "OS CSPRNG (getentropy) failed");
        off += take;
    }
#else
    size_t off = 0;
#if defined(__linux__) || defined(__ANDROID__)
    while (off < n) {
        ssize_t got = getrandom(out + off, n - off, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += static_cast<size_t>(got);
    }
#endif
    if (off < n) {
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd < 0) throw Error(ErrorKind::Crypto, "OS CSPRNG unavailable");
        while (off < n) {
            ssize_t got = read(fd, out + off, n - off);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) { close(fd); throw Error(ErrorKind::Crypto, "OS CSPRNG read failed"); }
            off += static_cast<size_t>(got);
        }
        close(fd);
    }
#endif
}

Bytes random_bytes(size_t n) {
    // Refuse unreasonable allocations up front (defence against host-controlled
    // length fields being fed directly into the CSPRNG helper).
    constexpr size_t kMaxRandomBytes = size_t(1) << 30; // 1 GiB
    if (n > kMaxRandomBytes) throw ValidationError("random_bytes: requested length too large");
    Bytes out(n);
    random_fill(out.data(), n);
    return out;
}

bool constant_time_equal(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen) {
    if (alen != blen) return false;
    if (alen == 0) return true;
    if (a == nullptr || b == nullptr) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < alen; ++i) diff = static_cast<uint8_t>(diff | (a[i] ^ b[i]));
    return diff == 0;
}

bool constant_time_equal(const Bytes& a, const Bytes& b) {
    return constant_time_equal(a.data(), a.size(), b.data(), b.size());
}

bool constant_time_equal_str(std::string_view a, std::string_view b) {
    return constant_time_equal(reinterpret_cast<const uint8_t*>(a.data()), a.size(),
                               reinterpret_cast<const uint8_t*>(b.data()), b.size());
}

bool all_zero(const uint8_t* data, size_t len) {
    if (len == 0) return true;
    if (data == nullptr) return false;
    volatile uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) acc = static_cast<uint8_t>(acc | data[i]);
    return acc == 0;
}

bool all_zero(const Bytes& data) { return all_zero(data.data(), data.size()); }

Bytes u32be(uint32_t n) {
    return Bytes{static_cast<uint8_t>(n >> 24), static_cast<uint8_t>(n >> 16),
                 static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
}

void append_u32be(Bytes& out, uint32_t n) {
    out.push_back(static_cast<uint8_t>(n >> 24));
    out.push_back(static_cast<uint8_t>(n >> 16));
    out.push_back(static_cast<uint8_t>(n >> 8));
    out.push_back(static_cast<uint8_t>(n));
}

void append_u64le(Bytes& out, uint64_t n) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
}

uint64_t load_u64le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

uint64_t load_u64be(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

void store_u64be(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (56 - 8 * i));
}

size_t padme(size_t length) {
    if (length < 2) return length;
    size_t exponent = 0;
    for (size_t v = length; v > 1; v >>= 1) ++exponent;
    size_t significant = 0;
    for (size_t v = exponent; v > 0; v >>= 1) ++significant;
    size_t shift = exponent - significant;
    if (shift >= std::numeric_limits<size_t>::digits)
        throw ValidationError("padme: length too large");
    size_t mask = (size_t(1) << shift) - 1;
    if (mask > std::numeric_limits<size_t>::max() - length)
        throw ValidationError("padme: length too large");
    return (length + mask) & ~mask;
}

Bytes text_bytes(std::string_view text, bool normalize) {
    std::string s = normalize ? sinha::util::nfc_normalize(text) : std::string(text);
    return Bytes(s.begin(), s.end());
}

Bytes bytes_of_bytes(const Bytes& raw) { return raw; }

std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string trim_space(std::string_view s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return std::string(s.substr(a, b - a));
}

} // namespace sinha::core
