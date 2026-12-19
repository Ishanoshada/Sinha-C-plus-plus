// WebAssembly (Emscripten) facade for the Sinha C++ library.
//
// Every exported function returns a heap-allocated UTF-8 string (or nullptr on
// error, with details in sinha_web_last_error()) that must be released with
// sinha_web_free(). Keys and passwords are passed as UTF-8 JavaScript strings.
#include <cstdlib>
#include <cstring>
#include <exception>
#include <optional>
#include <string>
#include <string_view>

#include "sinha/sinha.hpp"

#if defined(__EMSCRIPTEN__)
#include <emscripten.h>
#define SINHA_WEB_EXPORT EMSCRIPTEN_KEEPALIVE
#else
#define SINHA_WEB_EXPORT
#endif

namespace {

thread_local std::string g_last_error;

char* dup_string(const std::string& text) {
    char* out = static_cast<char*>(std::malloc(text.size() + 1));
    if (!out) return nullptr;
    if (!text.empty()) std::memcpy(out, text.data(), text.size());
    out[text.size()] = '\0';
    return out;
}

std::string json_escape(std::string_view text) {
    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(text.size() + 16);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(HEX[c >> 4]);
                    out.push_back(HEX[c & 15]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

template <typename Fn>
char* guarded(Fn&& fn) {
    g_last_error.clear();
    try {
        return dup_string(fn());
    } catch (const std::exception& e) {
        g_last_error = e.what();
        return nullptr;
    } catch (...) {
        g_last_error = "unknown error";
        return nullptr;
    }
}

sinha::cipher::Config web_cipher_config(const char* password) {
    // The browser demo deliberately uses a low-cost KDF (logn=14, ~1 MiB) so
    // interactive encryption stays responsive in WebAssembly. Do not reuse
    // this weak cost for real secrets; the native CLI uses logn>=20.
    sinha::cipher::Config cfg;
    cfg.password = std::string(password ? password : "");
    cfg.logn = 14;
    cfg.passes = 1;
    cfg.unsafe_low_cost = true;
    cfg.allow_weak = true;
    return cfg;
}

} // namespace

extern "C" {

SINHA_WEB_EXPORT char* sinha_web_version() {
    return guarded([] { return std::string(sinha::VERSION); });
}

SINHA_WEB_EXPORT char* sinha_web_last_error() {
    return dup_string(g_last_error);
}

SINHA_WEB_EXPORT void sinha_web_free(void* ptr) { std::free(ptr); }

SINHA_WEB_EXPORT char* sinha_web_hash(const char* text) {
    return guarded([&] {
        return sinha::hashing::sinha_hash(text ? std::string_view(text) : std::string_view());
    });
}

SINHA_WEB_EXPORT char* sinha_web_mac(const char* key, const char* data) {
    return guarded([&] {
        return sinha::hashing::sinha_mac(key ? std::string_view(key) : std::string_view(),
                                         data ? std::string_view(data) : std::string_view());
    });
}

SINHA_WEB_EXPORT char* sinha_web_keygen() {
    return guarded([] {
        // 1024-bit test-only key so key generation finishes promptly in Wasm.
        auto keypair = sinha::rsa::generate_keypair(1024, true);
        std::string pub = sinha::rsa::export_public(keypair.first);
        std::string priv = sinha::rsa::export_private(keypair.second);
        std::string fp = sinha::rsa::key_fingerprint(keypair.first);
        std::string json = "{\"bits\":" + std::to_string(keypair.first.bits()) +
                           ",\"fingerprint\":\"" + json_escape(fp) +
                           "\",\"public\":\"" + json_escape(pub) +
                           "\",\"private\":\"" + json_escape(priv) + "\"}";
        return json;
    });
}

SINHA_WEB_EXPORT char* sinha_web_encrypt(const char* password, const char* plaintext) {
    return guarded([&] {
        return sinha::cipher::encrypt(
            plaintext ? std::string_view(plaintext) : std::string_view(),
            web_cipher_config(password));
    });
}

SINHA_WEB_EXPORT char* sinha_web_decrypt(const char* password, const char* ciphertext) {
    return guarded([&] {
        return sinha::cipher::decrypt_string(
            ciphertext ? std::string_view(ciphertext) : std::string_view(),
            web_cipher_config(password));
    });
}

SINHA_WEB_EXPORT char* sinha_web_self_test() {
    return guarded([] { return sinha::self_test_report(true); });
}

} // extern "C"
