// Sinha C++ benchmark suite (sinha_bench.exe).
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include "sinha/sinha.hpp"

namespace {

using Clock = std::chrono::steady_clock;

template <typename Fn>
double time_seconds(Fn&& fn, int iterations = 1) {
    auto start = Clock::now();
    for (int i = 0; i < iterations; ++i) fn();
    auto end = Clock::now();
    return std::chrono::duration<double>(end - start).count();
}

void row(const std::string& name, double seconds, int iterations, const std::string& unit) {
    double per = seconds / static_cast<double>(iterations);
    std::printf("%-36s %10.3f ms/op  %12.0f op/s  %s\n", name.c_str(), per * 1e3,
                per > 0 ? 1.0 / per : 0.0, unit.c_str());
}

} // namespace

int main(int argc, char** argv) {
    using namespace sinha;
    bool quick = argc > 1 && std::string(argv[1]) == "--quick";
    std::printf("Sinha C++ %s benchmark (%s)\n", VERSION, quick ? "quick" : "default");
    std::printf("%-36s %13s %17s\n", "operation", "latency", "throughput");

    // Hashing throughput (1 MiB).
    const size_t one_mib = 1024 * 1024;
    Bytes block(one_mib, 0x5a);
    int hash_iters = quick ? 4 : 16;
    double t = time_seconds([&] {
        hashing::SinhaHash h;
        h.update(block);
        volatile uint8_t b = h.digest()[0];
        (void)b;
    }, hash_iters);
    row("sponge hash (1 MiB absorb)", t, hash_iters, "input");
    double hash_mib_s = (static_cast<double>(one_mib) * hash_iters) / t / (1024.0 * 1024.0);
    std::printf("%-36s %10.1f MiB/s\n", "  -> hash absorb throughput", hash_mib_s);

    // Sinhala letter encoding of a 43-letter digest.
    {
        auto d = hashing::SinhaHash().digest();
        int iters = quick ? 2000 : 20000;
        t = time_seconds([&] { volatile auto s = hashing::bytes_to_letters(d, 43); (void)s; }, iters);
        row("digest -> 43 letters", t, iters, "digest");
    }

    // XOF 1 MiB.
    Bytes xof_in(64, 1);
    int xof_iters = quick ? 4 : 16;
    t = time_seconds([&] { volatile auto out = core::xof(xof_in, one_mib, 8); (void)out; }, xof_iters);
    row("sponge XOF (1 MiB)", t, xof_iters, "output");
    double xof_mib_s = (static_cast<double>(one_mib) * xof_iters) / t / (1024.0 * 1024.0);
    std::printf("%-36s %10.1f MiB/s\n", "  -> XOF squeeze throughput", xof_mib_s);

    // Rolling hash.
    {
        hashing::SinhaRoll roll("benchmark-seed", true);
        std::string text(1024, 'a');
        int iters = quick ? 5000 : 20000;
        t = time_seconds([&] { volatile auto v = roll.hash(text); (void)v; }, iters);
        row("rolling hash (1 KiB)", t, iters, "op");
    }

    // ROMix KDF (logn=12 is intentionally below the production minimum 20).
    {
        Bytes pw = {'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
        Bytes salt(16, 7);
        int iters = quick ? 1 : 3;
        t = time_seconds([&] { volatile auto k = kdf::derive_key(pw, salt, 12, 1); (void)k; }, iters);
        row("ROMix KDF logn=12 passes=1", t, iters, "op");
    }

    // AEAD wrap 64 KiB.
    {
        Bytes key(32, 3), nonce(16, 9), ad = {'a', 'd'};
        Bytes data(65536, 0x42);
        int iters = quick ? 10 : 50;
        t = time_seconds([&] { volatile auto out = cipher::wrap(key, nonce, ad, data, false); (void)out; }, iters);
        row("AEAD wrap (64 KiB)", t, iters, "op");
    }

    // High-level cipher using a random Sinhala key.
    std::string key_text = encoding::generate_key(11);
    {
        cipher::Config cfg;
        cfg.key = key_text;
        std::string msg = "Sinha experimental post-quantum-style hybrid benchmark message";
        int iters = quick ? 50 : 200;
        t = time_seconds([&] {
            std::string ct = cipher::encrypt(msg, cfg);
            std::string pt = cipher::decrypt_string(ct, cfg);
            if (pt != msg) throw std::runtime_error("roundtrip failed");
        }, iters);
        row("cipher encrypt+decrypt (text)", t, iters, "roundtrip");
    }

    // Sinhala-JWT sign + verify.
    {
        jwt::SinhaKey jkey = jwt::SinhaKey::from_sinha_key(key_text, "bench");
        jwt::Json claims = jwt::Json::object();
        claims.set("sub", jwt::Json::string("benchmark-user"));
        claims.set("role", jwt::Json::string("admin"));
        jwt::SignOptions so;
        std::string token = jwt::sign(claims, jwt::KeySource(jkey), so);
        int iters = quick ? 500 : 5000;
        t = time_seconds([&] { volatile auto tok = jwt::verify_signature(token, jwt::KeySource(jkey)); (void)tok; }, iters);
        row("JWT verify (SMAC144, sinhala)", t, iters, "op");
        t = time_seconds([&] { volatile auto tok = jwt::sign(claims, jwt::KeySource(jkey), so); (void)tok; }, iters);
        row("JWT sign (SMAC144, sinhala)", t, iters, "op");
    }

    // RSA 1024-bit-only operations (fast); 2048-bit keygen once.
    {
        auto [pub, prv] = rsa::generate_keypair(2048, false);
        (void)pub;
        (void)prv;
    }
    {
        auto [pub, prv] = rsa::generate_keypair(1024, true);
        std::string message = "RSA benchmark payload";
        std::string sig = rsa::sign(message, prv);
        int iters = quick ? 20 : 100;
        t = time_seconds([&] { volatile bool ok = rsa::verify(message, sig, pub); (void)ok; }, iters);
        row("RSA-1024 PSS verify", t, iters, "op");
        iters = quick ? 10 : 50;
        t = time_seconds([&] { volatile auto s = rsa::sign(message, prv); (void)s; }, iters);
        row("RSA-1024 PSS sign", t, iters, "op");
        std::string ct = rsa::encrypt_pk(message, pub);
        iters = quick ? 20 : 100;
        t = time_seconds([&] { volatile bool ok = rsa::decrypt_pk_string(ct, prv) == message; (void)ok; }, iters);
        row("RSA-1024 hybrid decrypt", t, iters, "op");
    }
    {
        int iters = 1;
        t = time_seconds([&] { volatile auto kp = rsa::generate_keypair(2048, false); (void)kp; }, iters);
        row("RSA-2048 keygen", t, iters, "keypair");
    }

    // Self-test timing.
    {
        auto start = Clock::now();
        auto result = self_test(true);
        double seconds = std::chrono::duration<double>(Clock::now() - start).count();
        std::printf("%-36s %10.3f s  (%s)\n", "built-in self-test", seconds,
                    result.ok() ? "all checks passed" : "FAILED");
        if (!result.ok()) return 1;
    }
    return 0;
}
