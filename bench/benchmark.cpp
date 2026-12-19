// Sinha C++ benchmark suite (sinha_bench).
//
// Mirrors the Rust `benches/benchmark.rs` suite: same AEAD / KDF / RSA / JWT
// sections, auto-scaled loops with a warmed-up median sample, Markdown tables
// on stdout, and optional JSON output. No Python or external packages needed.
//
// Usage:
//   sinha_bench                                  # full run, Markdown to stdout
//   sinha_bench --quick                          # CI smoke run (skips 1 MB)
//   sinha_bench --only jwt rsa                   # sections: aead kdf rsa jwt
//   sinha_bench --json benchmark_results.json    # also write machine-readable JSON

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "sinha/sinha.hpp"

namespace {

using Clock = std::chrono::steady_clock;
constexpr double kMB = 1024.0 * 1024.0;
const char* const kSections[] = {"aead", "kdf", "rsa", "jwt"};

struct Measurement {
    std::string name;
    double median_ms = 0.0;
    double best_ms = 0.0;
    double ops_per_sec = 0.0;
    uint64_t loops = 0;
    uint64_t samples = 0;
};

struct SystemInfo {
    std::string sinha;
    std::string platform;
    std::string compiler;
    std::string cpu;
    std::string mode;
};

using Results = std::vector<std::pair<std::string, Measurement>>;

struct RunOptions {
    bool quick = false;
    std::vector<std::string> only;
    std::optional<std::string> json;
};

template <typename T>
inline void black_box(const T& value) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "g"(&value) : "memory");
#else
    volatile const char* p = reinterpret_cast<const char*>(&value);
    (void)*p;
#endif
}

double median(std::vector<double> values) {
    std::sort(values.begin(), values.end());
    const size_t mid = values.size() / 2;
    if (values.size() % 2 == 1) return values[mid];
    return (values[mid - 1] + values[mid]) / 2.0;
}

template <typename Fn>
Measurement measure(const std::string& name, Fn fn, bool quick) {
    try {
        black_box(fn());
    } catch (const std::exception& e) {
        throw std::runtime_error(name + " warmup failed: " + e.what());
    }

    auto started = Clock::now();
    try {
        black_box(fn());
    } catch (const std::exception& e) {
        throw std::runtime_error(name + " failed: " + e.what());
    }
    double single = std::chrono::duration<double>(Clock::now() - started).count();
    if (!(single > 0.0)) single = 1e-9;

    const double target = quick ? 0.05 : 0.2;
    uint64_t loops = 1;
    uint64_t samples = 1;
    if (single >= 3.0) {
        loops = 1;
        samples = 1;
    } else if (single >= 0.5) {
        loops = 1;
        samples = 2;
    } else {
        double raw_loops = target / single;
        if (raw_loops < 1.0) raw_loops = 1.0;
        if (raw_loops > 200000.0) raw_loops = 200000.0;
        loops = static_cast<uint64_t>(raw_loops);
        if (loops < 1) loops = 1;
        samples = quick ? 3 : 7;
    }

    std::vector<double> per_op;
    per_op.reserve(static_cast<size_t>(samples));
    for (uint64_t sample = 0; sample < samples; ++sample) {
        auto t0 = Clock::now();
        for (uint64_t i = 0; i < loops; ++i) {
            try {
                black_box(fn());
            } catch (const std::exception& e) {
                throw std::runtime_error(name + " failed: " + e.what());
            }
        }
        const double elapsed = std::chrono::duration<double>(Clock::now() - t0).count();
        per_op.push_back(elapsed / static_cast<double>(loops));
    }

    const double med = median(per_op);
    const double best = *std::min_element(per_op.begin(), per_op.end());
    Measurement m;
    m.name = name;
    m.median_ms = med * 1e3;
    m.best_ms = best * 1e3;
    m.ops_per_sec = med > 0.0 ? 1.0 / med : 0.0;
    m.loops = loops;
    m.samples = samples;
    return m;
}

std::string fixed(double value, int digits) {
    char buf[128];
    std::snprintf(buf, sizeof(buf), "%.*f", digits, value);
    return std::string(buf);
}

std::string fmt_number(double value, int digits) {
    if (!std::isfinite(value)) return "-";
    std::string s = fixed(value, digits);
    bool negative = false;
    if (!s.empty() && s[0] == '-') {
        negative = true;
        s.erase(s.begin());
    }
    std::string fraction;
    const size_t dot = s.find('.');
    if (dot != std::string::npos) {
        fraction = s.substr(dot + 1);
        s.resize(dot);
    }
    std::string grouped;
    grouped.reserve(s.size() + s.size() / 3);
    const size_t len = s.size();
    for (size_t i = 0; i < len; ++i) {
        if (i > 0 && (len - i) % 3 == 0) grouped.push_back(',');
        grouped.push_back(s[i]);
    }
    std::string out;
    if (negative) out.push_back('-');
    out += grouped;
    if (dot != std::string::npos) {
        out.push_back('.');
        out += fraction;
    }
    return out;
}

std::string fmt_ms(double ms) {
    if (ms >= 100.0) return fmt_number(ms, 0) + " ms";
    if (ms >= 1.0) return fixed(ms, 2) + " ms";
    return fixed(ms, 3) + " ms";
}

std::string mbps(size_t size, double ms) {
    if (size == 0 || !(ms > 0.0)) return "-";
    return fmt_number(static_cast<double>(size) / kMB / (ms / 1000.0), 2) + " MB/s";
}

void print_table(const std::vector<std::string>& headers,
                 const std::vector<std::vector<std::string>>& rows) {
    std::cout << "| ";
    for (size_t i = 0; i < headers.size(); ++i) {
        if (i) std::cout << " | ";
        std::cout << headers[i];
    }
    std::cout << " |\n| ";
    for (size_t i = 0; i < headers.size(); ++i) {
        if (i) std::cout << " | ";
        std::cout << ":---";
    }
    std::cout << " |\n";
    for (const auto& row : rows) {
        std::cout << "| ";
        for (size_t i = 0; i < row.size(); ++i) {
            if (i) std::cout << " | ";
            std::cout << row[i];
        }
        std::cout << " |\n";
    }
    std::cout << "\n";
}

std::string trim(std::string s) {
    const size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::string arch_string() {
#if defined(__x86_64__) || defined(__amd64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__i386__) || defined(__i686__) || defined(_M_IX86)
    return "x86";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "aarch64";
#elif defined(__arm__) || defined(_M_ARM)
    return "arm";
#else
    return "unknown";
#endif
}

std::string platform_string() {
    std::string os = "unknown";
#if defined(_WIN32)
    os = "windows";
#elif defined(__linux__)
    os = "linux";
#elif defined(__APPLE__)
    os = "macos";
#elif defined(__FreeBSD__)
    os = "freebsd";
#endif
    return os + " " + arch_string();
}

std::string compiler_string() {
#if defined(__clang__)
    return "Clang " + std::string(__clang_version__);
#elif defined(__GNUC__)
    return "GCC " + std::string(__VERSION__);
#elif defined(_MSC_VER)
    return "MSVC " + std::to_string(_MSC_VER);
#else
    return "unknown";
#endif
}

std::string cpu_model() {
    for (const char* key : {"PROCESSOR_IDENTIFIER", "PROCESSOR_MODEL", "RUNNER_NAME"}) {
        const char* raw = std::getenv(key);
        if (raw != nullptr) {
            std::string value = trim(raw);
            if (!value.empty()) return value;
        }
    }
    std::ifstream cpuinfo("/proc/cpuinfo");
    if (cpuinfo) {
        std::string line;
        while (std::getline(cpuinfo, line)) {
            if (line.rfind("model name", 0) == 0) {
                const size_t colon = line.find(':');
                if (colon != std::string::npos) {
                    std::string value = trim(line.substr(colon + 1));
                    if (!value.empty()) return value;
                }
            }
        }
    }
    return "virtual CPU (" + arch_string() + ")";
}

SystemInfo system_info(bool quick) {
    SystemInfo info;
    info.sinha = sinha::VERSION;
    info.platform = platform_string();
    info.compiler = compiler_string();
    info.cpu = cpu_model();
    info.mode = quick ? "quick" : "full";
    return info;
}

size_t utf8_chars(const std::string& text) {
    size_t count = 0;
    for (unsigned char c : text) {
        if ((c & 0xC0) != 0x80) ++count;
    }
    return count;
}

// ---------------------------------------------------------------------------
void bench_aead(bool quick, Results& out) {
    std::cout << "### 1. Symmetric Crypto & Hashing (AEAD)\n\n";
    const std::string key = sinha::encoding::generate_key(11);
    sinha::cipher::Config cfg;
    cfg.key = key;
    cfg.logn = 8;
    cfg.passes = 1;
    cfg.group = 8;
    cfg.allow_weak = false;
    cfg.unsafe_low_cost = false;

    struct SizeCase {
        const char* label;
        size_t size;
    };
    std::vector<SizeCase> sizes = {
        {"Empty", 0},
        {"1 KB", 1024},
        {"100 KB", 100 * 1024},
    };
    if (!quick) sizes.push_back({"1 MB", 1024 * 1024});

    std::vector<std::vector<std::string>> rows;
    for (const auto& item : sizes) {
        // `std::string` keeps `data()` valid even for the empty input.
        const std::string plain(item.size, 'x');
        const sinha::Bytes bytes(plain.begin(), plain.end());
        const std::string ciphertext = sinha::cipher::encrypt(plain, cfg);

        const Measurement enc = measure(
            "encrypt", [&]() { return sinha::cipher::encrypt(plain, cfg); }, quick);
        out.emplace_back(std::string("aead/encrypt/") + item.label, enc);
        rows.push_back({"`encrypt` (Key Mode)", item.label, fmt_ms(enc.median_ms),
                        fmt_number(enc.ops_per_sec, 0), mbps(item.size, enc.median_ms),
                        "Sponge AEAD"});

        const Measurement dec = measure(
            "decrypt", [&]() { return sinha::cipher::decrypt(ciphertext, cfg); }, quick);
        out.emplace_back(std::string("aead/decrypt/") + item.label, dec);
        rows.push_back({"`decrypt` (Key Mode)", item.label, fmt_ms(dec.median_ms),
                        fmt_number(dec.ops_per_sec, 0), mbps(item.size, dec.median_ms),
                        "Sponge AEAD"});

        const Measurement hash = measure(
            "sinha_hash",
            [&]() { return sinha::hashing::sinha_hash(bytes, 43, 0, true); }, quick);
        out.emplace_back(std::string("aead/sinha_hash/") + item.label, hash);
        rows.push_back({"`sinha_hash`", item.label, fmt_ms(hash.median_ms),
                        fmt_number(hash.ops_per_sec, 0), mbps(item.size, hash.median_ms),
                        "Streaming sponge"});
    }
    print_table({"Operation", "Data Size", "Median / Op", "Ops / Sec", "Throughput", "Notes"},
                rows);
}

void bench_kdf(bool quick, Results& out) {
    std::cout << "### 2. KDFs, Rolling Hash & Check Codes\n\n";
    std::vector<std::vector<std::string>> rows;

    const sinha::Bytes password = {'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
    const sinha::Bytes salt = {'s', 'a', 'l', 't', '1', '2', '3', '4',
                               '5', '6', '7', '8', '9', '0', '1', '2'};
    const Measurement kdf = measure(
        "derive_key",
        [&]() { return sinha::kdf::derive_key(password, salt, 8, 1); }, quick);
    out.emplace_back("kdf/derive_key", kdf);
    rows.push_back({"`derive_key` (ROMix)", "logn=8, passes=1", fmt_ms(kdf.median_ms),
                    fmt_number(kdf.ops_per_sec, 1), "Memory-hard KDF"});

    const sinha::hashing::SinhaRoll roll("sinha-benchmark-seed", true);
    const Measurement roll_hash = measure(
        "hash", [&]() { return roll.hash("benchmark-test-string"); }, quick);
    out.emplace_back("kdf/roll", roll_hash);
    rows.push_back({"`SinhaRoll.hash`", "21-char string", fmt_ms(roll_hash.median_ms),
                    fmt_number(roll_hash.ops_per_sec, 0), "61-bit polynomial hash"});

    const std::string check_base =
        "\xE0\xB6\x9A"  // U+0D9A
        "\xE0\xB6\x9B"  // U+0D9B
        "\xE0\xB6\x9C"  // U+0D9C
        "\xE0\xB6\x9D"  // U+0D9D
        "\xE0\xB6\x9E"  // U+0D9E
        "\xE0\xB6\x85"  // U+0D85
        "\xE0\xB6\x86"; // U+0D86
    const std::string coded = sinha::encoding::with_check(check_base);
    const Measurement check = measure(
        "correct_check",
        [&]() { return sinha::encoding::correct_check(coded); }, quick);
    out.emplace_back("kdf/check", check);
    rows.push_back({"`correct_check`", "GF(2^6)", fmt_ms(check.median_ms),
                    fmt_number(check.ops_per_sec, 0), "Single-error correction"});

    print_table({"Operation", "Parameters", "Median / Op", "Ops / Sec", "Notes"}, rows);
    std::cout << "> KDF uses `logn=8` so the benchmark stays fast; the production default is "
                 "`logn=20`.\n\n";
}

void bench_rsa(bool quick, Results& out) {
    std::cout << "### 3. RSA Public-Key Crypto (1024-bit, demo size)\n\n";
    const auto keypair = sinha::rsa::generate_keypair(1024, true);
    const sinha::rsa::PublicKey& public_key = keypair.first;
    const sinha::rsa::PrivateKey& private_key = keypair.second;
    const std::string ciphertext =
        sinha::rsa::encrypt_pk("Hello RSA", public_key, 8);
    const std::string signature = sinha::rsa::sign("Hello RSA", private_key, 8);

    std::vector<std::vector<std::string>> rows;

    const Measurement keygen = measure(
        "generate_keypair",
        [&]() { return sinha::rsa::generate_keypair(1024, true); }, quick);
    out.emplace_back("rsa/generate_keypair", keygen);
    rows.push_back({"`generate_keypair`", fmt_ms(keygen.median_ms),
                    fmt_number(keygen.ops_per_sec, 1),
                    "Random prime search (high variance)"});

    const Measurement enc = measure(
        "encrypt_pk",
        [&]() { return sinha::rsa::encrypt_pk("Hello RSA", public_key, 8); }, quick);
    out.emplace_back("rsa/encrypt_pk", enc);
    rows.push_back({"`encrypt_pk` (Hybrid)", fmt_ms(enc.median_ms),
                    fmt_number(enc.ops_per_sec, 1), "OAEP + Sponge AEAD"});

    const Measurement dec = measure(
        "decrypt_pk",
        [&]() { return sinha::rsa::decrypt_pk(ciphertext, private_key); }, quick);
    out.emplace_back("rsa/decrypt_pk", dec);
    rows.push_back({"`decrypt_pk` (Hybrid)", fmt_ms(dec.median_ms),
                    fmt_number(dec.ops_per_sec, 1), "OAEP + Sponge AEAD"});

    const Measurement sign = measure(
        "sign",
        [&]() { return sinha::rsa::sign("Hello RSA", private_key, 8); }, quick);
    out.emplace_back("rsa/sign", sign);
    rows.push_back({"`sign` (RSA-PSS)", fmt_ms(sign.median_ms),
                    fmt_number(sign.ops_per_sec, 1), "Signature generation"});

    const Measurement verify = measure(
        "verify",
        [&]() {
            if (!sinha::rsa::verify("Hello RSA", signature, public_key)) {
                throw std::runtime_error("RSA signature failed to verify");
            }
            return true;
        },
        quick);
    out.emplace_back("rsa/verify", verify);
    rows.push_back({"`verify` (RSA-PSS)", fmt_ms(verify.median_ms),
                    fmt_number(verify.ops_per_sec, 1), "Signature verification"});

    print_table({"Operation", "Median / Op", "Ops / Sec", "Notes"}, rows);
}

void bench_jwt(bool quick, Results& out) {
    std::cout << "### 4. Sinhala-JWT\n\n";
    const sinha::jwt::SinhaKey key = sinha::jwt::SinhaKey::generate();
    const sinha::jwt::KeySource key_source(key);
    sinha::jwt::Json claims = sinha::jwt::Json::object();
    claims.set("sub", sinha::jwt::Json::string("user-42"));
    claims.set("role", sinha::jwt::Json::string("admin"));

    struct ModeCase {
        const char* mode;
        const char* label;
        const char* enc_note;
        const char* dec_note;
    };
    const ModeCase modes[] = {
        {"sign", "Sign", "MAC authenticated", "MAC verified"},
        {"encrypt", "Encrypt", "AEAD encrypted", "AEAD verified & decrypted"},
        {"nested", "Nested", "Sign, then encrypt", "Decrypt, then verify"},
    };
    const char* encodings[] = {"sinhala", "b64"};

    std::vector<std::vector<std::string>> rows;
    for (const auto& m : modes) {
        for (const char* encoding : encodings) {
            sinha::jwt::EncodeOptions opts;
            opts.mode = m.mode;
            opts.encoding = encoding;
            opts.alg = sinha::jwt::DEFAULT_ALG;
            const std::string token = sinha::jwt::encode(claims, key_source, opts);

            const Measurement enc = measure(
                "encode",
                [&]() { return sinha::jwt::encode(claims, key_source, opts); }, quick);
            const Measurement dec = measure(
                "decode",
                [&]() {
                    sinha::jwt::DecodeOptions decode_opts;
                    return sinha::jwt::decode(token, key_source, decode_opts);
                },
                quick);
            out.emplace_back(std::string("jwt/encode/") + m.mode + "/" + encoding, enc);
            out.emplace_back(std::string("jwt/decode/") + m.mode + "/" + encoding, dec);

            const std::string row_label = std::string(m.label) + " / " + encoding;
            rows.push_back({"`jwt.encode`", row_label, fmt_ms(enc.median_ms),
                            fmt_number(enc.ops_per_sec, 0),
                            std::to_string(utf8_chars(token)) + " chars; " + m.enc_note});
            rows.push_back({"`jwt.decode`", row_label, fmt_ms(dec.median_ms),
                            fmt_number(dec.ops_per_sec, 0), m.dec_note});
        }
    }

    sinha::jwt::EncodeOptions recode_opts;
    recode_opts.mode = "sign";
    recode_opts.encoding = "sinhala";
    recode_opts.alg = sinha::jwt::DEFAULT_ALG;
    const std::string token = sinha::jwt::encode(claims, key_source, recode_opts);
    const Measurement recode = measure(
        "recode", [&]() { return sinha::jwt::recode(token, "b64"); }, quick);
    out.emplace_back("jwt/recode", recode);
    rows.push_back({"`jwt.recode`", "Sinhala \xE2\x86\x92 ASCII", fmt_ms(recode.median_ms),
                    fmt_number(recode.ops_per_sec, 0), "No key needed"});

    sinha::jwt::JWTOptions issuer_opts;
    issuer_opts.issuer = std::string("bench");
    issuer_opts.audience = std::string("web");
    sinha::jwt::SinhaJWT issuer(key_source, issuer_opts);
    const sinha::jwt::TokenPair pair = issuer.issue_pair("user-42");
    const Measurement verify = measure(
        "verify", [&]() { return issuer.verify(pair.access); }, quick);
    out.emplace_back("jwt/verify_full", verify);
    rows.push_back({"`SinhaJWT.verify`", "iss + aud", fmt_ms(verify.median_ms),
                    fmt_number(verify.ops_per_sec, 0), "Full policy check"});

    print_table({"Operation", "Mode / Encoding", "Median / Op", "Ops / Sec", "Notes"}, rows);
}

// ---------------------------------------------------------------------------
bool valid_section(const std::string& name) {
    for (const char* section : kSections) {
        if (name == section) return true;
    }
    return false;
}

void add_only(RunOptions& opts, const std::vector<std::string>& values) {
    for (const auto& value : values) {
        if (!valid_section(value)) {
            throw std::invalid_argument("argument --only: invalid choice: '" + value +
                                        "' (choose from 'aead', 'kdf', 'rsa', 'jwt')");
        }
    }
    opts.only.insert(opts.only.end(), values.begin(), values.end());
}

void parse_args(const std::vector<std::string>& argv, RunOptions& opts, bool& help) {
    for (size_t i = 0; i < argv.size(); ++i) {
        const std::string& arg = argv[i];
        if (arg == "--quick") {
            opts.quick = true;
        } else if (arg == "--json") {
            if (i + 1 >= argv.size())
                throw std::invalid_argument("argument --json: expected one argument");
            opts.json = argv[++i];
        } else if (arg.rfind("--json=", 0) == 0) {
            const std::string value = arg.substr(7);
            if (value.empty())
                throw std::invalid_argument("argument --json: expected one argument");
            opts.json = value;
        } else if (arg == "--only") {
            std::vector<std::string> values;
            while (i + 1 < argv.size() && !argv[i + 1].empty() && argv[i + 1][0] != '-') {
                values.push_back(argv[++i]);
            }
            if (values.empty())
                throw std::invalid_argument("argument --only: expected at least one argument");
            add_only(opts, values);
        } else if (arg.rfind("--only=", 0) == 0) {
            const std::string value = arg.substr(7);
            if (value.empty())
                throw std::invalid_argument("argument --only: expected at least one argument");
            add_only(opts, {value});
        } else if (arg == "-h" || arg == "--help") {
            help = true;
        } else {
            throw std::invalid_argument("unrecognized arguments: " + arg);
        }
    }
}

std::string json_escape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string json_number(double value) {
    if (!std::isfinite(value)) return "null";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", value);
    return std::string(buf);
}

void write_json(const std::string& path, const SystemInfo& info, const Results& results) {
    std::string out;
    out += "{\n  \"system\": {\n";
    out += "    \"sinha\": \"" + json_escape(info.sinha) + "\",\n";
    out += "    \"platform\": \"" + json_escape(info.platform) + "\",\n";
    out += "    \"compiler\": \"" + json_escape(info.compiler) + "\",\n";
    out += "    \"cpu\": \"" + json_escape(info.cpu) + "\",\n";
    out += "    \"mode\": \"" + json_escape(info.mode) + "\"\n";
    out += "  },\n  \"results\": {\n";
    for (size_t i = 0; i < results.size(); ++i) {
        const auto& entry = results[i];
        const Measurement& m = entry.second;
        out += "    \"" + json_escape(entry.first) + "\": {\n";
        out += "      \"name\": \"" + json_escape(m.name) + "\",\n";
        out += "      \"median_ms\": " + json_number(m.median_ms) + ",\n";
        out += "      \"best_ms\": " + json_number(m.best_ms) + ",\n";
        out += "      \"ops_per_sec\": " + json_number(m.ops_per_sec) + ",\n";
        out += "      \"loops\": " + std::to_string(m.loops) + ",\n";
        out += "      \"samples\": " + std::to_string(m.samples) + "\n";
        out += "    }";
        if (i + 1 < results.size()) out += ",";
        out += "\n";
    }
    out += "  }\n}\n";

    std::ofstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("error writing " + path);
    file << out;
    if (!file) throw std::runtime_error("error writing " + path);
}

bool wanted(const RunOptions& opts, const std::string& name) {
    if (opts.only.empty()) return true;
    return std::find(opts.only.begin(), opts.only.end(), name) != opts.only.end();
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);

    RunOptions opts;
    bool help = false;
    try {
        parse_args(args, opts, help);
    } catch (const std::invalid_argument& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    if (help) {
        std::cout << "usage: sinha_bench [-h] [--quick] "
                     "[--only {aead,kdf,rsa,jwt} [{aead,kdf,rsa,jwt} ...]] "
                     "[--json FILE]\n";
        return 0;
    }

    const SystemInfo info = system_info(opts.quick);
    std::cout << "## \xE2\x9A\xA1 Sinha Benchmark Results\n\n";
    std::cout << "- **Sinha:** " << info.sinha << "\n";
    std::cout << "- **Platform:** " << info.platform << "\n";
    std::cout << "- **Compiler:** " << info.compiler << "\n";
    std::cout << "- **Processor:** " << info.cpu << "\n";
    std::cout << "- **Mode:** " << info.mode << "\n\n";

    Results results;
    int failures = 0;
    const auto started = Clock::now();

    struct Section {
        const char* name;
        void (*runner)(bool, Results&);
    };
    const Section sections[] = {
        {"aead", bench_aead},
        {"kdf", bench_kdf},
        {"rsa", bench_rsa},
        {"jwt", bench_jwt},
    };
    for (const auto& section : sections) {
        if (!wanted(opts, section.name)) continue;
        try {
            section.runner(opts.quick, results);
        } catch (const std::exception& e) {
            ++failures;
            std::cout << "> \xE2\x9A\xA0\xEF\xB8\x8F Section `" << section.name
                      << "` failed: `" << e.what() << "`\n\n";
            std::cerr << "section " << section.name << " failed: " << e.what() << "\n";
        }
    }

    const double elapsed = std::chrono::duration<double>(Clock::now() - started).count();
    std::cout << "> *Measured with `std::chrono::steady_clock` in C++ (median of several "
                 "samples). Results vary by hardware. Total benchmark time: "
              << fixed(elapsed, 0) << " s.*\n";

    if (opts.json) {
        try {
            write_json(*opts.json, info, results);
        } catch (const std::exception& e) {
            std::cerr << "error: " << e.what() << "\n";
            return 1;
        }
    }
    return failures > 0 ? 1 : 0;
}
