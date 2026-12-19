#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include "sinha/sinha.hpp"
#include "sinha/util/utf8.hpp"
#include "../src/sinha/selftest_vectors.hpp"

namespace {
int failures = 0;
int checks = 0;

void check(bool cond, const std::string& name) {
    ++checks;
    if (!cond) {
        ++failures;
        std::cerr << "FAIL: " << name << "\n";
    }
}

#define CHECK(cond) check((cond), #cond)

std::string hex(const sinha::Bytes& data) {
    static const char* H = "0123456789abcdef";
    std::string out;
    for (uint8_t b : data) {
        out.push_back(H[b >> 4]);
        out.push_back(H[b & 15]);
    }
    return out;
}

std::string flip_letter(const std::string& text, size_t index) {
    auto cps = sinha::util::utf8_decode(text, true);
    cps[index] = sinha::encoding::alphabet_codepoints()[
        (sinha::encoding::symbol_index(cps[index]) + 1) % 64];
    std::string out;
    for (uint32_t cp : cps) out += sinha::util::utf8_encode(cp);
    return out;
}
} // namespace

int main() {
    using namespace sinha;
    try {
        // Core permutation KAT.
        core::Cols cols{};
        for (size_t i = 0; i < 8; ++i)
            cols[i] = 0x0123456789ABCDEFULL * static_cast<uint64_t>(i + 1);
        core::Cols got = core::perm(cols);
        bool perm_ok = true;
        for (size_t i = 0; i < 8; ++i) perm_ok = perm_ok && got[i] == selftest_vectors::KAT_PERM[i];
        CHECK(perm_ok);
        CHECK(core::perm_reference(cols) == got);

        CHECK(core::gfmul(0x57, 0x83) == 49);
        bool gf_ok = true;
        for (int a = 1; a < 256; ++a) {
            if (core::gfmul(static_cast<uint8_t>(a), core::gfinv(static_cast<uint8_t>(a))) != 1)
                gf_ok = false;
        }
        CHECK(gf_ok);
        CHECK(core::u32be(0x01020304u) == Bytes({1, 2, 3, 4}));
        CHECK(core::padme(9) == 10 && core::padme(1) == 1 && core::padme(17) == 18);

        Bytes r1 = core::random_bytes(32), r2 = core::random_bytes(32);
        CHECK(r1 != r2 && !core::all_zero(r1));
        CHECK(core::constant_time_equal(r1, r1) && !core::constant_time_equal(r1, r2));
        CHECK(core::constant_time_equal(r1.data(), r1.size(), r1.data(), r1.size()));
        CHECK(!core::constant_time_equal(r1.data(), r1.size(), r2.data(), r2.size()));

        Bytes xof_in(37, 'x');
        CHECK(hex(core::xof(xof_in, 70, 12)) == selftest_vectors::KAT_XOF_HEX);

        // Encoding.
        CHECK(encoding::alphabet_codepoints().size() == 64);
        {
            std::string first = util::utf8_encode(encoding::alphabet_codepoints()[0]);
            CHECK(encoding::to_letters(Bytes(3, 0)) == first + first + first + first);
            CHECK(encoding::to_letters(Bytes(3, 0)) != encoding::alphabet_utf8());
        }
        Bytes raw(33);
        for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>(i * 7 + 3);
        std::string letters = encoding::to_letters(raw);
        CHECK(encoding::from_letters(letters) == raw);
        CHECK(encoding::group(letters, 5).size() > letters.size());
        std::string key_text = encoding::generate_key(11);
        CHECK(util::utf8_codepoint_count(key_text) == 47);
        Bytes parsed = encoding::parse_key(key_text);
        CHECK(parsed.size() == 32);
        CHECK(encoding::ct_eq(parsed, encoding::parse_key(key_text)));
        std::string key2 = encoding::generate_key(11);
        CHECK(key2 != key_text);
        CHECK(encoding::group(letters, 0) == letters);

        std::string base = letters;
        std::string coded = encoding::with_check(base);
        CHECK(coded.size() > base.size());
        CHECK(encoding::check_letters(base).size() == 6);
        CHECK(encoding::verify_check(coded));
        CHECK(!encoding::verify_check(base));
        std::string typo = flip_letter(coded, 5);
        auto corrected = encoding::correct_check(typo);
        CHECK(corrected.first == coded);
        CHECK(corrected.second == "corrected@5");
        auto unchanged = encoding::correct_check(coded);
        CHECK(unchanged.first == coded && unchanged.second == "ok");
        auto bad_threw = false;
        try { (void)encoding::correct_check("hello"); } catch (const ValidationError&) { bad_threw = true; }
        CHECK(bad_threw);

        // Hashing and MAC.
        CHECK(hashing::sinha_hash("abc") == selftest_vectors::KAT_HASH_ABC);
        CHECK(util::utf8_codepoint_count(hashing::sinha_hash("abc", 10, 5)) == 11); // 10 letters + 1 space
        std::string unit = selftest_vectors::KAT_HASH_LONG_UNIT;
        std::string long_text;
        for (int i = 0; i < 40; ++i) long_text += unit;
        CHECK(hashing::sinha_hash(long_text) == selftest_vectors::KAT_HASH_LONG);
        CHECK(hashing::sinha_hash("abc") != hashing::sinha_hash("abd"));
        CHECK(hashing::fingerprint("abc").size() > 0);

        Bytes mac_key(32, 'k');
        Bytes mac_data;
        for (int i = 0; i < 50; ++i) mac_data.insert(mac_data.end(), {'d', 'a', 't', 'a'});
        CHECK(hashing::sinha_mac(mac_key, mac_data, 24) == selftest_vectors::KAT_MAC);
        std::string tag = hashing::sinha_mac("key", "hello");
        CHECK(hashing::mac_verify("key", "hello", tag));
        CHECK(!hashing::mac_verify("key", "hell0", tag));
        CHECK(!hashing::mac_verify("other", "hello", tag));
        Bytes btag = hashing::sinha_mac("key", "hello").empty() ? Bytes{} : Bytes{};
        (void)btag;
        CHECK(hashing::mac_verify("key", "hello", tag.substr(0, tag.size() - 2), 22) == false);

        // NFC normalization: composed vs decomposed é.
        CHECK(hashing::sinha_hash("\xc3\xa9") == hashing::sinha_hash("e\xcc\x81"));
        CHECK(hashing::sinha_mac("k", "\xc3\xa9") == hashing::sinha_mac("k", "e\xcc\x81"));
        CHECK(hashing::sinha_hash("e\xcc\x81", 43, 0, false) != hashing::sinha_hash("e\xcc\x81"));

        hashing::SinhaHash h1(core::DOM_HASH, true);
        h1.update("hello ");
        hashing::SinhaHash h2 = h1.copy();
        h1.update("world");
        h2.update("planet");
        CHECK(h1.digest() != h2.digest());
        CHECK(h1.letters(16) == hashing::sinha_hash("hello world", 16));

        // Rolling hash.
        hashing::SinhaRoll roll("fixed", true);
        CHECK(roll.base() == 870279889253966166ULL);
        CHECK(roll.hash("item") == 2305448086213848279ULL);
        CHECK(roll.bucket("item", 128) == 29);
        CHECK(hashing::SinhaRoll::bucket_of(2305448086213848279ULL, 128) == 29);
        CHECK(roll.find_all("abababa", "aba") == std::vector<int>({0, 2, 4}));
        hashing::SinhaRoll random_roll;
        CHECK(random_roll.base() >= 512);
        hashing::SinhaRoll roll_bytes(Bytes({'f', 'i', 'x', 'e', 'd'}), true);
        CHECK(roll_bytes.base() == roll.base());

        // KDF and password helpers.
        Bytes salt(16);
        for (int i = 0; i < 16; ++i) salt[i] = static_cast<uint8_t>(i);
        Bytes pw({'p', 'a', 's', 's', 'w', 'o', 'r', 'd'});
        CHECK(hex(kdf::derive_key(pw, salt, 8, 2)) ==
              "aa72671286b4d3a7728ff69308ecabe28280fc8155229257d0289a1eda9c5d8f");
        CHECK(hex(rsa::scrypt_key(pw, salt, 10, 8, 1, 32)) ==
              "3a7c0782a4dbdf543acd7c522fe853d9b34abb8af27a5c6597488cdf228140b5");
        CHECK(kdf::estimate_entropy("") == 0.0);
        CHECK(kdf::estimate_entropy("password") < 32.0);
        CHECK(kdf::estimate_entropy("Tr0ub4dor&3-very-strong-passphrase-2026!") > 64.0);
        std::string phrase = kdf::generate_passphrase(128, 3);
        CHECK(!phrase.empty() && kdf::estimate_entropy(phrase) >= 64.0);
        CHECK(!kdf::crack_time(128, 1e10).empty());
        auto [cal_logn, cal_passes] = kdf::calibrate(0.01);
        CHECK(cal_logn >= 8 && cal_passes >= 1);

        // AEAD deterministic vectors.
        Bytes ckey(32), nonce(16);
        for (int i = 0; i < 32; ++i) ckey[i] = static_cast<uint8_t>(i);
        for (int i = 0; i < 16; ++i) nonce[i] = static_cast<uint8_t>(100 + i);
        for (const auto& v : selftest_vectors::WRAP_ATS) {
            Bytes data(static_cast<size_t>(v.n));
            for (int i = 0; i < v.n; ++i) data[static_cast<size_t>(i)] = static_cast<uint8_t>((i * 7) % 256);
            Bytes ad;
            for (int i = 0; i < v.n; ++i) ad.insert(ad.end(), {'a', 'd'});
            auto [ct, t] = cipher::wrap(ckey, nonce, ad, data, false);
            auto [pt, t2] = cipher::wrap(ckey, nonce, ad, ct, true);
            CHECK(hex(ct) == v.ct && hex(t) == v.tag && pt == data && t2 == t);
            if (!ct.empty()) {
                Bytes bad = ct;
                bad[0] ^= 1;
                auto [ign, t3] = cipher::wrap(ckey, nonce, ad, bad, true);
                CHECK(t3 != t);
            }
        }
        CHECK(cipher::payload_len(0) == 66);
        CHECK(cipher::payload_len(cipher::MIN_PAYLOAD) == 72);
        CHECK(cipher::payload_len(65) >= 65);

        // High-level encryption roundtrips and failures.
        std::string k = encoding::generate_key(11);
        cipher::Config cfg;
        cfg.key = k;
        cfg.group = 8;
        std::string ct = cipher::encrypt("hello sinha", cfg);
        CHECK(cipher::decrypt_string(ct, cfg) == "hello sinha");
        cipher::Config wrong = cfg;
        wrong.key = encoding::generate_key(11);
        bool threw = false;
        try { (void)cipher::decrypt(ct, wrong); } catch (const CryptoError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)cipher::decrypt(flip_letter(ct, 4), cfg); } catch (const CryptoError&) { threw = true; }
        CHECK(threw);
        Bytes bin = {0, 1, 2, 255, 10};
        std::string bct = cipher::encrypt(bin, cfg);
        CHECK(cipher::decrypt(bct, cfg) == bin);

        // Password mode with unsafe low cost (tests only).
        cipher::Config pcfg;
        pcfg.password = "Correct-Horse-Battery-Staple-2026!";
        pcfg.logn = 8;
        pcfg.passes = 1;
        pcfg.unsafe_low_cost = true;
        std::string pct = cipher::encrypt("secret", pcfg);
        CHECK(cipher::decrypt_string(pct, pcfg) == "secret");
        cipher::SinhaCipher sc(k);
        CHECK(sc.decrypt_string(sc.encrypt("abc")) == "abc");
        CHECK(sc.decrypt(sc.encrypt(bin)) == bin);

        // Hostile-input regressions.
        auto throws = [](auto&& fn) {
            try {
                fn();
                return false;
            } catch (const std::exception&) {
                return true;
            }
        };
        CHECK(throws([] { (void)core::random_bytes((size_t(1) << 30) + 1); }));
        CHECK(throws([] { (void)core::xof(Bytes{1}, (size_t(1) << 30) + 1, 8); }));
        CHECK(throws([] { core::random_fill(nullptr, 1); }));
        CHECK(throws([] { (void)core::xof(nullptr, 1, 8, 8); }));
        CHECK(throws([] { (void)core::padme(std::numeric_limits<size_t>::max()); }));
        CHECK(!core::constant_time_equal(static_cast<const uint8_t*>(nullptr), 1,
                                         static_cast<const uint8_t*>(nullptr), 1));
        CHECK(!core::all_zero(static_cast<const uint8_t*>(nullptr), 1));
        CHECK(throws([] { (void)util::utf8_encode(0xD800u); }));
        CHECK(throws([] { (void)util::utf8_encode(0x110000u); }));
        CHECK(throws([] { (void)util::utf8_decode("\xff", true); }));
        CHECK(!util::utf8_valid("\xed\xa0\x80"));
        CHECK(util::utf8_codepoint_count("\xff\xff") >= 2);
        CHECK(throws([] { (void)encoding::to_letters(static_cast<const uint8_t*>(nullptr), 3); }));
        CHECK(throws([] { (void)encoding::group(std::string("\xff", 1), 2); }));
        CHECK(throws([] { (void)hashing::sinha_hash(std::string_view("abc"), -1, 0, true); }));
        CHECK(hashing::sinha_hash(std::string_view("abc"), 0, 0, true).empty());
        CHECK(throws([] { (void)hashing::sinha_mac(std::string_view("k"), std::string_view("d"), -1); }));
        CHECK(hashing::sinha_mac(std::string_view("k"), std::string_view("d"), 0).empty());
        CHECK(throws([] { (void)cipher::payload_len(std::numeric_limits<size_t>::max()); }));
        CHECK(throws([] { (void)kdf::derive_key(Bytes{1}, Bytes{2}, 64, 1); }));
        CHECK(throws([] { (void)kdf::generate_passphrase(0, 0); }));
        CHECK(throws([] { (void)kdf::generate_passphrase(2147483647, 1); }));
        CHECK(throws([] { (void)kdf::crack_time(std::numeric_limits<double>::infinity(), 1.0); }));

        // Self-test should succeed.
        auto st = self_test(true);
        CHECK(st.ok());
        if (!st.ok()) {
            for (const auto& f : st.failed) std::cerr << "  selftest failed: " << f << "\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "EXCEPTION: " << e.what() << "\n";
        ++failures;
    }
    std::cout << (checks - failures) << "/" << checks << " checks passed\n";
    return failures == 0 ? 0 : 1;
}
