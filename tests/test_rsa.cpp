#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "sinha/sinha.hpp"
#include "sinha/util/utf8.hpp"

namespace {
int failures = 0;
int checks = 0;
void check(bool cond, const char* name) {
    ++checks;
    if (!cond) {
        ++failures;
        std::cerr << "FAIL: " << name << "\n";
    }
}
#define CHECK(cond) check((cond), #cond)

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
        // Key generation, sizing, and validation.
        auto [pub, prv] = rsa::generate_keypair(1024, true);
        CHECK(pub.bits() == 1024 && prv.pub.bits() == 1024);
        CHECK(rsa::E == 65537);
        bool threw = false;
        try { (void)rsa::generate_keypair(1024, false); } catch (const ValidationError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)rsa::generate_keypair(1000, true); } catch (const ValidationError&) { threw = true; }
        CHECK(threw);

        std::string pub_text = rsa::export_public(pub);
        auto pub2 = rsa::import_public(pub_text);
        CHECK(rsa::export_public(pub2) == pub_text);
        CHECK(rsa::key_fingerprint(pub2) == rsa::key_fingerprint(pub));
        CHECK(rsa::key_fingerprint(pub, 12, 3).size() > 0);
        CHECK(rsa::pack_public(pub) == rsa::pack_public(pub2));
        CHECK(rsa::pack_private(prv) == rsa::pack_private(prv));

        std::string priv_text = rsa::export_private(prv);
        auto prv2 = rsa::import_private(priv_text);
        CHECK(rsa::export_public(prv2.pub) == pub_text);
        CHECK(rsa::export_private(prv2) == priv_text);
        threw = false;
        try { (void)rsa::import_public(pub_text + "x"); } catch (const std::exception&) { threw = true; }
        CHECK(threw);

        // OAEP lower-level roundtrip.
        Bytes msg = {'h', 'e', 'l', 'l', 'o'};
        Bytes wrapped = rsa::rsa_encrypt_key(pub, msg);
        auto unwrapped = rsa::rsa_decrypt_key(prv, wrapped);
        CHECK(unwrapped && *unwrapped == msg);
        Bytes bad_block = wrapped;
        bad_block[0] ^= 1;
        CHECK(!rsa::rsa_decrypt_key(prv, bad_block));

        // PSS signatures (text and bytes).
        std::string message = "sinha rsa selftest message";
        std::string sig = rsa::sign(message, prv);
        CHECK(rsa::verify(message, sig, pub));
        CHECK(!rsa::verify("other message", sig, pub));
        CHECK(!rsa::verify(message, flip_letter(sig, 0), pub));
        CHECK(!rsa::verify(message, "not a signature", pub));
        Bytes bmsg = {0, 1, 2, 3, 250, 251, 252};
        std::string bsig = rsa::sign(bmsg, prv);
        CHECK(rsa::verify(bmsg, bsig, pub));
        CHECK(!rsa::verify(message, bsig, pub));

        // Hybrid encryption.
        std::string enc = rsa::encrypt_pk(message, pub);
        CHECK(rsa::decrypt_pk_string(enc, prv) == message);
        CHECK(rsa::decrypt_pk(rsa::encrypt_pk(bmsg, pub), prv) == bmsg);
        threw = false;
        try { (void)rsa::decrypt_pk_string(flip_letter(enc, 3), prv); } catch (const RSAError& e) {
            threw = std::string(e.what()) == "Decryption fail";
        }
        CHECK(threw);

        // Sealed private keys: scrypt and Sinha ROMix.
        std::string password = "Selftest-Passphrase-2026! Very strong";
        rsa::ExportPrivateConfig scfg;
        scfg.scrypt_logn = 15;
        scfg.allow_weak = true;
        std::string sealed_scrypt = rsa::export_private(prv, password, scfg);
        rsa::ImportPrivateConfig icfg;
        icfg.kdf = "auto";
        auto opened_scrypt = rsa::import_private(sealed_scrypt, password, icfg);
        CHECK(rsa::export_private(opened_scrypt) == priv_text);
        threw = false;
        try { (void)rsa::import_private(sealed_scrypt, "wrong password", icfg); }
        catch (const ValidationError&) { threw = true; }
        CHECK(threw);

        rsa::ExportPrivateConfig xcfg;
        xcfg.kdf = "sinha";
        xcfg.logn = 8;
        xcfg.passes = 1;
        xcfg.unsafe_low_cost = true;
        xcfg.allow_weak = true;
        std::string sealed_sinha = rsa::export_private(prv, password, xcfg);
        rsa::ImportPrivateConfig icfg2;
        icfg2.kdf = "sinha";
        icfg2.logn = 8;
        icfg2.passes = 1;
        icfg2.unsafe_low_cost = true;
        auto opened_sinha = rsa::import_private(sealed_sinha, password, icfg2);
        CHECK(rsa::export_private(opened_sinha) == priv_text);
        threw = false;
        try { (void)rsa::import_private(sealed_sinha, password, icfg); }
        catch (const ValidationError&) { threw = true; }
        CHECK(threw);

        // Weak passwords are rejected unless allow_weak.
        threw = false;
        try {
            rsa::ExportPrivateConfig wcfg;
            wcfg.scrypt_logn = 15;
            (void)rsa::export_private(prv, "password", wcfg);
        } catch (const WeakPasswordError&) { threw = true; }
        CHECK(threw);
        // Hostile-input regressions.
        auto throws = [](auto&& fn) {
            try {
                fn();
                return false;
            } catch (const std::exception&) {
                return true;
            }
        };
        CHECK(throws([] { (void)rsa::generate_keypair(4097, true); }));
        CHECK(throws([] { (void)rsa::scrypt_key({1}, {2}, 25, 8, 1, 32); }));
        CHECK(throws([] { (void)rsa::scrypt_key({1}, {2}, 8, 100, 1, 32); }));
        CHECK(throws([] { (void)rsa::scrypt_key({1}, {2}, 8, 8, 1, (size_t(1) << 21)); }));
        CHECK(throws([] { (void)rsa::pbkdf2_sha256({1}, {2}, 10000001, 32); }));
        CHECK(throws([] { (void)rsa::pbkdf2_sha256({1}, {2}, 1, (size_t(1) << 20) + 1); }));
        {
            rsa::ExportPrivateConfig bad;
            bad.scrypt_logn = 21;
            bad.allow_weak = true;
            CHECK(throws([&] { (void)rsa::export_private(prv, password, bad); }));
        }
        CHECK(!rsa::verify("x", std::string(100000, 'a'), pub));
        CHECK(throws([&] { (void)rsa::import_public(std::string("\xff", 1)); }));
        CHECK(throws([&] { (void)rsa::import_private(std::string(200000, 'a')); }));
    } catch (const std::exception& e) {
        std::cerr << "EXCEPTION: " << e.what() << "\n";
        ++failures;
    }
    std::cout << (checks - failures) << "/" << checks << " checks passed\n";
    return failures == 0 ? 0 : 1;
}
