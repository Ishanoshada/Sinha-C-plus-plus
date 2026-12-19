#include "sinha/selftest.hpp"

#include <cmath>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#include "sinha/cipher/aead.hpp"
#include "sinha/core/constants.hpp"
#include "sinha/core/gf.hpp"
#include "sinha/core/permutation.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
#include "sinha/encoding/checks.hpp"
#include "sinha/encoding/codec.hpp"
#include "sinha/hashing/rolling.hpp"
#include "sinha/hashing/sponge_hash.hpp"
#include "sinha/jwt.hpp"
#include "sinha/kdf/passwords.hpp"
#include "sinha/kdf/romix.hpp"
#include "sinha/rsa.hpp"
#include "sinha/rsa/scrypt.hpp"
#include "selftest_vectors.hpp"
#include "sinha/util/utf8.hpp"

namespace sinha {
namespace {

std::string to_hex(const uint8_t* data, size_t len) {
    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(HEX[data[i] >> 4]);
        out.push_back(HEX[data[i] & 15]);
    }
    return out;
}

std::string to_hex(const Bytes& data) { return to_hex(data.data(), data.size()); }

struct Runner {
    SelfTestResult result;

    void check(const std::string& name, bool ok) {
        if (ok) result.passed.push_back(name);
        else result.failed.push_back(name);
    }

    template <typename Fn>
    void check_eq(const std::string& name, Fn&& fn, const std::string& expected) {
        try {
            std::string got = fn();
            if (got == expected) {
                result.passed.push_back(name);
            } else {
                result.failed.push_back(name + " (got " + got.substr(0, 80) + " want " +
                                        expected.substr(0, 80) + ")");
            }
        } catch (const std::exception& e) {
            result.failed.push_back(name + " (threw " + e.what() + ")");
        }
    }

    template <typename Fn>
    void check_throws(const std::string& name, Fn&& fn, const std::string& expected_type) {
        try {
            fn();
            result.failed.push_back(name + " (did not throw)");
        } catch (const Error& e) {
            if (expected_type.empty() || expected_type == e.type()) {
                result.passed.push_back(name);
            } else {
                result.failed.push_back(name + " (threw " + e.type() + ": " + e.what() + ")");
            }
        } catch (const std::exception& e) {
            result.failed.push_back(name + " (threw non-Sinha error: " + e.what() + ")");
        }
    }
};

void test_core(Runner& r) {
    using namespace core;
    Cols cols{};
    for (size_t i = 0; i < 8; ++i)
        cols[i] = 0x0123456789ABCDEFULL * static_cast<uint64_t>(i + 1);
    Cols got = perm(cols);
    bool ok = true;
    for (size_t i = 0; i < 8; ++i) ok = ok && got[i] == selftest_vectors::KAT_PERM[i];
    r.check("core/perm-kat", ok);
    r.check("core/perm-reference", perm_reference(cols) == got);

    bool gf_ok = gfmul(0x57, 0x83) == 49 && gfmul(0, 255) == 0;
    for (int a = 1; a < 256; ++a) {
        uint8_t inv = gfinv(static_cast<uint8_t>(a));
        if (gfmul(static_cast<uint8_t>(a), inv) != 1) gf_ok = false;
    }
    r.check("core/gf-axioms", gf_ok);

    std::string long_text;
    for (int i = 0; i < 40; ++i) long_text += selftest_vectors::KAT_HASH_LONG_UNIT;
    r.check_eq("core/xof-kat", [] {
        Bytes in(37, 'x');
        return to_hex(core::xof(in, 70, 12));
    }, selftest_vectors::KAT_XOF_HEX);

    Bytes rnd1 = random_bytes(32), rnd2 = random_bytes(32);
    r.check("core/csprng", rnd1 != rnd2 && !all_zero(rnd1));
    r.check("core/u32be-padme", u32be(0x01020304u) == Bytes({1, 2, 3, 4}) && padme(9) == 10 &&
                                    padme(1) == 1 && padme(17) == 18);
    (void)long_text;
}

void test_encoding(Runner& r) {
    using namespace encoding;
    r.check("encoding/alphabet", alphabet_codepoints().size() == 64 && symbol_index(0x0D85) == 0);
    Bytes raw(33);
    for (size_t i = 0; i < 33; ++i) raw[i] = static_cast<uint8_t>(i * 7 + 3);
    r.check("encoding/letters-roundtrip", from_letters(to_letters(raw)) == raw);

    std::string key = generate_key(11);
    bool parse_ok = false;
    try {
        Bytes parsed = parse_key(key);
        parse_ok = parsed.size() == 32 && util::utf8_codepoint_count(key) == 47;
    } catch (...) {
        parse_ok = false;
    }
    r.check("encoding/key-roundtrip", parse_ok);

    // Error-correcting check code over the alphabet itself.
    std::string base = to_letters(raw);
    std::string checked = with_check(base);
    r.check("encoding/check-valid", verify_check(checked) && !verify_check(base));
    auto cps = util::utf8_decode(checked, true);
    cps[5] = alphabet_codepoints()[(symbol_index(cps[5]) + 1) % 64];
    std::string corrupted;
    for (uint32_t cp : cps) corrupted += util::utf8_encode(cp);
    auto fixed = correct_check(corrupted);
    r.check("encoding/check-correct", fixed.first == checked && fixed.second == "corrected@5");
    auto unchanged = correct_check(checked);
    r.check("encoding/check-ok", unchanged.first == checked && unchanged.second == "ok");
}

void test_hashing(Runner& r) {
    using namespace hashing;
    r.check_eq("hashing/sinha-hash-abc", [] { return sinha_hash("abc"); },
               selftest_vectors::KAT_HASH_ABC);
    r.check_eq("hashing/sinha-hash-long", [] {
        std::string text;
        for (int i = 0; i < 40; ++i) text += selftest_vectors::KAT_HASH_LONG_UNIT;
        return sinha_hash(text);
    }, selftest_vectors::KAT_HASH_LONG);
    r.check_eq("hashing/sinha-mac-kat", [] {
        Bytes key(32, 'k');
        Bytes data;
        for (int i = 0; i < 50; ++i) data.insert(data.end(), {'d', 'a', 't', 'a'});
        return sinha_mac(key, data, 24);
    }, selftest_vectors::KAT_MAC);

    std::string tag = sinha_mac("k", "msg", 22);
    r.check("hashing/mac-verify", mac_verify("k", "msg", tag, 22));
    r.check("hashing/mac-tamper", !mac_verify("k", "msh", tag, 22) &&
                                      !mac_verify("k", "msg", tag.substr(0, tag.size() - 3), 22));
    // NFC: composed and decomposed text produce the same tag.
    std::string nfc = "\xc3\xa9";            // U+00E9
    std::string nfd = "e\xcc\x81";           // e + U+0301
    r.check("hashing/nfc", sinha_hash(nfc) == sinha_hash(nfd) &&
                               sinha_mac("k", nfc, 22) == sinha_mac("k", nfd, 22));

    SinhaHash h1(core::DOM_HASH, true);
    h1.update("hello ");
    SinhaHash h2 = h1.copy();
    h1.update("world");
    h2.update("planet");
    r.check("hashing/stream-copy", h1.digest() != h2.digest() &&
                                       h1.letters(16) == sinha_hash("hello world", 16));

    SinhaRoll roll("fixed", true);
    r.check("rolling/base", roll.base() == 870279889253966166ULL);
    r.check("rolling/hash", roll.hash("item") == 2305448086213848279ULL);
    r.check("rolling/bucket", roll.bucket("item", 128) == 29 &&
                                  SinhaRoll::bucket_of(roll.hash("item"), 128) == 29);
    r.check("rolling/find-all", roll.find_all("abababa", "aba") == std::vector<int>({0, 2, 4}));
    SinhaRoll roll_empty(std::string_view(""), true);
    SinhaRoll roll_none;
    r.check("rolling/empty-vs-random", roll_empty.base() != 0 && roll_none.base() >= 512);
}

void test_kdf(Runner& r) {
    using namespace kdf;
    Bytes salt(16);
    for (int i = 0; i < 16; ++i) salt[i] = static_cast<uint8_t>(i);
    r.check_eq("kdf/romix-vector", [&] {
        return to_hex(derive_key(Bytes({'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}), salt, 8, 2));
    }, "aa72671286b4d3a7728ff69308ecabe28280fc8155229257d0289a1eda9c5d8f");
    r.check_eq("kdf/scrypt-vector", [&] {
        return to_hex(rsa::scrypt_key(Bytes({'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}), salt, 10, 8, 1, 32));
    }, "3a7c0782a4dbdf543acd7c522fe853d9b34abb8af27a5c6597488cdf228140b5");

    r.check("kdf/entropy", estimate_entropy("") == 0.0 && estimate_entropy("password") < 32 &&
                               estimate_entropy("Tr0ub4dor&3-very-strong-passphrase-2026!") > 64);
    std::string phrase = generate_passphrase(128, 3);
    r.check("kdf/passphrase", !phrase.empty() && estimate_entropy(phrase) >= 64);
    r.check("kdf/crack-time", !crack_time(128, 1e10).empty());
}

void test_cipher(Runner& r) {
    using namespace cipher;
    Bytes key(32);
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i);
    Bytes nonce(16);
    for (int i = 0; i < 16; ++i) nonce[i] = static_cast<uint8_t>(100 + i);
    for (const auto& v : selftest_vectors::WRAP_ATS) {
        std::string name = "cipher/wrap-" + std::to_string(v.n);
        try {
            Bytes data(static_cast<size_t>(v.n));
            for (int i = 0; i < v.n; ++i) data[static_cast<size_t>(i)] = static_cast<uint8_t>((i * 7) % 256);
            Bytes ad;
            for (int i = 0; i < v.n; ++i) ad.insert(ad.end(), {'a', 'd'});
            auto [ct, tag] = wrap(key, nonce, ad, data, false);
            auto [plain, tag2] = wrap(key, nonce, ad, ct, true);
            bool ok = to_hex(ct) == v.ct && to_hex(tag) == v.tag && plain == data && tag2 == tag;
            // Tampered ciphertext must not verify.
            if (!ct.empty()) {
                Bytes bad = ct;
                bad[0] ^= 1;
                auto [ignored, tag3] = wrap(key, nonce, ad, bad, true);
                ok = ok && tag3 != tag;
            }
            r.check(name, ok);
        } catch (const std::exception& e) {
            r.check(name + " threw " + e.what(), false);
        }
    }

    std::string key_text = encoding::generate_key(11);
    Config cfg;
    cfg.key = key_text;
    cfg.group = 8;
    try {
        std::string ct = encrypt("hello sinha", cfg);
        std::string pt = decrypt_string(ct, cfg);
        r.check("cipher/encrypt-decrypt", pt == "hello sinha");
        Config wrong = cfg;
        wrong.key = encoding::generate_key(11);
        r.check_throws("cipher/wrong-key", [&] { (void)decrypt(ct, wrong); }, "CryptoError");
        std::string tampered = ct;
        auto cps = util::utf8_decode(tampered, true);
        cps.back() = encoding::alphabet_codepoints()[
            (encoding::symbol_index(cps.back()) + 1) % 64];
        tampered.clear();
        for (uint32_t cp : cps) tampered += util::utf8_encode(cp);
        r.check_throws("cipher/tamper", [&] { (void)decrypt(tampered, cfg); }, "CryptoError");
        SinhaCipher sc(key_text);
        r.check("cipher/sinha-cipher", sc.decrypt_string(sc.encrypt("abc")) == "abc");
    } catch (const std::exception& e) {
        r.check(std::string("cipher/roundtrip threw ") + e.what(), false);
    }
}

void test_rsa(Runner& r) {
    using namespace rsa;
    try {
        auto [pub, prv] = generate_keypair(1024, true);
        r.check("rsa/keygen-bits", pub.bits() == 1024 && prv.pub.bits() == 1024);
        std::string pub_text = export_public(pub);
        PublicKey pub2 = import_public(pub_text);
        r.check("rsa/public-roundtrip", export_public(pub2) == pub_text &&
                                            key_fingerprint(pub2) == key_fingerprint(pub));
        std::string priv_text = export_private(prv);
        PrivateKey prv2 = import_private(priv_text);
        r.check("rsa/private-roundtrip", export_public(prv2.pub) == pub_text &&
                                             export_private(prv2) == priv_text);
        r.check_throws("rsa/weak-bits", [] { (void)generate_keypair(1024, false); },
                       "ValidationError");

        std::string msg = "sinha selftest message";
        std::string sig = sign(msg, prv);
        r.check("rsa/pss-sign-verify", verify(msg, sig, pub));
        r.check("rsa/pss-reject", !verify("other message", sig, pub));
        std::string bad_sig = sig;
        auto cps = util::utf8_decode(bad_sig, true);
        cps[0] = encoding::symbol_index(cps[0]) == 0
                     ? encoding::alphabet_codepoints()[1]
                     : encoding::alphabet_codepoints()[0];
        bad_sig.clear();
        for (uint32_t cp : cps) bad_sig += util::utf8_encode(cp);
        r.check("rsa/pss-tamper", !verify(msg, bad_sig, pub));

        std::string enc = encrypt_pk(msg, pub);
        r.check("rsa/hybrid-roundtrip", decrypt_pk_string(enc, prv) == msg);
        r.check_throws("rsa/hybrid-tamper", [&] { (void)decrypt_pk_string(enc + "x", prv); },
                       "SinhaRSAError");

        // Password-sealed private keys: scrypt and Sinha ROMix KDFs.
        std::string password = "Selftest-Passphrase-2026! Very strong";
        ExportPrivateConfig scfg;
        scfg.scrypt_logn = 15;
        scfg.allow_weak = true;
        std::string sealed_scrypt = export_private(prv, password, scfg);
        ImportPrivateConfig icfg;
        icfg.kdf = "auto";
        PrivateKey opened_scrypt = import_private(sealed_scrypt, password, icfg);
        r.check("rsa/seal-scrypt", export_private(opened_scrypt) == priv_text);
        r.check_throws("rsa/seal-scrypt-wrong-password",
                       [&] { (void)import_private(sealed_scrypt, "wrong password", icfg); },
                       "ValidationError");

        ExportPrivateConfig xcfg;
        xcfg.kdf = "sinha";
        xcfg.logn = 8;
        xcfg.passes = 1;
        xcfg.unsafe_low_cost = true;
        xcfg.allow_weak = true;
        std::string sealed_sinha = export_private(prv, password, xcfg);
        ImportPrivateConfig icfg2;
        icfg2.kdf = "sinha";
        icfg2.logn = 8;
        icfg2.passes = 1;
        icfg2.unsafe_low_cost = true;
        PrivateKey opened_sinha = import_private(sealed_sinha, password, icfg2);
        r.check("rsa/seal-sinha", export_private(opened_sinha) == priv_text);
        r.check_throws("rsa/seal-sinha-kdf-required",
                       [&] { (void)import_private(sealed_sinha, password, icfg); },
                       "ValidationError");
    } catch (const std::exception& e) {
        r.check(std::string("rsa/test threw ") + e.what(), false);
    }
}

void test_jwt(Runner& r) {
    using namespace jwt;
    try {
        Bytes m1(32), m2(32);
        for (int i = 0; i < 32; ++i) {
            m1[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
            m2[static_cast<size_t>(i)] = static_cast<uint8_t>(32 + i);
        }
        SinhaKey k1(m1, "k1");
        SinhaKey k2(m2);
        r.check_eq("jwt/key-fingerprint", [&] { return k1.fingerprint(); },
                   selftest_vectors::JWT_K1_FP);
        r.check_eq("jwt/key-export", [&] { return k1.to_sinha_key(11); },
                   selftest_vectors::JWT_K1_SINHA_KEY);
        r.check("jwt/key-from-sinha-key",
                SinhaKey::from_sinha_key(k1.to_sinha_key(11)).fingerprint() == k1.fingerprint());
        r.check("jwt/key-derive",
                k1.derive("billing").fingerprint() != k1.fingerprint() &&
                    k1.derive("billing").fingerprint() == k1.derive("billing").fingerprint());
        r.check("jwt/key-password",
                [&] {
                    Bytes salt(16);
                    for (int i = 0; i < 16; ++i) salt[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
                    SinhaKey kp = SinhaKey::from_password("password", salt, 8, 2, std::nullopt, true);
                    return kp.fingerprint().size() > 0;
                }());

        Json claims = json_loads_object(
            "{\"role\":\"admin\",\"name\":\"\\u0d85\\u0db8\\u0dbd\\u0dca\",\"n\":1,\"f\":1.5}",
            "claims");
        EncodeOptions eo;
        eo.expires_in = Duration(900.0);
        eo.issuer = std::string("my-api");
        eo.audience = audience_of(std::string("web"));
        eo.subject = std::string("user-42");
        eo.jti = JtiOption::literal("jti-1");
        eo.now = 1700000000.0;
        std::string signed_token = encode(claims, k1, eo);
        r.check_eq("jwt/sign-wire-kat", [&] { return signed_token; },
                   selftest_vectors::JWT_SIGNED_TOKEN);

        Json small = json_loads_object(
            "{\"hello\":\"\\u0daf\\u0db8\\u0dca\\u0dbd\\u0dcf\",\"x\":[1,2,3],\"ok\":true}",
            "claims");
        SignOptions so;
        so.alg = "SMAC240";
        so.encoding = "b64";
        so.headers = json_loads_object("{\"x-test\":\"yes\",\"z\":1}", "headers");
        std::string b64_token = sign(small, k2, so);
        r.check_eq("jwt/sign-b64-wire-kat", [&] { return b64_token; },
                   selftest_vectors::JWT_B64_TOKEN);

        DecodeOptions dco;
        dco.now = 1700000000.0;
        dco.issuer = std::vector<std::string>{"my-api"};
        dco.audience = std::vector<std::string>{"web"};
        dco.subject = std::string("user-42");
        Token decoded = decode_complete(signed_token, k1, dco);
        r.check_eq("jwt/decode-claims", [&] { return json_dumps_text(decoded.claims); },
                   selftest_vectors::JWT_DECODED_CLAIMS);
        r.check("jwt/decode-kind-kid",
                decoded.kind == "signed" && decoded.key_id && *decoded.key_id == "k1");
        r.check("jwt/recode",
                recode(recode(signed_token, "b64"), "sinhala") == signed_token &&
                    token_type(signed_token) == "signed");
        r.check("jwt/inspect",
                inspect_unverified(signed_token).find("verified") != nullptr &&
                    inspect_unverified(signed_token).find("verified")->is_bool());

        // Encrypted and nested tokens.
        EncryptOptions en;
        std::string ct = encrypt(small, k1, en);
        auto dec = decrypt(ct, k1);
        r.check("jwt/encrypt-decrypt", dec.second == json_dumps(small) &&
                                           dec.first.find("alg")->as_string() == "dir");
        r.check_throws("jwt/encrypt-wrong-key", [&] { (void)decrypt(ct, k2); },
                       "DecryptionError");
        DecodeOptions dn;
        dn.now = 1700000000.0;
        dn.accept = {"encrypted"};
        dn.require_exp = false;
        Token enc_tok = decode_complete(ct, k1, dn);
        r.check("jwt/decode-encrypted", enc_tok.kind == "encrypted" && enc_tok.claims.find("hello"));

        EncodeOptions no = eo;
        no.mode = "nested";
        std::string nested_token = encode(small, k1, no);
        DecodeOptions dno = dn;
        dno.accept = {"nested"};
        dno.issuer = std::vector<std::string>{"my-api"};
        dno.audience = std::vector<std::string>{"web"};
        Token nested = decode_complete(nested_token, k1, dno);
        r.check("jwt/nested",
                nested.kind == "nested" && nested.inner_header &&
                    nested.inner_header->find("typ")->as_string() == "SJWT" &&
                    nested.header.find("cty")->as_string() == "SJWT" &&
                    nested.claims.find("iss")->as_string() == "my-api");

        // Claim validation failures.
        ValidateClaimsOptions vo;
        vo.now = 1700000000.0;
        vo.require_exp = true;
        r.check_throws("jwt/expired", [&] {
            Json c = json_loads_object("{\"exp\":1699999999}", "claims");
            validate_claims(c, vo);
        }, "ExpiredTokenError");
        r.check_throws("jwt/missing-exp", [&] {
            Json c = json_loads_object("{\"x\":1}", "claims");
            validate_claims(c, vo);
        }, "MissingClaimError");
        r.check_throws("jwt/immature", [&] {
            Json c = json_loads_object("{\"exp\":1700000100,\"nbf\":1700000010}", "claims");
            validate_claims(c, vo);
        }, "ImmatureTokenError");
        r.check_throws("jwt/issuer", [&] {
            vo.require_exp = false;
            vo.issuer = std::vector<std::string>{"my-api"};
            Json c = json_loads_object("{\"iss\":\"other\"}", "claims");
            validate_claims(c, vo);
        }, "InvalidIssuerError");
        r.check_throws("jwt/audience", [&] {
            ValidateClaimsOptions v2;
            v2.now = 1700000000.0;
            v2.audience = std::vector<std::string>{"web"};
            Json c = json_loads_object("{\"aud\":\"other\"}", "claims");
            validate_claims(c, v2);
        }, "InvalidAudienceError");
        r.check("jwt/duration", Duration::from_string("1h30m").seconds == 5400.0 &&
                                    Duration::from_string("7d").seconds == 604800.0);

        // JSON strictness.
        r.check_throws("jwt/json-dupes", [] {
            (void)json_loads_object("{\"a\":1,\"a\":2}", "claims");
        }, "DecodeError");
        r.check_throws("jwt/json-nan", [] {
            (void)json_loads_object("{\"a\":NaN}", "claims");
        }, "DecodeError");
        r.check("jwt/json-roundtrip",
                json_dumps_text(json_loads_object("{\"a\":[1,true,null,\"x\"],\"b\":\"\\u0d85\"}",
                                                  "claims")) ==
                    "{\"a\":[1,true,null,\"x\"],\"b\":\"\xE0\xB6\x85\"}");

        // Key ring rotation and resolution.
        auto ring = std::make_shared<KeyRing>();
        r.check("jwt/ring-add", ring->add(k1) == "k1" && ring->add(k2, true) == k2.key_id());
        r.check("jwt/ring-primary", ring->primary().key_id() == k2.key_id() &&
                                        ring->size() == 2 && ring->contains("k1"));
        KeySource ring_src(ring);
        VerifySignatureOptions vso;
        vso.algorithms = {"SMAC240"};
        r.check("jwt/ring-verify", verify_signature(b64_token, ring_src, vso).second == json_dumps(small));
        r.check_throws("jwt/ring-unknown-kid", [&] {
            Json h = json_loads_object("{\"kid\":\"nope\"}", "header");
            (void)resolve_keys(ring_src, h);
        }, "UnknownKeyIdError");

        // Issuer: issue, verify, once/replay, pairs, refresh rotation, revocation.
        JWTOptions jo;
        jo.issuer = std::string("my-api");
        jo.audience = std::string("web");
        jo.clock = [] { return 1700000000.0; };
        SinhaJWT issuer(k1, jo);
        IssueOptions io;
        io.token_use = std::string("access");
        io.jti = JtiOption::literal("j1");
        std::string issued = issuer.issue(std::string("user-42"), claims, io);
        r.check("jwt/issuer-issue-verify", issuer.verify(issued).find("sub")->as_string() == "user-42");
        VerifyOptions once_opts;
        once_opts.once = true;
        IssueOptions io2;
        io2.jti = JtiOption::literal("once-1");
        std::string once_token = issuer.issue(std::string("u"), Json::object(), io2);
        r.check("jwt/issuer-once", issuer.verify(once_token, once_opts).find("jti")->as_string() == "once-1");
        r.check_throws("jwt/issuer-once-replay", [&] { (void)issuer.verify(once_token, once_opts); },
                       "ReplayError");

        IssuePairOptions po;
        po.family = std::string("fam-1");
        TokenPair pair = issuer.issue_pair("user-42", claims, po);
        VerifyOptions refvo;
        refvo.token_use = std::string("refresh");
        r.check("jwt/issuer-pair",
                issuer.verify(pair.access, VerifyOptions{}).find("use")->as_string() == "access" &&
                    issuer.verify(pair.refresh, refvo).find("use")->as_string() == "refresh" &&
                    pair.family == "fam-1");
        r.check_throws("jwt/issuer-refresh-token-rejected", [&] { (void)issuer.verify(pair.refresh); },
                       "InvalidClaimError");
        TokenPair rotated = issuer.refresh(pair.refresh);
        r.check("jwt/issuer-refresh", rotated.family == "fam-1" &&
                                          issuer.verify(rotated.access).find("role")->as_string() == "admin");
        r.check_throws("jwt/issuer-refresh-replay", [&] { (void)issuer.refresh(pair.refresh); },
                       "ReplayError");
        r.check_throws("jwt/issuer-family-revoked", [&] { (void)issuer.verify(rotated.access); },
                       "RevokedTokenError");

        IssueOptions ro;
        ro.jti = JtiOption::literal("rev-1");
        std::string rev_token = issuer.issue(std::string("u"), Json::object(), ro);
        issuer.revoke(rev_token, false);
        r.check_throws("jwt/issuer-revoke", [&] { (void)issuer.verify(rev_token); },
                       "RevokedTokenError");
    } catch (const std::exception& e) {
        r.check(std::string("jwt/test threw ") + e.what(), false);
    }
}

} // namespace

SelfTestResult self_test(bool include_rsa) {
    Runner r;
    test_core(r);
    test_encoding(r);
    test_hashing(r);
    test_kdf(r);
    test_cipher(r);
    test_jwt(r);
    if (include_rsa) test_rsa(r);
    return r.result;
}

std::string format_self_test_report(const SelfTestResult& res) {
    std::ostringstream out;
    out << "Sinha " << VERSION << " self-test: " << res.passed.size() << "/" << res.total()
        << " checks passed";
    if (!res.failed.empty()) {
        out << "\nFAILED:";
        for (const auto& name : res.failed) out << "\n  - " << name;
    }
    return out.str();
}

std::string self_test_report(bool include_rsa) {
    return format_self_test_report(self_test(include_rsa));
}

} // namespace sinha
