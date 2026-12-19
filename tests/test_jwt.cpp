#include <iostream>
#include <limits>
#include <memory>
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

sinha::Bytes make_bytes(int start, size_t n = 32) {
    sinha::Bytes out(n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(start + static_cast<int>(i));
    return out;
}
} // namespace

int main() {
    using namespace sinha;
    using namespace sinha::jwt;
    try {
        SinhaKey k1(make_bytes(0), "k1");
        SinhaKey k1_same(make_bytes(0), "k1");
        SinhaKey k2(make_bytes(40), "k2");
        CHECK(k1 == k1_same);
        CHECK(k1 != k2);
        CHECK(k1.kid() && *k1.kid() == "k1");
        CHECK(k2.kid() && *k2.kid() == "k2");
        CHECK(k1.fingerprint().size() > 0);
        CHECK(k1.fingerprint() == k1_same.fingerprint());
        CHECK(k1.fingerprint() != k2.fingerprint());
        CHECK(k1.key_id() == (k1.kid() ? *k1.kid() : k1.fingerprint()));

        bool threw = false;
        try { (void)SinhaKey(Bytes(31)); } catch (const InvalidKeyError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)SinhaKey(make_bytes(0), std::string("")); } catch (const InvalidKeyError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)SinhaKey(make_bytes(0), std::string("bad.kid")); } catch (const InvalidKeyError&) { threw = true; }
        CHECK(threw);

        SinhaKey generated = SinhaKey::generate("gen");
        CHECK(generated.master().size() == 32);
        CHECK(generated.kid() && *generated.kid() == "gen");
        SinhaKey from_text = SinhaKey::from_sinha_key(k1.to_sinha_key(11));
        CHECK(from_text.fingerprint() == k1.fingerprint());
        SinhaKey from_bytes = SinhaKey::from_bytes(make_bytes(0));
        CHECK(from_bytes.fingerprint() == k1.fingerprint());
        SinhaKey derived = k1.derive("billing");
        CHECK(derived.fingerprint() != k1.fingerprint());
        CHECK(derived.fingerprint() == k1.derive("billing").fingerprint());
        CHECK(derived.fingerprint() != k1.derive("other").fingerprint());
        CHECK(k1.derive(Bytes({'b', 'i', 'l', 'l', 'i', 'n', 'g'})).fingerprint() == derived.fingerprint());
        CHECK(k1.mac_key().size() == 32 && k1.enc_key().size() == 32);
        CHECK(k1.mac_key() != k1.enc_key());
        CHECK(k1.to_sinha_key(11).size() > 0);
        CHECK(!k1.str().empty());

        Bytes salt(16);
        for (int i = 0; i < 16; ++i) salt[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
        SinhaKey pwkey = SinhaKey::from_password("password", salt, 8, 2, "pw", true);
        CHECK(pwkey.fingerprint().size() > 0);
        threw = false;
        try { (void)SinhaKey::from_password("password", salt, 8, 2, std::nullopt, false); }
        catch (const InvalidKeyError&) { threw = true; }
        CHECK(threw);

        // Signing / verification and encodings.
        Json claims = json_loads_object(
            "{\"role\":\"admin\",\"name\":\"\\u0d85\\u0db8\\u0dbd\\u0dca\",\"n\":1}", "claims");
        SignOptions so;
        so.alg = "SMAC144";
        std::string tok = sign(claims, KeySource(k1), so);
        CHECK(token_type(tok) == "signed");
        CHECK(tok.find('.') != std::string::npos);
        VerifySignatureOptions vso;
        vso.algorithms = {"SMAC144"};
        auto verified = verify_signature(tok, KeySource(k1), vso);
        CHECK(json_dumps(verified.first).size() > 0);
        CHECK(std::string(verified.second.begin(), verified.second.end()) == json_dumps_text(claims));
        CHECK(verify_signature(tok, KeySource(k1.to_sinha_key(11)), vso).second == verified.second);

        threw = false;
        try { (void)verify_signature(tok, KeySource(k2), vso); } catch (const InvalidSignatureError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)verify_signature(flip_letter(tok, 2), KeySource(k1), vso); }
        catch (const JWTError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try {
            VerifySignatureOptions restrictive;
            restrictive.algorithms = {"SMAC240"};
            (void)verify_signature(tok, KeySource(k1), restrictive);
        } catch (const UnsupportedAlgorithmError&) { threw = true; }
        CHECK(threw);

        SignOptions b64opt;
        b64opt.alg = "SMAC240";
        b64opt.encoding = "b64";
        b64opt.headers = json_loads_object("{\"x-test\":\"yes\"}", "headers");
        std::string b64tok = sign(claims, KeySource(k2), b64opt);
        CHECK(token_type(b64tok) == "signed");
        CHECK(b64tok.find_first_of("0123456789abcdefghijklmnopqrstuvwxyz-_") != std::string::npos);
        CHECK(recode(b64tok, "sinhala") != b64tok);
        CHECK(recode(recode(b64tok, "sinhala"), "b64") == b64tok);
        CHECK(inspect_unverified(b64tok).find("verified") != nullptr);
        CHECK(!inspect_unverified(b64tok).find("verified")->as_bool());

        // Raw payload signing.
        Bytes raw_payload = {'r', 'a', 'w', '-', 'p', 'a', 'y', 'l', 'o', 'a', 'd'};
        std::string raw_tok = sign(raw_payload, KeySource(k1));
        CHECK(verify_signature(raw_tok, KeySource(k1)).second == raw_payload);
        std::string str_tok = sign("plain text payload", KeySource(k1));
        CHECK(verify_signature(str_tok, KeySource(k1)).second ==
              Bytes({'p', 'l', 'a', 'i', 'n', ' ', 't', 'e', 'x', 't', ' ', 'p', 'a', 'y', 'l', 'o', 'a', 'd'}));

        // Encrypted tokens.
        EncryptOptions eo;
        std::string enc = encrypt(claims, KeySource(k1), eo);
        CHECK(token_type(enc) == "encrypted");
        auto dec = decrypt(enc, KeySource(k1));
        CHECK(dec.first.find("alg") && dec.first.find("alg")->as_string() == "dir");
        CHECK(std::string(dec.second.begin(), dec.second.end()) == json_dumps_text(claims));
        threw = false;
        try { (void)decrypt(enc, KeySource(k2)); } catch (const DecryptionError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)decrypt(flip_letter(enc, 1), KeySource(k1)); } catch (const JWTError&) { threw = true; }
        CHECK(threw);
        std::string enc_bytes_token = encrypt(raw_payload, KeySource(k1));
        CHECK(decrypt(enc_bytes_token, KeySource(k1)).second == raw_payload);

        // encode / decode with claims and options.
        EncodeOptions encopts;
        encopts.expires_in = Duration(900.0);
        encopts.issuer = std::string("my-api");
        encopts.audience = audience_of(std::string("web"));
        encopts.subject = std::string("user-42");
        encopts.jti = JtiOption::literal("jti-1");
        encopts.now = 1700000000.0;
        std::string et = encode(claims, KeySource(k1), encopts);
        DecodeOptions dopts;
        dopts.now = 1700000005.0;
        dopts.issuer = std::vector<std::string>{"my-api"};
        dopts.audience = std::vector<std::string>{"web"};
        dopts.subject = std::string("user-42");
        dopts.required = {"jti", "role"};
        Json decoded = decode(et, KeySource(k1), dopts);
        CHECK(decoded.find("sub")->as_string() == "user-42");
        CHECK(decoded.find("iss")->as_string() == "my-api");
        CHECK(decoded.find("aud")->as_string() == "web");
        CHECK(decoded.find("iat")->as_int64() == 1700000000);
        CHECK(decoded.find("exp")->as_int64() == 1700000900);

        // Nested tokens.
        EncodeOptions nested_opts = encopts;
        nested_opts.mode = "nested";
        std::string nested_tok = encode(claims, KeySource(k1), nested_opts);
        DecodeOptions nested_dec;
        nested_dec.now = 1700000005.0;
        nested_dec.require_exp = false;
        nested_dec.accept = {"nested"};
        nested_dec.issuer = std::vector<std::string>{"my-api"};
        nested_dec.audience = std::vector<std::string>{"web"};
        Token nested = decode_complete(nested_tok, KeySource(k1), nested_dec);
        CHECK(nested.kind == "nested");
        CHECK(nested.inner_header && nested.inner_header->find("typ")->as_string() == "SJWT");
        CHECK(nested.header.find("cty")->as_string() == "SJWT");
        CHECK(nested.claims.find("sub")->as_string() == "user-42");

        // Claim validation errors.
        ValidateClaimsOptions vo;
        vo.now = 1700000000.0;
        vo.require_exp = true;
        auto expect_claim_error = [&](const std::string& json, const ValidateClaimsOptions& opts,
                                      const char* expected_type, const char* label) {
            bool ok = false;
            try {
                Json c = json_loads_object(json, "claims");
                validate_claims(c, opts);
            } catch (const Error& e) {
                ok = std::string(e.type()) == expected_type;
            }
            CHECK(ok && label[0] != '\0');
        };
        expect_claim_error("{\"exp\":1699999999}", vo, "ExpiredTokenError", "expired");
        expect_claim_error("{\"x\":1}", vo, "MissingClaimError", "missing exp");
        expect_claim_error("{\"exp\":1700000100,\"nbf\":1700000010}", vo, "ImmatureTokenError", "immature");
        ValidateClaimsOptions vo2;
        vo2.now = 1700000000.0;
        vo2.issuer = std::vector<std::string>{"my-api"};
        expect_claim_error("{\"iss\":\"other\"}", vo2, "InvalidIssuerError", "issuer");
        expect_claim_error("{\"iss\":\"my-api\"}", [&] {
            ValidateClaimsOptions v = vo2;
            v.issuer = std::vector<std::string>{"other"};
            return v;
        }(), "InvalidIssuerError", "issuer missing accept");
        ValidateClaimsOptions va;
        va.now = 1700000000.0;
        va.audience = std::vector<std::string>{"web"};
        expect_claim_error("{\"aud\":\"other\"}", va, "InvalidAudienceError", "audience");
        expect_claim_error("{\"aud\":[\"x\",\"y\"]}", va, "InvalidAudienceError", "audience array no match");
        ValidateClaimsOptions vs;
        vs.now = 1700000000.0;
        vs.subject = std::string("user");
        expect_claim_error("{\"sub\":\"other\"}", vs, "InvalidSubjectError", "subject");
        ValidateClaimsOptions vt;
        vt.now = 1700000000.0;
        vt.required = {"role"};
        expect_claim_error("{\"x\":1}", vt, "MissingClaimError", "required");
        ValidateClaimsOptions vmax;
        vmax.now = 1700000000.0;
        vmax.max_age = Duration(60.0);
        expect_claim_error("{\"iat\":1699999000,\"exp\":1800000000}", vmax, "ExpiredTokenError", "max_age");
        ValidateClaimsOptions vleeway;
        vleeway.now = 1700000000.0;
        vleeway.leeway = Duration(30.0);
        Json near_exp = json_loads_object("{\"exp\":1699999990}", "claims");
        validate_claims(near_exp, vleeway); // within leeway: no throw

        // Durations.
        CHECK(Duration::from_string("15m").seconds == 900.0);
        CHECK(Duration::from_string("1h30m").seconds == 5400.0);
        CHECK(Duration::from_string("7d").seconds == 604800.0);
        CHECK(Duration::from_string("2w").seconds == 1209600.0);
        threw = false;
        try { (void)Duration::from_string("bogus"); } catch (const ValidationError&) { threw = true; }
        CHECK(threw);
        CHECK(parse_duration("1h 30m").seconds == 5400.0);

        // JSON strictness.
        threw = false;
        try { (void)json_loads_object("{\"a\":1,\"a\":2}", "claims"); } catch (const DecodeError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)json_loads_object("{\"a\":NaN}", "claims"); } catch (const DecodeError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)json_loads_object("[1,2]", "claims"); } catch (const DecodeError&) { threw = true; }
        CHECK(threw);
        CHECK(json_dumps_text(json_loads_object("{\"a\":[1,true,null],\"b\":\"x\"}", "claims")) ==
              "{\"a\":[1,true,null],\"b\":\"x\"}");
        Json obj = Json::object();
        obj.set("k", Json::integer(42));
        CHECK(json_dumps_text(json_loads_object(json_dumps_text(obj), "claims")) == "{\"k\":42}");

        // Key rings.
        auto ring = std::make_shared<KeyRing>();
        CHECK(ring->add(k1) == "k1");
        CHECK(ring->add(k2, true) == "k2");
        CHECK(ring->primary().key_id() == "k2");
        CHECK(ring->size() == 2 && ring->contains("k1") && ring->contains("k2"));
        CHECK(ring->kids() == std::vector<std::string>({"k1", "k2"}));
        CHECK(ring->get("k1") && ring->get("k1")->fingerprint() == k1.fingerprint());
        CHECK(!ring->get("nope"));
        KeySource ring_src(ring);
        CHECK(verify_signature(b64tok, ring_src).second == json_dumps(claims));
        threw = false;
        try {
            Json h = json_loads_object("{\"kid\":\"nope\"}", "header");
            (void)resolve_keys(ring_src, h);
        } catch (const UnknownKeyIdError&) { threw = true; }
        CHECK(threw);
        ring->set_primary("k1");
        CHECK(ring->primary().key_id() == "k1");
        ring->remove("k2");
        CHECK(ring->size() == 1 && !ring->contains("k2"));
        threw = false;
        try { ring->remove("k2"); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)KeyRing().primary(); } catch (const InvalidKeyError&) { threw = true; }
        CHECK(threw);

        // Bearer extraction.
        CHECK(extract_bearer("Bearer " + b64tok) == b64tok);
        threw = false;
        try { (void)extract_bearer("Basic abc"); } catch (const JWTError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)extract_bearer_optional(std::nullopt); } catch (const DecodeError&) { threw = true; }
        CHECK(threw);
        CHECK(extract_bearer_optional(std::string("Bearer ") + b64tok) == b64tok);

        // RevocationList direct.
        RevocationList list([]{ return 1700000000.0; }, 100);
        CHECK(!list.is_revoked("token-1"));
        list.revoke("token-2", 1700000600.0);
        CHECK(list.is_revoked("token-2"));
        CHECK(list.consume("once-1"));
        CHECK(!list.consume("once-1"));
        CHECK(list.size() >= 2);
        (void)list.purge();

        // Issuer: issue, verify, once, pairs, refresh, family revocation.
        JWTOptions jo;
        jo.issuer = std::string("my-api");
        jo.audience = std::string("web");
        jo.clock = [] { return 1700000000.0; };
        SinhaJWT issuer(k1, jo);
        IssueOptions io;
        io.token_use = std::string("access");
        io.jti = JtiOption::literal("j1");
        std::string issued = issuer.issue(std::string("user-42"), claims, io);
        Json ic = issuer.verify(issued);
        CHECK(ic.find("sub")->as_string() == "user-42");
        CHECK(ic.find("iss")->as_string() == "my-api");
        CHECK(ic.find("aud")->as_string() == "web");
        CHECK(ic.find("jti")->as_string() == "j1");

        VerifyOptions once_opts;
        once_opts.once = true;
        IssueOptions io2;
        io2.jti = JtiOption::literal("once-1");
        std::string once_tok = issuer.issue(std::string("u"), Json::object(), io2);
        CHECK(issuer.verify(once_tok, once_opts).find("jti")->as_string() == "once-1");
        threw = false;
        try { (void)issuer.verify(once_tok, once_opts); } catch (const ReplayError&) { threw = true; }
        CHECK(threw);

        IssuePairOptions po;
        po.family = std::string("fam-1");
        TokenPair pair = issuer.issue_pair("user-42", claims, po);
        CHECK(pair.family == "fam-1");
        CHECK(pair.access_expires_at > 0 && pair.refresh_expires_at > pair.access_expires_at);
        VerifyOptions refvo;
        refvo.token_use = std::string("refresh");
        CHECK(issuer.verify(pair.access).find("use")->as_string() == "access");
        CHECK(issuer.verify(pair.refresh, refvo).find("use")->as_string() == "refresh");
        threw = false;
        try { (void)issuer.verify(pair.refresh); } catch (const InvalidClaimError&) { threw = true; }
        CHECK(threw);

        TokenPair rotated = issuer.refresh(pair.refresh);
        CHECK(rotated.family == "fam-1");
        CHECK(issuer.verify(rotated.access).find("role")->as_string() == "admin");
        threw = false;
        try { (void)issuer.refresh(pair.refresh); } catch (const ReplayError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)issuer.verify(rotated.access); } catch (const RevokedTokenError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)issuer.refresh(rotated.refresh); } catch (const RevokedTokenError&) { threw = true; }
        CHECK(threw);

        IssueOptions ro;
        ro.jti = JtiOption::literal("rev-1");
        std::string rev_tok = issuer.issue(std::string("u"), Json::object(), ro);
        issuer.revoke(rev_tok, false);
        threw = false;
        try { (void)issuer.verify(rev_tok); } catch (const RevokedTokenError&) { threw = true; }
        CHECK(threw);

        // Encrypted issuer mode.
        JWTOptions ejo = jo;
        ejo.mode = "encrypt";
        SinhaJWT enc_issuer(k1, ejo);
        std::string enc_issued = enc_issuer.issue(std::string("user-9"), claims);
        CHECK(token_type(enc_issued) == "encrypted");
        CHECK(enc_issuer.verify(enc_issued).find("sub")->as_string() == "user-9");
        CHECK(SinhaJWT::peek(enc_issued).find("header") != nullptr);

        // Max token size rejection.
        DecodeOptions tiny;
        tiny.max_size = 10;
        threw = false;
        try { (void)decode_complete(issued, KeySource(k1), tiny); } catch (const JWTError&) { threw = true; }
        CHECK(threw);

        // Inspect / token type / recode error cases.
        threw = false;
        try { (void)token_type("not-a-token"); } catch (const JWTError&) { threw = true; }
        CHECK(threw);
        threw = false;
        try { (void)recode(issued, "rot13"); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
        // Hostile-input regressions.
        {
            auto throws = [](auto&& fn) {
                try {
                    fn();
                    return false;
                } catch (const std::exception&) {
                    return true;
                }
            };
            CHECK(throws([] { (void)json_parse("{\"a\":1,\"a\":2}"); }));
            CHECK(throws([] { (void)json_parse(std::string("{\"a\":\"\xff\"}")); }));
            CHECK(throws([] { (void)json_parse("{\"a\":1e309}"); }));
            CHECK(throws([] { (void)json_parse(std::string(9000, '1')); }));
            std::string deep(600, '[');
            deep += std::string(600, ']');
            CHECK(throws([&] { (void)json_parse(deep); }));
            CHECK(throws([] { (void)json_parse(std::string((16u << 20) + 1, ' ')); }));
            CHECK(throws([] { (void)Json::bigint("01"); }));
            CHECK(throws([] { (void)Json::bigint("-0"); }));
            CHECK(throws([] { (void)Json::bigint(""); }));
            CHECK(Json::bigint("123").is_int());
            CHECK(throws([] { (void)json_dumps_text(Json::string(std::string("\xff", 1))); }));
            CHECK(throws([] { (void)SinhaKey::from_password("pw", Bytes(16), 30, 1, std::nullopt, false); }));
            CHECK(throws([] { (void)SinhaKey::from_password("pw", Bytes(16), 7, 1, std::nullopt, true); }));
            CHECK(throws([] { (void)SinhaKey::from_password("pw", Bytes(16), 8, 1000000, std::nullopt, true); }));
            CHECK(throws([] { (void)SinhaKey::from_password("pw", Bytes(1024 * 1024 + 1), 15, 1,
                                                             std::nullopt, true); }));
            JWTOptions bad;
            bad.mode = "bogus";
            CHECK(throws([&] { SinhaJWT issuer(k1, bad); }));
            bad = JWTOptions{};
            bad.encoding = "bogus";
            CHECK(throws([&] { SinhaJWT issuer(k1, bad); }));
            bad = JWTOptions{};
            bad.algorithm = "bogus";
            CHECK(throws([&] { SinhaJWT issuer(k1, bad); }));
            CHECK(throws([] { (void)Duration(std::numeric_limits<double>::infinity()); }));
            CHECK(throws([] { (void)Duration(-1.0); }));
            CHECK(throws([&] { (void)Duration::from_string("not-a-duration"); }));
            CHECK(throws([&] { (void)decode("not\xfftoken", KeySource(k1)); }));
            EncodeOptions eo;
            eo.encoding = "bogus";
            CHECK(throws([&] { (void)encode(Json::object(), KeySource(k1), eo); }));
            eo = EncodeOptions{};
            eo.mode = "bogus";
            CHECK(throws([&] { (void)encode(Json::object(), KeySource(k1), eo); }));
        }
    } catch (const std::exception& e) {
        std::cerr << "EXCEPTION: " << e.what() << "\n";
        ++failures;
    }
    std::cout << (checks - failures) << "/" << checks << " checks passed\n";
    return failures == 0 ? 0 : 1;
}
