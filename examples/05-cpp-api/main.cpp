#include <iostream>
#include <string>

#include <sinha/sinha.hpp>

namespace {

int fail(const std::string& message) {
    std::cerr << "FAILED: " << message << "\n";
    return 1;
}

} // namespace

int main() {
    try {
        using namespace sinha;

        std::cout << "Sinha C++ API " << VERSION << "\n";

        // Sponge hash and MAC verification.
        const std::string hash = hashing::sinha_hash("hello from the C++ API");
        const std::string tag = hashing::sinha_mac("secret-key", "authenticated message");
        if (!hashing::mac_verify("secret-key", "authenticated message", tag)) {
            return fail("MAC verification");
        }
        std::cout << "hash : " << hash << "\n";
        std::cout << "MAC  : verified\n";

        // Authenticated encryption with a generated Sinhala key (no password KDF cost).
        cipher::Config cfg;
        cfg.key = encoding::generate_key(11);
        const std::string ciphertext = cipher::encrypt("secret from C++", cfg);
        const std::string plaintext = cipher::decrypt_string(ciphertext, cfg);
        if (plaintext != "secret from C++") {
            return fail("AEAD decrypt mismatch");
        }
        std::cout << "AEAD : " << plaintext << "\n";

        // RSA signatures and hybrid encryption (demo key size for speed).
        auto [pub, priv] = rsa::generate_keypair(1024, true);
        const std::string message = "pay 900 LKR";
        const std::string signature = rsa::sign(message, priv);
        if (!rsa::verify(message, signature, pub)) {
            return fail("RSA signature verification");
        }
        const std::string wrapped = rsa::encrypt_pk(message, pub);
        const std::string unwrapped = rsa::decrypt_pk_string(wrapped, priv);
        if (unwrapped != message) {
            return fail("RSA decrypt mismatch");
        }
        std::cout << "RSA  : sign/verify + encrypt/decrypt OK\n";

        // Sinhala-JWT signed token.
        jwt::SinhaKey jwt_key = jwt::SinhaKey::generate("demo-key");
        jwt::Json claims = jwt::Json::object();
        claims.set("sub", jwt::Json::string("alice"));
        claims.set("role", jwt::Json::string("admin"));

        jwt::EncodeOptions encode_options;
        encode_options.mode = "sign";
        const std::string token = jwt::encode(claims, jwt::KeySource(jwt_key), encode_options);

        jwt::DecodeOptions decode_options;
        jwt::Token decoded = jwt::decode_complete(token, jwt::KeySource(jwt_key), decode_options);
        const jwt::Json* role = decoded.claims.find("role");
        if (!role || !role->is_string() || role->as_string() != "admin") {
            return fail("JWT claims mismatch");
        }
        std::cout << "JWT  : " << decoded.kind << " token verified, role=" << role->as_string() << "\n";

        std::cout << "OK: C++ API example completed\n";
        return 0;
    } catch (const std::exception& e) {
        return fail(e.what());
    }
}
