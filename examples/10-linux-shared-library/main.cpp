#include <iostream>
#include <string>

#include <sinha/sinha.hpp>

int main() {
    try {
        std::cout << "Sinha " << sinha::VERSION << " loaded via libsinha.so\n";

        const std::string hash = sinha::hashing::sinha_hash("shared library on Linux");
        std::cout << "hash: " << hash << "\n";

        const std::string key = sinha::encoding::generate_key(11);
        sinha::cipher::Config cfg;
        cfg.key = key;
        const std::string ciphertext = sinha::cipher::encrypt("hello from libsinha.so", cfg);
        const std::string plaintext = sinha::cipher::decrypt_string(ciphertext, cfg);
        if (plaintext != "hello from libsinha.so") {
            std::cerr << "FAILED: decrypt mismatch\n";
            return 1;
        }
        std::cout << "AEAD: " << plaintext << "\n";
        std::cout << "OK: Linux shared-library example completed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAILED: " << e.what() << "\n";
        return 1;
    }
}
