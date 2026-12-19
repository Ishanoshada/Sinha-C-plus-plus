#include <stdio.h>
#include <string.h>

#include <sinha_api.h>

static int fail(const char *what) {
    fprintf(stderr, "FAILED: %s: %s (%s, code %d)\n", what,
            sinha_last_error(), sinha_last_error_type(), sinha_last_error_code());
    return 1;
}

int main(void) {
    printf("Sinha C ABI %s\n", sinha_version());

    char *hash = sinha_hash_text("hello from the C ABI", 43, 0);
    if (!hash) return fail("sinha_hash_text");
    printf("hash : %s\n", hash);
    sinha_free(hash);

    char *tag = sinha_mac_text("secret-key", "authenticated message", 22);
    if (!tag) return fail("sinha_mac_text");
    if (sinha_mac_verify_text("secret-key", "authenticated message", tag, 22) != 1) {
        sinha_free(tag);
        return fail("sinha_mac_verify_text");
    }
    printf("MAC  : verified\n");
    sinha_free(tag);

    char *key = sinha_generate_key(11);
    if (!key) return fail("sinha_generate_key");

    SinhaCipherConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.key = key;
    SinhaCipher *cipher = sinha_cipher_new(&cfg);
    if (!cipher) {
        sinha_free(key);
        return fail("sinha_cipher_new");
    }
    char *ciphertext = NULL;
    char *plaintext = NULL;
    if (sinha_cipher_encrypt_text(cipher, "secret from C", 8, &ciphertext) != 0) {
        sinha_cipher_free(cipher);
        sinha_free(key);
        return fail("sinha_cipher_encrypt_text");
    }
    if (sinha_cipher_decrypt_text(cipher, ciphertext, &plaintext) != 0) {
        sinha_free(ciphertext);
        sinha_cipher_free(cipher);
        sinha_free(key);
        return fail("sinha_cipher_decrypt_text");
    }
    if (strcmp(plaintext, "secret from C") != 0) {
        sinha_free(plaintext);
        sinha_free(ciphertext);
        sinha_cipher_free(cipher);
        sinha_free(key);
        fprintf(stderr, "FAILED: AEAD decrypt mismatch\n");
        return 1;
    }
    printf("AEAD : %s\n", plaintext);
    sinha_free(plaintext);
    sinha_free(ciphertext);
    sinha_cipher_free(cipher);
    sinha_free(key);

    /* 1024-bit demo key; real applications should call sinha_rsa_generate(2048, 0). */
    SinhaPrivateKey *priv = sinha_rsa_generate(1024, 1);
    if (!priv) return fail("sinha_rsa_generate");
    SinhaPublicKey *pub = sinha_rsa_public_from_private(priv);
    if (!pub) {
        sinha_rsa_private_free(priv);
        return fail("sinha_rsa_public_from_private");
    }

    char *signature = NULL;
    if (sinha_rsa_sign_text(priv, "sign from the C ABI", 8, &signature) != 0) {
        sinha_rsa_public_free(pub);
        sinha_rsa_private_free(priv);
        return fail("sinha_rsa_sign_text");
    }
    if (sinha_rsa_verify_text(pub, "sign from the C ABI", signature) != 1) {
        sinha_free(signature);
        sinha_rsa_public_free(pub);
        sinha_rsa_private_free(priv);
        return fail("sinha_rsa_verify_text");
    }
    printf("RSA  : signature verified\n");
    sinha_free(signature);

    char *rsa_ciphertext = NULL;
    char *rsa_plaintext = NULL;
    if (sinha_rsa_encrypt_text(pub, "rsa secret from C", 8, &rsa_ciphertext) != 0) {
        sinha_rsa_public_free(pub);
        sinha_rsa_private_free(priv);
        return fail("sinha_rsa_encrypt_text");
    }
    if (sinha_rsa_decrypt_text(priv, rsa_ciphertext, &rsa_plaintext) != 0) {
        sinha_free(rsa_ciphertext);
        sinha_rsa_public_free(pub);
        sinha_rsa_private_free(priv);
        return fail("sinha_rsa_decrypt_text");
    }
    if (strcmp(rsa_plaintext, "rsa secret from C") != 0) {
        sinha_free(rsa_plaintext);
        sinha_free(rsa_ciphertext);
        sinha_rsa_public_free(pub);
        sinha_rsa_private_free(priv);
        fprintf(stderr, "FAILED: RSA decrypt mismatch\n");
        return 1;
    }
    printf("RSA  : %s\n", rsa_plaintext);
    sinha_free(rsa_plaintext);
    sinha_free(rsa_ciphertext);
    sinha_rsa_public_free(pub);
    sinha_rsa_private_free(priv);

    printf("OK: C ABI example completed\n");
    return 0;
}
