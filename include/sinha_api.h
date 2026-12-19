/*
 * sinha_api.h - stable C ABI for the Sinha C++17 library (sinha.dll).
 *
 * Version: 1.2.0
 *
 * EXPERIMENTAL: Sinha has not received independent cryptanalysis. Do not use
 * it to protect real secrets.
 *
 * Memory rules
 * ------------
 *  - Strings returned through `char **out` are heap allocated UTF-8 and must
 *    be released with sinha_free().
 *  - Byte buffers returned through `uint8_t **out` / `size_t *out_len` must
 *    be released with sinha_free_bytes().
 *  - Opaque handles are released with their matching `*_free` function.
 *  - Functions returning `int` return 0 on success and -1 on failure. On
 *    failure inspect sinha_last_error(), sinha_last_error_type() and
 *    sinha_last_error_code(). The error state is thread-local.
 */
#ifndef SINHA_API_H
#define SINHA_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
#  if defined(SINHA_BUILD_SHARED)
#    define SINHA_API __declspec(dllexport)
#  elif defined(SINHA_USE_SHARED)
#    define SINHA_API __declspec(dllimport)
#  else
#    define SINHA_API
#  endif
#elif defined(__GNUC__) && __GNUC__ >= 4
#  define SINHA_API __attribute__((visibility("default")))
#else
#  define SINHA_API
#endif

/* ------------------------------------------------------------------ */
/* Error codes and library information                                 */
/* ------------------------------------------------------------------ */

typedef enum SinhaErrorCode {
    SINHA_OK = 0,
    SINHA_ERR_INVALID_ARGUMENT = 1,
    SINHA_ERR_FORMAT = 2,
    SINHA_ERR_CRYPTO = 3,
    SINHA_ERR_WEAK_PASSWORD = 4,
    SINHA_ERR_RSA = 5,
    SINHA_ERR_JWT = 6,
    SINHA_ERR_IO = 7,
    SINHA_ERR_UNKNOWN = 99
} SinhaErrorCode;

/* Library version string ("1.2.0"). Static storage. */
SINHA_API const char *sinha_version(void);

/* Last error message/type on the calling thread (never NULL; empty if none). */
SINHA_API const char *sinha_last_error(void);
SINHA_API const char *sinha_last_error_type(void);
SINHA_API int sinha_last_error_code(void);
SINHA_API void sinha_clear_error(void);

/* Release memory returned by this API. NULL is ignored. */
SINHA_API void sinha_free(void *ptr);
SINHA_API void sinha_free_bytes(uint8_t *ptr);

/* Run the built-in known-answer self-test suite.
 * Returns 0 if every check passed, -1 otherwise. If `out_report` is not
 * NULL, it receives a heap-allocated human-readable report. */
SINHA_API int sinha_self_test(int include_rsa, char **out_report);

/* ------------------------------------------------------------------ */
/* Core, encoding, hashing, KDF                                        */
/* ------------------------------------------------------------------ */

/* Fill `out` with `n` bytes from the OS CSPRNG. */
SINHA_API int sinha_random_bytes(uint8_t *out, size_t n);

/* Constant-time equality; returns 1 if equal, 0 otherwise. */
SINHA_API int sinha_constant_time_equal(const uint8_t *a, size_t alen,
                                        const uint8_t *b, size_t blen);

/* Sponge XOF with an explicit domain byte (default hash domain is 8). */
SINHA_API int sinha_xof(const uint8_t *data, size_t data_len,
                        uint8_t *out, size_t out_len, uint8_t domain);

/* Generate a 256-bit key as 44 Sinhala letters, grouped every `group`. */
SINHA_API char *sinha_generate_key(int group);

/* Parse and checksum-verify a Sinhala key; writes 32 raw bytes to `out`. */
SINHA_API int sinha_parse_key(const char *text, uint8_t out[32]);

/* Encode raw bytes (length must be a multiple of 3) as Sinhala letters. */
SINHA_API char *sinha_to_letters(const uint8_t *data, size_t len);

/* Decode Sinhala letters into raw bytes. */
SINHA_API int sinha_from_letters(const char *text, uint8_t **out, size_t *out_len);

/* Insert spaces every `size` letters into `text`. */
SINHA_API char *sinha_group_text(const char *text, int size);

/* GF(2^6) check codes over the Sinhala alphabet. */
SINHA_API char *sinha_check_letters(const char *text);
SINHA_API char *sinha_with_check(const char *text);
SINHA_API int sinha_verify_check(const char *text);
/* Returns corrected text and status ("ok", "uncorrectable", "corrected@N"). */
SINHA_API int sinha_correct_check(const char *text, char **out_fixed, char **out_status);

/* Sponge hash / fingerprint. Inputs are UTF-8 text (NFC-normalized by default
 * for text APIs). `group` <= 0 disables spacing. */
SINHA_API char *sinha_hash(const uint8_t *data, size_t len, int letters, int group,
                           int normalize);
SINHA_API char *sinha_hash_text(const char *text, int letters, int group);
SINHA_API char *sinha_fingerprint(const uint8_t *data, size_t len, int letters);
SINHA_API char *sinha_fingerprint_text(const char *text, int letters);

/* Sponge MAC. Key bytes are NOT normalized; data bytes are used verbatim. */
SINHA_API char *sinha_mac(const uint8_t *key, size_t key_len,
                          const uint8_t *data, size_t data_len, int letters);
SINHA_API char *sinha_mac_text(const char *key, const char *data, int letters);
SINHA_API int sinha_mac_verify(const uint8_t *key, size_t key_len,
                               const uint8_t *data, size_t data_len,
                               const char *tag, int letters);
SINHA_API int sinha_mac_verify_text(const char *key, const char *data,
                                    const char *tag, int letters);

/* Memory-hard ROMix KDF. Writes 32 bytes to `out`.
 * Production guidance: logn 20..22, passes 1..8. */
SINHA_API int sinha_kdf_romix(const uint8_t *password, size_t password_len,
                              const uint8_t *salt, size_t salt_len,
                              int logn, int passes, uint8_t out[32]);

/* Password helpers. */
SINHA_API double sinha_password_entropy(const char *password);
SINHA_API char *sinha_generate_passphrase(int bits, int per_word);
SINHA_API char *sinha_crack_time(double bits, double guesses_per_second);

/* Non-cryptographic rolling hash handle. */
typedef struct SinhaRoll SinhaRoll;
SINHA_API SinhaRoll *sinha_roll_new(void);
SINHA_API SinhaRoll *sinha_roll_from_bytes(const uint8_t *seed, size_t seed_len,
                                           int normalize);
SINHA_API SinhaRoll *sinha_roll_from_text(const char *seed, int normalize);
SINHA_API void sinha_roll_free(SinhaRoll *roll);
SINHA_API uint64_t sinha_roll_base(const SinhaRoll *roll);
SINHA_API uint64_t sinha_roll_hash_bytes(const SinhaRoll *roll,
                                         const uint8_t *data, size_t len);
SINHA_API uint64_t sinha_roll_hash_text(const SinhaRoll *roll, const char *text);
SINHA_API uint64_t sinha_roll_bucket_of(uint64_t value, int count);
SINHA_API int sinha_roll_bucket_text(const SinhaRoll *roll, const char *text, int count);

/* ------------------------------------------------------------------ */
/* Authenticated encryption (SinhaCipher)                              */
/* ------------------------------------------------------------------ */

typedef struct SinhaCipherConfig {
    const char *password;      /* nullable */
    const char *key;           /* nullable; Sinhala or raw text key */
    int32_t logn;              /* 0 -> default 20 */
    int32_t passes;            /* 0 -> default 1 */
    int32_t group;             /* 0 -> default 8 */
    int32_t allow_weak;        /* non-zero allows weak passwords */
    int32_t unsafe_low_cost;   /* non-zero allows logn < 20 (tests only) */
} SinhaCipherConfig;

typedef struct SinhaCipher SinhaCipher;

SINHA_API SinhaCipher *sinha_cipher_new(const SinhaCipherConfig *config);
SINHA_API void sinha_cipher_free(SinhaCipher *cipher);

/* Encrypt UTF-8 text -> Sinhala-letter ciphertext string. */
SINHA_API int sinha_cipher_encrypt_text(const SinhaCipher *cipher, const char *text,
                                        int group, char **out_text);
/* Encrypt raw bytes -> Sinhala-letter ciphertext string. */
SINHA_API int sinha_cipher_encrypt_bytes(const SinhaCipher *cipher,
                                         const uint8_t *data, size_t len,
                                         int group, char **out_text);
/* Decrypt Sinhala-letter ciphertext -> raw bytes. */
SINHA_API int sinha_cipher_decrypt_bytes(const SinhaCipher *cipher, const char *text,
                                         uint8_t **out, size_t *out_len);
/* Decrypt ciphertext -> UTF-8 string. */
SINHA_API int sinha_cipher_decrypt_text(const SinhaCipher *cipher, const char *text,
                                        char **out_text);

/* ------------------------------------------------------------------ */
/* RSA (SinhaRSA)                                                      */
/* ------------------------------------------------------------------ */

typedef struct SinhaPublicKey SinhaPublicKey;
typedef struct SinhaPrivateKey SinhaPrivateKey;

typedef struct SinhaExportPrivateConfig {
    int32_t group;           /* 0 -> default 8 */
    const char *kdf;         /* NULL -> "auto"; "auto" | "scrypt" | "sinha" */
    int32_t scrypt_logn;     /* 0 -> default 17 */
    int32_t logn;            /* 0 -> default 20 */
    int32_t passes;          /* 0 -> default 1 */
    int32_t allow_weak;      /* non-zero permits weak passwords */
    int32_t unsafe_low_cost; /* non-zero permits logn < 20 (tests only) */
} SinhaExportPrivateConfig;

typedef struct SinhaImportPrivateConfig {
    const char *kdf;         /* NULL -> "auto"; "auto" | "scrypt" | "sinha" */
    int32_t logn;            /* 0 -> default 20 */
    int32_t passes;          /* 0 -> default 1 */
    int32_t unsafe_low_cost; /* non-zero permits logn < 20 (tests only) */
} SinhaImportPrivateConfig;

/* Generate a key pair. Default production size is 2048 bits. */
SINHA_API SinhaPrivateKey *sinha_rsa_generate(int32_t bits, int32_t unsafe_small);
SINHA_API void sinha_rsa_private_free(SinhaPrivateKey *key);
SINHA_API void sinha_rsa_public_free(SinhaPublicKey *key);

/* Copy the public half out of a private key handle. */
SINHA_API SinhaPublicKey *sinha_rsa_public_from_private(const SinhaPrivateKey *key);
SINHA_API int sinha_rsa_bits(const SinhaPublicKey *key, size_t *out_bits);

/* Sinhala-letter key export / import. */
SINHA_API char *sinha_rsa_export_public(const SinhaPublicKey *key, int group);
SINHA_API SinhaPublicKey *sinha_rsa_import_public(const char *text);
SINHA_API char *sinha_rsa_export_private(const SinhaPrivateKey *key,
                                         const char *password,
                                         const SinhaExportPrivateConfig *config);
SINHA_API SinhaPrivateKey *sinha_rsa_import_private(const char *text,
                                                    const char *password,
                                                    const SinhaImportPrivateConfig *config);
SINHA_API char *sinha_rsa_fingerprint(const SinhaPublicKey *key, int letters, int group);

/* RSA-PSS signatures over UTF-8 text or raw bytes. */
SINHA_API int sinha_rsa_sign_text(const SinhaPrivateKey *key, const char *message,
                                  int group, char **out_signature);
SINHA_API int sinha_rsa_sign_bytes(const SinhaPrivateKey *key,
                                   const uint8_t *message, size_t len,
                                   int group, char **out_signature);
SINHA_API int sinha_rsa_verify_text(const SinhaPublicKey *key, const char *message,
                                    const char *signature);
SINHA_API int sinha_rsa_verify_bytes(const SinhaPublicKey *key,
                                     const uint8_t *message, size_t len,
                                     const char *signature);

/* Hybrid RSA-OAEP + Sinha AEAD encryption. */
SINHA_API int sinha_rsa_encrypt_text(const SinhaPublicKey *key, const char *plaintext,
                                     int group, char **out_ciphertext);
SINHA_API int sinha_rsa_encrypt_bytes(const SinhaPublicKey *key,
                                      const uint8_t *plaintext, size_t len,
                                      int group, char **out_ciphertext);
SINHA_API int sinha_rsa_decrypt_bytes(const SinhaPrivateKey *key,
                                      const char *ciphertext,
                                      uint8_t **out, size_t *out_len);
SINHA_API int sinha_rsa_decrypt_text(const SinhaPrivateKey *key,
                                     const char *ciphertext, char **out_text);

/* ------------------------------------------------------------------ */
/* Sinhala-JWT                                                         */
/* ------------------------------------------------------------------ */

typedef struct SinhaJWTKey SinhaJWTKey;
typedef struct SinhaJWTKeyRing SinhaJWTKeyRing;
typedef struct SinhaJWTKeySet SinhaJWTKeySet;
typedef struct SinhaJWTRevocation SinhaJWTRevocation;
typedef struct SinhaJWT SinhaJWT;

/* Keys (SinhaKey). `kid` may be NULL. */
SINHA_API SinhaJWTKey *sinha_jwt_key_generate(const char *kid);
SINHA_API SinhaJWTKey *sinha_jwt_key_from_sinha_key(const char *text, const char *kid);
SINHA_API SinhaJWTKey *sinha_jwt_key_from_bytes(const uint8_t *raw, size_t len,
                                                const char *kid);
SINHA_API SinhaJWTKey *sinha_jwt_key_from_password(const char *password,
                                                   const uint8_t *salt, size_t salt_len,
                                                   int logn, int passes, const char *kid,
                                                   int unsafe_low_cost);
SINHA_API SinhaJWTKey *sinha_jwt_key_derive(const SinhaJWTKey *key,
                                            const char *context, const char *kid);
SINHA_API SinhaJWTKey *sinha_jwt_key_derive_bytes(const SinhaJWTKey *key,
                                                  const uint8_t *context, size_t len,
                                                  const char *kid);
SINHA_API char *sinha_jwt_key_fingerprint(const SinhaJWTKey *key);
SINHA_API char *sinha_jwt_key_id(const SinhaJWTKey *key);
SINHA_API char *sinha_jwt_key_to_sinha_key(const SinhaJWTKey *key, int group);
SINHA_API void sinha_jwt_key_free(SinhaJWTKey *key);

/* Key rings. */
SINHA_API SinhaJWTKeyRing *sinha_jwt_ring_new(void);
SINHA_API void sinha_jwt_ring_free(SinhaJWTKeyRing *ring);
SINHA_API int sinha_jwt_ring_add(SinhaJWTKeyRing *ring, const SinhaJWTKey *key,
                                 int primary, char **out_kid);
SINHA_API int sinha_jwt_ring_add_keyset(SinhaJWTKeyRing *ring, const SinhaJWTKeySet *set,
                                        int primary, char **out_kid);
SINHA_API int sinha_jwt_ring_remove(SinhaJWTKeyRing *ring, const char *kid);
SINHA_API int sinha_jwt_ring_set_primary(SinhaJWTKeyRing *ring, const char *kid);
SINHA_API int sinha_jwt_ring_get(const SinhaJWTKeyRing *ring, const char *kid,
                                 SinhaJWTKey **out_key);
SINHA_API SinhaJWTKey *sinha_jwt_ring_primary(const SinhaJWTKeyRing *ring);
SINHA_API int sinha_jwt_ring_contains(const SinhaJWTKeyRing *ring, const char *kid);
SINHA_API int sinha_jwt_ring_size(const SinhaJWTKeyRing *ring, size_t *out_size);
SINHA_API int sinha_jwt_ring_kids(const SinhaJWTKeyRing *ring, char ***out_kids,
                                  size_t *out_count);
SINHA_API void sinha_jwt_free_string_list(char **items, size_t count);

/* Key sources (KeyLike): a single key, a key ring, Sinhala key text or raw bytes. */
SINHA_API SinhaJWTKeySet *sinha_jwt_keyset_from_key(const SinhaJWTKey *key);
SINHA_API SinhaJWTKeySet *sinha_jwt_keyset_from_ring(SinhaJWTKeyRing *ring);
SINHA_API SinhaJWTKeySet *sinha_jwt_keyset_from_sinha_key(const char *text);
SINHA_API SinhaJWTKeySet *sinha_jwt_keyset_from_bytes(const uint8_t *raw, size_t len);
SINHA_API void sinha_jwt_keyset_free(SinhaJWTKeySet *set);

/* Revocation lists / replay cache. */
SINHA_API SinhaJWTRevocation *sinha_jwt_revocation_new(size_t max_entries);
SINHA_API void sinha_jwt_revocation_free(SinhaJWTRevocation *list);
SINHA_API int sinha_jwt_revocation_revoke(SinhaJWTRevocation *list, const char *ident,
                                          double until);
SINHA_API int sinha_jwt_revocation_consume(SinhaJWTRevocation *list, const char *ident,
                                           double until, int *out_first_use);
SINHA_API int sinha_jwt_revocation_is_revoked(const SinhaJWTRevocation *list,
                                              const char *ident);
SINHA_API size_t sinha_jwt_revocation_purge(SinhaJWTRevocation *list);
SINHA_API size_t sinha_jwt_revocation_size(const SinhaJWTRevocation *list);

/* Token primitives. Options are optional JSON objects (NULL selects defaults).
 * Unknown option keys raise ValidationError. */
SINHA_API char *sinha_jwt_sign_json(const char *payload_json, const SinhaJWTKeySet *key,
                                    const char *options_json);
SINHA_API char *sinha_jwt_sign_bytes(const uint8_t *payload, size_t len,
                                     const SinhaJWTKeySet *key, const char *options_json);
/* Verifies a signed token. On success returns the decoded payload bytes; if
 * `out_header_json` is non-NULL it receives the header JSON. */
SINHA_API int sinha_jwt_verify_signature(const char *token, const SinhaJWTKeySet *key,
                                         const char *options_json,
                                         uint8_t **out_payload, size_t *out_len,
                                         char **out_header_json);
SINHA_API char *sinha_jwt_encrypt_json(const char *payload_json, const SinhaJWTKeySet *key,
                                       const char *options_json);
SINHA_API char *sinha_jwt_encrypt_bytes(const uint8_t *payload, size_t len,
                                        const SinhaJWTKeySet *key, const char *options_json);
/* Decrypts an encrypted token: header JSON is returned and plaintext bytes are
 * written to the out parameters. */
SINHA_API int sinha_jwt_decrypt(const char *token, const SinhaJWTKeySet *key,
                                const char *options_json, char **out_header_json,
                                uint8_t **out_plaintext, size_t *out_plaintext_len);
/* Encodes claims into a signed/encrypted/nested token using EncodeOptions JSON. */
SINHA_API char *sinha_jwt_encode_json(const char *claims_json, const SinhaJWTKeySet *key,
                                      const char *options_json);
/* Verifies and validates a token; returns the claims JSON string. */
SINHA_API char *sinha_jwt_decode_json(const char *token, const SinhaJWTKeySet *key,
                                      const char *options_json);
/* Same as decode but returns a JSON object with kind/header/claims/inner_header. */
SINHA_API char *sinha_jwt_decode_complete_json(const char *token,
                                               const SinhaJWTKeySet *key,
                                               const char *options_json);
/* Unverified inspection JSON. */
SINHA_API char *sinha_jwt_inspect_json(const char *token);
SINHA_API char *sinha_jwt_recode(const char *token, const char *encoding);
SINHA_API char *sinha_jwt_token_type(const char *token);
SINHA_API char *sinha_jwt_extract_bearer(const char *header_value);

/* High-level issuer (SinhaJWT). options_json keys mirror JWTOptions:
 * mode, issuer, audience, leeway, access_ttl, refresh_ttl, family_ttl,
 * algorithm, encoding, encryption_key (Sinhala key text). */
SINHA_API SinhaJWT *sinha_jwt_issuer_new(const SinhaJWTKeySet *key,
                                         const char *options_json);
SINHA_API void sinha_jwt_issuer_free(SinhaJWT *issuer);
/* IssueOptions JSON: ttl, audience (string/array), token_use, not_before,
 * jti (bool or string), headers (object). Returns token string. */
SINHA_API char *sinha_jwt_issuer_issue(SinhaJWT *issuer, const char *subject,
                                       const char *claims_json,
                                       const char *options_json);
/* Returns JSON: {access, refresh, family, access_expires_at, refresh_expires_at}. */
SINHA_API char *sinha_jwt_issuer_issue_pair(SinhaJWT *issuer, const char *subject,
                                            const char *claims_json,
                                            const char *options_json);
/* VerifyOptions JSON: audience, subject, token_use, required, max_age, once,
 * check_revocation, accept. Returns claims JSON. */
SINHA_API char *sinha_jwt_issuer_verify(SinhaJWT *issuer, const char *token,
                                        const char *options_json);
/* Returns a JSON object {kind, header, claims, ...}. */
SINHA_API char *sinha_jwt_issuer_verify_complete(SinhaJWT *issuer, const char *token,
                                                 const char *options_json);
SINHA_API int sinha_jwt_issuer_revoke(SinhaJWT *issuer, const char *token_or_jti,
                                      int family);
SINHA_API char *sinha_jwt_issuer_refresh(SinhaJWT *issuer, const char *refresh_token,
                                         const char *claims_json);
SINHA_API int sinha_jwt_issuer_revoke_family(SinhaJWT *issuer, const char *family);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* SINHA_API_H */
