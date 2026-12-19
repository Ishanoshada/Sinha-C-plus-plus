#include "sinha_api.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++checks;                                                              \
        if (!(cond)) {                                                         \
            ++failures;                                                        \
            fprintf(stderr, "FAIL line %d: %s (error=%s: %s)\n", __LINE__,     \
                    #cond, sinha_last_error_type(), sinha_last_error());       \
        }                                                                      \
    } while (0)

static char *dup_string(const char *text) {
    size_t n = strlen(text);
    char *out = (char *)malloc(n + 1);
    if (!out) exit(2);
    memcpy(out, text, n + 1);
    return out;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void free_json_field_string(const char *json, const char *field, char **out) {
    char pattern[64];
    const char *p;
    const char *start;
    size_t n = 0;
    *out = NULL;
    snprintf(pattern, sizeof(pattern), "\"%s\"", field);
    p = strstr(json, pattern);
    if (!p) return;
    p = strchr(p + strlen(pattern), ':');
    if (!p) return;
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
    if (*p != '"') return;
    ++p;
    start = p;
    while (*p && *p != '"' && *p != '\\') ++p;
    n = (size_t)(p - start);
    *out = (char *)malloc(n + 1);
    if (!*out) exit(2);
    memcpy(*out, start, n);
    (*out)[n] = '\0';
}

static void check_jwt_c_api(void) {
    SinhaJWTKey *key;
    SinhaJWTKeySet *set;
    SinhaJWTKeyRing *ring;
    SinhaJWT *issuer;
    uint8_t raw[32];
    int i;
    char *s = NULL;
    char *s2 = NULL;
    uint8_t *bytes = NULL;
    size_t len = 0;

    for (i = 0; i < 32; ++i) raw[i] = (uint8_t)i;
    key = sinha_jwt_key_from_bytes(raw, sizeof(raw), "k1");
    CHECK(key != NULL);
    s = sinha_jwt_key_fingerprint(key);
    CHECK(s != NULL && strlen(s) > 0);
    sinha_free(s);
    s = NULL;
    s = sinha_jwt_key_id(key);
    CHECK(s != NULL && strcmp(s, "k1") == 0);
    sinha_free(s);
    s = NULL;
    s = sinha_jwt_key_to_sinha_key(key, 11);
    CHECK(s != NULL);
    if (s) {
        SinhaJWTKey *roundtrip = sinha_jwt_key_from_sinha_key(s, "k1");
        char *fp1 = sinha_jwt_key_fingerprint(key);
        char *fp2 = roundtrip ? sinha_jwt_key_fingerprint(roundtrip) : NULL;
        CHECK(roundtrip != NULL && fp1 && fp2 && strcmp(fp1, fp2) == 0);
        sinha_free(fp1);
        sinha_free(fp2);
        sinha_jwt_key_free(roundtrip);
        sinha_free(s);
    }
    s = NULL;

    set = sinha_jwt_keyset_from_key(key);
    CHECK(set != NULL);
    s = sinha_jwt_sign_json("{\"role\":\"admin\",\"n\":1}", set,
                            "{\"alg\":\"SMAC144\",\"encoding\":\"b64\"}");
    CHECK(s != NULL && s[0] != '\0');
    if (s) {
        char *tok = dup_string(s);
        char *header = NULL;
        CHECK(sinha_jwt_verify_signature(tok, set, "{\"algorithms\":[\"SMAC144\"]}",
                                         &bytes, &len, &header) == 0);
        CHECK(bytes != NULL && len == strlen("{\"role\":\"admin\",\"n\":1}") &&
              memcmp(bytes, "{\"role\":\"admin\",\"n\":1}", len) == 0);
        sinha_free_bytes(bytes);
        bytes = NULL;
        CHECK(header != NULL && strstr(header, "SMAC144") != NULL);
        sinha_free(header);
        CHECK(sinha_jwt_verify_signature(tok, set, "{\"algorithms\":[\"SMAC240\"]}",
                                         &bytes, &len, NULL) == -1);
        CHECK(sinha_last_error_code() == SINHA_ERR_JWT);
        sinha_free(tok);
        sinha_free(s);
    }
    s = NULL;

    /* encode/decode */
    s = sinha_jwt_encode_json(
        "{\"role\":\"admin\"}", set,
        "{\"expires_in\":\"15m\",\"issuer\":\"api\",\"audience\":\"web\","
        "\"subject\":\"u1\",\"now\":1700000000,\"encoding\":\"b64\"}");
    CHECK(s != NULL);
    if (s) {
        s2 = sinha_jwt_decode_json(s, set,
            "{\"now\":1700000005,\"issuer\":\"api\",\"audience\":\"web\","
            "\"subject\":\"u1\",\"require_exp\":true}");
        CHECK(s2 != NULL && strstr(s2, "\"sub\":\"u1\"") != NULL &&
              strstr(s2, "\"iss\":\"api\"") != NULL);
        sinha_free(s2);
        s2 = NULL;
        s2 = sinha_jwt_inspect_json(s);
        CHECK(s2 != NULL && strstr(s2, "\"verified\":false") != NULL);
        sinha_free(s2);
        s2 = NULL;
        CHECK(sinha_jwt_decode_json(s, set,
            "{\"now\":1700001000,\"require_exp\":true}") == NULL);
        CHECK(sinha_last_error_code() == SINHA_ERR_JWT);
        sinha_free(s);
    }
    s = NULL;

    /* encrypt/decrypt */
    s = sinha_jwt_encrypt_json("{\"secret\":\"x\"}", set, "{\"encoding\":\"b64\"}");
    CHECK(s != NULL);
    if (s) {
        char *header = NULL;
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        CHECK(sinha_jwt_decrypt(s, set, NULL, &header, &plain, &plain_len) == 0);
        CHECK(header != NULL && strstr(header, "\"alg\":\"dir\"") != NULL);
        CHECK(plain != NULL && plain_len == strlen("{\"secret\":\"x\"}") &&
              memcmp(plain, "{\"secret\":\"x\"}", plain_len) == 0);
        sinha_free(header);
        sinha_free_bytes(plain);
        sinha_free(s);
    }
    s = NULL;

    /* recode and bearer */
    s = sinha_jwt_encode_json("{}", set,
        "{\"expires_in\":\"1h\",\"now\":1700000000,\"encoding\":\"b64\"}");
    if (s) {
        s2 = sinha_jwt_recode(s, "sinhala");
        CHECK(s2 != NULL);
        if (s2) {
            char *back = sinha_jwt_recode(s2, "b64");
            char *bearer_header = (char *)malloc(strlen(s) + 8);
            char *extracted;
            if (!bearer_header) exit(2);
            strcpy(bearer_header, "Bearer ");
            strcat(bearer_header, s);
            extracted = sinha_jwt_extract_bearer(bearer_header);
            CHECK(extracted != NULL && strcmp(extracted, s) == 0);
            sinha_free(extracted);
            free(bearer_header);
            CHECK(back != NULL && strcmp(back, s) == 0);
            sinha_free(back);
            sinha_free(s2);
        }
        sinha_free(s);
    }
    s = NULL;

    /* ring */
    ring = sinha_jwt_ring_new();
    CHECK(ring != NULL);
    {
        SinhaJWTKey *key2 = sinha_jwt_key_from_bytes(raw, sizeof(raw), "k2");
        char *kid = NULL;
        size_t count = 0;
        char **kids = NULL;
        SinhaJWTKey *got = NULL;
        CHECK(sinha_jwt_ring_add(ring, key, 0, &kid) == 0 && kid && strcmp(kid, "k1") == 0);
        sinha_free(kid);
        kid = NULL;
        CHECK(sinha_jwt_ring_add(ring, key2, 1, &kid) == 0 && kid && strcmp(kid, "k2") == 0);
        sinha_free(kid);
        CHECK(sinha_jwt_ring_size(ring, &count) == 0 && count == 2);
        CHECK(sinha_jwt_ring_kids(ring, &kids, &count) == 0 && count == 2);
        sinha_jwt_free_string_list(kids, count);
        CHECK(sinha_jwt_ring_get(ring, "k1", &got) == 0 && got != NULL);
        if (got) {
            s = sinha_jwt_key_id(got);
            CHECK(s != NULL && strcmp(s, "k1") == 0);
            sinha_free(s);
            s = NULL;
            sinha_jwt_key_free(got);
        }
        CHECK(sinha_jwt_ring_contains(ring, "k1") == 1);
        CHECK(sinha_jwt_ring_contains(ring, "nope") == 0);
        CHECK(sinha_jwt_ring_set_primary(ring, "k1") == 0);
        got = sinha_jwt_ring_primary(ring);
        CHECK(got != NULL);
        if (got) {
            s = sinha_jwt_key_id(got);
            CHECK(s != NULL && strcmp(s, "k1") == 0);
            sinha_free(s);
            s = NULL;
            sinha_jwt_key_free(got);
        }
        CHECK(sinha_jwt_ring_remove(ring, "k2") == 0);
        sinha_jwt_key_free(key2);
    }
    {
        SinhaJWTKeySet *ring_set = sinha_jwt_keyset_from_ring(ring);
        CHECK(ring_set != NULL);
        if (ring_set) {
            /* Signing with a ring uses its primary key. */
            s = sinha_jwt_sign_json("{\"a\":1}", ring_set, "{\"encoding\":\"b64\"}");
            CHECK(s != NULL);
            sinha_free(s);
            s = NULL;
            sinha_jwt_keyset_free(ring_set);
        }
    }
    sinha_jwt_ring_free(ring);

    /* revocation */
    {
        SinhaJWTRevocation *rev = sinha_jwt_revocation_new(100);
        int first = 0;
        double nan_value = NAN;
        CHECK(rev != NULL);
        CHECK(sinha_jwt_revocation_is_revoked(rev, "a") == 0);
        CHECK(sinha_jwt_revocation_consume(rev, "a", nan_value, &first) == 0 && first == 1);
        CHECK(sinha_jwt_revocation_consume(rev, "a", nan_value, &first) == 0 && first == 0);
        CHECK(sinha_jwt_revocation_is_revoked(rev, "a") == 1);
        CHECK(sinha_jwt_revocation_revoke(rev, "b", 1.0e12) == 0);
        CHECK(sinha_jwt_revocation_size(rev) >= 2);
        (void)sinha_jwt_revocation_purge(rev);
        sinha_jwt_revocation_free(rev);
    }

    /* issuer */
    issuer = sinha_jwt_issuer_new(
        set, "{\"issuer\":\"api\",\"audience\":\"web\",\"now\":1700000000,"
             "\"access_ttl\":\"15m\",\"refresh_ttl\":\"7d\",\"encoding\":\"b64\"}");
    CHECK(issuer != NULL);
    if (issuer) {
        char *tok;
        char *pair;
        char *claims;
        tok = sinha_jwt_issuer_issue(issuer, "user-42", "{\"role\":\"admin\"}", NULL);
        CHECK(tok != NULL);
        if (tok) {
            claims = sinha_jwt_issuer_verify(issuer, tok, "{\"subject\":\"user-42\"}");
            CHECK(claims != NULL && strstr(claims, "\"sub\":\"user-42\"") != NULL &&
                  strstr(claims, "\"iss\":\"api\"") != NULL);
            sinha_free(claims);
            claims = NULL;
            claims = sinha_jwt_issuer_verify_complete(issuer, tok, "{\"subject\":\"user-42\"}");
            CHECK(claims != NULL && strstr(claims, "\"kind\":\"signed\"") != NULL);
            sinha_free(claims);
            claims = NULL;
            CHECK(sinha_jwt_issuer_revoke(issuer, tok, 0) == 0);
            CHECK(sinha_jwt_issuer_verify(issuer, tok, NULL) == NULL);
            CHECK(sinha_last_error_code() == SINHA_ERR_JWT);
            sinha_free(tok);
        }
        pair = sinha_jwt_issuer_issue_pair(issuer, "user-7", "{}", "{\"family\":\"fam-1\"}");
        CHECK(pair != NULL && strstr(pair, "fam-1") != NULL);
        if (pair) {
            char *refresh = NULL;
            free_json_field_string(pair, "refresh", &refresh);
            CHECK(refresh != NULL);
            if (refresh) {
                claims = sinha_jwt_issuer_verify(issuer, refresh,
                                                 "{\"token_use\":\"refresh\"}");
                CHECK(claims != NULL && strstr(claims, "\"use\":\"refresh\"") != NULL);
                sinha_free(claims);
                claims = NULL;
                claims = sinha_jwt_issuer_refresh(issuer, refresh, "{}");
                CHECK(claims != NULL && strstr(claims, "\"access\"") != NULL &&
                      strstr(claims, "\"refresh\"") != NULL);
                sinha_free(claims);
                claims = NULL;
                CHECK(sinha_jwt_issuer_refresh(issuer, refresh, "{}") == NULL);
                CHECK(sinha_last_error_code() == SINHA_ERR_JWT);
                free(refresh);
            }
            sinha_free(pair);
        }
        sinha_jwt_issuer_free(issuer);
    }
    sinha_jwt_keyset_free(set);
    sinha_jwt_key_free(key);
}

static void check_hostile_c_api(void) {
    uint8_t buf[64];
    uint8_t raw[32];
    uint8_t *bytes = NULL;
    size_t len = 0;
    char *s = NULL;
    char *s2 = NULL;
    SinhaJWTKey *key;
    SinhaJWTKeySet *set;
    SinhaJWTKeyRing *ring;
    char *token;
    char **kids = NULL;
    int i;

    for (i = 0; i < 32; ++i) raw[i] = (uint8_t)(i + 1);

    CHECK(sinha_random_bytes(NULL, 1) == -1);
    CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);
    CHECK(sinha_random_bytes(buf, 0) == 0);
    CHECK(sinha_random_bytes(buf, (size_t)-1) == -1);
    CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);

    CHECK(sinha_xof(NULL, 1, buf, 16, 8) == -1);
    CHECK(sinha_xof((const uint8_t *)"a", 1, NULL, 16, 8) == -1);
    CHECK(sinha_xof((const uint8_t *)"a", 1, buf, (size_t)-1, 8) == -1);
    CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);

    CHECK(sinha_parse_key("bad", NULL) == -1);
    CHECK(sinha_parse_key(NULL, buf) == -1);
    CHECK(sinha_from_letters(NULL, &bytes, &len) == -1);
    CHECK(bytes == NULL && len == 0);
    CHECK(sinha_from_letters("", NULL, &len) == -1);
    CHECK(sinha_from_letters("", &bytes, NULL) == -1);
    CHECK(sinha_correct_check("abc", NULL, NULL) == -1);
    s = (char *)(uintptr_t)1;
    s2 = (char *)(uintptr_t)1;
    CHECK(sinha_correct_check(NULL, &s, &s2) == -1);
    CHECK(s == NULL && s2 == NULL);

    CHECK(sinha_hash(NULL, 1, 43, 0, 1) == NULL);
    CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);
    CHECK(sinha_hash_text("abc", -1, 0) == NULL);
    s = sinha_hash_text("abc", 0, 0);
    CHECK(s != NULL && s[0] == '\0');
    if (s) sinha_free(s);
    s = NULL;
    s = sinha_hash((const uint8_t *)"abc", 3, 43, 0, 1);
    CHECK(s != NULL);
    sinha_free(s);
    s = NULL;
    CHECK(sinha_to_letters(NULL, 3) == NULL);
    CHECK(sinha_to_letters(buf, (size_t)-3) == NULL);
    CHECK(sinha_mac(NULL, 1, NULL, 1, 22) == NULL);
    CHECK(sinha_mac((const uint8_t *)"k", (size_t)-1, NULL, 0, 22) == NULL);
    CHECK(sinha_generate_passphrase(0, 0) == NULL);
    CHECK(sinha_generate_passphrase(2147483647, 1) == NULL);
    CHECK(sinha_crack_time(NAN, 1.0) == NULL);
    CHECK(sinha_crack_time(0.0, 0.0) == NULL);

    CHECK(sinha_roll_base(NULL) == 0);
    CHECK(sinha_roll_hash_text(NULL, "x") == 0);
    CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);
    CHECK(sinha_roll_bucket_text(NULL, "x", 10) == -1);
    CHECK(sinha_roll_from_bytes(NULL, 1, 1) == NULL);
    CHECK(sinha_roll_from_bytes(raw, (size_t)-1, 1) == NULL);

    CHECK(sinha_kdf_romix((const uint8_t *)"pw", 2, (const uint8_t *)"salt", 4, 64, 1, buf) == -1);
    CHECK(sinha_kdf_romix((const uint8_t *)"pw", (size_t)-1, NULL, 0, 8, 1, buf) == -1);
    CHECK(sinha_kdf_romix(NULL, 1, NULL, 0, 8, 1, buf) == -1);
    CHECK(sinha_kdf_romix((const uint8_t *)"pw", 2, NULL, 0, 8, 1, NULL) == -1);

    /* Handles validate NULL arguments and pre-clear outputs transactionally. */
    ring = sinha_jwt_ring_new();
    CHECK(ring != NULL);
    s = (char *)(uintptr_t)1;
    CHECK(sinha_jwt_ring_add(ring, NULL, 0, &s) == -1);
    CHECK(s == NULL);
    len = 123;
    kids = (char **)(uintptr_t)1;
    CHECK(sinha_jwt_ring_kids(NULL, &kids, &len) == -1);
    CHECK(kids == NULL && len == 0);
    CHECK(sinha_jwt_ring_get(ring, "k", NULL) == -1);
    CHECK(sinha_jwt_ring_get(NULL, "k", NULL) == -1);
    CHECK(sinha_jwt_ring_primary(NULL) == NULL);
    CHECK(sinha_jwt_ring_add(NULL, NULL, 0, NULL) == -1);
    sinha_jwt_ring_free(ring);

    CHECK(sinha_jwt_key_from_bytes(NULL, 1, NULL) == NULL);
    CHECK(sinha_jwt_key_from_bytes(raw, (size_t)-1, NULL) == NULL);
    CHECK(sinha_jwt_key_from_sinha_key(NULL, NULL) == NULL);
    CHECK(sinha_jwt_key_from_password(NULL, raw, 16, 8, 1, NULL, 1) == NULL);
    CHECK(sinha_jwt_key_from_password("pw", raw, (size_t)-1, 8, 1, NULL, 1) == NULL);
    CHECK(sinha_jwt_keyset_from_bytes(raw, (size_t)-1) == NULL);
    CHECK(sinha_jwt_keyset_from_bytes(NULL, 1) == NULL);

    /* Oversized JSON option values must fail cleanly, not overflow. */
    key = sinha_jwt_key_from_bytes(raw, sizeof(raw), "hk");
    CHECK(key != NULL);
    set = sinha_jwt_keyset_from_key(key);
    CHECK(set != NULL);
    CHECK(sinha_jwt_sign_bytes(raw, (size_t)-1, set, NULL) == NULL);
    s = sinha_jwt_sign_json("{\"a\":1}", set, "{\"encoding\":\"b64\"}");
    CHECK(s != NULL);
    if (s) {
        token = dup_string(s);
        bytes = (uint8_t *)(uintptr_t)1;
        len = 123;
        s2 = (char *)(uintptr_t)1;
        CHECK(sinha_jwt_verify_signature("bad token", set, NULL, &bytes, &len, &s2) == -1);
        CHECK(bytes == NULL && len == 0 && s2 == NULL);
        bytes = (uint8_t *)(uintptr_t)1;
        len = 123;
        s2 = (char *)(uintptr_t)1;
        CHECK(sinha_jwt_decrypt("bad token", set, NULL, &s2, &bytes, &len) == -1);
        CHECK(s2 == NULL && bytes == NULL && len == 0);
        CHECK(sinha_jwt_verify_signature(token, set, NULL, NULL, &len, NULL) == -1);
        CHECK(sinha_jwt_verify_signature(token, set, NULL, &bytes, NULL, NULL) == -1);
        CHECK(sinha_jwt_decode_json(token, set, "{\"max_size\":1e300}") == NULL);
        CHECK(sinha_jwt_decode_json(token, set, "{\"max_size\":-1}") == NULL);
        CHECK(sinha_jwt_encode_json("{}", set, "{\"mode\":\"bogus\"}") == NULL);
        CHECK(sinha_jwt_encode_json("{\"a\":1,\"a\":2}", set, NULL) == NULL);
        sinha_free(token);
        sinha_free(s);
    }
    sinha_jwt_keyset_free(set);
    sinha_jwt_key_free(key);

    /* Token parsing rejects malformed tokens without leaking outputs. */
    CHECK(sinha_jwt_token_type(NULL) == NULL);
    CHECK(sinha_jwt_inspect_json("not-a-token") == NULL);
    CHECK(sinha_jwt_extract_bearer("Bearer") == NULL);
    CHECK(sinha_jwt_recode("not-a-token", "b64") == NULL);
    CHECK(sinha_jwt_issuer_new(NULL, NULL) == NULL);
}

int main(void) {
    uint8_t out[128];
    char *s = NULL;
    char *s2 = NULL;
    uint8_t *bytes = NULL;
    size_t len = 0;

    CHECK(strcmp(sinha_version(), "1.2.0") == 0);
    CHECK(sinha_last_error()[0] == '\0');

    CHECK(sinha_self_test(0, &s) == 0);
    CHECK(s != NULL && strstr(s, "self-test") != NULL);
    sinha_free(s);
    s = NULL;

    /* Core / random */
    memset(out, 0, 32);
    CHECK(sinha_random_bytes(out, 16) == 0);
    CHECK(sinha_random_bytes(out + 16, 16) == 0);
    CHECK(memcmp(out, out + 16, 16) != 0);
    CHECK(sinha_constant_time_equal(out, 16, out, 16) == 1);
    CHECK(sinha_constant_time_equal(out, 16, out + 16, 16) == 0);

    /* Encoding + checks */
    s = sinha_generate_key(11);
    CHECK(s != NULL && strlen(s) > 44);
    {
        char *keytext = dup_string(s);
        sinha_free(s);
        s = NULL;
        CHECK(sinha_parse_key(keytext, out) == 0);
        CHECK(sinha_to_letters(out, 32) == NULL); /* length must be a multiple of 3 */
        CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);
        {
            uint8_t three[3] = {1, 2, 3};
            char *letters = sinha_to_letters(three, 3);
            CHECK(letters != NULL);
            if (letters) {
                CHECK(sinha_from_letters(letters, &bytes, &len) == 0 &&
                      len == 3 && bytes[0] == 1 && bytes[2] == 3);
                sinha_free_bytes(bytes);
                bytes = NULL;
                s2 = sinha_with_check(letters);
                CHECK(s2 != NULL);
                if (s2) {
                    char *fixed = NULL;
                    char *status = NULL;
                    CHECK(sinha_verify_check(s2) == 1);
                    CHECK(sinha_correct_check(s2, &fixed, &status) == 0);
                    CHECK(fixed != NULL && status != NULL && strcmp(status, "ok") == 0);
                    sinha_free(fixed);
                    sinha_free(status);
                    sinha_free(s2);
                }
                s2 = sinha_check_letters(letters);
                CHECK(s2 != NULL);
                sinha_free(s2);
                sinha_free(letters);
            }
        }
        s = sinha_group_text(keytext, 8);
        CHECK(s != NULL);
        sinha_free(s);
        s = NULL;
        sinha_free(keytext);
    }

    /* Hashing / MAC / XOF */
    {
        char *h1 = sinha_hash_text("abc", 43, 0);
        char *h2 = sinha_hash((const uint8_t *)"abc", 3, 43, 0, 1);
        CHECK(h1 != NULL && h2 != NULL && strcmp(h1, h2) == 0);
        sinha_free(h1);
        sinha_free(h2);
        h1 = sinha_fingerprint_text("abc", 8);
        CHECK(h1 != NULL);
        sinha_free(h1);
    }
    s = sinha_mac_text("key", "hello", 22);
    CHECK(s != NULL);
    if (s) {
        CHECK(sinha_mac_verify_text("key", "hello", s, 22) == 1);
        CHECK(sinha_mac_verify_text("key", "hell0", s, 22) == 0);
        sinha_free(s);
    }
    s = NULL;
    s = sinha_fingerprint((const uint8_t *)"abc", 3, 8);
    CHECK(s != NULL);
    sinha_free(s);
    s = NULL;

    /* XOF KAT */
    {
        uint8_t in[37];
        char hexbuf[141];
        size_t i;
        memset(in, 'x', sizeof(in));
        CHECK(sinha_xof(in, sizeof(in), out, 70, 12) == 0);
        for (i = 0; i < 70; ++i) sprintf(hexbuf + i * 2, "%02x", out[i]);
        hexbuf[140] = '\0';
        CHECK(strcmp(hexbuf,
            "22ba67309e1ef67e14144a9f60887c2af12dfd4b370ae93d1e0c8191a6bd347d"
            "1b4ce9798d86e4ec1cab23b99824ca6939f71d72fb355f8ce87101ed2f62e48e"
            "2f876a182de3") == 0);
    }

    /* Rolling hash */
    {
        SinhaRoll *roll = sinha_roll_from_text("fixed", 1);
        CHECK(roll != NULL);
        if (roll) {
            CHECK(sinha_roll_base(roll) == 870279889253966166ULL);
            CHECK(sinha_roll_hash_text(roll, "item") == 2305448086213848279ULL);
            CHECK(sinha_roll_bucket_text(roll, "item", 128) == 29);
            CHECK(sinha_roll_bucket_of(2305448086213848279ULL, 128) == 29);
            sinha_roll_free(roll);
        }
    }

    /* KDF KAT */
    {
        uint8_t expected[32];
        const char *hex =
            "aa72671286b4d3a7728ff69308ecabe28280fc8155229257d0289a1eda9c5d8f";
        size_t i;
        for (i = 0; i < 32; ++i)
            expected[i] = (uint8_t)((hexval(hex[i * 2]) << 4) | hexval(hex[i * 2 + 1]));
        {
            uint8_t salt[16];
            for (i = 0; i < 16; ++i) salt[i] = (uint8_t)i;
            CHECK(sinha_kdf_romix((const uint8_t *)"password", 8, salt, 16, 8, 2, out) == 0);
        }
        CHECK(memcmp(out, expected, 32) == 0);
        CHECK(sinha_password_entropy("password") > 0.0);
        s = sinha_generate_passphrase(128, 3);
        CHECK(s != NULL);
        sinha_free(s);
        s = NULL;
        s = sinha_crack_time(128.0, 1e10);
        CHECK(s != NULL);
        sinha_free(s);
        s = NULL;
    }

    /* Cipher */
    {
        SinhaCipherConfig cfg;
        SinhaCipherConfig wrong_cfg;
        SinhaCipher *cipher;
        SinhaCipher *wrong_cipher;
        char *key = sinha_generate_key(11);
        char *key2 = sinha_generate_key(11);
        char *token = NULL;
        char *plain = NULL;
        memset(&cfg, 0, sizeof(cfg));
        cfg.key = key;
        cfg.group = 8;
        cipher = sinha_cipher_new(&cfg);
        CHECK(cipher != NULL);
        if (cipher) {
            CHECK(sinha_cipher_encrypt_text(cipher, "hello api", 8, &token) == 0);
            CHECK(token != NULL);
            if (token) {
                CHECK(sinha_cipher_decrypt_text(cipher, token, &plain) == 0);
                CHECK(plain != NULL && strcmp(plain, "hello api") == 0);
                sinha_free(plain);
                plain = NULL;

                memset(&wrong_cfg, 0, sizeof(wrong_cfg));
                wrong_cfg.key = key2;
                wrong_cipher = sinha_cipher_new(&wrong_cfg);
                CHECK(wrong_cipher != NULL);
                if (wrong_cipher) {
                    CHECK(sinha_cipher_decrypt_text(wrong_cipher, token, &plain) == -1);
                    CHECK(plain == NULL);
                    CHECK(sinha_last_error_code() != SINHA_OK);
                    sinha_cipher_free(wrong_cipher);
                }

                /* Corrupting the wire text must fail. */
                {
                    size_t tlen = strlen(token);
                    if (tlen > 0) token[tlen - 1] = (token[tlen - 1] == 'a') ? 'b' : 'a';
                    CHECK(sinha_cipher_decrypt_text(cipher, token, &plain) == -1);
                    CHECK(plain == NULL);
                    CHECK(sinha_last_error_code() != SINHA_OK);
                }
                sinha_free(token);
            }
            CHECK(sinha_cipher_encrypt_bytes(cipher, (const uint8_t *)"\x00\x01\xff", 3, 8, &token) == 0);
            if (token) {
                CHECK(sinha_cipher_decrypt_bytes(cipher, token, &bytes, &len) == 0);
                CHECK(bytes != NULL && len == 3 && bytes[0] == 0 && bytes[1] == 1 && bytes[2] == 0xff);
                sinha_free_bytes(bytes);
                bytes = NULL;
                sinha_free(token);
            }
            sinha_cipher_free(cipher);
        }
        sinha_free(key);
        sinha_free(key2);
    }

    /* RSA */
    {
        SinhaPrivateKey *prv;
        SinhaPublicKey *pub;
        char *pub_text;
        char *priv_text;
        char *sig = NULL;
        char *ct = NULL;
        char *pt = NULL;
        size_t bits = 0;
        SinhaExportPrivateConfig ecfg;
        SinhaImportPrivateConfig icfg;

        CHECK(sinha_rsa_generate(1024, 0) == NULL); /* rejected without unsafe_small */
        CHECK(sinha_last_error_code() == SINHA_ERR_INVALID_ARGUMENT);
        prv = sinha_rsa_generate(1024, 1);
        CHECK(prv != NULL);
        if (prv) {
            pub = sinha_rsa_public_from_private(prv);
            CHECK(pub != NULL);
            CHECK(sinha_rsa_bits(pub, &bits) == 0 && bits == 1024);
            pub_text = sinha_rsa_export_public(pub, 8);
            CHECK(pub_text != NULL);
            s = sinha_rsa_fingerprint(pub, 16, 4);
            CHECK(s != NULL);
            sinha_free(s);
            s = NULL;
            CHECK(sinha_rsa_sign_text(prv, "message", 8, &sig) == 0 && sig != NULL);
            CHECK(sinha_rsa_verify_text(pub, "message", sig) == 1);
            CHECK(sinha_rsa_verify_text(pub, "other", sig) == 0);
            CHECK(sinha_rsa_encrypt_text(pub, "secret text", 8, &ct) == 0 && ct != NULL);
            CHECK(sinha_rsa_decrypt_text(prv, ct, &pt) == 0 && pt != NULL &&
                  strcmp(pt, "secret text") == 0);
            sinha_free(pt);
            pt = NULL;
            sinha_free(sig);
            sig = NULL;
            sinha_free(ct);
            ct = NULL;

            /* Sealed private key roundtrip (scrypt low logn for test speed). */
            memset(&ecfg, 0, sizeof(ecfg));
            ecfg.scrypt_logn = 15;
            ecfg.allow_weak = 1;
            priv_text = sinha_rsa_export_private(prv, "Strong-API-Passphrase-2026!", &ecfg);
            CHECK(priv_text != NULL);
            if (priv_text) {
                SinhaPrivateKey *prv2;
                memset(&icfg, 0, sizeof(icfg));
                prv2 = sinha_rsa_import_private(priv_text, "Strong-API-Passphrase-2026!", &icfg);
                CHECK(prv2 != NULL);
                if (prv2) {
                    CHECK(sinha_rsa_sign_text(prv2, "message", 8, &sig) == 0);
                    CHECK(sinha_rsa_verify_text(pub, "message", sig) == 1);
                    sinha_free(sig);
                    sig = NULL;
                    sinha_rsa_private_free(prv2);
                }
                CHECK(sinha_rsa_import_private(priv_text, "wrong password", &icfg) == NULL);
                sinha_free(priv_text);
            }
            /* Public import roundtrip */
            {
                SinhaPublicKey *pub2 = sinha_rsa_import_public(pub_text);
                CHECK(pub2 != NULL);
                if (pub2) {
                    char *pub_text2 = sinha_rsa_export_public(pub2, 8);
                    CHECK(pub_text2 != NULL && strcmp(pub_text2, pub_text) == 0);
                    sinha_free(pub_text2);
                    sinha_rsa_public_free(pub2);
                }
            }
            sinha_free(pub_text);
            sinha_rsa_public_free(pub);
            sinha_rsa_private_free(prv);
        }
    }

    check_jwt_c_api();
    check_hostile_c_api();

    if (failures == 0) printf("C API: %d/%d checks passed\n", checks, checks);
    else printf("C API: %d/%d checks passed (%d failed)\n", checks - failures, checks, failures);
    return failures == 0 ? 0 : 1;
}
