#include "xcoin_crypto.h"

#include <string.h>

static int fail(const char *message) {
    unsigned int code = 2u;
    while (*message != '\0') {
        code = ((code * 31u) + (unsigned char)*message) & 255u;
        ++message;
    }
    return (int)(code == 0u ? 1u : code);
}

static int bytes_equal_hex(const uint8_t *bytes,
                           size_t bytes_len,
                           const char *hex) {
    char actual[4096];
    size_t actual_len = 0;
    if (xcoin_crypto_hex_encode(bytes,
                                 bytes_len,
                                 actual,
                                 sizeof(actual),
                                 &actual_len) != XCOIN_CRYPTO_OK) {
        return 0;
    }
    return strlen(hex) == actual_len &&
           memcmp(hex, actual, actual_len) == 0;
}

int main(void) {
    uint8_t ab_seed[XCOIN_CRYPTO_SEED_GENERATED_BYTES];
    uint8_t index0[XCOIN_CRYPTO_INDEX_SHORT_BYTES] = {0, 0, 0, 0};
    uint8_t index101[XCOIN_CRYPTO_INDEX_SHORT_BYTES] = {101, 0, 0, 0};
    xcoin_crypto_addresses addresses0;
    xcoin_crypto_addresses addresses101;
    xcoin_crypto_mldsa_keypair keypair;
    uint8_t pq_hash[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t message[65];
    uint8_t signature[XCOIN_CRYPTO_ML_DSA_SIGNATURE_BYTES];
    size_t signature_len = 0;
    uint8_t public_from_secret[XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES];
    uint8_t script[34];
    size_t script_len = 0;
    uint8_t slh_seed[XCOIN_CRYPTO_SLH_DSA_SEED_BYTES];
    uint8_t slh_public[XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES];
    uint8_t child[XCOIN_CRYPTO_HASH_BYTES];
    char seed_hex[XCOIN_CRYPTO_SEED_GENERATED_BYTES * 2u + 1u];
    size_t seed_hex_len = 0;
    size_t i;

    memset(ab_seed, 0xab, sizeof(ab_seed));
    memset(message, 0x41, sizeof(message));

    if (xcoin_crypto_seed_validate(ab_seed, sizeof(ab_seed)) != XCOIN_CRYPTO_OK) {
        return fail("valid seed rejected");
    }
    if (xcoin_crypto_seed_validate(ab_seed, 31) !=
        XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH) {
        return fail("31-byte seed accepted");
    }
    if (xcoin_crypto_derive_child_seed(ab_seed,
                                       sizeof(ab_seed),
                                       index0,
                                       sizeof(index0),
                                       child) != XCOIN_CRYPTO_OK) {
        return fail("child seed derivation failed");
    }
    {
        const uint8_t expected_child[32] = {
            0xfa, 0x92, 0x3c, 0x91, 0xd0, 0x98, 0xad, 0x07,
            0xad, 0x7e, 0xd1, 0xee, 0xd5, 0x49, 0x0d, 0x28,
            0x55, 0x53, 0x55, 0xde, 0x3a, 0x2c, 0x9a, 0x79,
            0xd7, 0xa1, 0xa3, 0x32, 0x80, 0x63, 0x79, 0x3b
        };
        for (i = 0; i < sizeof(expected_child); ++i) {
            if (child[i] != expected_child[i]) {
                return (int)(200u + i);
            }
        }
    }
    if (xcoin_crypto_seed_to_hex(ab_seed,
                                 sizeof(ab_seed),
                                 seed_hex,
                                 sizeof(seed_hex),
                                 &seed_hex_len) != XCOIN_CRYPTO_OK) {
        return fail("seed hex encoding failed");
    }
    for (i = 0; i < sizeof(seed_hex) - 1u; ++i) {
        if (seed_hex[i] != 'a' && seed_hex[i] != 'b') {
            return fail("ab seed hex encoding mismatch");
        }
    }

    if (xcoin_crypto_mldsa_keypair_from_index(ab_seed,
                                              sizeof(ab_seed),
                                              index0,
                                              sizeof(index0),
                                              &keypair) != XCOIN_CRYPTO_OK) {
        return fail("index 0 key generation failed");
    }
    if (xcoin_crypto_mldsa_public_key_hash(keypair.public_key,
                                           sizeof(keypair.public_key),
                                           pq_hash) != XCOIN_CRYPTO_OK) {
        return fail("public-key hash failed");
    }
    if (!bytes_equal_hex(pq_hash,
                         sizeof(pq_hash),
                         "fcea23e9ca6da8154a8b7ab59d6671f94492d594c73a8eeeb3bb29f03e1e4097")) {
        return fail("public-key hash vector mismatch");
    }

    if (xcoin_crypto_mldsa_secret_to_public(keypair.secret_key,
                                            sizeof(keypair.secret_key),
                                            public_from_secret,
                                            sizeof(public_from_secret)) !=
        XCOIN_CRYPTO_OK) {
        return fail("secret-to-public conversion failed");
    }
    if (memcmp(public_from_secret,
               keypair.public_key,
               sizeof(public_from_secret)) != 0) {
        return fail("secret-to-public public key mismatch");
    }

    if (xcoin_crypto_derive_addresses(ab_seed,
                                      sizeof(ab_seed),
                                      index0,
                                      sizeof(index0),
                                      XCOIN_CRYPTO_NETWORK_MAINNET,
                                      &addresses0) != XCOIN_CRYPTO_OK) {
        return fail("index 0 address derivation failed");
    }
    if (strcmp(addresses0.two_leaf_address,
               "xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m") != 0) {
        return fail("two-leaf address vector mismatch");
    }
    if (strcmp(addresses0.carried_address,
               "xpa1rd4h98usyqp6ezdpm5dnxn3ku3xe9asmagmhvwwp8faauhlquvmqqdzf205") != 0) {
        return fail("carried address vector mismatch");
    }
    if (strcmp(addresses0.identity,
               "xid1ln4z86w2dk5p2j5t026e6en3l9zf94v5cuagam4nhv5lq0s7gztszr7sfj") != 0) {
        return fail("identity address vector mismatch");
    }
    if (!bytes_equal_hex(addresses0.two_leaf_program,
                         sizeof(addresses0.two_leaf_program),
                         "5f26280ed5567edd3afffe4598d23c01d05ca2b059ce2f967109f5687919052b")) {
        return fail("two-leaf program vector mismatch");
    }

    if (xcoin_crypto_derive_addresses(ab_seed,
                                      sizeof(ab_seed),
                                      index101,
                                      sizeof(index101),
                                      XCOIN_CRYPTO_NETWORK_MAINNET,
                                      &addresses101) != XCOIN_CRYPTO_OK) {
        return fail("index 101 address derivation failed");
    }
    if (strcmp(addresses101.two_leaf_address,
               "xpa1rc7y8qn4325gp2leq9kr8ywq749fk0kppa0dyyzddxs44ldfhzh9qkndd5r") != 0) {
        return fail("index 101 two-leaf address vector mismatch");
    }
    if (strcmp(addresses101.carried_address,
               "xpa1rvmwnky8e5nc7zpdndydws88npq400j4a9cxe7nyh35fw9nekpk8snyc8zr") != 0) {
        return fail("index 101 carried address vector mismatch");
    }

    if (xcoin_crypto_address_to_script_pubkey(addresses0.two_leaf_address,
                                              XCOIN_CRYPTO_NETWORK_MAINNET,
                                              script,
                                              sizeof(script),
                                              &script_len) != XCOIN_CRYPTO_OK) {
        return fail("address-to-script conversion failed");
    }
    if (script_len != 34 ||
        script[0] != 0x53 ||
        script[1] != 0x20 ||
        memcmp(script + 2,
               addresses0.two_leaf_program,
               sizeof(addresses0.two_leaf_program)) != 0) {
        return fail("address-to-script result mismatch");
    }

    if (xcoin_crypto_mldsa_sign_challenge(keypair.secret_key,
                                          sizeof(keypair.secret_key),
                                          message,
                                          sizeof(message),
                                          signature,
                                          sizeof(signature),
                                          &signature_len) != XCOIN_CRYPTO_OK) {
        return fail("ML-DSA challenge signing failed");
    }
    if (signature_len != XCOIN_CRYPTO_ML_DSA_SIGNATURE_BYTES) {
        return fail("ML-DSA signature length mismatch");
    }
    if (xcoin_crypto_mldsa_verify(keypair.public_key,
                                  sizeof(keypair.public_key),
                                  message,
                                  sizeof(message),
                                  signature,
                                  signature_len) != XCOIN_CRYPTO_OK) {
        return fail("ML-DSA verification failed");
    }
    message[0] ^= 1;
    if (xcoin_crypto_mldsa_verify(keypair.public_key,
                                  sizeof(keypair.public_key),
                                  message,
                                  sizeof(message),
                                  signature,
                                  signature_len) !=
        XCOIN_CRYPTO_ERROR_VERIFICATION_FAILED) {
        return fail("tampered ML-DSA message accepted");
    }

    if (xcoin_crypto_derive_slh_seed(ab_seed,
                                     sizeof(ab_seed),
                                     index0,
                                     sizeof(index0),
                                     slh_seed) != XCOIN_CRYPTO_OK) {
        return fail("SLH-DSA seed derivation failed");
    }
    if (xcoin_crypto_derive_slh_public_key(ab_seed,
                                           sizeof(ab_seed),
                                           index0,
                                           sizeof(index0),
                                           slh_public) != XCOIN_CRYPTO_OK) {
        return fail("SLH-DSA public-key derivation failed");
    }
    if (xcoin_crypto_slh_dsa_keypair_from_seed(slh_seed,
                                               slh_public,
                                               sizeof(slh_public),
                                               NULL,
                                               0) ==
        XCOIN_CRYPTO_OK) {
        return fail("SLH-DSA keypair accepted a null secret with zero capacity");
    }

    xcoin_crypto_secure_zero(signature, sizeof(signature));
    xcoin_crypto_secure_zero(&keypair, sizeof(keypair));
    return 0;
}
