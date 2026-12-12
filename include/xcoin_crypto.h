#ifndef XCOIN_CRYPTO_H
#define XCOIN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(XCOIN_CRYPTO_SHARED)
#if defined(XCOIN_CRYPTO_BUILD)
#define XCOIN_CRYPTO_API __declspec(dllexport)
#else
#define XCOIN_CRYPTO_API __declspec(dllimport)
#endif
#else
#define XCOIN_CRYPTO_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XCOIN_CRYPTO_SEED_MIN_BYTES 32u
#define XCOIN_CRYPTO_SEED_MAX_BYTES 64u
#define XCOIN_CRYPTO_SEED_GENERATED_BYTES 32u
#define XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES 1952u
#define XCOIN_CRYPTO_ML_DSA_SECRET_KEY_BYTES 4032u
#define XCOIN_CRYPTO_ML_DSA_SIGNATURE_BYTES 3309u
#define XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES 32u
#define XCOIN_CRYPTO_SLH_DSA_SECRET_KEY_BYTES 64u
#define XCOIN_CRYPTO_SLH_DSA_SEED_BYTES 48u
#define XCOIN_CRYPTO_HASH_BYTES 32u
#define XCOIN_CRYPTO_ADDRESS_TEXT_BYTES 128u
#define XCOIN_CRYPTO_INDEX_SHORT_BYTES 4u
#define XCOIN_CRYPTO_INDEX_EXTENDED_BYTES 256u

typedef enum xcoin_crypto_status {
    XCOIN_CRYPTO_OK = 0,
    XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT = 1,
    XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH = 2,
    XCOIN_CRYPTO_ERROR_INVALID_ACCOUNT_INDEX = 3,
    XCOIN_CRYPTO_ERROR_INVALID_PUBLIC_KEY_LENGTH = 4,
    XCOIN_CRYPTO_ERROR_INVALID_SECRET_KEY_LENGTH = 5,
    XCOIN_CRYPTO_ERROR_INVALID_SIGNATURE_LENGTH = 6,
    XCOIN_CRYPTO_ERROR_INVALID_MESSAGE = 7,
    XCOIN_CRYPTO_ERROR_KEYGEN_FAILED = 8,
    XCOIN_CRYPTO_ERROR_SIGNING_FAILED = 9,
    XCOIN_CRYPTO_ERROR_VERIFICATION_FAILED = 10,
    XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK = 11,
    XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL = 12,
    XCOIN_CRYPTO_ERROR_INVALID_ADDRESS = 13,
    XCOIN_CRYPTO_ERROR_INVALID_HEX = 14,
    XCOIN_CRYPTO_ERROR_RANDOM_FAILED = 15,
    XCOIN_CRYPTO_ERROR_INTERNAL = 16
} xcoin_crypto_status;

typedef enum xcoin_crypto_network {
    XCOIN_CRYPTO_NETWORK_MAINNET = 0,
    XCOIN_CRYPTO_NETWORK_TESTNET_A = 1
} xcoin_crypto_network;

typedef struct xcoin_crypto_mldsa_keypair {
    uint8_t public_key[XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES];
    uint8_t secret_key[XCOIN_CRYPTO_ML_DSA_SECRET_KEY_BYTES];
} xcoin_crypto_mldsa_keypair;

typedef struct xcoin_crypto_addresses {
    char two_leaf_address[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    char carried_address[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    char identity[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    uint8_t two_leaf_program[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t carried_program[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t two_leaf_script_pubkey[34];
    uint8_t carried_script_pubkey[34];
    size_t two_leaf_script_pubkey_len;
    size_t carried_script_pubkey_len;
    uint8_t ml_dsa_public_key[XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES];
    uint8_t slh_dsa_public_key[XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES];
    uint8_t public_key_hash[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t leaf_pq[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t leaf_slh[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t no_key_hash[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t control_pq1[33];
    uint8_t control_pq2[65];
} xcoin_crypto_addresses;

XCOIN_CRYPTO_API const char *xcoin_crypto_version(void);
XCOIN_CRYPTO_API const char *xcoin_crypto_status_string(xcoin_crypto_status status);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_seed_generate(
    uint8_t seed[XCOIN_CRYPTO_SEED_GENERATED_BYTES]);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_seed_validate(
    const uint8_t *seed,
    size_t seed_len);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_seed_from_hex(
    const char *hex,
    size_t hex_len,
    uint8_t *seed_out,
    size_t seed_out_capacity,
    size_t *seed_out_len);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_seed_to_hex(
    const uint8_t *seed,
    size_t seed_len,
    char *hex_out,
    size_t hex_out_capacity,
    size_t *hex_out_len);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_derive_child_seed(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    uint8_t child_out[XCOIN_CRYPTO_HASH_BYTES]);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_derive_slh_seed(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    uint8_t slh_seed_out[XCOIN_CRYPTO_SLH_DSA_SEED_BYTES]);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_keypair_from_index(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    xcoin_crypto_mldsa_keypair *keypair_out);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_keypair_from_u32(
    const uint8_t *seed,
    size_t seed_len,
    uint32_t index,
    xcoin_crypto_mldsa_keypair *keypair_out);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_secret_to_public(
    const uint8_t *secret_key,
    size_t secret_key_len,
    uint8_t *public_key_out,
    size_t public_key_out_capacity);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_public_key_hash(
    const uint8_t *public_key,
    size_t public_key_len,
    uint8_t public_key_hash_out[XCOIN_CRYPTO_HASH_BYTES]);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_slh_dsa_keypair_from_seed(
    const uint8_t slh_seed[XCOIN_CRYPTO_SLH_DSA_SEED_BYTES],
    uint8_t *public_key_out,
    size_t public_key_out_capacity,
    uint8_t *secret_key_out,
    size_t secret_key_out_capacity);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_derive_slh_public_key(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    uint8_t public_key_out[XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES]);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_derive_addresses(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    xcoin_crypto_network network,
    xcoin_crypto_addresses *addresses_out);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_address_to_script_pubkey(
    const char *address,
    xcoin_crypto_network network,
    uint8_t *script_out,
    size_t script_out_capacity,
    size_t *script_out_len);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_sign(
    const uint8_t *secret_key,
    size_t secret_key_len,
    const uint8_t *message,
    size_t message_len,
    uint8_t *signature_out,
    size_t signature_out_capacity,
    size_t *signature_out_len);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_sign_challenge(
    const uint8_t *secret_key,
    size_t secret_key_len,
    const uint8_t *message,
    size_t message_len,
    uint8_t *signature_out,
    size_t signature_out_capacity,
    size_t *signature_out_len);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_mldsa_verify(
    const uint8_t *public_key,
    size_t public_key_len,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len);

XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_hex_encode(
    const uint8_t *bytes,
    size_t bytes_len,
    char *hex_out,
    size_t hex_out_capacity,
    size_t *hex_out_len);
XCOIN_CRYPTO_API xcoin_crypto_status xcoin_crypto_hex_decode(
    const char *hex,
    size_t hex_len,
    uint8_t *bytes_out,
    size_t bytes_out_capacity,
    size_t *bytes_out_len);

XCOIN_CRYPTO_API void xcoin_crypto_secure_zero(void *data, size_t data_len);
XCOIN_CRYPTO_API void xcoin_crypto_free(void *data);

#ifdef __cplusplus
}
#endif

#endif
