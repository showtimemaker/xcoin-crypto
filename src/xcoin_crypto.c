#include "xcoin_crypto.h"

#include "fips202.h"
#include "randombytes.h"
#include "sha2.h"

#include "ml-dsa-65/api.h"
#include "slh-dsa-sha2-128s/api.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#ifndef XCOIN_CRYPTO_UNUSED
#define XCOIN_CRYPTO_UNUSED(x) (void)(x)
#endif

static const uint8_t PQ_MASTER_DOMAIN[] = "NEX-PQ-MASTER";
static const uint8_t PQ_CHILD_DOMAIN[] = "NEX-PQ-CHILD";
static const uint8_t SLH_SEED_DOMAIN[] = "xcoin/hd/slh-dsa-sha2-128s/seed";

static int seed_length_valid(size_t seed_len) {
    return seed_len >= XCOIN_CRYPTO_SEED_MIN_BYTES &&
           seed_len <= XCOIN_CRYPTO_SEED_MAX_BYTES;
}

static int index_length_valid(size_t index_len) {
    return index_len == XCOIN_CRYPTO_INDEX_SHORT_BYTES ||
           index_len == XCOIN_CRYPTO_INDEX_EXTENDED_BYTES;
}

const char *xcoin_crypto_version(void) {
    return "0.1.0";
}

const char *xcoin_crypto_status_string(xcoin_crypto_status status) {
    switch (status) {
        case XCOIN_CRYPTO_OK:
            return "success";
        case XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT:
            return "invalid argument";
        case XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH:
            return "seed must contain 32 to 64 bytes";
        case XCOIN_CRYPTO_ERROR_INVALID_ACCOUNT_INDEX:
            return "account index must contain 4 or 256 bytes";
        case XCOIN_CRYPTO_ERROR_INVALID_PUBLIC_KEY_LENGTH:
            return "invalid ML-DSA public key length";
        case XCOIN_CRYPTO_ERROR_INVALID_SECRET_KEY_LENGTH:
            return "invalid ML-DSA secret key length";
        case XCOIN_CRYPTO_ERROR_INVALID_SIGNATURE_LENGTH:
            return "invalid ML-DSA signature length";
        case XCOIN_CRYPTO_ERROR_INVALID_MESSAGE:
            return "invalid message";
        case XCOIN_CRYPTO_ERROR_KEYGEN_FAILED:
            return "native key generation failed";
        case XCOIN_CRYPTO_ERROR_SIGNING_FAILED:
            return "native signing failed";
        case XCOIN_CRYPTO_ERROR_VERIFICATION_FAILED:
            return "native verification failed";
        case XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK:
            return "unsupported network";
        case XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL:
            return "output buffer too small";
        case XCOIN_CRYPTO_ERROR_INVALID_ADDRESS:
            return "invalid address";
        case XCOIN_CRYPTO_ERROR_INVALID_HEX:
            return "invalid hexadecimal";
        case XCOIN_CRYPTO_ERROR_RANDOM_FAILED:
            return "secure random generation failed";
        case XCOIN_CRYPTO_ERROR_INTERNAL:
            return "internal error";
    }
    return "unknown status";
}

xcoin_crypto_status xcoin_crypto_seed_generate(uint8_t seed[XCOIN_CRYPTO_SEED_GENERATED_BYTES]) {
    if (seed == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (PQCLEAN_randombytes(seed, XCOIN_CRYPTO_SEED_GENERATED_BYTES) != 0) {
        xcoin_crypto_secure_zero(seed, XCOIN_CRYPTO_SEED_GENERATED_BYTES);
        return XCOIN_CRYPTO_ERROR_RANDOM_FAILED;
    }
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_seed_validate(const uint8_t *seed, size_t seed_len) {
    if (seed == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (!seed_length_valid(seed_len)) {
        return XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH;
    }
    return XCOIN_CRYPTO_OK;
}

static void shake256_domain(const uint8_t *key,
                            size_t key_len,
                            const uint8_t *domain,
                            size_t domain_len,
                            uint8_t *out,
                            size_t out_len) {
    shake256incctx ctx;
    shake256_inc_init(&ctx);
    shake256_inc_absorb(&ctx, key, key_len);
    shake256_inc_absorb(&ctx, domain, domain_len);
    shake256_inc_finalize(&ctx);
    shake256_inc_squeeze(out, out_len, &ctx);
    shake256_inc_ctx_release(&ctx);
}

xcoin_crypto_status xcoin_crypto_derive_child_seed(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    uint8_t child_out[XCOIN_CRYPTO_HASH_BYTES]) {
    uint8_t master[XCOIN_CRYPTO_HASH_BYTES];
    xcoin_crypto_status status;

    if (child_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    status = xcoin_crypto_seed_validate(seed, seed_len);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    if (index_bytes == NULL || !index_length_valid(index_len)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ACCOUNT_INDEX;
    }

    shake256_domain(seed,
                    seed_len,
                    PQ_MASTER_DOMAIN,
                    sizeof(PQ_MASTER_DOMAIN) - 1,
                    master,
                    sizeof(master));

    {
        shake256incctx ctx;
        shake256_inc_init(&ctx);
        shake256_inc_absorb(&ctx, master, sizeof(master));
        shake256_inc_absorb(&ctx, index_bytes, index_len);
        shake256_inc_absorb(&ctx, PQ_CHILD_DOMAIN, sizeof(PQ_CHILD_DOMAIN) - 1);
        shake256_inc_finalize(&ctx);
        shake256_inc_squeeze(child_out, XCOIN_CRYPTO_HASH_BYTES, &ctx);
        shake256_inc_ctx_release(&ctx);
    }

    xcoin_crypto_secure_zero(master, sizeof(master));
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_derive_slh_seed(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    uint8_t slh_seed_out[XCOIN_CRYPTO_SLH_DSA_SEED_BYTES]) {
    uint8_t child[XCOIN_CRYPTO_HASH_BYTES];
    xcoin_crypto_status status =
        xcoin_crypto_derive_child_seed(seed, seed_len, index_bytes, index_len, child);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    if (slh_seed_out == NULL) {
        xcoin_crypto_secure_zero(child, sizeof(child));
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    shake256_domain(child,
                    sizeof(child),
                    SLH_SEED_DOMAIN,
                    sizeof(SLH_SEED_DOMAIN) - 1,
                    slh_seed_out,
                    XCOIN_CRYPTO_SLH_DSA_SEED_BYTES);
    xcoin_crypto_secure_zero(child, sizeof(child));
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_mldsa_keypair_from_index(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    xcoin_crypto_mldsa_keypair *keypair_out) {
    uint8_t child[XCOIN_CRYPTO_HASH_BYTES];
    xcoin_crypto_status status;
    int native_status;

    if (keypair_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    status = xcoin_crypto_derive_child_seed(seed,
                                            seed_len,
                                            index_bytes,
                                            index_len,
                                            child);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }

    native_status =
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair_from_seed(
            keypair_out->public_key,
            keypair_out->secret_key,
            child);
    xcoin_crypto_secure_zero(child, sizeof(child));
    if (native_status != 0) {
        xcoin_crypto_secure_zero(keypair_out, sizeof(*keypair_out));
        return XCOIN_CRYPTO_ERROR_KEYGEN_FAILED;
    }
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_mldsa_keypair_from_u32(
    const uint8_t *seed,
    size_t seed_len,
    uint32_t index,
    xcoin_crypto_mldsa_keypair *keypair_out) {
    uint8_t index_bytes[XCOIN_CRYPTO_INDEX_SHORT_BYTES];
    index_bytes[0] = (uint8_t)(index & 0xffu);
    index_bytes[1] = (uint8_t)((index >> 8) & 0xffu);
    index_bytes[2] = (uint8_t)((index >> 16) & 0xffu);
    index_bytes[3] = (uint8_t)((index >> 24) & 0xffu);
    return xcoin_crypto_mldsa_keypair_from_index(seed,
                                                  seed_len,
                                                  index_bytes,
                                                  sizeof(index_bytes),
                                                  keypair_out);
}

xcoin_crypto_status xcoin_crypto_mldsa_secret_to_public(
    const uint8_t *secret_key,
    size_t secret_key_len,
    uint8_t *public_key_out,
    size_t public_key_out_capacity) {
    int native_status;
    if (public_key_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (secret_key == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (secret_key_len != XCOIN_CRYPTO_ML_DSA_SECRET_KEY_BYTES) {
        return XCOIN_CRYPTO_ERROR_INVALID_SECRET_KEY_LENGTH;
    }
    if (public_key_out_capacity != XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    native_status =
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_sk_to_pk(public_key_out, secret_key);
    if (native_status != 0) {
        xcoin_crypto_secure_zero(public_key_out, public_key_out_capacity);
        return XCOIN_CRYPTO_ERROR_KEYGEN_FAILED;
    }
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_mldsa_public_key_hash(
    const uint8_t *public_key,
    size_t public_key_len,
    uint8_t public_key_hash_out[XCOIN_CRYPTO_HASH_BYTES]) {
    if (public_key == NULL || public_key_hash_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (public_key_len != XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES) {
        return XCOIN_CRYPTO_ERROR_INVALID_PUBLIC_KEY_LENGTH;
    }
    sha256(public_key_hash_out, public_key, public_key_len);
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_slh_dsa_keypair_from_seed(
    const uint8_t slh_seed[XCOIN_CRYPTO_SLH_DSA_SEED_BYTES],
    uint8_t *public_key_out,
    size_t public_key_out_capacity,
    uint8_t *secret_key_out,
    size_t secret_key_out_capacity) {
    int native_status;
    if (slh_seed == NULL ||
        public_key_out == NULL ||
        secret_key_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (public_key_out_capacity != XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES ||
        secret_key_out_capacity != XCOIN_CRYPTO_SLH_DSA_SECRET_KEY_BYTES) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    native_status =
        PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_seed_keypair(
            public_key_out,
            secret_key_out,
            slh_seed);
    if (native_status != 0) {
        xcoin_crypto_secure_zero(public_key_out, public_key_out_capacity);
        xcoin_crypto_secure_zero(secret_key_out, secret_key_out_capacity);
        return XCOIN_CRYPTO_ERROR_KEYGEN_FAILED;
    }
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_derive_slh_public_key(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    uint8_t public_key_out[XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES]) {
    uint8_t slh_seed[XCOIN_CRYPTO_SLH_DSA_SEED_BYTES];
    uint8_t secret_key[XCOIN_CRYPTO_SLH_DSA_SECRET_KEY_BYTES];
    xcoin_crypto_status status;
    if (public_key_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    status = xcoin_crypto_derive_slh_seed(seed,
                                          seed_len,
                                          index_bytes,
                                          index_len,
                                          slh_seed);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    status = xcoin_crypto_slh_dsa_keypair_from_seed(slh_seed,
                                                    public_key_out,
                                                    XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES,
                                                    secret_key,
                                                    sizeof(secret_key));
    xcoin_crypto_secure_zero(slh_seed, sizeof(slh_seed));
    xcoin_crypto_secure_zero(secret_key, sizeof(secret_key));
    return status;
}

static int hrp_valid(xcoin_crypto_network network) {
    return network == XCOIN_CRYPTO_NETWORK_MAINNET ||
           network == XCOIN_CRYPTO_NETWORK_TESTNET_A;
}

static uint32_t polymod(const uint8_t *values, size_t values_len) {
    static const uint32_t generator[5] = {
        0x3b6a57b2u,
        0x26508e6du,
        0x1ea119fau,
        0x3d4233ddu,
        0x2a1462b3u
    };
    uint32_t checksum = 1u;
    size_t i;
    for (i = 0; i < values_len; ++i) {
        uint32_t top = checksum >> 25;
        uint32_t bit;
        checksum = ((checksum & 0x1ffffffu) << 5) ^ values[i];
        for (bit = 0; bit < 5; ++bit) {
            if (((top >> bit) & 1u) != 0u) {
                checksum ^= generator[bit];
            }
        }
    }
    return checksum;
}

static size_t hrp_expand(const char *hrp, uint8_t *expanded) {
    size_t hrp_len = strlen(hrp);
    size_t i;
    for (i = 0; i < hrp_len; ++i) {
        expanded[i] = (uint8_t)((uint8_t)hrp[i] >> 5);
    }
    expanded[hrp_len] = 0;
    for (i = 0; i < hrp_len; ++i) {
        expanded[hrp_len + 1 + i] = (uint8_t)((uint8_t)hrp[i] & 31u);
    }
    return hrp_len * 2u + 1u;
}

static size_t convert_bits_8_to_5(const uint8_t *data,
                                  size_t data_len,
                                  uint8_t *out) {
    uint32_t accumulator = 0;
    unsigned int bits = 0;
    size_t i;
    size_t output_len = 0;
    for (i = 0; i < data_len; ++i) {
        accumulator = (accumulator << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[output_len++] = (uint8_t)((accumulator >> bits) & 31u);
        }
    }
    if (bits != 0) {
        out[output_len++] = (uint8_t)((accumulator << (5u - bits)) & 31u);
    }
    return output_len;
}

static int convert_bits_5_to_8(const uint8_t *data,
                               size_t data_len,
                               uint8_t *out,
                               size_t *out_len) {
    uint32_t accumulator = 0;
    unsigned int bits = 0;
    size_t i;
    size_t produced = 0;
    for (i = 0; i < data_len; ++i) {
        if (data[i] >> 5 != 0) {
            return 0;
        }
        accumulator = (accumulator << 5) | data[i];
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            out[produced++] = (uint8_t)((accumulator >> bits) & 0xffu);
        }
    }
    if (bits >= 5 ||
        ((accumulator << (8u - bits)) & 0xffu) != 0u) {
        return 0;
    }
    *out_len = produced;
    return 1;
}

static xcoin_crypto_status bech32m_encode(const char *hrp,
                                          const uint8_t *data,
                                          size_t data_len,
                                          char *out,
                                          size_t out_capacity) {
    static const char charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    size_t hrp_len = strlen(hrp);
    size_t expanded_len;
    uint8_t expanded[128];
    size_t checksum_values_len;
    uint32_t value;
    uint8_t checksum[6];
    size_t i;
    size_t pos = 0;

    if (hrp_len + 1u + data_len + 6u >= out_capacity) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }

    expanded_len = hrp_expand(hrp, expanded);
    checksum_values_len = expanded_len + data_len + 6u;
    if (checksum_values_len > sizeof(expanded)) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    memcpy(expanded + expanded_len, data, data_len);
    memset(expanded + expanded_len + data_len, 0, 6);
    value = polymod(expanded, checksum_values_len) ^ 0x2bc830a3u;

    memcpy(out + pos, hrp, hrp_len);
    pos += hrp_len;
    out[pos++] = '1';
    for (i = 0; i < data_len; ++i) {
        out[pos++] = charset[data[i]];
    }
    for (i = 0; i < 6u; ++i) {
        checksum[i] = (uint8_t)((value >> (5u * (5u - i))) & 31u);
        out[pos++] = charset[checksum[i]];
    }
    out[pos] = '\0';
    return XCOIN_CRYPTO_OK;
}

static xcoin_crypto_status bech32m_address_encode(
    xcoin_crypto_network network,
    uint32_t witness_version,
    const uint8_t program[XCOIN_CRYPTO_HASH_BYTES],
    char *out,
    size_t out_capacity) {
    uint8_t converted[52];
    size_t converted_len;
    uint8_t data[53];
    const char *hrp;
    if (!hrp_valid(network)) {
        return XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK;
    }
    hrp = network == XCOIN_CRYPTO_NETWORK_MAINNET ? "xpa" : "txa";
    converted_len = convert_bits_8_to_5(program, XCOIN_CRYPTO_HASH_BYTES, converted);
    data[0] = (uint8_t)witness_version;
    memcpy(data + 1, converted, converted_len);
    return bech32m_encode(hrp, data, converted_len + 1u, out, out_capacity);
}

static xcoin_crypto_status bech32m_identity_encode(
    const uint8_t program_hash[XCOIN_CRYPTO_HASH_BYTES],
    char *out,
    size_t out_capacity) {
    uint8_t converted[52];
    size_t converted_len =
        convert_bits_8_to_5(program_hash, XCOIN_CRYPTO_HASH_BYTES, converted);
    return bech32m_encode("xid", converted, converted_len, out, out_capacity);
}

static void sha256_compat(uint8_t out[XCOIN_CRYPTO_HASH_BYTES],
                          const uint8_t *input,
                          size_t input_len) {
    sha256(out, input, input_len);
}

static void tagged_hash(const uint8_t *tag,
                        size_t tag_len,
                        const uint8_t *message,
                        size_t message_len,
                        uint8_t out[XCOIN_CRYPTO_HASH_BYTES]) {
    uint8_t tag_hash[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t preimage[XCOIN_CRYPTO_HASH_BYTES * 4u];
    sha256_compat(tag_hash, tag, tag_len);
    memcpy(preimage, tag_hash, XCOIN_CRYPTO_HASH_BYTES);
    memcpy(preimage + XCOIN_CRYPTO_HASH_BYTES,
           tag_hash,
           XCOIN_CRYPTO_HASH_BYTES);
    if (message_len > 64u) {
        memset(out, 0, XCOIN_CRYPTO_HASH_BYTES);
        xcoin_crypto_secure_zero(tag_hash, sizeof(tag_hash));
        xcoin_crypto_secure_zero(preimage, sizeof(preimage));
        return;
    }
    memcpy(preimage + XCOIN_CRYPTO_HASH_BYTES * 2u,
           message,
           message_len);
    sha256_compat(out,
                  preimage,
                  XCOIN_CRYPTO_HASH_BYTES * 2u + message_len);
    xcoin_crypto_secure_zero(tag_hash, sizeof(tag_hash));
    xcoin_crypto_secure_zero(preimage, sizeof(preimage));
}

static void put_compact(uint8_t *output,
                        size_t *output_len,
                        size_t length) {
    if (length < 0xfdu) {
        output[(*output_len)++] = (uint8_t)length;
    } else if (length <= 0xffffu) {
        output[(*output_len)++] = 0xfdu;
        output[(*output_len)++] = (uint8_t)(length & 0xffu);
        output[(*output_len)++] = (uint8_t)((length >> 8) & 0xffu);
    } else if (length <= 0xffffffffu) {
        uint32_t value = (uint32_t)length;
        output[(*output_len)++] = 0xfeu;
        output[(*output_len)++] = (uint8_t)(value & 0xffu);
        output[(*output_len)++] = (uint8_t)((value >> 8) & 0xffu);
        output[(*output_len)++] = (uint8_t)((value >> 16) & 0xffu);
        output[(*output_len)++] = (uint8_t)((value >> 24) & 0xffu);
    } else {
        uint64_t value = (uint64_t)length;
        unsigned int i;
        output[(*output_len)++] = 0xffu;
        for (i = 0; i < 8u; ++i) {
            output[(*output_len)++] = (uint8_t)((value >> (i * 8u)) & 0xffu);
        }
    }
}

static void v3_leaf_hash(uint8_t version,
                         const uint8_t *script,
                         size_t script_len,
                         uint8_t out[XCOIN_CRYPTO_HASH_BYTES]) {
    uint8_t message[99];
    size_t message_len = 0;
    message[message_len++] = version;
    put_compact(message, &message_len, script_len);
    memcpy(message + message_len, script, script_len);
    message_len += script_len;
    tagged_hash((const uint8_t *)"XCoinLeaf",
                9,
                message,
                message_len,
                out);
    xcoin_crypto_secure_zero(message, sizeof(message));
}

static int bytes32_less(const uint8_t a[XCOIN_CRYPTO_HASH_BYTES],
                        const uint8_t b[XCOIN_CRYPTO_HASH_BYTES]) {
    return memcmp(a, b, XCOIN_CRYPTO_HASH_BYTES) < 0;
}

static void branch_hash(const uint8_t a[XCOIN_CRYPTO_HASH_BYTES],
                        const uint8_t b[XCOIN_CRYPTO_HASH_BYTES],
                        uint8_t out[XCOIN_CRYPTO_HASH_BYTES]) {
    uint8_t message[XCOIN_CRYPTO_HASH_BYTES * 2u];
    if (bytes32_less(a, b)) {
        memcpy(message, a, XCOIN_CRYPTO_HASH_BYTES);
        memcpy(message + XCOIN_CRYPTO_HASH_BYTES,
               b,
               XCOIN_CRYPTO_HASH_BYTES);
    } else {
        memcpy(message, b, XCOIN_CRYPTO_HASH_BYTES);
        memcpy(message + XCOIN_CRYPTO_HASH_BYTES,
               a,
               XCOIN_CRYPTO_HASH_BYTES);
    }
    tagged_hash((const uint8_t *)"XCoinBranch",
                11,
                message,
                sizeof(message),
                out);
    xcoin_crypto_secure_zero(message, sizeof(message));
}

static void key32_checksig_script(
    const uint8_t key[XCOIN_CRYPTO_HASH_BYTES],
    uint8_t script[34]) {
    script[0] = 0x20u;
    memcpy(script + 1, key, XCOIN_CRYPTO_HASH_BYTES);
    script[33] = 0xacu;
}

static void xcoin_v3_nokey(uint8_t out[XCOIN_CRYPTO_HASH_BYTES]) {
    sha256_compat(out,
                  (const uint8_t *)"xcoin/v3/nokey",
                  14);
}

xcoin_crypto_status xcoin_crypto_derive_addresses(
    const uint8_t *seed,
    size_t seed_len,
    const uint8_t *index_bytes,
    size_t index_len,
    xcoin_crypto_network network,
    xcoin_crypto_addresses *addresses_out) {
    xcoin_crypto_mldsa_keypair keypair;
    uint8_t slh_public[XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES];
    uint8_t pq_hash[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t leaf_pq_script[34];
    uint8_t leaf_slh_script[34];
    uint8_t leaf_pq[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t leaf_slh[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t root2[XCOIN_CRYPTO_HASH_BYTES];
    uint8_t no_key_hash[XCOIN_CRYPTO_HASH_BYTES];
    xcoin_crypto_status status;

    if (addresses_out == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (!hrp_valid(network)) {
        return XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK;
    }
    memset(addresses_out, 0, sizeof(*addresses_out));

    status = xcoin_crypto_mldsa_keypair_from_index(seed,
                                                   seed_len,
                                                   index_bytes,
                                                   index_len,
                                                   &keypair);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    status = xcoin_crypto_mldsa_public_key_hash(keypair.public_key,
                                                sizeof(keypair.public_key),
                                                pq_hash);
    if (status != XCOIN_CRYPTO_OK) {
        xcoin_crypto_secure_zero(&keypair, sizeof(keypair));
        return status;
    }
    status = xcoin_crypto_derive_slh_public_key(seed,
                                                seed_len,
                                                index_bytes,
                                                index_len,
                                                slh_public);
    if (status != XCOIN_CRYPTO_OK) {
        xcoin_crypto_secure_zero(&keypair, sizeof(keypair));
        xcoin_crypto_secure_zero(pq_hash, sizeof(pq_hash));
        return status;
    }

    key32_checksig_script(pq_hash, leaf_pq_script);
    key32_checksig_script(slh_public, leaf_slh_script);
    v3_leaf_hash(0xc0u, leaf_pq_script, sizeof(leaf_pq_script), leaf_pq);
    v3_leaf_hash(0xc2u, leaf_slh_script, sizeof(leaf_slh_script), leaf_slh);
    branch_hash(leaf_pq, leaf_slh, root2);
    xcoin_v3_nokey(no_key_hash);

    status = bech32m_address_encode(network,
                                    3,
                                    root2,
                                    addresses_out->two_leaf_address,
                                    sizeof(addresses_out->two_leaf_address));
    if (status == XCOIN_CRYPTO_OK) {
        status = bech32m_address_encode(network,
                                        3,
                                        leaf_pq,
                                        addresses_out->carried_address,
                                        sizeof(addresses_out->carried_address));
    }
    if (status == XCOIN_CRYPTO_OK) {
        status = bech32m_identity_encode(pq_hash,
                                         addresses_out->identity,
                                         sizeof(addresses_out->identity));
    }
    if (status != XCOIN_CRYPTO_OK) {
        xcoin_crypto_secure_zero(addresses_out, sizeof(*addresses_out));
        xcoin_crypto_secure_zero(&keypair, sizeof(keypair));
        xcoin_crypto_secure_zero(slh_public, sizeof(slh_public));
        xcoin_crypto_secure_zero(pq_hash, sizeof(pq_hash));
        xcoin_crypto_secure_zero(leaf_pq_script, sizeof(leaf_pq_script));
        xcoin_crypto_secure_zero(leaf_slh_script, sizeof(leaf_slh_script));
        xcoin_crypto_secure_zero(leaf_pq, sizeof(leaf_pq));
        xcoin_crypto_secure_zero(leaf_slh, sizeof(leaf_slh));
        xcoin_crypto_secure_zero(root2, sizeof(root2));
        xcoin_crypto_secure_zero(no_key_hash, sizeof(no_key_hash));
        return status;
    }

    memcpy(addresses_out->two_leaf_program,
           root2,
           XCOIN_CRYPTO_HASH_BYTES);
    memcpy(addresses_out->carried_program,
           leaf_pq,
           XCOIN_CRYPTO_HASH_BYTES);
    addresses_out->two_leaf_script_pubkey[0] = 0x53u;
    addresses_out->two_leaf_script_pubkey[1] = 0x20u;
    memcpy(addresses_out->two_leaf_script_pubkey + 2,
           root2,
           XCOIN_CRYPTO_HASH_BYTES);
    addresses_out->two_leaf_script_pubkey_len = 34;
    memcpy(addresses_out->carried_script_pubkey,
           addresses_out->two_leaf_script_pubkey,
           34);
    memcpy(addresses_out->carried_script_pubkey + 2,
           leaf_pq,
           XCOIN_CRYPTO_HASH_BYTES);
    addresses_out->carried_script_pubkey_len = 34;

    memcpy(addresses_out->ml_dsa_public_key,
           keypair.public_key,
           XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES);
    memcpy(addresses_out->slh_dsa_public_key,
           slh_public,
           XCOIN_CRYPTO_SLH_DSA_PUBLIC_KEY_BYTES);
    memcpy(addresses_out->public_key_hash,
           pq_hash,
           XCOIN_CRYPTO_HASH_BYTES);
    memcpy(addresses_out->leaf_pq,
           leaf_pq,
           XCOIN_CRYPTO_HASH_BYTES);
    memcpy(addresses_out->leaf_slh,
           leaf_slh,
           XCOIN_CRYPTO_HASH_BYTES);
    memcpy(addresses_out->no_key_hash,
           no_key_hash,
           XCOIN_CRYPTO_HASH_BYTES);
    addresses_out->control_pq1[0] = 0xc0u;
    memcpy(addresses_out->control_pq1 + 1,
           no_key_hash,
           XCOIN_CRYPTO_HASH_BYTES);
    addresses_out->control_pq2[0] = 0xc0u;
    memcpy(addresses_out->control_pq2 + 1,
           no_key_hash,
           XCOIN_CRYPTO_HASH_BYTES);
    memcpy(addresses_out->control_pq2 + 33,
           leaf_slh,
           XCOIN_CRYPTO_HASH_BYTES);

    xcoin_crypto_secure_zero(&keypair, sizeof(keypair));
    xcoin_crypto_secure_zero(slh_public, sizeof(slh_public));
    xcoin_crypto_secure_zero(pq_hash, sizeof(pq_hash));
    xcoin_crypto_secure_zero(leaf_pq_script, sizeof(leaf_pq_script));
    xcoin_crypto_secure_zero(leaf_slh_script, sizeof(leaf_slh_script));
    xcoin_crypto_secure_zero(leaf_pq, sizeof(leaf_pq));
    xcoin_crypto_secure_zero(leaf_slh, sizeof(leaf_slh));
    xcoin_crypto_secure_zero(root2, sizeof(root2));
    xcoin_crypto_secure_zero(no_key_hash, sizeof(no_key_hash));
    return XCOIN_CRYPTO_OK;
}

static xcoin_crypto_status decode_bech32_address(
    const char *address,
    char *hrp_out,
    size_t hrp_out_capacity,
    uint8_t *witness_version_out,
    uint8_t *program_out,
    size_t program_out_capacity,
    size_t *program_out_len) {
    static const char charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    char normalized[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    char hrp[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    const char *start;
    const char *end;
    const char *separator;
    size_t address_len;
    size_t hrp_len;
    size_t data_len;
    size_t i;
    int has_lower = 0;
    int has_upper = 0;
    uint8_t values[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    uint8_t expanded[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES * 2u];
    size_t expanded_len;
    uint8_t program[128];
    size_t program_len;

    if (address == NULL ||
        hrp_out == NULL ||
        witness_version_out == NULL ||
        program_out == NULL ||
        program_out_len == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }

    start = address;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        ++start;
    }
    end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) {
        --end;
    }
    address_len = (size_t)(end - start);
    if (address_len == 0 || address_len >= sizeof(normalized)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    for (i = 0; i < address_len; ++i) {
        unsigned char value = (unsigned char)start[i];
        if (value >= 'a' && value <= 'z') {
            has_lower = 1;
        } else if (value >= 'A' && value <= 'Z') {
            has_upper = 1;
        }
        if (value >= 'A' && value <= 'Z') {
            normalized[i] = (char)(value + ('a' - 'A'));
        } else {
            normalized[i] = (char)value;
        }
    }
    if (has_lower && has_upper) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    normalized[address_len] = '\0';

    separator = strrchr(normalized, '1');
    if (separator == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    hrp_len = (size_t)(separator - normalized);
    data_len = address_len - hrp_len - 1u;
    if (hrp_len == 0 || data_len < 7u || hrp_len >= sizeof(hrp)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    memcpy(hrp, normalized, hrp_len);
    hrp[hrp_len] = '\0';
    for (i = 0; i < data_len; ++i) {
        const char *position =
            strchr(charset, normalized[hrp_len + 1u + i]);
        if (position == NULL) {
            return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
        }
        values[i] = (uint8_t)(position - charset);
    }

    if (data_len > sizeof(values)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    expanded_len = hrp_expand(hrp, expanded);
    if (expanded_len + data_len > sizeof(expanded)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    memcpy(expanded + expanded_len, values, data_len);
    if (polymod(expanded, expanded_len + data_len) != 0x2bc830a3u) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    if (!convert_bits_5_to_8(values + 1,
                              data_len - 7u,
                              program,
                              &program_len)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    *program_out_len = program_len;
    if (values[0] > 16u ||
        program_len > program_out_capacity ||
        hrp_len + 1u > hrp_out_capacity) {
        if (hrp_len + 1u > hrp_out_capacity) {
            return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
        }
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    memcpy(hrp_out, hrp, hrp_len + 1u);
    *witness_version_out = values[0];
    memcpy(program_out, program, program_len);
    *program_out_len = program_len;
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_address_to_script_pubkey(
    const char *address,
    xcoin_crypto_network network,
    uint8_t *script_out,
    size_t script_out_capacity,
    size_t *script_out_len) {
    char hrp[XCOIN_CRYPTO_ADDRESS_TEXT_BYTES];
    uint8_t witness_version;
    uint8_t program[XCOIN_CRYPTO_HASH_BYTES];
    size_t program_len;
    xcoin_crypto_status status;
    const char *required_hrp =
        network == XCOIN_CRYPTO_NETWORK_MAINNET ? "xpa" : "txa";

    if (script_out == NULL || script_out_len == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (!hrp_valid(network)) {
        return XCOIN_CRYPTO_ERROR_UNSUPPORTED_NETWORK;
    }
    if (script_out_capacity < 34u) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }

    status = decode_bech32_address(address,
                                   hrp,
                                   sizeof(hrp),
                                   &witness_version,
                                   program,
                                   sizeof(program),
                                   &program_len);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    if (strcmp(hrp, required_hrp) != 0 ||
        witness_version != 3u ||
        program_len != XCOIN_CRYPTO_HASH_BYTES) {
        return XCOIN_CRYPTO_ERROR_INVALID_ADDRESS;
    }
    script_out[0] = 0x53u;
    script_out[1] = 0x20u;
    memcpy(script_out + 2, program, XCOIN_CRYPTO_HASH_BYTES);
    *script_out_len = 34u;
    xcoin_crypto_secure_zero(program, sizeof(program));
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_mldsa_sign(
    const uint8_t *secret_key,
    size_t secret_key_len,
    const uint8_t *message,
    size_t message_len,
    uint8_t *signature_out,
    size_t signature_out_capacity,
    size_t *signature_out_len) {
    size_t native_signature_len = 0;
    int native_status;
    if (secret_key == NULL ||
        signature_out == NULL ||
        signature_out_len == NULL ||
        (message_len != 0 && message == NULL)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (secret_key_len != XCOIN_CRYPTO_ML_DSA_SECRET_KEY_BYTES) {
        return XCOIN_CRYPTO_ERROR_INVALID_SECRET_KEY_LENGTH;
    }
    if (message_len == 0) {
        return XCOIN_CRYPTO_ERROR_INVALID_MESSAGE;
    }
    if (signature_out_capacity < XCOIN_CRYPTO_ML_DSA_SIGNATURE_BYTES) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    native_status =
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(
            signature_out,
            &native_signature_len,
            message,
            message_len,
            secret_key);
    if (native_status != 0 ||
        native_signature_len != XCOIN_CRYPTO_ML_DSA_SIGNATURE_BYTES) {
        xcoin_crypto_secure_zero(signature_out,
                                 signature_out_capacity);
        return XCOIN_CRYPTO_ERROR_SIGNING_FAILED;
    }
    *signature_out_len = native_signature_len;
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_mldsa_sign_challenge(
    const uint8_t *secret_key,
    size_t secret_key_len,
    const uint8_t *message,
    size_t message_len,
    uint8_t *signature_out,
    size_t signature_out_capacity,
    size_t *signature_out_len) {
    if (message_len < 65u) {
        return XCOIN_CRYPTO_ERROR_INVALID_MESSAGE;
    }
    return xcoin_crypto_mldsa_sign(secret_key,
                                   secret_key_len,
                                   message,
                                   message_len,
                                   signature_out,
                                   signature_out_capacity,
                                   signature_out_len);
}

xcoin_crypto_status xcoin_crypto_mldsa_verify(
    const uint8_t *public_key,
    size_t public_key_len,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len) {
    int native_status;
    if (public_key == NULL ||
        signature == NULL ||
        (message_len != 0 && message == NULL)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (public_key_len != XCOIN_CRYPTO_ML_DSA_PUBLIC_KEY_BYTES) {
        return XCOIN_CRYPTO_ERROR_INVALID_PUBLIC_KEY_LENGTH;
    }
    if (signature_len != XCOIN_CRYPTO_ML_DSA_SIGNATURE_BYTES) {
        return XCOIN_CRYPTO_ERROR_INVALID_SIGNATURE_LENGTH;
    }
    native_status =
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(
            signature,
            signature_len,
            message,
            message_len,
            public_key);
    if (native_status != 0) {
        return XCOIN_CRYPTO_ERROR_VERIFICATION_FAILED;
    }
    return XCOIN_CRYPTO_OK;
}

static int hex_nibble(char value) {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

xcoin_crypto_status xcoin_crypto_hex_encode(
    const uint8_t *bytes,
    size_t bytes_len,
    char *hex_out,
    size_t hex_out_capacity,
    size_t *hex_out_len) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    if (hex_out == NULL || hex_out_len == NULL ||
        (bytes_len != 0 && bytes == NULL)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if (hex_out_capacity < bytes_len * 2u + 1u) {
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    for (i = 0; i < bytes_len; ++i) {
        hex_out[i * 2u] = digits[bytes[i] >> 4];
        hex_out[i * 2u + 1u] = digits[bytes[i] & 15u];
    }
    hex_out[bytes_len * 2u] = '\0';
    *hex_out_len = bytes_len * 2u;
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_hex_decode(
    const char *hex,
    size_t hex_len,
    uint8_t *bytes_out,
    size_t bytes_out_capacity,
    size_t *bytes_out_len) {
    size_t i;
    int hi;
    int lo;
    if (hex == NULL || bytes_out_len == NULL ||
        (hex_len != 0 && bytes_out == NULL)) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    if ((hex_len & 1u) != 0 ||
        bytes_out_capacity < hex_len / 2u) {
        if ((hex_len & 1u) != 0) {
            return XCOIN_CRYPTO_ERROR_INVALID_HEX;
        }
        return XCOIN_CRYPTO_ERROR_OUTPUT_TOO_SMALL;
    }
    for (i = 0; i < hex_len / 2u; ++i) {
        hi = hex_nibble(hex[i * 2u]);
        lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            xcoin_crypto_secure_zero(bytes_out, i);
            return XCOIN_CRYPTO_ERROR_INVALID_HEX;
        }
        bytes_out[i] = (uint8_t)((hi << 4) | lo);
    }
    *bytes_out_len = hex_len / 2u;
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_seed_from_hex(
    const char *hex,
    size_t hex_len,
    uint8_t *seed_out,
    size_t seed_out_capacity,
    size_t *seed_out_len) {
    const char *start;
    const char *end;
    size_t trimmed_len;
    xcoin_crypto_status status;
    if (hex == NULL || seed_out == NULL || seed_out_len == NULL) {
        return XCOIN_CRYPTO_ERROR_INVALID_ARGUMENT;
    }
    start = hex;
    end = start + hex_len;
    while (start < end && isspace((unsigned char)*start)) {
        ++start;
    }
    while (end > start && isspace((unsigned char)end[-1])) {
        --end;
    }
    trimmed_len = (size_t)(end - start);
    status = xcoin_crypto_hex_decode(start,
                                     trimmed_len,
                                     seed_out,
                                     seed_out_capacity,
                                     seed_out_len);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    if (!seed_length_valid(*seed_out_len)) {
        xcoin_crypto_secure_zero(seed_out, *seed_out_len);
        return XCOIN_CRYPTO_ERROR_INVALID_SEED_LENGTH;
    }
    return XCOIN_CRYPTO_OK;
}

xcoin_crypto_status xcoin_crypto_seed_to_hex(
    const uint8_t *seed,
    size_t seed_len,
    char *hex_out,
    size_t hex_out_capacity,
    size_t *hex_out_len) {
    xcoin_crypto_status status = xcoin_crypto_seed_validate(seed, seed_len);
    if (status != XCOIN_CRYPTO_OK) {
        return status;
    }
    return xcoin_crypto_hex_encode(seed,
                                   seed_len,
                                   hex_out,
                                   hex_out_capacity,
                                   hex_out_len);
}

void xcoin_crypto_secure_zero(void *data, size_t data_len) {
    volatile uint8_t *cursor = (volatile uint8_t *)data;
    size_t i;
    if (data == NULL) {
        return;
    }
    for (i = 0; i < data_len; ++i) {
        cursor[i] = 0;
    }
}

void xcoin_crypto_free(void *data) {
    free(data);
}
