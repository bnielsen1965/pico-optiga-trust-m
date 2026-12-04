/*
 * pal_crypt.c - crypto PAL for the OPTIGA Trust M shielded connection.
 *
 * Implements the pal_crypt_* functions the vendor presentation layer
 * (ifx_i2c_presentation_layer.c) calls for the AES-128-CCM shielded
 * connection: TLS-PRF key setup and per-frame encrypt/decrypt.
 *
 * Backend: Mbed TLS 4.x PSA crypto - the tfpsacrypto library the vendor
 * tree bundles at external/mbedtls-4.x (same target the firmware links
 * against when PICO_OPTIGA_SHIELDED_CONNECTION=ON). All keys are imported
 * as ephemeral (volatile) PSA keys and destroyed on exit; no state is kept
 * between calls, so the PRL's NULL pal_crypt_t context is fine.
 *
 * - pal_crypt_tls_prf_sha256:     RFC 5246 sec. 5 P_HMAC-SHA256, via the
 *                                 PSA TLS 1.2 PRF key-derivation algorithm.
 * - pal_crypt_encrypt_aes128_ccm: AES-128-CCM; output = ciphertext || MAC
 *                                 (the PRL frame layout; in-place safe).
 * - pal_crypt_decrypt_aes128_ccm: AES-128-CCM; input = ciphertext || MAC;
 *                                 verifies the MAC, outputs the plaintext.
 * - pal_crypt_version:            TF-PSA-Crypto version string.
 *
 * Adapted from the vendor's extras/pal/pal_crypt_psa.c (MIT, Infineon).
 * One deliberate difference: their pthread_once init is replaced by a plain
 * static flag. On the Pico the PAL is reached from a single task context
 * (the I2C/USB core-0 rule) and the host tests are single-threaded, so a
 * lock-free one-shot init is sufficient; the flag makes the intent explicit.
 */

#include <psa/crypto.h>
#include <stdbool.h>
#include <string.h>
#include <tf-psa-crypto/build_info.h>

#include "pal_crypt.h"
#include "pal_os_memory.h"

#define PAL_CRYPT_MAX_LABEL_SEED_LENGTH (96U)
#define PAL_CRYPT_AES128_KEY_BYTES (16U)

/* PSA crypto initialization, performed exactly once (see file header). */
static bool pal_psa_initialized = false;
static psa_status_t pal_psa_init_status = PSA_ERROR_BAD_STATE;

static psa_status_t pal_psa_init_once(void) {
    if (!pal_psa_initialized) {
        pal_psa_init_status = psa_crypto_init();
        pal_psa_initialized = true;
    }
    return pal_psa_init_status;
}

pal_status_t pal_crypt_tls_prf_sha256(
    pal_crypt_t *p_pal_crypt,
    const uint8_t *p_secret,
    uint16_t secret_length,
    const uint8_t *p_label,
    uint16_t label_length,
    const uint8_t *p_seed,
    uint16_t seed_length,
    uint8_t *p_derived_key,
    uint16_t derived_key_length
) {
    (void)p_pal_crypt;

    pal_status_t return_value = PAL_STATUS_FAILURE;
    psa_status_t st;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    bool key_imported = false;
    psa_algorithm_t alg = PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256);
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    do {
#ifdef OPTIGA_LIB_DEBUG_NULL_CHECK
        if (p_secret == NULL || p_label == NULL || p_seed == NULL || p_derived_key == NULL) {
            break;
        }
#endif  // OPTIGA_LIB_DEBUG_NULL_CHECK

        if (pal_psa_init_once() != PSA_SUCCESS) {
            break;
        }

        if ((uint32_t)label_length + (uint32_t)seed_length > PAL_CRYPT_MAX_LABEL_SEED_LENGTH) {
            break;
        }
        /* Import the shared secret as an ephemeral derive key. */
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
        psa_set_key_algorithm(&attr, alg);
        psa_set_key_type(&attr, PSA_KEY_TYPE_DERIVE);
        st = psa_import_key(&attr, p_secret, (size_t)secret_length, &key_id);
        psa_reset_key_attributes(&attr);
        if (st != PSA_SUCCESS) {
            break;
        }
        key_imported = true;

        /* Derive: PRF(secret, label, seed) = P_HMAC-SHA256(secret, label || seed).
         * The PSA TLS 1.2 PRF algorithm takes the three inputs separately. */
        st = psa_key_derivation_setup(&operation, alg);
        if (st != PSA_SUCCESS) {
            break;
        }
        st = psa_key_derivation_set_capacity(&operation, derived_key_length);
        if (st != PSA_SUCCESS) {
            break;
        }
        st = psa_key_derivation_input_bytes(
            &operation,
            PSA_KEY_DERIVATION_INPUT_SEED,
            p_seed,
            seed_length
        );
        if (st != PSA_SUCCESS) {
            break;
        }
        st = psa_key_derivation_input_key(&operation, PSA_KEY_DERIVATION_INPUT_SECRET, key_id);
        if (st != PSA_SUCCESS) {
            break;
        }
        st = psa_key_derivation_input_bytes(
            &operation,
            PSA_KEY_DERIVATION_INPUT_LABEL,
            p_label,
            label_length
        );
        if (st != PSA_SUCCESS) {
            break;
        }
        st = psa_key_derivation_output_bytes(&operation, p_derived_key, derived_key_length);
        if (st != PSA_SUCCESS) {
            break;
        }
        return_value = PAL_STATUS_SUCCESS;

    } while (false);

    /* Clean up */
    (void)psa_key_derivation_abort(&operation);
    if (key_imported) {
        (void)psa_destroy_key(key_id);
    }

    /* Do not leak partial key material to the caller on failure. */
    if (return_value != PAL_STATUS_SUCCESS && p_derived_key != NULL) {
        pal_os_memset(p_derived_key, 0, derived_key_length);
    }

    return return_value;
}

pal_status_t pal_crypt_encrypt_aes128_ccm(
    pal_crypt_t *p_pal_crypt,
    const uint8_t *p_plain_text,
    uint16_t plain_text_length,
    const uint8_t *p_encrypt_key,
    const uint8_t *p_nonce,
    uint16_t nonce_length,
    const uint8_t *p_associated_data,
    uint16_t associated_data_length,
    uint8_t mac_size,
    uint8_t *p_cipher_text
) {
    (void)p_pal_crypt;

    pal_status_t return_value = PAL_STATUS_FAILURE;
    psa_status_t st;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    bool key_imported = false;
    size_t out_len = 0;

    do {
#ifdef OPTIGA_LIB_DEBUG_NULL_CHECK
        if (p_plain_text == NULL || p_encrypt_key == NULL || p_nonce == NULL
            || p_associated_data == NULL || p_cipher_text == NULL) {
            break;
        }
#endif  // OPTIGA_LIB_DEBUG_NULL_CHECK

        if (pal_psa_init_once() != PSA_SUCCESS) {
            break;
        }

        psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&attr, PAL_CRYPT_AES128_KEY_BYTES * 8U);
        psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
        psa_set_key_algorithm(&attr, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, mac_size));

        st = psa_import_key(&attr, p_encrypt_key, PAL_CRYPT_AES128_KEY_BYTES, &key_id);
        psa_reset_key_attributes(&attr);
        if (st != PSA_SUCCESS) {
            break;
        }
        key_imported = true;

        /* Output layout expected by the caller: ciphertext || tag.
         * psa_aead_encrypt() appends the tag to the ciphertext buffer,
         * which is exactly that layout. In-place (pt == ct) is safe: the
         * CCM core processes the input block-by-block before writing. */
        st = psa_aead_encrypt(
            key_id,
            PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, mac_size),
            p_nonce,
            nonce_length,
            p_associated_data,
            associated_data_length,
            p_plain_text,
            plain_text_length,
            p_cipher_text,
            (size_t)plain_text_length + mac_size,
            &out_len
        );
        if (st == PSA_SUCCESS && out_len == (size_t)plain_text_length + mac_size) {
            return_value = PAL_STATUS_SUCCESS;
        }
    } while (false);
    if (key_imported) {
        (void)psa_destroy_key(key_id);
    }

    return return_value;
}

pal_status_t pal_crypt_decrypt_aes128_ccm(
    pal_crypt_t *p_pal_crypt,
    const uint8_t *p_cipher_text,
    uint16_t cipher_text_length,
    const uint8_t *p_decrypt_key,
    const uint8_t *p_nonce,
    uint16_t nonce_length,
    const uint8_t *p_associated_data,
    uint16_t associated_data_length,
    uint8_t mac_size,
    uint8_t *p_plain_text
) {
    (void)p_pal_crypt;

    pal_status_t return_value = PAL_STATUS_FAILURE;
    psa_status_t st;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    bool key_imported = false;
    size_t out_len = 0;

    do {
#ifdef OPTIGA_LIB_DEBUG_NULL_CHECK
        if (p_cipher_text == NULL || p_decrypt_key == NULL || p_nonce == NULL
            || p_associated_data == NULL || p_plain_text == NULL) {
            break;
        }
#endif  // OPTIGA_LIB_DEBUG_NULL_CHECK

        if (cipher_text_length < mac_size) {
            break;
        }

        if (pal_psa_init_once() != PSA_SUCCESS) {
            break;
        }

        psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&attr, PAL_CRYPT_AES128_KEY_BYTES * 8U);
        psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
        psa_set_key_algorithm(&attr, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, mac_size));

        st = psa_import_key(&attr, p_decrypt_key, PAL_CRYPT_AES128_KEY_BYTES, &key_id);
        psa_reset_key_attributes(&attr);
        if (st != PSA_SUCCESS) {
            break;
        }
        key_imported = true;

        /* Input layout: ciphertext || tag (the tag is part of the buffer,
         * verified before any plaintext is released). */
        st = psa_aead_decrypt(
            key_id,
            PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, mac_size),
            p_nonce,
            nonce_length,
            p_associated_data,
            associated_data_length,
            p_cipher_text,
            cipher_text_length,
            p_plain_text,
            (size_t)cipher_text_length - mac_size,
            &out_len
        );
        if (st == PSA_SUCCESS && out_len == (size_t)cipher_text_length - mac_size) {
            return_value = PAL_STATUS_SUCCESS;
        }
    } while (false);

    if (key_imported) {
        (void)psa_destroy_key(key_id);
    }

    return return_value;
}

pal_status_t pal_crypt_version(uint8_t *p_crypt_lib_version_info, uint16_t *length) {
    const char *v = TF_PSA_CRYPTO_VERSION_STRING_FULL;
    size_t vlen;

#ifdef OPTIGA_LIB_DEBUG_NULL_CHECK
    if (p_crypt_lib_version_info == NULL || length == NULL) {
        return PAL_STATUS_INVALID_INPUT;
    }
#endif  // OPTIGA_LIB_DEBUG_NULL_CHECK

    vlen = strlen(v);
    if (vlen + 1U > (size_t)*length) {
        return PAL_STATUS_FAILURE;
    }

    pal_os_memcpy(p_crypt_lib_version_info, v, vlen);
    p_crypt_lib_version_info[vlen] = (uint8_t)'\0';
    *length = (uint16_t)vlen;

    return PAL_STATUS_SUCCESS;
}
