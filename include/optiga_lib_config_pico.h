/**
 * optiga_lib_config_pico.h
 *
 * Pico-specific compilation configuration for the Infineon OPTIGA Trust M
 * host library, selected via OPTIGA_LIB_EXTERNAL (see
 * third_party/optiga-trust-m/include/optiga_lib_config.h).
 *
 * Used for BOTH the plain and the shielded build (CMake option
 * PICO_OPTIGA_SHIELDED_CONNECTION). Based on the vendor's
 * optiga_lib_config_m_v3.h with deliberate changes:
 *
 *  1. The shielded (encrypted) connection is enabled only when the
 *     PICO_OPTIGA_SHIELDED_CONNECTION compile definition is present:
 *     then the vendor presentation layer (handshake + AES-128-CCM
 *     framing) is compiled into the data link on the pal_crypt_* /
 *     Mbed TLS backend, and the default protection level is
 *     FULL_PROTECTION (SHIELDED_CONNECTION.md, D5). Without the
 *     definition the library builds with plain IFX I2C.
 *
 *  2. The default reset type is WARM (2) instead of COLD (0): the bench
 *     board wires RST to GP22, but VDD is hardwired to the Pico's 3.3 V,
 *     so a cold reset (VDD + RST) is not possible.
 */

#ifndef _OPTIGA_LIB_CONFIG_PICO_H_
#define _OPTIGA_LIB_CONFIG_PICO_H_

#ifdef __cplusplus
extern "C" {
#endif

/** @brief OPTIGA CRYPT random number generation feature enable/disable macro */
#define OPTIGA_CRYPT_RANDOM_ENABLED
/** @brief OPTIGA CRYPT hash feature enable/disable macro */
#define OPTIGA_CRYPT_HASH_ENABLED
/** @brief OPTIGA CRYPT ECC generate keypair feature enable/disable macro */
#define OPTIGA_CRYPT_ECC_GENERATE_KEYPAIR_ENABLED
/** @brief OPTIGA CRYPT ECDSA signature feature enable/disable macro */
#define OPTIGA_CRYPT_ECDSA_SIGN_ENABLED
/** @brief OPTIGA CRYPT verify ECDSA signature feature enable/disable macro */
#define OPTIGA_CRYPT_ECDSA_VERIFY_ENABLED
/** @brief OPTIGA CRYPT ECDH feature enable/disable macro */
#define OPTIGA_CRYPT_ECDH_ENABLED
/** @brief OPTIGA CRYPT ECC 521 feature enable/disable macro */
#define OPTIGA_CRYPT_ECC_NIST_P_521_ENABLED
/** @brief OPTIGA CRYPT ECC Brainpool feature enable/disable macro */
#define OPTIGA_CRYPT_ECC_BRAINPOOL_P_R1_ENABLED
/** @brief OPTIGA CRYPT TLS PRF sha256 feature enable/disable macro */
#define OPTIGA_CRYPT_TLS_PRF_SHA256_ENABLED
/** @brief OPTIGA CRYPT TLS PRF sha384 feature enable/disable macro */
#define OPTIGA_CRYPT_TLS_PRF_SHA384_ENABLED
/** @brief OPTIGA CRYPT TLS PRF sha512 feature enable/disable macro */
#define OPTIGA_CRYPT_TLS_PRF_SHA512_ENABLED
/** @brief OPTIGA CRYPT RSA generate keypair feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_GENERATE_KEYPAIR_ENABLED
/** @brief OPTIGA CRYPT RSA sign feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_SIGN_ENABLED
/** @brief OPTIGA CRYPT RSA verify sign feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_VERIFY_ENABLED
/** @brief OPTIGA CRYPT RSA Encrypt feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_ENCRYPT_ENABLED
/** @brief OPTIGA CRYPT RSA Decrypt feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_DECRYPT_ENABLED
/** @brief OPTIGA CRYPT RSA pre-master feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_PRE_MASTER_SECRET_ENABLED
/** @brief OPTIGA CRYPT RSA SSA with SHA512 as digest feature enable/disable macro */
#define OPTIGA_CRYPT_RSA_SSA_SHA512_ENABLED
/** @brief OPTIGA CRYPT symmetric encrypt feature enable/disable macro */
#define OPTIGA_CRYPT_SYM_ENCRYPT_ENABLED
/** @brief OPTIGA CRYPT symmetric decrypt feature enable/disable macro */
#define OPTIGA_CRYPT_SYM_DECRYPT_ENABLED
/** @brief OPTIGA CRYPT HMAC feature enable/disable macro */
#define OPTIGA_CRYPT_HMAC_ENABLED
/** @brief OPTIGA CRYPT HKDF feature enable/disable macro */
#define OPTIGA_CRYPT_HKDF_ENABLED
/** @brief OPTIGA CRYPT symmetric generate key feature enable/disable macro */
#define OPTIGA_CRYPT_SYM_GENERATE_KEY_ENABLED
/** @brief OPTIGA CRYPT generate auth code feature enable/disable macro */
#define OPTIGA_CRYPT_GENERATE_AUTH_CODE_ENABLED
/** @brief OPTIGA CRYPT HMAC verify feature enable/disable macro */
#define OPTIGA_CRYPT_HMAC_VERIFY_ENABLED
/** @brief OPTIGA CRYPT clear AUTO state feature enable/disable macro */
#define OPTIGA_CRYPT_CLEAR_AUTO_STATE_ENABLED

/** @brief OPTIGA COMMS shielded connection feature.
 *
 * Defined for the shielded build (PICO_OPTIGA_SHIELDED_CONNECTION):
 * the vendor presentation layer (handshake + AES-128-CCM framing) is
 * compiled into the data link on the pal_crypt_* / Mbed TLS backend.
 * See file header.
 */
#if defined(PICO_OPTIGA_SHIELDED_CONNECTION)
#define OPTIGA_COMMS_SHIELDED_CONNECTION
#endif

/** @brief Default protection level for OPTIGA CRYPT and UTIL APIs.
 *
 * Shielded build: FULL_PROTECTION (SHIELDED_CONNECTION.md, D5) — every
 * normal operation runs over the shielded connection. The per-operation
 * level resets to this default after each API call; the pairing flow
 * (D1) sets NO_PROTECTION explicitly per operation on an unpaired chip.
 * Plain build: NO_PROTECTION (plain IFX I2C).
 */
#if defined(PICO_OPTIGA_SHIELDED_CONNECTION)
#define OPTIGA_COMMS_DEFAULT_PROTECTION_LEVEL OPTIGA_COMMS_FULL_PROTECTION
#else
#define OPTIGA_COMMS_DEFAULT_PROTECTION_LEVEL OPTIGA_COMMS_NO_PROTECTION
#endif

/** @brief Default reset type in optiga_comms_open.
 *
 * Warm reset (2): RST pin is wired (GP22), VDD is not controllable.
 */
#define OPTIGA_COMMS_DEFAULT_RESET_TYPE (2U)

/** @brief NULL parameter check.
 *         To disable the check, undefine the macro
 */
#define OPTIGA_LIB_DEBUG_NULL_CHECK
/** @brief Maximum number of instance registration */
#define OPTIGA_CMD_MAX_REGISTRATIONS (0x06)
/** @brief Maximum buffer size required to communicate with OPTIGA */
#define OPTIGA_MAX_COMMS_BUFFER_SIZE (0x615)  // 1557 in decimal

/** @brief Macro to enable logger \n
 * Enable macro OPTIGA_LIB_ENABLE_UTIL_LOGGING for Util Service layer logging     \n
 * Enable macro OPTIGA_LIB_ENABLE_CRYPT_LOGGING for Crypt Service layer logging     \n
 * Enable macro OPTIGA_LIB_ENABLE_CMD_LOGGING for Command layer logging     \n
 * Enable macro OPTIGA_LIB_ENABLE_COMMS_LOGGING for Communication layer logging     */
#define OPTIGA_LIB_ENABLE_LOGGING
/** @brief Enable macro OPTIGA_PAL_INIT_ENABLED for calling pal_init functionality */
#define OPTIGA_PAL_INIT_ENABLED
/// @cond
#ifdef OPTIGA_LIB_ENABLE_LOGGING
/** @brief Macro to enable logger for Util service */
//#define OPTIGA_LIB_ENABLE_UTIL_LOGGING
/** @brief Macro to enable logger for Crypt service */
//#define OPTIGA_LIB_ENABLE_CRYPT_LOGGING
/** @brief Macro to enable logger for Command layer */
//#define OPTIGA_LIB_ENABLE_CMD_LOGGING
/** @brief Macro to enable logger for Communication layer */
//#define OPTIGA_LIB_ENABLE_COMMS_LOGGING
#endif
/// @endcond

/* Below are the example macros for protected update not for any feature */
/** @brief OPTIGA UTIL confidentiality protected update feature enable/disable macro */
#define EXAMPLE_OPTIGA_UTIL_PROTECTED_UPDATE_CONFIDENTIALITY_ENABLED
/** @brief OPTIGA UTIL key object protected update feature enable/disable macro */
#define EXAMPLE_OPTIGA_UTIL_PROTECTED_UPDATE_OBJECT_KEY_ENABLED
/** @brief OPTIGA UTIL metadata object protected update feature enable/disable macro */
#define EXAMPLE_OPTIGA_UTIL_PROTECTED_UPDATE_OBJECT_METADATA_ENABLED

#ifdef __cplusplus
}
#endif

#endif /* _OPTIGA_LIB_CONFIG_PICO_H_*/
