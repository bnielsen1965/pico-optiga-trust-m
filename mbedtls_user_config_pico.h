/*
 * mbedtls_user_config_pico.h - Pico (RP2350) adaptation of the bundled
 * Mbed TLS 4.x configuration for the shielded-connection crypto PAL.
 *
 * Included via TF_PSA_CRYPTO_USER_CONFIG_FILE, i.e. *after* the stock
 * psa/crypto_config.h, so it can override its defaults:
 *
 *  - MBEDTLS_PSA_BUILTIN_GET_ENTROPY (the stock default) only works on
 *    Unix/Windows (getrandom() / BCryptGenRandom). On bare metal we select
 *    MBEDTLS_PSA_DRIVER_GET_ENTROPY instead and provide
 *    mbedtls_platform_get_entropy() in pal/pal_os_psa_platform.c, backed
 *    by the RP2350 hardware TRNG.
 *
 *  - MBEDTLS_PLATFORM_MS_TIME_ALT: the stock mbedtls_ms_time() is also
 *    Unix/Windows-only. We provide mbedtls_ms_time() in
 *    pal/pal_os_psa_platform.c from the Pico timer.
 *
 *  - MBEDTLS_FS_IO is off: the stock config leaves it on, which compiles
 *    host-file-system helpers (seed-file read/write, MPI file parsing)
 *    into the crypto archive. The device has no host filesystem; its
 *    storage is littlefs behind the app's own API.
 *
 *  - MBEDTLS_PSA_CRYPTO_STORAGE_C / MBEDTLS_PSA_ITS_FILE_C are off: the
 *    stock config enables persistent-key storage on the file-based PSA ITS
 *    (open/read/write/remove). The PAL only ever uses volatile keys
 *    (import, use, wipe), so the whole subsystem is dropped.
 *
 * Nothing else is changed: the PSA crypto core, AES, CCM, SHA-256 and key
 * derivation all come from the stock defaults.
 */
#ifndef MBEDTLS_USER_CONFIG_PICO_H
#define MBEDTLS_USER_CONFIG_PICO_H

#undef MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_DRIVER_GET_ENTROPY

#define MBEDTLS_PLATFORM_MS_TIME_ALT

#undef MBEDTLS_FS_IO
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_PSA_ITS_FILE_C

#endif /* MBEDTLS_USER_CONFIG_PICO_H */
