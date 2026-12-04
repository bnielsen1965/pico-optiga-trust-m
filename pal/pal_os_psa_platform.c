/*
 * pal_os_psa_platform.c
 *
 * Platform ALT implementations for the Mbed TLS 4.x PSA crypto core on the
 * Pico (RP2350). Selected by mbedtls_user_config_pico.h
 * (TF_PSA_CRYPTO_USER_CONFIG_FILE) and compiled into the tfpsacrypto
 * archive by the submodule's CMakeLists when
 * PICO_OPTIGA_SHIELDED_CONNECTION=ON (not into pico_optiga: the crypto
 * archive's entropy_poll.o references mbedtls_platform_get_entropy, so the
 * definition must live in the same archive to avoid a circular static
 * link). The native test build uses the stock configuration, whose
 * built-in time/entropy implementations work on Linux.
 *
 *  - mbedtls_ms_time(): the core's DRBG time input. The stock
 *    implementation is Unix/Windows-only; here it is milliseconds since
 *    boot from the 64-bit hardware timer (the RP2350 timer runs at 1 MHz,
 *    so raw ticks are microseconds - the same read the SDK's time_us_64()
 *    performs, kept local so this file needs no pico/time.h umbrella).
 *
 *  - mbedtls_platform_get_entropy(): the core's entropy source. The stock
 *    built-in source is Unix/Windows-only; here it is the RP2350 hardware
 *    TRNG (Arm TrustZone RNG block), read straight from the registers
 *    (this Pico SDK copy ships no TRNG convenience driver). The TRNG is a
 *    true hardware RNG, so every byte is rated at full entropy
 *    (estimate_bits = 8 * output_size, as the PSA driver API requires).
 *
 * Both functions are reached only from the PSA core (psa_crypto_init and
 * DRBG reseeding), which the firmware drives from a single core - the same
 * single-core discipline as the rest of the crypto path.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hardware/structs/timer.h"
#include "hardware/structs/trng.h"

#include "mbedtls/platform.h"
#include "mbedtls/platform_time.h"
#include "psa/crypto.h"

mbedtls_ms_time_t mbedtls_ms_time(void) {
    /* Read the 64-bit counter of the default timer instance (timer0),
     * retrying if it wraps mid-read - the same read the SDK's time_us_64()
     * performs. */
    uint32_t lo, hi, lo2;
    do {
        hi = timer0_hw->timerawh;
        lo = timer0_hw->timerawl;
        lo2 = timer0_hw->timerawl;
    } while (lo2 < lo);
    uint64_t us = ((uint64_t)hi << 32) | lo;
    return (mbedtls_ms_time_t)(us / 1000);
}

/* Enable the TRNG entropy source once (the register resets to 0). */
static void trng_enable(void) {
    static bool on = false;
    if (!on) {
        trng_hw->rnd_source_enable = TRNG_RND_SOURCE_ENABLE_RND_SRC_EN_BITS;
        on = true;
    }
}

int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags,
                                 size_t *estimate_bits,
                                 unsigned char *output,
                                 size_t output_size) {
    (void)flags;
    trng_enable();
    size_t off = 0;
    while (off < output_size) {
        /* Wait for the 192-bit Entropy Holding Register to fill. */
        while ((trng_hw->rng_isr & TRNG_RNG_ISR_EHR_VALID_BITS) == 0) {
        }
        /* Read all six words so the EHR is fully consumed. */
        uint32_t words[6];
        for (size_t w = 0; w < 6; w++) {
            words[w] = trng_hw->ehr_data[w];
        }
        size_t take = output_size - off;
        if (take > 24) {
            take = 24;
        }
        memcpy(output + off, words, take);
        off += take;
    }
    *estimate_bits = output_size * 8;
    return PSA_SUCCESS;
}
