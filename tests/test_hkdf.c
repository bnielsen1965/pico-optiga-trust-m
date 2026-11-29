/*
 * test_hkdf.c - host known-answer tests for Sweet B's HKDF-SHA256
 * (libs/sweet-b/src/sb_hkdf.c).
 *
 * Vector discipline: expected values transcribed from RFC 5869 Appendix A
 * (SHA-256 test cases 1-3, fetched from rfc-editor.org) and cross-checked
 * with python3 hashlib/hmac before baking in (hkdf_vectors.py). The final
 * test exercises the exact CTAP 2.3 protocol-2 KDF form the firmware will
 * use (DISCOVERABLE.md 3.3):
 *
 *   PRK  = HKDF-Extract(salt = 32 x 0x00, IKM = Z)
 *   key  = HKDF-Expand(PRK, info = "CTAP2 HMAC key" | "CTAP2 AES key")
 *
 * with Z = the RFC 5903 8.1 ECDH shared secret.
 *
 * Note on the PRK checks: sb_hkdf_extract_finish() deliberately zeroes the
 * state's output buffer after moving the PRK into the HMAC key state, so
 * the PRK is not readable from the state. It is verified directly with the
 * one-shot sb_hmac_sha256() (PRK = HMAC-SHA256(salt, IKM) per RFC 5869
 * 2.2); the OKM checks then cover extract+expand end to end.
 */

#include <stdio.h>
#include <string.h>

#include <sb_hkdf.h>

static int s_failures = 0;

static void check(int ok, const char *what)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) {
        s_failures++;
    }
}

static int hex_eq(const uint8_t *buf, size_t len, const uint8_t *ref,
                  size_t ref_len)
{
    return (len == ref_len) ? (0 == memcmp(buf, ref, len)) : 0;
}

int main(void)
{
    sb_hkdf_state_t hkdf;
    sb_hmac_sha256_state_t hmac;
    uint8_t okm[96];
    uint8_t prk[32];

    /* --- RFC 5869 A.1 (SHA-256) ---------------------------------------- */
    {
        uint8_t ikm[22], salt[13], info[10];
        for (int i = 0; i < 22; i++) {
            ikm[i] = 0x0b;
        }
        for (int i = 0; i < 13; i++) {
            salt[i] = (uint8_t)i;
        }
        for (int i = 0; i < 10; i++) {
            info[i] = (uint8_t)(0xf0 + i);
        }
        static const uint8_t exp_prk[32] = {
            0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
            0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
            0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
            0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5,
        };
        static const uint8_t exp_okm[42] = {
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
            0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
            0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
            0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
            0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
            0x58, 0x65,
        };
        sb_hmac_sha256(&hmac, prk, salt, 13, ikm, 22);
        check(hex_eq(prk, 32, exp_prk, sizeof(exp_prk)),
              "RFC 5869 A.1: PRK = HMAC(salt, IKM)");
        sb_hkdf_extract(&hkdf, salt, 13, ikm, 22);
        sb_hkdf_expand(&hkdf, info, 10, okm, 42);
        check(hex_eq(okm, 42, exp_okm, sizeof(exp_okm)),
              "RFC 5869 A.1: OKM (42 octets)");
    }

    /* --- RFC 5869 A.2 (SHA-256) ---------------------------------------- */
    {
        uint8_t ikm[80], salt[80], info[80];
        for (int i = 0; i < 80; i++) {
            ikm[i] = (uint8_t)i;
            salt[i] = (uint8_t)(0x60 + i);
            info[i] = (uint8_t)(0xb0 + i);
        }
        static const uint8_t exp_prk[32] = {
            0x06, 0xa6, 0xb8, 0x8c, 0x58, 0x53, 0x36, 0x1a,
            0x06, 0x10, 0x4c, 0x9c, 0xeb, 0x35, 0xb4, 0x5c,
            0xef, 0x76, 0x00, 0x14, 0x90, 0x46, 0x71, 0x01,
            0x4a, 0x19, 0x3f, 0x40, 0xc1, 0x5f, 0xc2, 0x44,
        };
        static const uint8_t exp_okm[82] = {
            0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1,
            0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a, 0x49, 0x34,
            0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8,
            0xa0, 0x50, 0xcc, 0x4c, 0x19, 0xaf, 0xa9, 0x7c,
            0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72,
            0x71, 0xcb, 0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09,
            0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
            0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71,
            0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec, 0x3e, 0x87,
            0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f,
            0x1d, 0x87,
        };
        sb_hmac_sha256(&hmac, prk, salt, 80, ikm, 80);
        check(hex_eq(prk, 32, exp_prk, sizeof(exp_prk)),
              "RFC 5869 A.2: PRK = HMAC(salt, IKM)");
        sb_hkdf_extract(&hkdf, salt, 80, ikm, 80);
        sb_hkdf_expand(&hkdf, info, 80, okm, 82);
        check(hex_eq(okm, 82, exp_okm, sizeof(exp_okm)),
              "RFC 5869 A.2: OKM (82 octets)");
    }

    /* --- RFC 5869 A.3 (SHA-256) ---------------------------------------- */
    {
        uint8_t ikm[22];
        for (int i = 0; i < 22; i++) {
            ikm[i] = 0x0b;
        }
        static const uint8_t exp_prk[32] = {
            0x19, 0xef, 0x24, 0xa3, 0x2c, 0x71, 0x7b, 0x16,
            0x7f, 0x33, 0xa9, 0x1d, 0x6f, 0x64, 0x8b, 0xdf,
            0x96, 0x59, 0x67, 0x76, 0xaf, 0xdb, 0x63, 0x77,
            0xac, 0x43, 0x4c, 0x1c, 0x29, 0x3c, 0xcb, 0x04,
        };
        static const uint8_t exp_okm[42] = {
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f,
            0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c, 0x5a, 0x31,
            0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e,
            0xc3, 0x45, 0x4e, 0x5f, 0x3c, 0x73, 0x8d, 0x2d,
            0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a,
            0x96, 0xc8,
        };
        uint8_t no_salt[1] = {0}; /* non-NULL empty key for the one-shot HMAC */
        sb_hmac_sha256(&hmac, prk, no_salt, 0, ikm, 22);
        check(hex_eq(prk, 32, exp_prk, sizeof(exp_prk)),
              "RFC 5869 A.3: PRK (zero-length salt)");
        sb_hkdf_extract(&hkdf, NULL, 0, ikm, 22);
        sb_hkdf_expand(&hkdf, NULL, 0, okm, 42);
        check(hex_eq(okm, 42, exp_okm, sizeof(exp_okm)),
              "RFC 5869 A.3: OKM (zero-length info)");
    }

    /* --- CTAP 2.3 protocol-2 KDF form ------------------------------------
     * Z = RFC 5903 8.1 shared secret; salt = 32 x 0x00. */
    {
        static const uint8_t z[32] = {
            0xd6, 0x84, 0x0f, 0x6b, 0x42, 0xf6, 0xed, 0xaf,
            0xd1, 0x31, 0x16, 0xe0, 0xe1, 0x25, 0x65, 0x20,
            0x2f, 0xef, 0x8e, 0x9e, 0xce, 0x7d, 0xce, 0x03,
            0x81, 0x24, 0x64, 0xd0, 0x4b, 0x94, 0x42, 0xde,
        };
        uint8_t salt[32] = {0};
        static const uint8_t exp_prk[32] = {
            0x75, 0x3d, 0xfd, 0x30, 0x23, 0x96, 0xf6, 0x3a,
            0xf1, 0xf7, 0xd6, 0x46, 0x63, 0x69, 0x6b, 0x40,
            0x34, 0x53, 0xbf, 0x45, 0x91, 0xa2, 0x0d, 0x3f,
            0x79, 0x1a, 0xce, 0x88, 0x4c, 0xb3, 0xea, 0xca,
        };
        static const uint8_t exp_hmac_key[32] = {
            0xb9, 0x11, 0x1d, 0x38, 0x25, 0x54, 0xaa, 0x6b,
            0xa0, 0xa8, 0x70, 0x4b, 0x14, 0xba, 0x83, 0xe5,
            0x92, 0x60, 0x20, 0x4b, 0x3e, 0xd2, 0xe0, 0x8b,
            0xf1, 0xc8, 0x87, 0x60, 0x2f, 0x9d, 0x46, 0x36,
        };
        static const uint8_t exp_aes_key[32] = {
            0x41, 0xc8, 0x21, 0x3d, 0xa7, 0xd8, 0x45, 0x55,
            0x2c, 0x23, 0xda, 0x07, 0xf9, 0x46, 0xf6, 0xfe,
            0x28, 0x95, 0x1e, 0x81, 0xf6, 0x2e, 0x21, 0x03,
            0x04, 0x3a, 0xf9, 0x4b, 0x29, 0xfe, 0x1b, 0x18,
        };
        static const char k_info_hmac[] = "CTAP2 HMAC key";
        static const char k_info_aes[] = "CTAP2 AES key";

        sb_hmac_sha256(&hmac, prk, salt, 32, z, 32);
        check(hex_eq(prk, 32, exp_prk, sizeof(exp_prk)),
              "CTAP kdf: PRK = Extract(salt=32x00, Z)");
        sb_hkdf_extract(&hkdf, salt, 32, z, 32);
        sb_hkdf_expand(&hkdf, (const uint8_t *)k_info_hmac,
                       sizeof(k_info_hmac) - 1, okm, 32);
        check(hex_eq(okm, 32, exp_hmac_key, sizeof(exp_hmac_key)),
              "CTAP kdf: HMAC key = Expand(PRK, \"CTAP2 HMAC key\")");
        sb_hkdf_expand(&hkdf, (const uint8_t *)k_info_aes,
                       sizeof(k_info_aes) - 1, okm, 32);
        check(hex_eq(okm, 32, exp_aes_key, sizeof(exp_aes_key)),
              "CTAP kdf: AES key = Expand(PRK, \"CTAP2 AES key\")");
    }

    if (s_failures) {
        printf("\n%d FAILURE(S)\n", s_failures);
    } else {
        printf("\nALL PASS\n");
    }
    return s_failures ? 1 : 0;
}
