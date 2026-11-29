/*
 * test_aes_cbc.c - host known-answer tests for AES-256-CBC (the firmware's
 * PIN-store cipher, src/firmware/crypto/aes_cbc.c over the vault GCM core).
 *
 * Vectors: NIST SP 800-38A F.2.5 (CBC-AES256.Encrypt) and F.2.6
 * (CBC-AES256.Decrypt), transcribed from the official PDF
 * (nvlpubs.nist.gov) and cross-checked with Python's `cryptography`
 * (OpenSSL backend) before being baked in. NOTE: the AES-256 tables use a
 * different plaintext for blocks #3/#4 than the AES-128/AES-192 tables —
 * do not "correct" 30c81c46.../f69f2445... to the 39f2.../55d5... sequence.
 * The inverse cipher is additionally verified as D(E(x)) == x.
 */

#include <stdio.h>
#include <string.h>

#include "aes_cbc.h"
#include "vault_gcm.h"

static int s_failures = 0;

static void check(bool ok, const char *what)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) {
        s_failures++;
    }
}

static void from_hex(const char *hex, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned v;
        (void)sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static bool to_hex_eq(const uint8_t *buf, size_t len, const char *hex)
{
    uint8_t ref[512];
    if (len > sizeof(ref)) {
        return false;
    }
    from_hex(hex, ref, len);
    return 0 == memcmp(buf, ref, len);
}

// Deterministic pseudo-random bytes (fixed seed): good enough for
// self-consistency round trips, not for anything else.
static void prng(uint8_t *out, size_t len, uint32_t *seed)
{
    for (size_t i = 0; i < len; i++) {
        *seed = (*seed) * 1664525u + 1013904223u;
        out[i] = (uint8_t)(*seed >> 24);
    }
}

int main(void)
{
    // --- AES-256 block cipher (the newly exposed core) ----------------------

    // 1. FIPS-197 Appendix C.3: key 000102...1f, block 00112233...ff.
    {
        uint8_t key[32], in[16], out[16], back[16];
        vault_gcm_aes256_ctx_t ctx;
        from_hex("000102030405060708090a0b0c0d0e0f1011121314151617"
                 "18191a1b1c1d1e1f", key, 32);
        from_hex("00112233445566778899aabbccddeeff", in, 16);
        vault_gcm_aes256_init(&ctx, key);
        vault_gcm_aes256_encrypt_block(&ctx, in, out);
        // C.3 is AES-256; 69c4e0d8... is the C.1 (AES-128) answer.
        check(to_hex_eq(out, 16, "8ea2b7ca516745bfeafc49904b496089"),
              "1: FIPS-197 C.3 block encrypt");
        vault_gcm_aes256_decrypt_block(&ctx, out, back);
        check(0 == memcmp(back, in, 16), "1: block decrypt inverts encrypt");
    }

    // 2. D(E(x)) == x on 64 random blocks.
    {
        uint8_t key[32], in[16], out[16], back[16];
        vault_gcm_aes256_ctx_t ctx;
        uint32_t seed = 0xc0ffee;
        from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d7"
                 "2d9810a30914dff4", key, 32);
        vault_gcm_aes256_init(&ctx, key);
        bool ok = true;
        for (int i = 0; i < 64; i++) {
            prng(in, 16, &seed);
            vault_gcm_aes256_encrypt_block(&ctx, in, out);
            vault_gcm_aes256_decrypt_block(&ctx, out, back);
            ok = ok && (0 == memcmp(back, in, 16));
        }
        check(ok, "2: D(E(x)) == x on 64 random blocks");
    }

    // --- NIST SP 800-38A F.2.5 / F.2.6 (CBC-AES256) --------------------------

    // Key/IV and the four plaintext blocks exactly as in the document
    // (blocks #3/#4 are NOT the AES-128/192 tables' 39f2.../55d5...).
    static const uint8_t key[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4 };
    static const uint8_t iv[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f };
    static const char *pt_hex[4] = {
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710" };
    static const char *ct_hex[4] = {
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
        "9cfc4e967edb808d679f777bc6702c7d",
        "39f23369a9d9bacfa530e26304231461",
        "b2eb05e2c39be9fcda6c19078c6a9d1b" };

    // 3. F.2.5 encrypt.
    {
        uint8_t pt[64], ct[64];
        for (int i = 0; i < 4; i++) {
            from_hex(pt_hex[i], pt + 16 * i, 16);
        }
        check(aes_cbc_encrypt(key, iv, pt, 64, ct), "3: F.2.5 encrypt (call)");
        for (int i = 0; i < 4; i++) {
            char what[48];
            snprintf(what, sizeof(what), "3: F.2.5 ciphertext block #%d", i + 1);
            check(to_hex_eq(ct + 16 * i, 16, ct_hex[i]), what);
        }
    }

    // 4. F.2.6 decrypt.
    {
        uint8_t ct[64], pt[64];
        for (int i = 0; i < 4; i++) {
            from_hex(ct_hex[i], ct + 16 * i, 16);
        }
        check(aes_cbc_decrypt(key, iv, ct, 64, pt), "4: F.2.6 decrypt (call)");
        for (int i = 0; i < 4; i++) {
            char what[48];
            snprintf(what, sizeof(what), "4: F.2.6 plaintext block #%d", i + 1);
            check(to_hex_eq(pt + 16 * i, 16, pt_hex[i]), what);
        }
    }

    // --- PKCS#7 convenience --------------------------------------------------

    // 5. The PIN-store shape: 19 B in -> 32 B out -> 19 B back.
    {
        uint8_t pt[19], ct[32], back[32];
        size_t ct_len = 0, pt_len = 0;
        uint32_t seed = 0x5eed;
        prng(pt, 19, &seed);
        check(aes_cbc_encrypt_pkcs7(key, iv, pt, 19, ct, sizeof(ct), &ct_len),
              "5: pkcs7 encrypt 19 B (call)");
        check(32 == ct_len, "5: pkcs7 19 B -> 32 B");
        check(aes_cbc_decrypt_pkcs7(key, iv, ct, ct_len, back, sizeof(back), &pt_len),
              "5: pkcs7 decrypt (call)");
        check(19 == pt_len && 0 == memcmp(back, pt, 19), "5: 19 B round trip");
    }

    // 6. Boundary payloads: 16 B (full pad block) and 0 B (pad block only).
    {
        uint8_t pt[16] = { 0 }, ct[32], back[32];
        size_t ct_len = 0, pt_len = 0;
        check(aes_cbc_encrypt_pkcs7(key, iv, pt, 16, ct, sizeof(ct), &ct_len) &&
              32 == ct_len &&
              aes_cbc_decrypt_pkcs7(key, iv, ct, ct_len, back, sizeof(back), &pt_len) &&
              16 == pt_len && 0 == memcmp(back, pt, 16),
              "6: pkcs7 16 B round trip (full pad block)");

        ct_len = 0;
        pt_len = 0;
        check(aes_cbc_encrypt_pkcs7(key, iv, NULL, 0, ct, sizeof(ct), &ct_len) &&
              16 == ct_len &&
              aes_cbc_decrypt_pkcs7(key, iv, ct, ct_len, back, sizeof(back), &pt_len) &&
              0 == pt_len,
              "6: pkcs7 0 B round trip (pad block only)");
    }

    // 7. Rejection: bad lengths, small caps, corrupt padding.
    {
        uint8_t pt[32], ct[48];
        size_t ct_len = 0, pt_len = 0;
        check(!aes_cbc_encrypt(key, iv, pt, 15, ct), "7: raw encrypt 15 B rejected");
        check(!aes_cbc_encrypt(key, iv, pt, 0, ct), "7: raw encrypt 0 B rejected");
        check(!aes_cbc_decrypt(key, iv, ct, 17, pt), "7: raw decrypt 17 B rejected");
        check(!aes_cbc_encrypt_pkcs7(key, iv, pt, 257, ct, sizeof(ct), &ct_len),
              "7: pkcs7 > 256 B rejected");
        check(!aes_cbc_encrypt_pkcs7(key, iv, pt, 19, ct, 31, &ct_len),
              "7: pkcs7 ct_cap too small rejected");

        // Valid 30 B payload (pad 6); flip the last ct byte so the pad byte
        // no longer matches the (unchanged) second-to-last pad byte.
        uint32_t seed7 = 0xabcd;
        prng(pt, 30, &seed7);
        aes_cbc_encrypt_pkcs7(key, iv, pt, 30, ct, sizeof(ct), &ct_len);
        ct[ct_len - 1] = (uint8_t)(ct[ct_len - 1] ^ 0x01);
        check(!aes_cbc_decrypt_pkcs7(key, iv, ct, ct_len, pt, sizeof(pt), &pt_len),
              "7: corrupt padding rejected");
        check(!aes_cbc_decrypt_pkcs7(key, iv, ct, ct_len + 1, pt, sizeof(pt), &pt_len),
              "7: pkcs7 non-multiple-of-16 ct_len rejected");
    }

    // 8. Random round trips through pkcs7 at several lengths.
    {
        uint8_t pt[64], ct[80], back[64];
        uint32_t seed = 0x1234;
        bool ok = true;
        for (size_t len = 1; len <= 40; len++) {
            size_t ct_len = 0, pt_len = 0;
            prng(pt, len, &seed);
            ok = ok && aes_cbc_encrypt_pkcs7(key, iv, pt, len, ct, sizeof(ct), &ct_len);
            ok = ok && aes_cbc_decrypt_pkcs7(key, iv, ct, ct_len, back, sizeof(back), &pt_len);
            ok = ok && (len == pt_len) && (0 == memcmp(back, pt, len));
        }
        check(ok, "8: pkcs7 round trips len 1..40");
    }

    printf("%s\n", s_failures ? "FAILURES" : "all tests passed");
    return s_failures ? 1 : 0;
}
