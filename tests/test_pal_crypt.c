/*
 * test_pal_crypt.c — native unit test for the crypto PAL
 * (pal/pal_crypt.c), the Mbed TLS 4.x PSA backend for the shielded
 * connection. Plain asserts, no framework.
 *
 * Vectors (test_vectors.h):
 *   - AES-128-CCM: seven official NIST CAVP KATs covering the PRL frame
 *     shapes (8/16-byte tag, 8/13-byte nonce, 0/5/32-byte AAD,
 *     0/1/24-byte payload). Encrypt must reproduce ct||tag exactly;
 *     decrypt must recover the plaintext.
 *   - TLS-PRF-SHA256 (RFC 5246): 40/33/32-byte outputs at the PRL key-setup
 *     shape (64-byte secret, 16-byte "Platform Binding" label, 32-byte
 *     seed) plus an independent 17-byte case.
 *
 * Plus: a PRL-shaped round trip (8-byte nonce, 5-byte AAD, 200-byte
 * payload, in-place encrypt like the PRL does), negative tests (tampered
 * tag / AAD / ciphertext / key must all fail), and the version string.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "pal_crypt.h"
#include "test_vectors.h"

/* Encrypt a CCM vector and check the output equals the expected ct||tag. */
static void ccm_encrypt_kat(const ccm_vec *v) {
    uint8_t out[64];

    pal_status_t st = pal_crypt_encrypt_aes128_ccm(
        NULL, v->pt, (uint16_t)v->pt_len, v->key, v->nonce,
        (uint16_t)v->nonce_len, v->aad, (uint16_t)v->aad_len,
        (uint8_t)v->tlen, out);
    assert(st == PAL_STATUS_SUCCESS);
    if (0 != memcmp(out, v->ct, (size_t)v->ct_len)) {
        fprintf(stderr, "CCM encrypt MISMATCH (%s, tlen=%d):\n  got      ",
                v->name, v->tlen);
        for (int i = 0; i < v->ct_len; i++) fprintf(stderr, "%02x", out[i]);
        fprintf(stderr, "\n  expected ");
        for (int i = 0; i < v->ct_len; i++) fprintf(stderr, "%02x", v->ct[i]);
        fprintf(stderr, "\n");
        assert(0);
    }
}

/* Decrypt a CCM vector's ct||tag and check the plaintext is recovered. */
static void ccm_decrypt_kat(const ccm_vec *v) {
    uint8_t out[64];

    pal_status_t st = pal_crypt_decrypt_aes128_ccm(
        NULL, v->ct, (uint16_t)v->ct_len, v->key, v->nonce,
        (uint16_t)v->nonce_len, v->aad, (uint16_t)v->aad_len,
        (uint8_t)v->tlen, out);
    assert(st == PAL_STATUS_SUCCESS);
    if (v->pt_len > 0 && 0 != memcmp(out, v->pt, (size_t)v->pt_len)) {
        fprintf(stderr, "CCM decrypt MISMATCH (%s): plaintext not recovered\n",
                v->name);
        assert(0);
    }
}

static void prf_kat(const prf_vec *v) {
    uint8_t out[64];

    pal_status_t st = pal_crypt_tls_prf_sha256(
        NULL, v->secret, (uint16_t)v->secret_len, v->label,
        (uint16_t)v->label_len, v->seed, (uint16_t)v->seed_len,
        out, (uint16_t)v->out_len);
    assert(st == PAL_STATUS_SUCCESS);
    if (0 != memcmp(out, v->out, (size_t)v->out_len)) {
        fprintf(stderr, "PRF MISMATCH (%s):\n  got      ", v->name);
        for (int i = 0; i < v->out_len; i++) fprintf(stderr, "%02x", out[i]);
        fprintf(stderr, "\n  expected ");
        for (int i = 0; i < v->out_len; i++) fprintf(stderr, "%02x", v->out[i]);
        fprintf(stderr, "\n");
        assert(0);
    }
}

/* PRL-shaped round trip: 8-byte nonce (4 key-derived + 4 sequence),
 * 5-byte AAD (the PRL frame header), 200-byte payload, 8-byte tag.
 * The encrypt is in-place, exactly as the PRL calls it. */
static void ccm_round_trip(void) {
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t nonce[8] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x01};
    static const uint8_t aad[5] = {0x00, 0x01, 0x00, 0xc8, 0x00};
    static const int plen = 200;

    static uint8_t frame[200 + 8]; /* payload grows in place: ct||tag */
    for (int i = 0; i < plen; i++) frame[i] = (uint8_t)(i * 7 + 1);
    uint8_t saved[200];
    memcpy(saved, frame, (size_t)plen);

    pal_status_t st = pal_crypt_encrypt_aes128_ccm(
        NULL, frame, (uint16_t)plen, key, nonce, 8u, aad, 5u, 8u, frame);
    assert(st == PAL_STATUS_SUCCESS);

    /* The tag region must actually depend on the content (sanity). */
    uint8_t back[200];
    st = pal_crypt_decrypt_aes128_ccm(
        NULL, frame, (uint16_t)(plen + 8), key, nonce, 8u, aad, 5u, 8u, back);
    assert(st == PAL_STATUS_SUCCESS);
    assert(0 == memcmp(back, saved, (size_t)plen));
}

/* Negative tests: each single-byte corruption must make decrypt fail. */
static void ccm_negative(void) {
    static const uint8_t key[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const uint8_t nonce[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    static const uint8_t aad[5] = {0x00, 0x02, 0x00, 0x10, 0x00};
    static const int plen = 16;

    static uint8_t pt[16] = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};
    static uint8_t frame[16 + 8];
    uint8_t back[16];

    pal_status_t st = pal_crypt_encrypt_aes128_ccm(
        NULL, pt, 16u, key, nonce, 8u, aad, 5u, 8u, frame);
    assert(st == PAL_STATUS_SUCCESS);
    st = pal_crypt_decrypt_aes128_ccm(
        NULL, frame, 24u, key, nonce, 8u, aad, 5u, 8u, back);
    assert(st == PAL_STATUS_SUCCESS); /* uncorrupted frame decrypts */
    assert(0 == memcmp(back, pt, 16u));

    /* Tamper with the tag (last 8 bytes). */
    frame[16] ^= 0x01;
    st = pal_crypt_decrypt_aes128_ccm(NULL, frame, 24u, key, nonce, 8u, aad, 5u, 8u, back);
    assert(st == PAL_STATUS_FAILURE);
    frame[16] ^= 0x01;

    /* Tamper with the ciphertext. */
    frame[3] ^= 0x80;
    st = pal_crypt_decrypt_aes128_ccm(NULL, frame, 24u, key, nonce, 8u, aad, 5u, 8u, back);
    assert(st == PAL_STATUS_FAILURE);
    frame[3] ^= 0x80;

    /* Tamper with the AAD. */
    uint8_t aad_bad[5];
    memcpy(aad_bad, aad, 5);
    aad_bad[0] ^= 0x01;
    st = pal_crypt_decrypt_aes128_ccm(NULL, frame, 24u, key, nonce, 8u, aad_bad, 5u, 8u, back);
    assert(st == PAL_STATUS_FAILURE);

    /* Wrong key. */
    static const uint8_t key_bad[16] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};
    st = pal_crypt_decrypt_aes128_ccm(NULL, frame, 24u, key_bad, nonce, 8u, aad, 5u, 8u, back);
    assert(st == PAL_STATUS_FAILURE);

    /* Frame shorter than the tag is rejected outright. */
    st = pal_crypt_decrypt_aes128_ccm(NULL, frame, 8u, key, nonce, 8u, aad, 5u, 8u, back);
    assert(st == PAL_STATUS_FAILURE);
}

static void version_check(void) {
    uint8_t buf[64];
    uint16_t len = (uint16_t)sizeof(buf);

    pal_status_t st = pal_crypt_version(buf, &len);
    assert(st == PAL_STATUS_SUCCESS);
    assert(len > 0);
    assert(buf[len] == '\0');
    assert(NULL != strstr((const char *)buf, "TF-PSA-Crypto"));

    /* Buffer too small for the string + NUL. */
    uint16_t small = 2;
    st = pal_crypt_version(buf, &small);
    assert(st == PAL_STATUS_FAILURE);
}

int main(void) {
    for (int i = 0; i < ccm_vector_count; i++) {
        ccm_encrypt_kat(&ccm_vectors[i]);
        ccm_decrypt_kat(&ccm_vectors[i]);
    }
    for (int i = 0; i < prf_vector_count; i++) {
        prf_kat(&prf_vectors[i]);
    }

    ccm_round_trip();
    ccm_negative();
    version_check();

    printf("test_pal_crypt: all assertions passed\n");
    return 0;
}
