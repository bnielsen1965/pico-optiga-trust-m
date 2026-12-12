/*
 * aes_cbc.h - AES-256-CBC mode over the vault GCM core (vault_gcm.c).
 *
 * Pure C, no pico-sdk dependency: compiles identically on the host
 * (tests/test_aes_cbc.c, NIST SP 800-38A F.2.5/F.2.6) and on the RP2350.
 * Not side-channel hardened — like the vault GCM core it rides on, this
 * is bench/provisioning-grade software crypto, not a hardened
 * implementation for hostile-bus protection.
 *
 * Consumer: the CTAP 2.1+ clientPin protocol. The PIN record store is the
 * application's (examples/fido2/fido_pin.c calls the app-installed
 * cbc_encrypt/cbc_decrypt backend vtable); the PKCS#7 variants serve the
 * fixed-length record formats apps typically keep.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AES_CBC_KEY_LEN 32
#define AES_CBC_IV_LEN  16

// PKCS#7 payloads are buffered on the stack; keep records small.
#define AES_CBC_MAX_PT 256

// Raw CBC (no padding). len must be a non-zero multiple of 16. in and out
// must not alias. Returns false on a bad length.
bool aes_cbc_encrypt(const uint8_t key[AES_CBC_KEY_LEN],
                     const uint8_t iv[AES_CBC_IV_LEN],
                     const uint8_t *pt, size_t len, uint8_t *ct);
bool aes_cbc_decrypt(const uint8_t key[AES_CBC_KEY_LEN],
                     const uint8_t iv[AES_CBC_IV_LEN],
                     const uint8_t *ct, size_t len, uint8_t *pt);

// PKCS#7 convenience: encrypts pt_len bytes (0..AES_CBC_MAX_PT) to
// pt_len + (16 - pt_len % 16) ciphertext bytes. *ct_len receives the
// ciphertext length; ct must hold at least that many bytes.
bool aes_cbc_encrypt_pkcs7(const uint8_t key[AES_CBC_KEY_LEN],
                           const uint8_t iv[AES_CBC_IV_LEN],
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *ct, size_t ct_cap, size_t *ct_len);

// Inverse of aes_cbc_encrypt_pkcs7. ct_len must be a non-zero multiple of
// 16; the padding is validated (all pad bytes equal, 1..16) and the
// plaintext is written only if it is valid and fits in pt_cap.
bool aes_cbc_decrypt_pkcs7(const uint8_t key[AES_CBC_KEY_LEN],
                           const uint8_t iv[AES_CBC_IV_LEN],
                           const uint8_t *ct, size_t ct_len,
                           uint8_t *pt, size_t pt_cap, size_t *pt_len);
