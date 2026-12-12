/*
 * aes_cbc.c - AES-256-CBC mode over the vault GCM core (see aes_cbc.h).
 *
 * CBC: C_i = E_K(P_i ^ C_{i-1}) with C_0 = IV; decryption undoes it with
 * the inverse cipher. The block cipher itself is the NIST-verified core in
 * examples/vault/vault_gcm.c; this file only adds the chaining.
 */

#include "aes_cbc.h"

#include <string.h>

#include "vault_gcm.h"

// One pass over whole 16-byte blocks, chaining through prev. The two
// directions are NOT mirrors of each other: encrypt XORs first
// (C_i = E_K(P_i ^ C_{i-1})), decrypt XORs last (P_i = D_K(C_i) ^ C_{i-1}).
static void cbc_xcrypt(bool enc, const vault_gcm_aes256_ctx_t *ctx,
                       const uint8_t *in, size_t len, uint8_t *out,
                       uint8_t prev[16])
{
    for (size_t off = 0; off < len; off += 16) {
        uint8_t d[16];
        if (enc) {
            uint8_t x[16];
            for (int i = 0; i < 16; i++) {
                x[i] = (uint8_t)(in[off + i] ^ prev[i]);
            }
            vault_gcm_aes256_encrypt_block(ctx, x, out + off);
            memcpy(prev, out + off, 16);
        } else {
            vault_gcm_aes256_decrypt_block(ctx, in + off, d);
            for (int i = 0; i < 16; i++) {
                out[off + i] = (uint8_t)(d[i] ^ prev[i]);
            }
            memcpy(prev, in + off, 16);
        }
    }
}

bool aes_cbc_encrypt(const uint8_t key[AES_CBC_KEY_LEN],
                     const uint8_t iv[AES_CBC_IV_LEN],
                     const uint8_t *pt, size_t len, uint8_t *ct)
{
    if (len == 0 || len % 16 != 0) {
        return false;
    }
    vault_gcm_aes256_ctx_t ctx;
    vault_gcm_aes256_init(&ctx, key);
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    cbc_xcrypt(true, &ctx, pt, len, ct, prev);
    return true;
}

bool aes_cbc_decrypt(const uint8_t key[AES_CBC_KEY_LEN],
                     const uint8_t iv[AES_CBC_IV_LEN],
                     const uint8_t *ct, size_t len, uint8_t *pt)
{
    if (len == 0 || len % 16 != 0) {
        return false;
    }
    vault_gcm_aes256_ctx_t ctx;
    vault_gcm_aes256_init(&ctx, key);
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    cbc_xcrypt(false, &ctx, ct, len, pt, prev);
    return true;
}

bool aes_cbc_encrypt_pkcs7(const uint8_t key[AES_CBC_KEY_LEN],
                           const uint8_t iv[AES_CBC_IV_LEN],
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *ct, size_t ct_cap, size_t *ct_len)
{
    if (pt_len > AES_CBC_MAX_PT || ct_len == NULL) {
        return false;
    }
    size_t pad = 16 - (pt_len % 16);  // PKCS#7 always pads (1..16)
    size_t total = pt_len + pad;
    if (ct_cap < total) {
        return false;
    }
    uint8_t buf[AES_CBC_MAX_PT + 16];
    memcpy(buf, pt, pt_len);
    memset(buf + pt_len, (int)pad, pad);
    if (!aes_cbc_encrypt(key, iv, buf, total, ct)) {
        return false;
    }
    *ct_len = total;
    return true;
}

bool aes_cbc_decrypt_pkcs7(const uint8_t key[AES_CBC_KEY_LEN],
                           const uint8_t iv[AES_CBC_IV_LEN],
                           const uint8_t *ct, size_t ct_len,
                           uint8_t *pt, size_t pt_cap, size_t *pt_len)
{
    if (ct_len == 0 || ct_len % 16 != 0 ||
        ct_len - 16 > AES_CBC_MAX_PT || pt_len == NULL) {
        return false;
    }
    uint8_t buf[AES_CBC_MAX_PT + 16];
    if (!aes_cbc_decrypt(key, iv, ct, ct_len, buf)) {
        return false;
    }
    size_t pad = buf[ct_len - 1];
    if (pad < 1 || pad > 16) {
        return false;
    }
    for (size_t i = ct_len - pad; i < ct_len; i++) {
        if (buf[i] != pad) {
            return false;
        }
    }
    size_t plain_len = ct_len - pad;
    if (plain_len > pt_cap) {
        return false;
    }
    memcpy(pt, buf, plain_len);
    *pt_len = plain_len;
    return true;
}
