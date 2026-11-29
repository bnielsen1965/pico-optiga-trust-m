// fido_cose.c — COSE_Key for ES256 (see fido_cose.h).

#include "fido_cose.h"

#include "fido_cbor.h"

#include <stddef.h>
#include <string.h>

// Shared encoder for the 5-entry CTAP2 COSE_Key map
//   { 1: 2, 3: alg, -1: 1, -2: X, -3: Y }
// (kty EC2, crv P-256 = 1) in the CTAP 2.3 spec's label layout
// (getPublicKey: 1=kty, 3=alg, -1=crv, -2=x, -3=y) — the form Yubico's
// python-fido2 and Firefox's authenticator-rs both require. Keys are in
// ascending encoded-byte order (0x01, 0x03, 0x20, 0x21, 0x22 — the RFC
// 8949 canonical sort). The only variable field is the COSE algorithm
// identifier (label 3), which differs by use:
//   * credential public key  -> -7  (ES256, ECDSA signing)
//   * keyAgreement ephemeral -> -25 (ECDH-ES / HKDF-SHA-256)
// Chrome's KeyAgreementResponse::ParseFromCOSE (device/fido/pin.cc)
// REJECTS the keyAgreement key unless alg == -25; libfido2 is lenient
// and accepts -7, which is why the CLI worked but the browser did not.
static uint32_t cose_encode(const uint8_t pub[64], uint8_t *out,
                            uint32_t out_max, int alg, uint32_t min_len)
{
    if ((NULL == pub) || (NULL == out) || (out_max < min_len)) {
        return 0;
    }

    fido_cbor_enc_t e;
    fido_cbor_enc_init(&e, out, out_max);
    fido_cbor_enc_map(&e, 5);
    fido_cbor_enc_uint(&e, 1);      // kty
    fido_cbor_enc_uint(&e, 2);      //   EC2
    fido_cbor_enc_uint(&e, 3);      // alg
    fido_cbor_enc_negint(&e, alg);  //   (use-specific)
    fido_cbor_enc_negint(&e, -1);   // crv
    fido_cbor_enc_uint(&e, 1);      //   P-256
    fido_cbor_enc_negint(&e, -2);   // x
    fido_cbor_enc_bytes(&e, pub, 32);
    fido_cbor_enc_negint(&e, -3);   // y
    fido_cbor_enc_bytes(&e, &pub[32], 32);

    if (e.overflow) {
        return 0;   // cannot happen (out_max was checked); be safe
    }
    return e.len;   // min_len
}

uint32_t fido_cose_encode_es256(const uint8_t pub[64], uint8_t *out,
                                uint32_t out_max)
{
    return cose_encode(pub, out, out_max, -7, FIDO_COSE_ES256_LEN);
}

uint32_t fido_cose_encode_ecdh_es256(const uint8_t pub[64], uint8_t *out,
                                     uint32_t out_max)
{
    return cose_encode(pub, out, out_max, -25, FIDO_COSE_ECDH_ES256_LEN);
}

// --- ECDSA signature DER encoding (WebAuthn L3 section 6.5.5) ------------

// Minimal DER INTEGER source for one 32-byte big-endian field: strip
// leading zero octets (DER requires the shortest encoding of the value)
// and report whether a 0x00 sign-pad octet is needed (high bit set).
static const uint8_t *der_field(const uint8_t v[32], uint32_t *len,
                                uint8_t *pad)
{
    uint32_t i = 0;
    while (i < 31 && 0x00 == v[i]) {
        i++;
    }
    *len = 32 - i;
    *pad = (v[i] & 0x80) ? 1 : 0;
    return &v[i];
}

uint32_t fido_ecdsa_der_encode(const uint8_t raw[64], uint8_t *out,
                               uint32_t out_max)
{
    if ((NULL == raw) || (NULL == out)) {
        return 0;
    }
    uint32_t len_r, len_s;
    uint8_t pad_r, pad_s;
    const uint8_t *r = der_field(raw, &len_r, &pad_r);
    const uint8_t *s = der_field(&raw[32], &len_s, &pad_s);
    const uint32_t body = (2 + pad_r + len_r) + (2 + pad_s + len_s);
    if (out_max < 2 + body) {
        return 0;
    }

    uint32_t o = 0;
    out[o++] = 0x30;                       // SEQUENCE
    out[o++] = (uint8_t)body;              // short form: body <= 70
    out[o++] = 0x02;                       // INTEGER (r)
    out[o++] = (uint8_t)(pad_r + len_r);
    if (pad_r) {
        out[o++] = 0x00;
    }
    memcpy(&out[o], r, len_r);
    o += len_r;
    out[o++] = 0x02;                       // INTEGER (s)
    out[o++] = (uint8_t)(pad_s + len_s);
    if (pad_s) {
        out[o++] = 0x00;
    }
    memcpy(&out[o], s, len_s);
    o += len_s;
    return o;
}
