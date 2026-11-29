//
// test_pin.c
//
// Host test for the CTAP2 clientPin state machine (examples/fido2/
// fido_pin.c) — CTAP 2.1 PS §6.4/§6.5, protocol 2 only.
//
// A deterministic fake backend stands in for the chip:
//   - keygen/ecdh/kdf: fixed keys (hmac_key = 0xB0+i, aes_key = 0xA0+i),
//     so every protocol-2 construction is reproducible;
//   - hmac: REAL HMAC-SHA-256 (fido_sha256);
//   - cbc: REAL AES-256-CBC (src/firmware/crypto/aes_cbc.c, NIST-verified);
//   - store: a RAM record; rand: a counter.
//
// The setPin/changePin vectors below (newPinEnc, pinUvAuthParam,
// pinHashEnc, stored PIN hashes) are cross-checked against an independent
// Python implementation of CTAP 2.1 §6.5.7 (the `cryptography` library)
// with the same fixed keys and IVs — the project's vector discipline.

#include <stdio.h>
#include <string.h>

#include "fido_pin.h"
#include "fido_ctap.h"     // the FIDO_CTAP2_ERR_* status codes
#include "fido_cbor.h"
#include "fido_cose.h"
#include "fido_sha256.h"
#include "aes_cbc.h"

// --- the fixed protocol-2 keys (the kdf hook returns these) ------------------

static uint8_t s_hmac_key[32];
static uint8_t s_aes_key[32];

// The platform key-agreement key (any valid COSE shape: the fake ecdh
// ignores the peer).
static uint8_t s_plat_x[32];
static uint8_t s_plat_y[32];

// --- the fake backend ---------------------------------------------------------

static fido_pin_record_t s_rec;    // the persistent record (RAM)
static uint8_t s_rand_counter;     // deterministic rand

static int fake_keygen(void *dev, uint8_t pub[64])
{
    (void)dev;
    for (int i = 0; i < 64; i++) {
        pub[i] = (uint8_t)(0xC0 + i);
    }
    return 0;
}

static int fake_ecdh(void *dev, const uint8_t peer[64], uint8_t z[32])
{
    (void)dev;
    (void)peer;
    for (int i = 0; i < 32; i++) {
        z[i] = (uint8_t)i;
    }
    return 0;
}

static int fake_kdf(void *dev, const uint8_t z[32], uint8_t hk[32], uint8_t ak[32])
{
    (void)dev;
    (void)z;
    memcpy(hk, s_hmac_key, 32);
    memcpy(ak, s_aes_key, 32);
    return 0;
}

// Real HMAC-SHA-256 over a 32-byte key (SHA-256 block is 64 bytes, so no
// key pre-hashing is needed).
static void hmac_sha256(const uint8_t key[32], const uint8_t *msg,
                        uint32_t len, uint8_t mac[32])
{
    uint8_t kpad[64];
    uint8_t inner[32];
    fido_sha256_ctx_t c;

    for (int i = 0; i < 32; i++) {
        kpad[i] = (uint8_t)(key[i] ^ 0x36u);
    }
    memset(kpad + 32, 0x36, 32);
    fido_sha256_init(&c);
    fido_sha256_update(&c, kpad, sizeof kpad);
    fido_sha256_update(&c, msg, len);
    fido_sha256_final(&c, inner);

    for (int i = 0; i < 32; i++) {
        kpad[i] = (uint8_t)(key[i] ^ 0x5Cu);
    }
    memset(kpad + 32, 0x5C, 32);
    fido_sha256_init(&c);
    fido_sha256_update(&c, kpad, sizeof kpad);
    fido_sha256_update(&c, inner, sizeof inner);
    fido_sha256_final(&c, mac);
}

static int fake_hmac(void *dev, const uint8_t key[32], const uint8_t *msg,
                     uint32_t len, uint8_t mac[32])
{
    (void)dev;
    hmac_sha256(key, msg, len, mac);
    return 0;
}

static int fake_cbc_dec(void *dev, const uint8_t key[32], const uint8_t iv[16],
                        const uint8_t *ct, uint32_t ct_len, uint8_t *pt)
{
    (void)dev;
    return aes_cbc_decrypt(key, iv, ct, ct_len, pt) ? 0 : -1;
}

static int fake_cbc_enc(void *dev, const uint8_t key[32], const uint8_t iv[16],
                        const uint8_t *pt, uint32_t pt_len, uint8_t *ct)
{
    (void)dev;
    return aes_cbc_encrypt(key, iv, pt, pt_len, ct) ? 0 : -1;
}

static int fake_store_get(void *dev, fido_pin_record_t *rec)
{
    (void)dev;
    *rec = s_rec;
    return 0;
}

static int fake_store_set(void *dev, const fido_pin_record_t *rec)
{
    (void)dev;
    s_rec = *rec;
    return 0;
}

static int fake_rand(void *dev, uint8_t *buf, uint32_t len)
{
    (void)dev;
    for (uint32_t i = 0; i < len; i++) {
        buf[i] = s_rand_counter++;
    }
    return 0;
}

static fido_pin_ops_t s_ops = {
    .keygen      = fake_keygen,
    .ecdh        = fake_ecdh,
    .kdf         = fake_kdf,
    .hmac        = fake_hmac,
    .cbc_decrypt = fake_cbc_dec,
    .cbc_encrypt = fake_cbc_enc,
    .store_get   = fake_store_get,
    .store_set   = fake_store_set,
    .rand        = fake_rand,
    .dev         = NULL,
};

// --- the cross-checked vectors (Python `cryptography`, same keys/IVs) --------
//
// aes_key  = 0xA0..0xBF, hmac_key = 0xB0..0xDF
// newPinEnc  IV = 0x10..0x1F, pinHashEnc IV = 0x30..0x3F

static const uint8_t V_NEWPINENC_1234[80] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    0x32,0x12,0xa4,0x1b,0x43,0xcc,0x12,0x3f,0x6d,0x95,0x73,0x75,0xc4,0x27,0x4e,0x6b,
    0xaa,0xbc,0x23,0xb9,0x2c,0x9c,0x66,0x00,0xf1,0x01,0xb7,0xd3,0x07,0xea,0x33,0xe9,
    0x49,0x0e,0x14,0x55,0x69,0x27,0x7e,0x7f,0xca,0xde,0xff,0x8c,0x50,0x59,0xb2,0x03,
    0xa0,0x25,0x52,0x7c,0x40,0x50,0xb0,0xc5,0x85,0x3d,0x0c,0x1a,0x51,0xd9,0x05,0x4e,
};
static const uint8_t V_PUAP_1234[32] = {
    0x4b,0x2b,0x78,0xa5,0xb8,0x20,0x0b,0xaa,0xd9,0xc5,0x32,0xfa,0xb9,0x77,0x2c,0x9d,
    0x2c,0x3c,0xeb,0x3f,0xb5,0xac,0x72,0x71,0xc9,0xe8,0xbc,0x2d,0x11,0x07,0x54,0xfe,
};
static const uint8_t V_PINHASH_1234[16] = {
    0x03,0xac,0x67,0x42,0x16,0xf3,0xe1,0x5c,0x76,0x1e,0xe1,0xa5,0xe2,0x55,0xf0,0x67,
};
static const uint8_t V_PINHASHENC_1234[32] = {
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
    0xec,0x78,0x17,0x16,0xd9,0xfc,0xa0,0xd3,0xc2,0x28,0x68,0xa3,0x11,0xc2,0x63,0x79,
};
static const uint8_t V_NEWPINENC_5678[80] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    0x46,0x0e,0x6d,0x5e,0x89,0x93,0x19,0xf8,0x5c,0x36,0x49,0xa0,0xa8,0x31,0xd5,0x4e,
    0xda,0xe8,0xf7,0x1c,0x46,0xf7,0xe4,0x4f,0x45,0x05,0x40,0x8c,0x78,0x85,0x92,0x79,
    0x54,0x6f,0x92,0xe3,0x37,0x95,0xbd,0x19,0x32,0x3e,0x22,0x48,0xfe,0x1a,0x3d,0xcf,
    0x08,0xc9,0xe4,0x38,0xc1,0xf5,0xa0,0xbd,0xa1,0xfc,0x3b,0xe9,0x73,0x1b,0x36,0xec,
};
static const uint8_t V_PUAP_CHANGE[32] = {
    0xd1,0xee,0x79,0xb7,0xd3,0x9d,0x0d,0xf8,0x8a,0x4e,0x91,0xc6,0xf7,0x02,0xf9,0xc2,
    0x8a,0x69,0x46,0xc6,0xbb,0xd3,0x11,0x4d,0x4a,0x64,0x9c,0xa0,0x93,0x48,0xf2,0x7b,
};
static const uint8_t V_PINHASH_5678[16] = {
    0xf8,0x63,0x8b,0x97,0x9b,0x2f,0x4f,0x79,0x3d,0xdb,0x6d,0xbd,0x19,0x7e,0x0e,0xe2,
};
static const uint8_t V_PINHASHENC_5678[32] = {
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
    0x50,0xd7,0xb9,0x5a,0xda,0x84,0xcd,0x06,0xc6,0x28,0x5c,0xe4,0x1c,0xc5,0x73,0xf8,
};
static const uint8_t V_PINHASHENC_0000[32] = {
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
    0xaf,0xe1,0x18,0x0b,0x5b,0x7e,0x65,0x7e,0x32,0x37,0x3d,0x5e,0x3a,0x9d,0x5f,0xce,
};
static const uint8_t V_NEWPINENC_123[80] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    0xdc,0x77,0xbb,0x26,0xdc,0xec,0x4a,0x83,0xca,0xc5,0x10,0x50,0x37,0x11,0xbe,0x13,
    0x52,0x52,0x14,0xce,0x20,0xac,0x3b,0xa3,0x70,0xcb,0x26,0x10,0x52,0x8a,0x86,0x16,
    0x51,0xc7,0x7e,0x26,0xe0,0xfb,0x21,0x70,0x1e,0xe4,0x01,0x53,0x8a,0x2f,0xb9,0x37,
    0xcf,0x59,0x1f,0xdb,0xde,0xdf,0xc0,0xd8,0x0f,0x44,0xea,0x98,0xd4,0x97,0xc8,0x85,
};
static const uint8_t V_PUAP_123[32] = {
    0xbb,0x2d,0xb7,0xc6,0x57,0x1b,0x7e,0x73,0x5c,0x6f,0xfa,0x59,0xa4,0xd9,0xac,0x7c,
    0x34,0x8f,0x94,0x0e,0x49,0x00,0x6c,0x82,0x60,0xb0,0x94,0x3f,0x21,0xaf,0xd1,0xa2,
};

// --- the check machinery ------------------------------------------------------

static int s_failures;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            s_failures++;                                                   \
            printf("FAIL %s:%d: %s\n", __func__, __LINE__, #cond);          \
        }                                                                   \
    } while (0)

// --- the request builder ------------------------------------------------------

typedef struct {
    bool     has_proto;
    uint32_t proto;
    uint32_t subcmd;
    bool     has_ga;
    bool     has_puap;
    const uint8_t *puap;
    bool     has_newpin;
    const uint8_t *newpin;
    uint32_t newpin_len;
    bool     has_pinhash;
    const uint8_t *pinhash;
    uint32_t pinhash_len;
    bool     has_perm;
    uint32_t perm;
    bool     has_rpid;
    const char *rpid;
} req_spec_t;

// Encode a COSE_Key map (the platform keyAgreement): {1:2, 3:-25, -1:1,
// -2:X, -3:Y} in canonical (encoded-key) order. alg is -25 to match what
// libfido2 actually sends (clients vary: -7, -25, -35) — the authenticator
// must accept it, since it only needs x||y for the ECDH.
static void enc_cose_key(fido_cbor_enc_t *e)
{
    fido_cbor_enc_map(e, 5);
    fido_cbor_enc_uint(e, 1);
    fido_cbor_enc_uint(e, 2);
    fido_cbor_enc_uint(e, 3);
    fido_cbor_enc_negint(e, -25);
    fido_cbor_enc_negint(e, -1);
    fido_cbor_enc_uint(e, 1);
    fido_cbor_enc_negint(e, -2);
    fido_cbor_enc_bytes(e, s_plat_x, 32);
    fido_cbor_enc_negint(e, -3);
    fido_cbor_enc_bytes(e, s_plat_y, 32);
}

// Build a clientPin request map (canonical key order 1,2,3,4,5,6,9,0x0A).
static uint32_t build_req(const req_spec_t *s, uint8_t *buf, uint32_t cap)
{
    fido_cbor_enc_t e;
    uint32_t n = 1;    // subCommand always

    if (s->has_proto) n++;
    if (s->has_ga) n++;
    if (s->has_puap) n++;
    if (s->has_newpin) n++;
    if (s->has_pinhash) n++;
    if (s->has_perm) n++;
    if (s->has_rpid) n++;

    fido_cbor_enc_init(&e, buf, cap);
    fido_cbor_enc_map(&e, n);
    if (s->has_proto) {
        fido_cbor_enc_uint(&e, 1);
        fido_cbor_enc_uint(&e, s->proto);
    }
    fido_cbor_enc_uint(&e, 2);
    fido_cbor_enc_uint(&e, s->subcmd);
    if (s->has_ga) {
        fido_cbor_enc_uint(&e, 3);
        enc_cose_key(&e);
    }
    if (s->has_puap) {
        fido_cbor_enc_uint(&e, 4);
        fido_cbor_enc_bytes(&e, s->puap, 32);
    }
    if (s->has_newpin) {
        fido_cbor_enc_uint(&e, 5);
        fido_cbor_enc_bytes(&e, s->newpin, s->newpin_len);
    }
    if (s->has_pinhash) {
        fido_cbor_enc_uint(&e, 6);
        fido_cbor_enc_bytes(&e, s->pinhash, s->pinhash_len);
    }
    if (s->has_perm) {
        // libfido2 (and most real clients) send `permissions` as a BARE
        // uint, not the spec-prose array. Encode the bare-uint form so the
        // parser's uint path is what's exercised — a regression to an
        // array-only check would fail these 0x09 tests.
        fido_cbor_enc_uint(&e, 9);
        fido_cbor_enc_uint(&e, s->perm);
    }
    if (s->has_rpid) {
        fido_cbor_enc_uint(&e, 0x0A);
        fido_cbor_enc_text(&e, s->rpid);
    }
    return e.len;
}

// --- the driver + response helpers ---------------------------------------------

static fido_pin_ctx_t s_ctx;

static uint32_t do_req(const uint8_t *req, uint32_t req_len, uint32_t now_ms,
                       uint8_t *resp, uint32_t resp_cap)
{
    uint32_t resp_len = 0;
    fido_pin_handle(&s_ctx, req, req_len, now_ms, resp, resp_cap, &resp_len);
    return resp_len;
}

// A "power cycle": the RAM state resets (strikes, block window, key,
// token); the record persists.
static void power_cycle(void)
{
    fido_pin_ctx_init(&s_ctx, &s_ops);
    fido_pin_initialize(&s_ctx);
}

// Fresh state (no record).
static void reset_all(void)
{
    memset(&s_rec, 0, sizeof s_rec);
    power_cycle();
}

// Extract the byte-string value for `key` from a success response.
static bool resp_bytes(const uint8_t *resp, uint32_t resp_len, uint32_t key,
                       const uint8_t **out, uint32_t *out_len)
{
    fido_cbor_dec_t d;
    fido_cbor_type_t t;
    uint64_t u;
    const uint8_t *data = NULL;
    uint32_t dlen = 0;

    fido_cbor_dec_init(&d, resp + 1, resp_len - 1);
    if (!fido_cbor_dec_item(&d, &t, &u, NULL, NULL) || FIDO_CBOR_MAP != t) {
        return false;
    }
    for (uint64_t i = 0; i < u; i++) {
        if (!fido_cbor_dec_item(&d, &t, &u, NULL, NULL)
            || FIDO_CBOR_UINT != t) {
            return false;
        }
        if (u == key) {
            if (!fido_cbor_dec_item(&d, &t, &u, &data, &dlen)
                || FIDO_CBOR_BYTES != t) {
                return false;
            }
            *out = data;
            *out_len = dlen;
            return true;
        }
        if (!fido_cbor_dec_skip(&d)) {
            return false;
        }
    }
    return false;
}

// Extract the uint value for `key` from a success response.
static bool resp_uint(const uint8_t *resp, uint32_t resp_len, uint32_t key,
                      uint64_t *out)
{
    fido_cbor_dec_t d;
    fido_cbor_type_t t;
    uint64_t u;
    const uint8_t *data = NULL;
    uint32_t dlen = 0;

    fido_cbor_dec_init(&d, resp + 1, resp_len - 1);
    if (!fido_cbor_dec_item(&d, &t, &u, NULL, NULL) || FIDO_CBOR_MAP != t) {
        return false;
    }
    for (uint64_t i = 0; i < u; i++) {
        if (!fido_cbor_dec_item(&d, &t, &u, NULL, NULL)
            || FIDO_CBOR_UINT != t) {
            return false;
        }
        if (u == key) {
            if (!fido_cbor_dec_item(&d, &t, &u, &data, &dlen)
                || FIDO_CBOR_UINT != t) {
                return false;
            }
            *out = u;
            return true;
        }
        if (!fido_cbor_dec_skip(&d)) {
            return false;
        }
    }
    return false;
}

// Extract the bool value for `key` from a success response.
static bool resp_bool(const uint8_t *resp, uint32_t resp_len, uint32_t key,
                      bool *out)
{
    fido_cbor_dec_t d;
    fido_cbor_type_t t;
    uint64_t u;
    const uint8_t *data = NULL;
    uint32_t dlen = 0;

    fido_cbor_dec_init(&d, resp + 1, resp_len - 1);
    if (!fido_cbor_dec_item(&d, &t, &u, NULL, NULL) || FIDO_CBOR_MAP != t) {
        return false;
    }
    for (uint64_t i = 0; i < u; i++) {
        if (!fido_cbor_dec_item(&d, &t, &u, NULL, NULL)
            || FIDO_CBOR_UINT != t) {
            return false;
        }
        if (u == key) {
            if (!fido_cbor_dec_item(&d, &t, &u, &data, &dlen)
                || FIDO_CBOR_BOOL != t) {
                return false;
            }
            *out = (0 != u);
            return true;
        }
        if (!fido_cbor_dec_skip(&d)) {
            return false;
        }
    }
    return false;
}

// Set the record to a known PIN (bypassing setPin) for tests that start
// from "a PIN is set".
static void seed_pin(const uint8_t hash16[16])
{
    s_rec.set = true;
    memcpy(s_rec.pin_hash, hash16, 16);
    s_rec.pin_retries = FIDO_PIN_RETRIES_MAX;
    s_rec.codepoint_len = 4;
}

// --- the tests ------------------------------------------------------------------

// A: getKeyAgreement (0x02).
static void test_key_agreement(void)
{
    uint8_t req[256], resp[256], expect[128];
    uint32_t req_len, resp_len;
    uint8_t cose[FIDO_COSE_ECDH_ES256_LEN];

    req_len = build_req(&(req_spec_t){ .subcmd = FIDO_PIN_INS_GET_KEY_AGREEMENT },
                        req, sizeof req);
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);

    CHECK(FIDO_CTAP2_OK == resp[0]);
    CHECK(resp_len > 1);
    CHECK(s_ctx.have_key);

    // The keyAgreement value MUST be a COSE_Key CBOR MAP (CTAP 2.1 §6.5.3)
    // -- NOT a byte string wrapping the map (the byte-string form is what
    // libfido2 rejects with FIDO_ERR_INTERNAL). Build the exact expected
    // response (0x00 status + {1: <cose map>}) and compare byte-for-byte;
    // this pins the map shape and that x/y carry the fake device key.
    // The keyAgreement COSE uses alg=-25 (ECDH-ES / HKDF-SHA-256), NOT
    // -7 (ES256): Chrome's KeyAgreementResponse::ParseFromCOSE rejects
    // the key unless alg==-25. The -25 is a 2-byte CBOR encoding, so the
    // key is 78 bytes (FIDO_COSE_ECDH_ES256_LEN), not 77.
    CHECK(FIDO_COSE_ECDH_ES256_LEN ==
          fido_cose_encode_ecdh_es256(s_ctx.pub, cose, sizeof cose));
    fido_cbor_enc_t e;
    fido_cbor_enc_init(&e, expect, sizeof expect);
    fido_cbor_enc_map(&e, 1);
    fido_cbor_enc_uint(&e, 1);
    memcpy(expect + e.len, cose, FIDO_COSE_ECDH_ES256_LEN);
    e.len += FIDO_COSE_ECDH_ES256_LEN;
    CHECK(1 + e.len == resp_len);
    CHECK(0 == memcmp(resp + 1, expect, e.len));
}

// B: getPINRetries (0x01) with no PIN.
static void test_retries_no_pin(void)
{
    uint8_t req[64], resp[64];
    uint32_t req_len, resp_len;
    uint64_t retries = 99;
    bool pc = true;

    req_len = build_req(&(req_spec_t){ .subcmd = FIDO_PIN_INS_GET_PIN_RETRIES },
                        req, sizeof req);
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);

    CHECK(FIDO_CTAP2_OK == resp[0]);
    CHECK(resp_uint(resp, resp_len, 3, &retries));
    CHECK(FIDO_PIN_RETRIES_MAX == retries);
    // powerCycleState (key 4) is absent when not auth-blocked.
    CHECK(!resp_bool(resp, resp_len, 4, &pc));
}

// C: setPIN (0x03).
static void test_set_pin(void)
{
    uint8_t req[256], resp[256];
    uint32_t req_len, resp_len;

    // C1: fresh set with the cross-checked "1234" vectors.
    {
        req_spec_t s = {
            .has_proto = true, .proto = 2,
            .subcmd = FIDO_PIN_INS_SET_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_1234,
            .has_newpin = true, .newpin = V_NEWPINENC_1234,
            .newpin_len = sizeof V_NEWPINENC_1234,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);

        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(1 == resp_len);    // bare status response
        CHECK(s_rec.set);
        CHECK(0 == memcmp(s_rec.pin_hash, V_PINHASH_1234, 16));
        CHECK(FIDO_PIN_RETRIES_MAX == s_rec.pin_retries);
        CHECK(4 == s_rec.codepoint_len);
        CHECK(fido_pin_pin_set(&s_ctx));
    }

    // C2: setPIN when a PIN is already set -> PIN_AUTH_INVALID.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_SET_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_1234,
            .has_newpin = true, .newpin = V_NEWPINENC_1234,
            .newpin_len = sizeof V_NEWPINENC_1234,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_AUTH_INVALID == resp[0]);
    }

    // C3: corrupt pinUvAuthParam -> PIN_AUTH_INVALID (fresh record).
    {
        reset_all();
        uint8_t bad_puap[32];
        memcpy(bad_puap, V_PUAP_1234, 32);
        bad_puap[0] ^= 0xFF;
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_SET_PIN,
            .has_ga = true,
            .has_puap = true, .puap = bad_puap,
            .has_newpin = true, .newpin = V_NEWPINENC_1234,
            .newpin_len = sizeof V_NEWPINENC_1234,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_AUTH_INVALID == resp[0]);
        CHECK(!s_rec.set);
    }

    // C4: missing parameters -> MISSING_PARAMETER.
    {
        reset_all();
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_SET_PIN,
            .has_ga = true,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_MISSING_PARAMETER == resp[0]);
    }

    // C5: too-short PIN (3 code points) -> PIN_POLICY_VIOLATION.
    {
        reset_all();
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_SET_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_123,
            .has_newpin = true, .newpin = V_NEWPINENC_123,
            .newpin_len = sizeof V_NEWPINENC_123,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION == resp[0]);
        CHECK(!s_rec.set);
    }

    // C6: protocol 1 -> INVALID_PARAMETER.
    {
        reset_all();
        req_spec_t s = {
            .has_proto = true, .proto = 1,
            .subcmd = FIDO_PIN_INS_SET_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_1234,
            .has_newpin = true, .newpin = V_NEWPINENC_1234,
            .newpin_len = sizeof V_NEWPINENC_1234,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_PARAMETER == resp[0]);
    }
}

// D: changePIN (0x04).
static void test_change_pin(void)
{
    uint8_t req[320], resp[64];
    uint32_t req_len, resp_len;

    // D1: no PIN set -> PIN_NOT_SET.
    {
        reset_all();
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_CHANGE_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_CHANGE,
            .has_newpin = true, .newpin = V_NEWPINENC_5678,
            .newpin_len = sizeof V_NEWPINENC_5678,
            .has_pinhash = true, .pinhash = V_PINHASHENC_1234,
            .pinhash_len = sizeof V_PINHASHENC_1234,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_NOT_SET == resp[0]);
    }

    // D2: correct old + new (the cross-checked "1234" -> "5678" vectors).
    {
        reset_all();
        seed_pin(V_PINHASH_1234);
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_CHANGE_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_CHANGE,
            .has_newpin = true, .newpin = V_NEWPINENC_5678,
            .newpin_len = sizeof V_NEWPINENC_5678,
            .has_pinhash = true, .pinhash = V_PINHASHENC_1234,
            .pinhash_len = sizeof V_PINHASHENC_1234,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(1 == resp_len);
        CHECK(0 == memcmp(s_rec.pin_hash, V_PINHASH_5678, 16));
        CHECK(FIDO_PIN_RETRIES_MAX == s_rec.pin_retries);
        CHECK(4 == s_rec.codepoint_len);
    }

    // D3: wrong old PIN -> PIN_INVALID, retries decremented.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_CHANGE_PIN,
            .has_ga = true,
            .has_puap = true, .puap = V_PUAP_CHANGE,
            .has_newpin = true, .newpin = V_NEWPINENC_5678,
            .newpin_len = sizeof V_NEWPINENC_5678,
            .has_pinhash = true, .pinhash = V_PINHASHENC_0000,
            .pinhash_len = sizeof V_PINHASHENC_0000,
        };
        // The puap above covers (newPinEnc_5678 || pinHashEnc_1234); with a
        // different pinHashEnc the HMAC must FAIL first (PIN_AUTH_INVALID).
        // Build the correct MAC for the wrong-hash request:
        uint8_t mac[32];
        uint8_t msg[sizeof V_NEWPINENC_5678 + sizeof V_PINHASHENC_0000];
        memcpy(msg, V_NEWPINENC_5678, sizeof V_NEWPINENC_5678);
        memcpy(msg + sizeof V_NEWPINENC_5678, V_PINHASHENC_0000,
               sizeof V_PINHASHENC_0000);
        hmac_sha256(s_hmac_key, msg, sizeof msg, mac);
        s.has_puap = true;
        s.puap = mac;
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_INVALID == resp[0]);
        CHECK(7 == s_rec.pin_retries);
        CHECK(1 == s_ctx.pin_fails);
        CHECK(0 == memcmp(s_rec.pin_hash, V_PINHASH_5678, 16));    // unchanged
    }

    // D4: bad pinUvAuthParam -> PIN_AUTH_INVALID, retries NOT decremented.
    {
        uint8_t mac[32];
        uint8_t msg[sizeof V_NEWPINENC_5678 + sizeof V_PINHASHENC_5678];
        memcpy(msg, V_NEWPINENC_5678, sizeof V_NEWPINENC_5678);
        memcpy(msg + sizeof V_NEWPINENC_5678, V_PINHASHENC_5678,
               sizeof V_PINHASHENC_5678);
        hmac_sha256(s_hmac_key, msg, sizeof msg, mac);
        mac[5] ^= 0x40;
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_CHANGE_PIN,
            .has_ga = true,
            .has_puap = true, .puap = mac,
            .has_newpin = true, .newpin = V_NEWPINENC_5678,
            .newpin_len = sizeof V_NEWPINENC_5678,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_AUTH_INVALID == resp[0]);
        CHECK(7 == s_rec.pin_retries);    // unchanged by the HMAC failure
        CHECK(1 == s_ctx.pin_fails);      // and not a mismatch strike
    }
}

// E: getPinToken (0x05).
static void test_get_pin_token(void)
{
    uint8_t req[256], resp[128];
    uint32_t req_len, resp_len;
    const uint8_t *tok_enc = NULL;
    uint32_t tok_len = 0;
    uint8_t iv[16], ct[32], pt[32];
    uint64_t u;

    // E1: no PIN -> PIN_NOT_SET.
    {
        reset_all();
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_NOT_SET == resp[0]);
    }

    // E2: correct PIN -> {2: iv||ct}, 48 bytes; decrypts to the state token.
    {
        reset_all();
        seed_pin(V_PINHASH_5678);
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);

        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(resp_bytes(resp, resp_len, 2, &tok_enc, &tok_len));
        CHECK(48 == tok_len);
        memcpy(iv, tok_enc, 16);
        memcpy(ct, tok_enc + 16, 32);
        CHECK(aes_cbc_decrypt(s_aes_key, iv, ct, 32, pt));
        CHECK(0 == memcmp(pt, s_ctx.token, 32));
        CHECK(s_ctx.token_valid);
        CHECK((FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA) == s_ctx.token_perm);
        CHECK(!s_ctx.token_has_rp);
        CHECK(1000 == s_ctx.token_issued_ms);
        (void)u;
    }

    // E3: a permissions parameter on 0x05 -> INVALID_PARAMETER.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
            .has_perm = true, .perm = FIDO_PIN_PERM_MC,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_PARAMETER == resp[0]);
    }

    // E4: an rpId parameter on 0x05 -> INVALID_PARAMETER.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
            .has_rpid = true, .rpid = "example.com",
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_PARAMETER == resp[0]);
    }

    // E5: wrong PIN -> PIN_INVALID, retries decremented.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_0000,
            .pinhash_len = sizeof V_PINHASHENC_0000,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_INVALID == resp[0]);
        CHECK(7 == s_rec.pin_retries);
    }
}

// F: getPinUvAuthTokenUsingPinWithPermissions (0x09).
static void test_uv_token_perms(void)
{
    uint8_t req[256], resp[128];
    uint32_t req_len, resp_len;
    const uint8_t *tok_enc = NULL;
    uint32_t tok_len = 0;
    uint8_t digest[32];

    // F1: mc-only permissions.
    {
        reset_all();
        seed_pin(V_PINHASH_5678);
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_UV_TOKEN_PERMS,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
            .has_perm = true, .perm = FIDO_PIN_PERM_MC,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(resp_bytes(resp, resp_len, 2, &tok_enc, &tok_len));
        CHECK(48 == tok_len);
        CHECK(FIDO_PIN_PERM_MC == s_ctx.token_perm);
        CHECK(!s_ctx.token_has_rp);
    }

    // F2: mc+ga with an rpId -> the rpId hash is associated.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_UV_TOKEN_PERMS,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
            .has_perm = true, .perm = FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA,
            .has_rpid = true, .rpid = "example.com",
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK((FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA) == s_ctx.token_perm);
        CHECK(s_ctx.token_has_rp);
        fido_sha256((const uint8_t *)"example.com", 11, digest);
        CHECK(0 == memcmp(digest, s_ctx.token_rp_hash, 32));
    }

    // F3: missing permissions -> MISSING_PARAMETER.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_UV_TOKEN_PERMS,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_MISSING_PARAMETER == resp[0]);
    }

    // F4: a denied permission (cm, 0x04) -> UNAUTHORIZED_PERMISSION.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_UV_TOKEN_PERMS,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
            .has_perm = true, .perm = 0x04u,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION == resp[0]);
    }

    // F5: mc + a denied permission -> UNAUTHORIZED_PERMISSION.
    {
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_UV_TOKEN_PERMS,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
            .has_perm = true, .perm = FIDO_PIN_PERM_MC | 0x04u,
        };
        req_len = build_req(&s, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION == resp[0]);
    }
}

// G: protocol + subcommand validation.
static void test_protocol_subcommand(void)
{
    uint8_t req[256], resp[64];
    uint32_t req_len;

    // G1: protocol 1 on a token request -> INVALID_PARAMETER.
    {
        reset_all();
        seed_pin(V_PINHASH_5678);
        req_spec_t s = {
            .has_proto = true, .proto = 1,
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
        };
        req_len = build_req(&s, req, sizeof req);
        do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_PARAMETER == resp[0]);
    }

    // G2/G3: the built-in-UV subcommands -> INVALID_SUBCOMMAND.
    {
        req_spec_t s = { .subcmd = 0x06 };
        req_len = build_req(&s, req, sizeof req);
        do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_SUBCOMMAND == resp[0]);

        s.subcmd = 0x07;
        req_len = build_req(&s, req, sizeof req);
        do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_SUBCOMMAND == resp[0]);
    }

    // G4: an empty request -> MISSING_PARAMETER.
    {
        do_req(req, 0, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_MISSING_PARAMETER == resp[0]);
    }

    // G5: garbage CBOR -> INVALID_CBOR.
    {
        uint8_t junk[8] = { 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x80, 0x5B, 0x00 };
        do_req(junk, sizeof junk, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_INVALID_CBOR == resp[0]);
    }
}

// H: PIN_AUTH_BLOCKED (3 consecutive PIN-hash mismatches).
static void test_auth_blocked(void)
{
    uint8_t req[256], resp[128];
    uint32_t req_len, resp_len;
    uint64_t retries = 99;
    bool pc = false;

    req_spec_t s = {
        .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
        .has_ga = true,
        .has_pinhash = true, .pinhash = V_PINHASHENC_0000,
        .pinhash_len = sizeof V_PINHASHENC_0000,
    };
    reset_all();
    seed_pin(V_PINHASH_5678);
    req_len = build_req(&s, req, sizeof req);

    // Strike 1 and 2: PIN_INVALID.
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
    CHECK(FIDO_CTAP2_ERR_PIN_INVALID == resp[0]);
    CHECK(7 == s_rec.pin_retries);
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
    CHECK(FIDO_CTAP2_ERR_PIN_INVALID == resp[0]);
    CHECK(6 == s_rec.pin_retries);

    // Strike 3: PIN_AUTH_BLOCKED (the key is regenerated each time).
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
    CHECK(FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED == resp[0]);
    CHECK(5 == s_rec.pin_retries);
    CHECK(s_ctx.pin_auth_blocked);

    // H2: further PIN operations are refused without checking the PIN.
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
    CHECK(FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED == resp[0]);
    CHECK(5 == s_rec.pin_retries);    // no further decrement

    // H3: getPINRetries reports the state (no error path).
    {
        req_spec_t r = { .subcmd = FIDO_PIN_INS_GET_PIN_RETRIES };
        req_len = build_req(&r, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(resp_uint(resp, resp_len, 3, &retries));
        CHECK(5 == retries);
        CHECK(resp_bool(resp, resp_len, 4, &pc));
        CHECK(pc);
    }

    // H4: getKeyAgreement still works (it is not a PIN operation).
    {
        req_spec_t r = { .subcmd = FIDO_PIN_INS_GET_KEY_AGREEMENT };
        req_len = build_req(&r, req, sizeof req);
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
    }

    // H5: a power cycle clears the block (the record persists).
    power_cycle();
    CHECK(!s_ctx.pin_auth_blocked);
    CHECK(0 == s_ctx.pin_fails);
    CHECK(5 == s_rec.pin_retries);
}

// I: PIN_BLOCKED (8 total mismatches, the 60 s window).
static void test_pin_blocked(void)
{
    uint8_t req[256], resp[128];
    uint32_t req_len, resp_len;
    uint64_t retries = 99;

    req_spec_t sw = {
        .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
        .has_ga = true,
        .has_pinhash = true, .pinhash = V_PINHASHENC_0000,
        .pinhash_len = sizeof V_PINHASHENC_0000,
    };
    req_spec_t sc = {
        .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
        .has_ga = true,
        .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
        .pinhash_len = sizeof V_PINHASHENC_5678,
    };
    req_spec_t sr = { .subcmd = FIDO_PIN_INS_GET_PIN_RETRIES };

    reset_all();
    seed_pin(V_PINHASH_5678);
    req_len = build_req(&sw, req, sizeof req);

    // I1: eight failures with a power cycle between each (so the 3-strike
    // counter never reaches 3 in one session).
    for (int i = 0; i < 8; i++) {
        resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
        if (i < 7) {
            CHECK(FIDO_CTAP2_ERR_PIN_INVALID == resp[0]);
            CHECK((uint8_t)(7 - i) == s_rec.pin_retries);
            power_cycle();    // resets the strikes; the record persists
        } else {
            CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);
            CHECK(0 == s_rec.pin_retries);
        }
    }

    // I2: inside the window -> PIN_BLOCKED.
    resp_len = do_req(req, req_len, 1000, resp, sizeof resp);
    CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);
    resp_len = do_req(req, req_len, 30000, resp, sizeof resp);
    CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);

    // I3: getPINRetries reports 0 (no error path).
    {
        uint32_t rl = build_req(&sr, req, sizeof req);
        resp_len = do_req(req, rl, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(resp_uint(resp, resp_len, 3, &retries));
        CHECK(0 == retries);
    }

    // I4: the window elapses (armed at 1000 -> 61000): retries restored,
    // and a correct PIN now succeeds (a correct PIN resets retries to max).
    {
        uint32_t rl = build_req(&sc, req, sizeof req);
        resp_len = do_req(req, rl, 60999, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);
        resp_len = do_req(req, rl, 61000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(FIDO_PIN_RETRIES_MAX == s_rec.pin_retries);
    }

    // I5: with no clock (now_ms 0) the block never elapses.
    {
        reset_all();
        seed_pin(V_PINHASH_5678);
        req_len = build_req(&sw, req, sizeof req);
        for (int i = 0; i < 8; i++) {
            resp_len = do_req(req, req_len, 0, resp, sizeof resp);
            if (i < 7) {
                power_cycle();
            }
        }
        CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);
        CHECK(0 == s_rec.pin_retries);
        resp_len = do_req(req, req_len, 0, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);
        // Even a "late" no-clock tick cannot unblock (0 < 0xFFFFFFFF).
        resp_len = do_req(req, req_len, 0, resp, sizeof resp);
        CHECK(FIDO_CTAP2_ERR_PIN_BLOCKED == resp[0]);
    }
}

// J: wipe (factory reset drops the RAM state; the app deletes the record).
static void test_wipe(void)
{
    reset_all();
    seed_pin(V_PINHASH_5678);
    CHECK(fido_pin_pin_set(&s_ctx));
    s_ctx.pin_fails = 2;
    s_ctx.pin_auth_blocked = true;
    s_ctx.pin_blocked_until = 12345;

    fido_pin_wipe(&s_ctx);
    CHECK(!s_ctx.have_key);
    CHECK(!s_ctx.token_valid);
    CHECK(0 == s_ctx.pin_fails);
    CHECK(!s_ctx.pin_auth_blocked);
    CHECK(0 == s_ctx.pin_blocked_until);
    CHECK(s_rec.set);    // the record is the app's to delete
}

// K: fido_pin_verify_request — the mc/ga pinUvAuthParam (phase 4). The key is
// the pinUvAuthToken; the message is the clientDataHash.
static void test_verify_request(void)
{
    uint8_t cdh[32], puap[32];
    const uint8_t rpid[] = "example.com";

    // K1: no token -> PUAT_REQUIRED.
    {
        reset_all();
        for (int i = 0; i < 32; i++) {
            cdh[i] = (uint8_t)i;
        }
        CHECK(FIDO_CTAP2_ERR_PUAT_REQUIRED ==
              fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_MC, rpid,
                                      (uint32_t)(sizeof rpid - 1)));
    }

    // K2: a live token + authenticate(token, cdh) -> 0 (MC and GA perms).
    {
        reset_all();
        seed_pin(V_PINHASH_5678);
        uint8_t req[256], resp[128];
        uint32_t req_len;
        req_spec_t s = {
            .subcmd = FIDO_PIN_INS_GET_PIN_TOKEN,
            .has_ga = true,
            .has_pinhash = true, .pinhash = V_PINHASHENC_5678,
            .pinhash_len = sizeof V_PINHASHENC_5678,
        };
        req_len = build_req(&s, req, sizeof req);
        do_req(req, req_len, 1000, resp, sizeof resp);
        CHECK(FIDO_CTAP2_OK == resp[0]);
        CHECK(s_ctx.token_valid);

        for (int i = 0; i < 32; i++) {
            cdh[i] = (uint8_t)i;
        }
        hmac_sha256(s_ctx.token, cdh, 32, puap);
        CHECK(0 == fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_MC,
                                           rpid, (uint32_t)(sizeof rpid - 1)));
        CHECK(0 == fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_GA,
                                           rpid, (uint32_t)(sizeof rpid - 1)));
    }

    // K3: a corrupted param -> PIN_AUTH_INVALID.
    {
        puap[0] ^= 0xFF;
        CHECK(FIDO_CTAP2_ERR_PIN_AUTH_INVALID ==
              fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_MC, rpid,
                                      (uint32_t)(sizeof rpid - 1)));
        hmac_sha256(s_ctx.token, cdh, 32, puap);   // restore for K4
    }

    // K4: the token's permission does not cover the op -> UNAUTHORIZED.
    {
        s_ctx.token_perm = 0;
        CHECK(FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION ==
              fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_MC, rpid,
                                      (uint32_t)(sizeof rpid - 1)));
    }

    // K5: an RP-scoped token, matching rpId -> 0.
    {
        s_ctx.token_perm = FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA;
        s_ctx.token_has_rp = true;
        fido_sha256(rpid, (uint32_t)(sizeof rpid - 1), s_ctx.token_rp_hash);
        CHECK(0 == fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_MC,
                                           rpid, (uint32_t)(sizeof rpid - 1)));
    }

    // K6: an RP-scoped token, mismatching rpId -> UNAUTHORIZED.
    {
        const uint8_t other[] = "evil.com";
        CHECK(FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION ==
              fido_pin_verify_request(&s_ctx, cdh, puap, FIDO_PIN_PERM_MC, other,
                                      (uint32_t)(sizeof other - 1)));
    }
}

// main
int main(void)
{
    for (int i = 0; i < 32; i++) {
        s_hmac_key[i] = (uint8_t)(0xB0 + i);
        s_aes_key[i] = (uint8_t)(0xA0 + i);
        s_plat_x[i] = (uint8_t)(0x11 + i);
        s_plat_y[i] = (uint8_t)(0x31 + i);
    }

    reset_all();

    test_key_agreement();
    test_retries_no_pin();
    test_set_pin();
    test_change_pin();
    test_get_pin_token();
    test_uv_token_perms();
    test_protocol_subcommand();
    test_auth_blocked();
    test_pin_blocked();
    test_wipe();
    test_verify_request();

    if (0 == s_failures) {
        printf("test_pin: all checks passed\n");
        return 0;
    }
    printf("test_pin: %d FAILURE(S)\n", s_failures);
    return 1;
}
