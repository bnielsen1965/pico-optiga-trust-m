//
// fido_pin.c
//
// The CTAP2 clientPin state machine (see fido_pin.h). Protocol 2 only.
//
// Spec: CTAP 2.1 PS (2021-06-15) §6.4 authenticatorClientPIN, §6.5 PIN/UV
// Auth Protocol Two. The subcommand behaviors implemented here, with the
// exact error ordering the spec mandates:
//
//   0x01 getPINRetries   — no keyAgreement/token needed; answers
//                          {3: pinRetries} (+ {4: true} when a power cycle
//                          is required, i.e. PIN_AUTH_BLOCKED).
//   0x02 getKeyAgreement — regenerate(); answers {1: COSE_Key}.
//   0x03 setPIN          — keyAgreement+pinUvAuthParam+newPinEnc; a PIN
//                          already set is PIN_AUTH_INVALID.
//   0x04 changePIN       — keyAgreement+pinHashEnc+newPinEnc+pinUvAuthParam.
//   0x05 getPinToken     — keyAgreement+pinHashEnc (NO permissions/rpId);
//                          answers {2: iv||AES(token)} with default perms.
//   0x09 ...WithPerms    — keyAgreement+pinHashEnc+permissions(+rpId);
//                          answers {2: iv||AES(token)} with the perms.
//
// The failure accounting (spec §6.5.5.6 / §6.5.5.7.2):
//   - every PIN-hash mismatch decrements pinRetries (persisted) and
//     regenerates the key; pinRetries == 0 -> PIN_BLOCKED (60 s), 3
//     consecutive mismatches -> PIN_AUTH_BLOCKED (power cycle), else
//     PIN_INVALID. The PIN_BLOCKED check is ordered before the
//     PIN_AUTH_BLOCKED check (the spec lists it first).
//   - a pinUvAuthParam HMAC verify failure is PIN_AUTH_INVALID and does
//     NOT count toward the mismatch strikes.

#include "fido_pin.h"
#include "fido_ctap.h"    // the FIDO_CTAP2_ERR_* status codes
#include "fido_cbor.h"
#include "fido_cose.h"    // fido_cose_encode_ecdh_es256 (the keyAgreement COSE)
#include "fido_sha256.h"  // fido_sha256 (LEFT(SHA-256(newPin),16))

#include <string.h>
#include <stdarg.h>
#include <stdio.h>

// The protocol-2 payload sizes: newPinEnc decrypts to a 64-byte paddedPin;
// pinHashEnc decrypts to the 16-byte LEFT(SHA-256(PIN),16).
#define FIDO_PIN_PADDED_LEN   64u
#define FIDO_PIN_HASH_LEN     16u

// The default permissions a getPinToken (0x05) token carries (mc + ga).
#define FIDO_PIN_DEFAULT_PERMS (FIDO_PIN_PERM_MC | FIDO_PIN_PERM_GA)

// The permissions 0x09 may NOT grant on this device: cm (0x04), be (0x08),
// lbw (0x10), acfg (0x20) — the corresponding GET_INFO options are absent.
#define FIDO_PIN_PERM_DENIED  0x3Cu

// --- response helpers ---------------------------------------------------------

static void resp_err(uint8_t *resp, uint32_t resp_max, uint32_t *resp_len,
                     uint8_t code)
{
    if (resp_max < 1) {
        *resp_len = 0;
        return;
    }
    resp[0] = code;
    *resp_len = 1;
}

// Finalize a success response: the 0x00 status byte + the CBOR map the
// caller built into `e` (pointed at resp+1). A too-small resp_max degrades
// to a status-only answer (the encoder's sticky overflow).
static void resp_ok(fido_cbor_enc_t *e, uint8_t *resp, uint32_t *resp_len)
{
    if (e->overflow) {
        resp[0] = FIDO_CTAP2_ERR_OTHER;
        *resp_len = 1;
        return;
    }
    resp[0] = FIDO_CTAP2_OK;
    *resp_len = 1 + e->len;
}

// --- debug logging (device-only; a no-op when ops.log is NULL) ----------------
// Formats a line and hands it to the installed log hook. The host suite never
// installs a hook, so this compiles to nothing there.
static void pin_log(const fido_pin_ctx_t *ctx, const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    if (NULL == ctx->ops.log) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    ctx->ops.log(ctx->ops.dev, buf);
}

// --- key agreement + token state ---------------------------------------------

static void reset_token(fido_pin_ctx_t *ctx)
{
    ctx->token_valid     = false;
    memset(ctx->token, 0, sizeof ctx->token);
    ctx->token_perm      = 0;
    ctx->token_has_rp    = false;
    memset(ctx->token_rp_hash, 0, sizeof ctx->token_rp_hash);
    ctx->token_issued_ms = 0;
    ctx->token_deadline_ms = 0;
}

// The spec's regenerate(): a fresh ephemeral key, which invalidates any
// outstanding token (the session keys would no longer match).
static bool regenerate(fido_pin_ctx_t *ctx)
{
    if (NULL == ctx->ops.keygen) {
        return false;
    }
    if (0 != ctx->ops.keygen(ctx->ops.dev, ctx->pub)) {
        return false;
    }
    ctx->have_key = true;
    reset_token(ctx);
    return true;
}

// decapsulate(peerCoseKey): ECDH with the current ephemeral key, then the
// protocol-2 kdf. 0 on success; -1 on a missing hook, an off-curve peer,
// or a KDF failure.
static int decapsulate(fido_pin_ctx_t *ctx, const uint8_t peer[64],
                       uint8_t hmac_key[32], uint8_t aes_key[32])
{
    uint8_t z[32];

    if (NULL == ctx->ops.ecdh || NULL == ctx->ops.kdf) {
        return -1;
    }
    if (0 != ctx->ops.ecdh(ctx->ops.dev, peer, z)) {
        return -1;
    }
    if (0 != ctx->ops.kdf(ctx->ops.dev, z, hmac_key, aes_key)) {
        memset(z, 0, sizeof z);
        return -1;
    }
    memset(z, 0, sizeof z);
    return 0;
}

// --- PIN helpers --------------------------------------------------------------

// Count the UTF-8 code points in buf[0..len). Returns the count, or -1 when
// the bytes are not well-formed UTF-8 (a stray continuation byte, an
// over-long sequence, or a truncated multi-byte lead).
static int utf8_codepoints(const uint8_t *buf, uint32_t len)
{
    int n = 0;
    uint32_t i = 0;

    while (i < len) {
        const uint8_t b = buf[i];
        uint32_t need;

        if (b < 0x80u) {
            need = 0;
        } else if ((b & 0xE0u) == 0xC0u) {
            need = 1;
        } else if ((b & 0xF0u) == 0xE0u) {
            need = 2;
        } else if ((b & 0xF8u) == 0xF0u) {
            need = 3;
        } else {
            return -1;    // 0x80-0xBF (continuation) or 0xF8-0xFF: no lead
        }
        if (i + need >= len) {
            return -1;    // not enough continuation bytes
        }
        for (uint32_t j = 1; j <= need; j++) {
            if ((buf[i + j] & 0xC0u) != 0x80u) {
                return -1;
            }
        }
        i += 1u + need;
        n++;
    }
    return n;
}

// Validate a decoded newPin (UTF-8): well-formed and FIDO_PIN_MIN_LEN..
// FIDO_PIN_MAX_LEN code points. Returns the code point count, or -1.
static int validate_new_pin(const uint8_t *buf, uint32_t len)
{
    const int cp = utf8_codepoints(buf, len);
    if (cp < 0) {
        return -1;
    }
    if (cp < FIDO_PIN_MIN_LEN || cp > FIDO_PIN_MAX_LEN) {
        return -1;
    }
    return cp;
}

// LEFT(SHA-256(pin), 16) — the stored PIN hash.
static void pin_hash_of(const uint8_t *pin, uint32_t len, uint8_t out[16])
{
    uint8_t digest[32];
    fido_sha256(pin, len, digest);
    memcpy(out, digest, 16);
}

// Constant-time compare of two 16-byte hashes.
static int hash_eq(const uint8_t a[16], const uint8_t b[16])
{
    uint8_t x = 0;
    for (int i = 0; i < 16; i++) {
        x |= (uint8_t)(a[i] ^ b[i]);
    }
    return 0 == x;
}

// Constant-time compare of two n-byte buffers (0 on a match, like memcmp;
// non-zero otherwise). NOTE the opposite polarity to hash_eq() above (which
// returns 1 on a match) — the callers here test `0 != const_eq(...)`.
static int const_eq(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    uint8_t x = 0;
    for (uint32_t i = 0; i < n; i++) {
        x |= (uint8_t)(a[i] ^ b[i]);
    }
    return x;
}

// --- the PIN record + the 60 s block window ----------------------------------

// Load the PIN record and apply the PIN_BLOCKED window. Returns 0 when the
// caller may proceed (*rec valid — set == false when no PIN), -1 when the
// PIN is blocked (the caller answers PIN_BLOCKED). A store_get failure is
// treated as "no record" so a storage hiccup cannot wedge the device.
static int record_get(fido_pin_ctx_t *ctx, uint32_t now_ms,
                      fido_pin_record_t *rec)
{
    if (NULL == ctx->ops.store_get) {
        return -1;
    }
    if (0 != ctx->ops.store_get(ctx->ops.dev, rec)) {
        rec->set = false;
        memset(rec->pin_hash, 0, sizeof rec->pin_hash);
        rec->pin_retries = 0;
        rec->codepoint_len = 0;
    }

    if (!rec->set || 0 != rec->pin_retries) {
        return 0;    // not blocked
    }

    // pin_retries == 0: in (or past) the 60 s block window.
    if (0 == ctx->pin_blocked_until) {
        // No window armed (a reboot during the block): arm it now so the
        // 60 s elapse from this observation. No clock -> until power cycle.
        ctx->pin_blocked_until = (0 == now_ms)
                                     ? 0xFFFFFFFFu
                                     : now_ms + FIDO_PIN_BLOCK_MS;
        return -1;
    }
    if (0 == now_ms) {
        return -1;    // no clock: the window never elapses
    }
    if (now_ms < ctx->pin_blocked_until) {
        return -1;    // still blocked
    }

    // The window elapsed: restore the retries and clear the block.
    rec->pin_retries = FIDO_PIN_RETRIES_MAX;
    ctx->pin_blocked_until = 0;
    ctx->pin_fails = 0;
    if (NULL != ctx->ops.store_set) {
        (void)ctx->ops.store_set(ctx->ops.dev, rec);
    }
    return 0;
}

// A PIN-hash mismatch (the spec's regenerate + error selection). The caller
// has ALREADY decremented and persisted pin_retries. Returns the status the
// caller should answer.
static uint8_t pin_mismatch(fido_pin_ctx_t *ctx, uint32_t now_ms,
                            const fido_pin_record_t *rec)
{
    ctx->pin_fails++;
    (void)regenerate(ctx);    // a PIN failure always invalidates the session

    if (0 == rec->pin_retries) {
        ctx->pin_blocked_until = (0 == now_ms)
                                     ? 0xFFFFFFFFu
                                     : now_ms + FIDO_PIN_BLOCK_MS;
        return FIDO_CTAP2_ERR_PIN_BLOCKED;
    }
    if (FIDO_PIN_AUTH_BLOCK_STRIKES <= ctx->pin_fails) {
        ctx->pin_auth_blocked = true;
        return FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED;
    }
    return FIDO_CTAP2_ERR_PIN_INVALID;
}

// A correct PIN: clear the strikes and restore the retries (persisted).
static void pin_success(fido_pin_ctx_t *ctx, fido_pin_record_t *rec)
{
    rec->pin_retries = FIDO_PIN_RETRIES_MAX;
    ctx->pin_fails = 0;
    if (NULL != ctx->ops.store_set) {
        (void)ctx->ops.store_set(ctx->ops.dev, rec);
    }
}

// --- the request parser -------------------------------------------------------

typedef struct {
    bool     has_subcmd;
    uint32_t subcmd;
    bool     has_proto;
    uint32_t proto;
    bool     has_ga;
    uint8_t  ga[64];        // X(32) || Y(32)
    bool     has_puap;
    uint8_t  puap[32];      // pinUvAuthParam
    bool     has_newpin;
    const uint8_t *newpin;  // newPinEnc (into the input)
    uint32_t newpin_len;
    bool     has_pinhash;
    const uint8_t *pinhash; // pinHashEnc (into the input)
    uint32_t pinhash_len;
    bool     has_perm;
    uint32_t perm;
    bool     has_rpid;
    const uint8_t *rpid;    // into the input
    uint32_t rpid_len;
} pin_req_t;

// Parse a COSE_Key map (the keyAgreement parameter) into ga = X||Y. The
// decoder is positioned just after the map header; `n_pairs` is its count.
// Returns a CTAP status (0 on success).
static uint8_t parse_cose_key(fido_cbor_dec_t *d, uint64_t n_pairs,
                              uint8_t ga[64])
{
    bool have_kty = false, have_crv = false;
    bool have_x = false, have_y = false;
    uint64_t kty = 0, crv = 0;

    for (uint64_t i = 0; i < n_pairs; i++) {
        fido_cbor_type_t t;
        uint64_t u;
        const uint8_t *data = NULL;
        uint32_t dlen = 0;
        int64_t key;

        if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
            return FIDO_CTAP2_ERR_INVALID_CBOR;
        }
        if (FIDO_CBOR_UINT == t) {
            key = (int64_t)u;
        } else if (FIDO_CBOR_NEGINT == t) {
            key = -(int64_t)(u + 1);
        } else {
            return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        }

        if (!fido_cbor_dec_item(d, &t, &u, &data, &dlen)) {
            return FIDO_CTAP2_ERR_INVALID_CBOR;
        }

        switch (key) {
        case 1:    // kty
            if (FIDO_CBOR_UINT != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            kty = u;
            have_kty = true;
            break;
        case 3:    // alg — informational for the keyAgreement ECDH key.
            // Clients label it variously (libfido2 sends -25; others -7
            // or -35). The authenticator only needs x||y for the ECDH, so
            // consume it but do NOT validate its value.
            if (FIDO_CBOR_NEGINT != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            break;
        case -1:   // crv
            if (FIDO_CBOR_UINT != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            crv = u;
            have_crv = true;
            break;
        case -2:   // x
            if (FIDO_CBOR_BYTES != t || 32 != dlen) {
                return FIDO_CTAP2_ERR_INVALID_PARAMETER;
            }
            memcpy(ga, data, 32);
            have_x = true;
            break;
        case -3:   // y
            if (FIDO_CBOR_BYTES != t || 32 != dlen) {
                return FIDO_CTAP2_ERR_INVALID_PARAMETER;
            }
            memcpy(ga + 32, data, 32);
            have_y = true;
            break;
        default:
            // The spec: no other optional parameters.
            return FIDO_CTAP2_ERR_INVALID_PARAMETER;
        }
    }

    if (!have_kty || 2 != kty) {
        return FIDO_CTAP2_ERR_INVALID_PARAMETER;
    }
    if (!have_crv || 1 != crv) {
        return FIDO_CTAP2_ERR_INVALID_PARAMETER;
    }
    if (!have_x || !have_y) {
        return FIDO_CTAP2_ERR_INVALID_PARAMETER;
    }
    return 0;
}

// Parse the clientPin parameter map. The decoder is initialized by the
// caller on req[0..req_len). Returns a CTAP status (0 on success).
static uint8_t parse_req(fido_cbor_dec_t *d, pin_req_t *r)
{
    fido_cbor_type_t t;
    uint64_t u;
    const uint8_t *data = NULL;
    uint32_t dlen = 0;

    memset(r, 0, sizeof *r);

    if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
        return FIDO_CTAP2_ERR_INVALID_CBOR;
    }
    if (FIDO_CBOR_MAP != t) {
        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    }
    const uint64_t n = u;

    for (uint64_t i = 0; i < n; i++) {
        if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
            return FIDO_CTAP2_ERR_INVALID_CBOR;
        }
        if (FIDO_CBOR_UINT != t) {
            return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        }

        switch (u) {
        case 1:    // pinUvAuthProtocol
            if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_UINT != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            r->has_proto = true;
            r->proto = (uint32_t)u;
            break;
        case 2:    // subCommand
            if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_UINT != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            r->has_subcmd = true;
            r->subcmd = (uint32_t)u;
            break;
        case 3: {   // keyAgreement (COSE map)
            if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_MAP != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            const uint8_t e = parse_cose_key(d, u, r->ga);
            if (0 != e) {
                return e;
            }
            r->has_ga = true;
            break;
        }
        case 4: {   // pinUvAuthParam (32 bytes)
            if (!fido_cbor_dec_item(d, &t, &u, &data, &dlen)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_BYTES != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            if (0 == dlen) {
                break;    // zero-length = absent (CTAP2 §6.1)
            }
            if (32 != dlen) {
                return FIDO_CTAP2_ERR_INVALID_PARAMETER;
            }
            memcpy(r->puap, data, 32);
            r->has_puap = true;
            break;
        }
        case 5:    // newPinEnc
            if (!fido_cbor_dec_item(d, &t, &u, &data, &dlen)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_BYTES != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            if (0 == dlen) {
                break;    // zero-length = absent
            }
            r->has_newpin = true;
            r->newpin = data;
            r->newpin_len = dlen;
            break;
        case 6:    // pinHashEnc
            if (!fido_cbor_dec_item(d, &t, &u, &data, &dlen)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_BYTES != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            if (0 == dlen) {
                break;    // zero-length = absent
            }
            r->has_pinhash = true;
            r->pinhash = data;
            r->pinhash_len = dlen;
            break;
        case 9: {   // permissions — a BARE uint (what libfido2 and most
            // clients send) OR an array of uint (the spec prose). Accept
            // both and OR-fold the bits so either form interoperates.
            if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            uint32_t perm = 0;
            if (FIDO_CBOR_UINT == t) {
                perm = (uint32_t)u;
            } else if (FIDO_CBOR_ARRAY == t) {
                const uint64_t np = u;
                for (uint64_t j = 0; j < np; j++) {
                    if (!fido_cbor_dec_item(d, &t, &u, NULL, NULL)) {
                        return FIDO_CTAP2_ERR_INVALID_CBOR;
                    }
                    if (FIDO_CBOR_UINT != t) {
                        return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
                    }
                    perm |= (uint32_t)u;
                }
            } else {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            if (0 == perm) {
                break;    // no permission bits = absent
            }
            r->has_perm = true;
            r->perm = perm;
            break;
        }
        case 0x0A:   // rpId (text)
            if (!fido_cbor_dec_item(d, &t, &u, &data, &dlen)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            if (FIDO_CBOR_TEXT != t) {
                return FIDO_CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
            }
            if (0 == dlen) {
                break;    // zero-length = absent
            }
            if (dlen > 255) {
                return FIDO_CTAP2_ERR_LIMIT_EXCEEDED;
            }
            r->has_rpid = true;
            r->rpid = data;
            r->rpid_len = dlen;
            break;
        default:
            // Unknown parameter: skip it (CTAP2: unknown content ignored).
            if (!fido_cbor_dec_skip(d)) {
                return FIDO_CTAP2_ERR_INVALID_CBOR;
            }
            break;
        }
    }

    if (d->p != d->end) {
        return FIDO_CTAP2_ERR_INVALID_CBOR;    // trailing bytes
    }
    if (!r->has_subcmd) {
        return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    }
    return 0;
}

// --- the subcommand handlers --------------------------------------------------

// 0x01 getPINRetries. No keyAgreement/token. Answers {3: pinRetries} and,
// when a power cycle is required (PIN_AUTH_BLOCKED), {4: true}. The spec
// gives this subcommand no error path: during the 60 s window it reports
// the counter as-is (0), never PIN_BLOCKED.
static void handle_get_pin_retries(fido_pin_ctx_t *ctx,
                                   uint8_t *resp, uint32_t resp_max,
                                   uint32_t *resp_len)
{
    fido_pin_record_t rec;
    uint32_t retries;
    const bool have = (NULL != ctx->ops.store_get)
                        && (0 == ctx->ops.store_get(ctx->ops.dev, &rec));

    retries = (have && rec.set) ? rec.pin_retries : FIDO_PIN_RETRIES_MAX;

    if (resp_max < 2) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    fido_cbor_enc_t e;
    fido_cbor_enc_init(&e, resp + 1, resp_max - 1);
    if (ctx->pin_auth_blocked) {
        fido_cbor_enc_map(&e, 2);
        fido_cbor_enc_uint(&e, 3);
        fido_cbor_enc_uint(&e, retries);
        fido_cbor_enc_uint(&e, 4);    // powerCycleState
        fido_cbor_enc_bool(&e, true);
    } else {
        fido_cbor_enc_map(&e, 1);
        fido_cbor_enc_uint(&e, 3);
        fido_cbor_enc_uint(&e, retries);
    }
    resp_ok(&e, resp, resp_len);
}

// 0x02 getKeyAgreement. Regenerate the ephemeral key; answer {1: COSE_Key}.
static void handle_get_key_agreement(fido_pin_ctx_t *ctx,
                                     uint8_t *resp, uint32_t resp_max,
                                     uint32_t *resp_len)
{
    if (!regenerate(ctx)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }

    if (resp_max < 2) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    uint8_t cose[FIDO_COSE_ECDH_ES256_LEN];
    if (0 == fido_cose_encode_ecdh_es256(ctx->pub, cose, sizeof cose)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    {
        // Diagnostic: dump the keyAgreement COSE_Key bytes so a browser
        // trace can be checked byte-for-byte.
        char hx[2 * FIDO_COSE_ECDH_ES256_LEN + 1];
        for (uint32_t i = 0; i < FIDO_COSE_ECDH_ES256_LEN; i++) {
            snprintf(hx + 2 * i, 3, "%02x", cose[i]);
        }
        pin_log(ctx, "[pin] 0x02 COSE len=%u %s",
                (unsigned)FIDO_COSE_ECDH_ES256_LEN, hx);
    }
    fido_cbor_enc_t e;
    fido_cbor_enc_init(&e, resp + 1, resp_max - 1);
    fido_cbor_enc_map(&e, 1);
    fido_cbor_enc_uint(&e, 1);    // keyAgreement
    // keyAgreement is a COSE_Key CBOR MAP (CTAP 2.1 §6.5.3), NOT a byte
    // string wrapping the map: splice the already-encoded map bytes
    // straight into the response (the encoder has no "append raw" op, so
    // advance the cursor by hand, honouring the sticky-overflow rail).
    if (!e.overflow && (e.len + FIDO_COSE_ECDH_ES256_LEN <= e.cap)) {
        memcpy(e.buf + e.len, cose, FIDO_COSE_ECDH_ES256_LEN);
        e.len += FIDO_COSE_ECDH_ES256_LEN;
    } else {
        e.overflow = true;
    }
    resp_ok(&e, resp, resp_len);
}

// Verify the pinUvAuthParam HMAC over `msg` (the spec's verify()). 0 on a
// match. The hmac_key is the kdf's HMAC half.
static int verify_puap(fido_pin_ctx_t *ctx, const uint8_t hmac_key[32],
                       const uint8_t *msg, uint32_t msg_len,
                       const uint8_t expected[32])
{
    uint8_t mac[32];
    if (NULL == ctx->ops.hmac) {
        return -1;
    }
    if (0 != ctx->ops.hmac(ctx->ops.dev, hmac_key, msg, msg_len, mac)) {
        return -1;
    }
    // hash_eq() returns 1 on a match; verify() returns 0 on success.
    return 0 == hash_eq(mac, expected);
}

// mc/ga pinUvAuthParam (see the header). The token is the key; the message
// is the clientDataHash. The permission and RP scope come from the token
// state set by issue_token().
uint8_t fido_pin_verify_request(const fido_pin_ctx_t *ctx,
                                const uint8_t client_data_hash[32],
                                const uint8_t puap[32], uint32_t required_perm,
                                const uint8_t *rpid, uint32_t rpid_len)
{
    char rp[128];
    if (NULL != rpid && rpid_len < sizeof rp) {
        memcpy(rp, rpid, rpid_len);
        rp[rpid_len] = 0;
    } else {
        rp[0] = 0;
    }
    pin_log(ctx,
        "[pin] verify req_perm=0x%02x tok_perm=0x%02x tok_valid=%d "
        "has_rp=%d rpid=\"%s\" (len=%u)",
        (unsigned)required_perm, (unsigned)ctx->token_perm,
        (int)ctx->token_valid, (int)ctx->token_has_rp, rp,
        (unsigned)rpid_len);

    // 1. A token must be live (issued by getPinToken/0x09, not yet
    // invalidated by a fresh key agreement, a PIN failure, or power).
    if (!ctx->token_valid) {
        pin_log(ctx, "[pin] verify FAIL: no live token -> PUAT_REQUIRED");
        return FIDO_CTAP2_ERR_PUAT_REQUIRED;
    }
    // 2. authenticate(token, clientDataHash) == pinUvAuthParam.
    uint8_t mac[32];
    if (NULL == ctx->ops.hmac
        || 0 != ctx->ops.hmac(ctx->ops.dev, ctx->token, client_data_hash, 32,
                              mac)) {
        pin_log(ctx, "[pin] verify FAIL: hmac hook -> OTHER");
        return FIDO_CTAP2_ERR_OTHER;
    }
    if (0 != const_eq(mac, puap, 32)) {
        pin_log(ctx, "[pin] verify FAIL: hmac mismatch -> PIN_AUTH_INVALID");
        return FIDO_CTAP2_ERR_PIN_AUTH_INVALID;
    }
    // 3. The token's permission must cover the operation.
    if (0 == (ctx->token_perm & required_perm)) {
        pin_log(ctx, "[pin] verify FAIL: perm bit -> UNAUTHORIZED_PERMISSION");
        return FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION;
    }
    // 4. If the token was scoped to an RP, the request's rpId must match.
    if (ctx->token_has_rp) {
        uint8_t rp_hash[32];
        fido_sha256(rpid, rpid_len, rp_hash);
        if (0 != const_eq(rp_hash, ctx->token_rp_hash, 32)) {
            pin_log(ctx,
                    "[pin] verify FAIL: rpid mismatch -> UNAUTHORIZED_PERMISSION");
            return FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION;
        }
    }
    pin_log(ctx, "[pin] verify OK");
    return 0;
}

// Decrypt a protocol-2 payload (iv(16) || ct). Returns 0 on success; the
// plaintext is in pt (at most pt_max bytes), its length in *pt_len.
static int decrypt_payload(fido_pin_ctx_t *ctx, const uint8_t aes_key[32],
                           const uint8_t *enc, uint32_t enc_len,
                           uint8_t *pt, uint32_t pt_max, uint32_t *pt_len)
{
    if (enc_len < 17u || ((enc_len - 16u) & 0xFu) != 0u) {
        return -1;    // too short or not 16 + n*16
    }
    const uint32_t ct_len = enc_len - 16u;
    if (ct_len > pt_max) {
        return -1;
    }
    if (NULL == ctx->ops.cbc_decrypt) {
        return -1;
    }
    if (0 != ctx->ops.cbc_decrypt(ctx->ops.dev, aes_key, enc, enc + 16,
                                  ct_len, pt)) {
        return -1;
    }
    *pt_len = ct_len;
    return 0;
}

// The shared prologue for the keyAgreement-bearing subcommands (0x03/0x04/
// 0x05/0x09): protocol check, keyAgreement presence, decapsulate. On
// success the session keys are in hmac_key/aes_key and 0 is returned;
// otherwise the CTAP status is returned.
static uint8_t decap_prologue(fido_pin_ctx_t *ctx, const pin_req_t *r,
                              uint8_t hmac_key[32], uint8_t aes_key[32])
{
    if (r->has_proto && 2 != r->proto) {
        return FIDO_CTAP2_ERR_INVALID_PARAMETER;
    }
    if (!r->has_ga) {
        return FIDO_CTAP2_ERR_MISSING_PARAMETER;
    }
    if (0 != decapsulate(ctx, r->ga, hmac_key, aes_key)) {
        return FIDO_CTAP2_ERR_INVALID_PARAMETER;
    }
    return 0;
}

// 0x03 setPIN.
static void handle_set_pin(fido_pin_ctx_t *ctx, const pin_req_t *r,
                           uint8_t *resp, uint32_t resp_max,
                           uint32_t *resp_len)
{
    uint8_t hmac_key[32], aes_key[32];
    uint8_t padded[FIDO_PIN_PADDED_LEN];
    uint32_t padded_len = 0;
    fido_pin_record_t rec;

    if (!r->has_puap || !r->has_newpin) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_MISSING_PARAMETER);
        return;
    }
    const uint8_t e0 = decap_prologue(ctx, r, hmac_key, aes_key);
    if (0 != e0) {
        resp_err(resp, resp_max, resp_len, e0);
        return;
    }

    // A PIN already set -> setPIN is the wrong command (use changePIN).
    if (0 != record_get(ctx, 0, &rec) || rec.set) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_AUTH_INVALID);
        return;
    }

    if (0 != verify_puap(ctx, hmac_key, r->newpin, r->newpin_len, r->puap)) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_AUTH_INVALID);
        return;
    }
    if (0 != decrypt_payload(ctx, aes_key, r->newpin, r->newpin_len, padded,
                             sizeof padded, &padded_len)
        || FIDO_PIN_PADDED_LEN != padded_len) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_INVALID_PARAMETER);
        return;
    }

    // Drop the trailing 0x00 padding -> newPin.
    uint32_t pin_len = padded_len;
    while (pin_len > 0 && 0 == padded[pin_len - 1]) {
        pin_len--;
    }
    const int cp = validate_new_pin(padded, pin_len);
    if (cp < 0) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION);
        return;
    }

    rec.set = true;
    pin_hash_of(padded, pin_len, rec.pin_hash);
    rec.pin_retries = FIDO_PIN_RETRIES_MAX;
    rec.codepoint_len = (uint8_t)cp;
    if (NULL == ctx->ops.store_set
        || 0 != ctx->ops.store_set(ctx->ops.dev, &rec)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    // setPIN does not regenerate or reset the token (spec §6.5.5.5).
    resp_err(resp, resp_max, resp_len, FIDO_CTAP2_OK);
}

// 0x04 changePIN.
static void handle_change_pin(fido_pin_ctx_t *ctx, const pin_req_t *r,
                              uint32_t now_ms, uint8_t *resp,
                              uint32_t resp_max, uint32_t *resp_len)
{
    uint8_t hmac_key[32], aes_key[32];
    uint8_t oldhash[FIDO_PIN_HASH_LEN];
    uint8_t padded[FIDO_PIN_PADDED_LEN];
    uint32_t n = 0;
    fido_pin_record_t rec;

    if (!r->has_puap || !r->has_newpin || !r->has_pinhash) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_MISSING_PARAMETER);
        return;
    }
    if (ctx->pin_auth_blocked) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED);
        return;
    }
    const uint8_t e0 = decap_prologue(ctx, r, hmac_key, aes_key);
    if (0 != e0) {
        resp_err(resp, resp_max, resp_len, e0);
        return;
    }
    if (0 != record_get(ctx, now_ms, &rec)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_PIN_BLOCKED);
        return;
    }
    if (!rec.set) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_PIN_NOT_SET);
        return;
    }

    // verify(hmacKey, newPinEnc || pinHashEnc, pinUvAuthParam). The message
    // is bounded: newPinEnc <= 16 + 64, pinHashEnc <= 16 + 16.
    {
        uint8_t msg[16 + FIDO_PIN_PADDED_LEN + 16 + FIDO_PIN_HASH_LEN];
        const uint32_t total = r->newpin_len + r->pinhash_len;
        if (total > sizeof msg) {
            resp_err(resp, resp_max, resp_len,
                     FIDO_CTAP2_ERR_LIMIT_EXCEEDED);
            return;
        }
        memcpy(msg, r->newpin, r->newpin_len);
        memcpy(msg + r->newpin_len, r->pinhash, r->pinhash_len);
        if (0 != verify_puap(ctx, hmac_key, msg, total, r->puap)) {
            resp_err(resp, resp_max, resp_len,
                     FIDO_CTAP2_ERR_PIN_AUTH_INVALID);
            return;
        }
    }

    // Decrement the retries (before the PIN check), persist.
    rec.pin_retries--;
    if (NULL != ctx->ops.store_set) {
        (void)ctx->ops.store_set(ctx->ops.dev, &rec);
    }

    // decrypt(pinHashEnc) -> LEFT(SHA-256(curPin),16); compare.
    if (0 != decrypt_payload(ctx, aes_key, r->pinhash, r->pinhash_len, oldhash,
                             sizeof oldhash, &n)
        || FIDO_PIN_HASH_LEN != n) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_AUTH_INVALID);
        return;
    }
    if (!hash_eq(oldhash, rec.pin_hash)) {
        resp_err(resp, resp_max, resp_len,
                 pin_mismatch(ctx, now_ms, &rec));
        return;
    }

    // Correct old PIN: restore the retries, then process the new PIN.
    pin_success(ctx, &rec);

    if (0 != decrypt_payload(ctx, aes_key, r->newpin, r->newpin_len, padded,
                             sizeof padded, &n)
        || FIDO_PIN_PADDED_LEN != n) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_INVALID_PARAMETER);
        return;
    }
    uint32_t pin_len = n;
    while (pin_len > 0 && 0 == padded[pin_len - 1]) {
        pin_len--;
    }
    const int cp = validate_new_pin(padded, pin_len);
    if (cp < 0) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_POLICY_VIOLATION);
        return;
    }
    pin_hash_of(padded, pin_len, rec.pin_hash);
    rec.codepoint_len = (uint8_t)cp;
    // rec.pin_retries is already max (pin_success).
    if (NULL == ctx->ops.store_set
        || 0 != ctx->ops.store_set(ctx->ops.dev, &rec)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    resp_err(resp, resp_max, resp_len, FIDO_CTAP2_OK);
}

// Issue a fresh pinUvAuthToken and answer {2: iv(16) || AES-CBC(token)}.
// `perms` is the permission set; when has_rp, the rpId hash is associated.
static void issue_token(fido_pin_ctx_t *ctx, const uint8_t aes_key[32],
                        uint32_t now_ms, uint32_t perms, bool has_rp,
                        const uint8_t *rpid, uint32_t rpid_len,
                        uint8_t *resp, uint32_t resp_max, uint32_t *resp_len)
{
    uint8_t token[32];
    uint8_t iv[16];
    uint8_t ct[32];

    if (NULL == ctx->ops.rand || NULL == ctx->ops.cbc_encrypt) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    if (0 != ctx->ops.rand(ctx->ops.dev, token, sizeof token)
        || 0 != ctx->ops.rand(ctx->ops.dev, iv, sizeof iv)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    if (0 != ctx->ops.cbc_encrypt(ctx->ops.dev, aes_key, iv, token,
                                  sizeof token, ct)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }

    // Install the token state (resetPinUvAuthToken + beginUsing).
    memcpy(ctx->token, token, sizeof token);
    ctx->token_valid = true;
    ctx->token_perm = perms;
    ctx->token_has_rp = has_rp;
    if (has_rp) {
        fido_sha256(rpid, rpid_len, ctx->token_rp_hash);
    } else {
        memset(ctx->token_rp_hash, 0, sizeof ctx->token_rp_hash);
    }
    ctx->token_issued_ms = now_ms;
    ctx->token_deadline_ms = 0;

    pin_log(ctx, "[pin] token issued perm=0x%02x has_rp=%d",
            (unsigned)ctx->token_perm, (int)ctx->token_has_rp);

    if (resp_max < 2) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_OTHER);
        return;
    }
    fido_cbor_enc_t e;
    fido_cbor_enc_init(&e, resp + 1, resp_max - 1);
    fido_cbor_enc_map(&e, 1);
    fido_cbor_enc_uint(&e, 2);    // pinUvAuthToken
    uint8_t enc[48];
    memcpy(enc, iv, 16);
    memcpy(enc + 16, ct, 32);
    fido_cbor_enc_bytes(&e, enc, sizeof enc);
    resp_ok(&e, resp, resp_len);

    memset(token, 0, sizeof token);
}

// The shared PIN-verify + token-issue body for 0x05 (getPinToken) and 0x09
// (getPinUvAuthTokenUsingPinWithPermissions).
static void handle_pin_token(fido_pin_ctx_t *ctx, const pin_req_t *r,
                             uint32_t now_ms, uint32_t perms, bool has_rp,
                             const uint8_t *rpid, uint32_t rpid_len,
                             uint8_t *resp, uint32_t resp_max,
                             uint32_t *resp_len)
{
    uint8_t hmac_key[32], aes_key[32];
    uint8_t oldhash[FIDO_PIN_HASH_LEN];
    uint32_t n = 0;
    fido_pin_record_t rec;

    if (!r->has_pinhash) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_MISSING_PARAMETER);
        return;
    }
    if (ctx->pin_auth_blocked) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_AUTH_BLOCKED);
        return;
    }
    const uint8_t e0 = decap_prologue(ctx, r, hmac_key, aes_key);
    if (0 != e0) {
        resp_err(resp, resp_max, resp_len, e0);
        return;
    }
    if (0 != record_get(ctx, now_ms, &rec)) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_PIN_BLOCKED);
        return;
    }
    if (!rec.set) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_PIN_NOT_SET);
        return;
    }

    rec.pin_retries--;
    if (NULL != ctx->ops.store_set) {
        (void)ctx->ops.store_set(ctx->ops.dev, &rec);
    }

    if (0 != decrypt_payload(ctx, aes_key, r->pinhash, r->pinhash_len, oldhash,
                             sizeof oldhash, &n)
        || FIDO_PIN_HASH_LEN != n) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_PIN_AUTH_INVALID);
        return;
    }
    if (!hash_eq(oldhash, rec.pin_hash)) {
        resp_err(resp, resp_max, resp_len,
                 pin_mismatch(ctx, now_ms, &rec));
        return;
    }
    pin_success(ctx, &rec);

    issue_token(ctx, aes_key, now_ms, perms, has_rp, rpid, rpid_len, resp,
                resp_max, resp_len);
}

// 0x05 getPinToken.
static void handle_get_pin_token(fido_pin_ctx_t *ctx, const pin_req_t *r,
                                 uint32_t now_ms, uint8_t *resp,
                                 uint32_t resp_max, uint32_t *resp_len)
{
    // 0x05 takes NO permissions/rpId (the spec rejects them).
    if (r->has_perm || r->has_rpid) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_INVALID_PARAMETER);
        return;
    }
    handle_pin_token(ctx, r, now_ms, FIDO_PIN_DEFAULT_PERMS, false, NULL, 0,
                     resp, resp_max, resp_len);
}

// 0x09 getPinUvAuthTokenUsingPinWithPermissions.
static void handle_uv_token_perms(fido_pin_ctx_t *ctx, const pin_req_t *r,
                                  uint32_t now_ms, uint8_t *resp,
                                  uint32_t resp_max, uint32_t *resp_len)
{
    char rp[128];
    if (r->has_rpid && r->rpid_len < sizeof rp) {
        memcpy(rp, r->rpid, r->rpid_len);
        rp[r->rpid_len] = 0;
    } else {
        rp[0] = 0;
    }
    pin_log(ctx, "[pin] 0x09 req perms=0x%02x rpid=\"%s\" (len=%u)",
            (unsigned)r->perm, rp, (unsigned)r->rpid_len);
    if (!r->has_perm) {
        resp_err(resp, resp_max, resp_len, FIDO_CTAP2_ERR_MISSING_PARAMETER);
        return;
    }
    if (0 == r->perm) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_INVALID_PARAMETER);
        return;
    }
    // Reject the permissions this device cannot grant (cm/be/lbw/acfg).
    if (0 != (r->perm & FIDO_PIN_PERM_DENIED)) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_UNAUTHORIZED_PERMISSION);
        return;
    }
    handle_pin_token(ctx, r, now_ms, r->perm, r->has_rpid, r->rpid,
                     r->rpid_len, resp, resp_max, resp_len);
}

// --- the public API ------------------------------------------------------------

void fido_pin_ctx_init(fido_pin_ctx_t *ctx, const fido_pin_ops_t *ops)
{
    memset(ctx, 0, sizeof *ctx);
    if (NULL != ops) {
        ctx->ops = *ops;
    }
}

void fido_pin_initialize(fido_pin_ctx_t *ctx)
{
    // The spec's initialize(): regenerate() + resetPinUvAuthToken().
    (void)regenerate(ctx);
    // A failed keygen leaves have_key false; the token is already clear
    // (regenerate resets it on success, and init zeroed it).
}

bool fido_pin_pin_set(const fido_pin_ctx_t *ctx)
{
    fido_pin_record_t rec;
    if (NULL == ctx->ops.store_get) {
        return false;
    }
    if (0 != ctx->ops.store_get(ctx->ops.dev, &rec)) {
        return false;
    }
    return rec.set;
}

void fido_pin_wipe(fido_pin_ctx_t *ctx)
{
    ctx->have_key = false;
    memset(ctx->pub, 0, sizeof ctx->pub);
    reset_token(ctx);
    ctx->pin_fails = 0;
    ctx->pin_auth_blocked = false;
    ctx->pin_blocked_until = 0;
}

void fido_pin_handle(fido_pin_ctx_t *ctx, const uint8_t *req, uint32_t req_len,
                     uint32_t now_ms, uint8_t *resp, uint32_t resp_max,
                     uint32_t *resp_len)
{
    pin_req_t r;
    fido_cbor_dec_t d;

    // An empty parameter block has no subCommand.
    if (req_len < 1) {
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_MISSING_PARAMETER);
        return;
    }
    fido_cbor_dec_init(&d, req, req_len);
    const uint8_t err = parse_req(&d, &r);
    if (0 != err) {
        pin_log(ctx, "[pin] clientPin parse FAIL subcmd-err=0x%02x", (unsigned)err);
        resp_err(resp, resp_max, resp_len, err);
        return;
    }

    pin_log(ctx, "[pin] clientPin subcmd=0x%02x (req_len=%u)",
            (unsigned)r.subcmd, (unsigned)req_len);
    switch (r.subcmd) {
    case FIDO_PIN_INS_GET_PIN_RETRIES:
        handle_get_pin_retries(ctx, resp, resp_max, resp_len);
        break;
    case FIDO_PIN_INS_GET_KEY_AGREEMENT:
        handle_get_key_agreement(ctx, resp, resp_max, resp_len);
        break;
    case FIDO_PIN_INS_SET_PIN:
        handle_set_pin(ctx, &r, resp, resp_max, resp_len);
        break;
    case FIDO_PIN_INS_CHANGE_PIN:
        handle_change_pin(ctx, &r, now_ms, resp, resp_max, resp_len);
        break;
    case FIDO_PIN_INS_GET_PIN_TOKEN:
        handle_get_pin_token(ctx, &r, now_ms, resp, resp_max, resp_len);
        break;
    case FIDO_PIN_INS_UV_TOKEN_PERMS:
        handle_uv_token_perms(ctx, &r, now_ms, resp, resp_max, resp_len);
        break;
    default:
        // 0x06/0x07 (built-in UV) and anything else: not implemented.
        resp_err(resp, resp_max, resp_len,
                 FIDO_CTAP2_ERR_INVALID_SUBCOMMAND);
        break;
    }
    pin_log(ctx, "[pin] clientPin subcmd=0x%02x -> status=0x%02x",
            (unsigned)r.subcmd,
            (*resp_len > 0u) ? (unsigned)resp[0] : 0u);
}
