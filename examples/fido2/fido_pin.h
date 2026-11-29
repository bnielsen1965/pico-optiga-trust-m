//
// fido_pin.h
//
// CTAP2 clientPin (authenticatorClientPIN, command 0x06) — the PIN/UV
// authentication state machine of the FIDO2 CTAP layer. Protocol 2 only.
//
// This module is chip- and platform-agnostic: the crypto and persistence
// backends are installed as hooks (fido_pin_ops_t), so the host test suite
// drives it with deterministic fakes and the firmware (fido2_glue.c)
// installs the real ones (Sweet B P-256 key agreement, sb_hkdf,
// HMAC-SHA-256, AES-256-CBC, the littlefs /f2_pin record). The state
// machine itself is pure C, host-tested in tests/test_pin.c.
//
// Spec: CTAP 2.1 PS (2021-06-15), §6.4 authenticatorClientPIN and §6.5
// PIN/UV Auth Protocol Two. The subcommand numbers are the 2.1 set:
//
//   0x01  getPINRetries
//   0x02  getKeyAgreement
//   0x03  setPIN
//   0x04  changePIN
//   0x05  getPinToken
//   0x09  getPinUvAuthTokenUsingPinWithPermissions
//
// (0x06/0x07 are the built-in-UV variants — this device has no
// biometrics, so they answer CTAP2_ERR_INVALID_SUBCOMMAND.)
//
// The key-agreement key is a software P-256 pair, ephemeral per power-on
// and regenerated on every PIN failure (the spec's initialize()/
// regenerate()); it lives in RAM only and is never persisted. The
// pinUvAuthToken is 32 random bytes, RAM only. The PIN itself is stored
// only as LEFT(SHA-256(newPin), 16) in the app's /f2_pin record.
//
// The 60-second PIN_BLOCKED window and the token usage timers are driven
// by a millisecond clock the caller passes to fido_pin_handle() (0 when
// no clock is installed — the fido_ctap convention; a 0 clock makes the
// block last until power cycle, the safe direction).

#pragma once

#include <stdbool.h>
#include <stdint.h>

// --- the PIN record -----------------------------------------------------------
// The 19-byte plaintext the app persists (littlefs /f2_pin, on-chip
// AES-256-CBC under 0xE200). Field order is the on-disk layout:
// pin_hash(16) | pin_retries(1) | codepoint_len(1) | set(1).
typedef struct {
    bool     set;           // a PIN is set
    uint8_t  pin_hash[16];  // LEFT(SHA-256(newPin UTF-8), 16)
    uint8_t  pin_retries;   // remaining PIN attempts (8..0)
    uint8_t  codepoint_len; // code points of the set PIN (4..63)
} fido_pin_record_t;

// --- the clientPin backend ----------------------------------------------------
// Every hook returns 0 on success, -1 on failure; `dev` is passed through
// opaquely. A working clientPin installs all of them; a missing hook makes
// the dependent command answer CTAP2_ERR_OTHER.
typedef struct {
    // A fresh ephemeral key-agreement key pair (the spec's regenerate()).
    // pub = X(32) || Y(32), big-endian, on P-256.
    int (*keygen)(void *dev, uint8_t pub[64]);
    // ECDH of the CURRENT ephemeral key with peer (X||Y BE); z = the
    // 32-byte x-coordinate of the shared point, big-endian. -1 when peer
    // is not a valid on-curve point.
    int (*ecdh)(void *dev, const uint8_t peer_pub[64], uint8_t z[32]);
    // The protocol-2 kdf (CTAP 2.1 §6.5.7): two separate HKDF-SHA-256
    // invocations, salt = 32 zero bytes, IKM = z: info "CTAP2 HMAC key" ->
    // hmac_key, info "CTAP2 AES key" -> aes_key (32 bytes each).
    int (*kdf)(void *dev, const uint8_t z[32], uint8_t hmac_key[32],
               uint8_t aes_key[32]);
    // HMAC-SHA-256(key, msg) -> mac (32 bytes).
    int (*hmac)(void *dev, const uint8_t key[32], const uint8_t *msg,
                uint32_t msg_len, uint8_t mac[32]);
    // AES-256-CBC with a 16-byte IV; NO padding (the protocol-2 payloads
    // are always a multiple of 16). -1 when the length is not a positive
    // multiple of 16. cbc_decrypt fills pt (ct_len bytes) from ct;
    // cbc_encrypt fills ct (pt_len bytes) from pt — the device encrypts the
    // pinUvAuthToken it returns (getPinToken / 0x09).
    int (*cbc_decrypt)(void *dev, const uint8_t key[32], const uint8_t iv[16],
                       const uint8_t *ct, uint32_t ct_len, uint8_t *pt);
    int (*cbc_encrypt)(void *dev, const uint8_t key[32], const uint8_t iv[16],
                       const uint8_t *pt, uint32_t pt_len, uint8_t *ct);
    // The PIN record. store_get leaves *rec with set == false when the
    // record is absent.
    int (*store_get)(void *dev, fido_pin_record_t *rec);
    int (*store_set)(void *dev, const fido_pin_record_t *rec);
    // Random bytes (the chip TRNG).
    int (*rand)(void *dev, uint8_t *buf, uint32_t len);
    // Optional debug log (device-only; leave NULL on host). Called with a
    // short human-readable line at the key clientPin decision points.
    void (*log)(void *dev, const char *line);
    void *dev;
} fido_pin_ops_t;

// --- subcommands (CTAP 2.1 §6.4) ----------------------------------------------
enum {
    FIDO_PIN_INS_GET_PIN_RETRIES   = 0x01,
    FIDO_PIN_INS_GET_KEY_AGREEMENT = 0x02,
    FIDO_PIN_INS_SET_PIN           = 0x03,
    FIDO_PIN_INS_CHANGE_PIN        = 0x04,
    FIDO_PIN_INS_GET_PIN_TOKEN     = 0x05,
    FIDO_PIN_INS_UV_TOKEN_PERMS    = 0x09,   // ...UsingPinWithPermissions
};

// pinUvAuthToken permissions (CTAP 2.1 §6.4).
#define FIDO_PIN_PERM_MC  0x01u   // makeCredential
#define FIDO_PIN_PERM_GA  0x02u   // getAssertion

// The PIN policy (the GET_INFO minPINLength/maxPINLength, phase 5).
#define FIDO_PIN_MIN_LEN     4
#define FIDO_PIN_MAX_LEN     63
// The PIN attempts before lockout (the spec's pinRetries maximum).
#define FIDO_PIN_RETRIES_MAX 8
// The PIN_BLOCKED lockout window (CTAP 2.1: 60 seconds).
#define FIDO_PIN_BLOCK_MS    60000u
// Consecutive PIN-hash mismatches that trip PIN_AUTH_BLOCKED.
#define FIDO_PIN_AUTH_BLOCK_STRIKES 3

// --- the state -----------------------------------------------------------------
typedef struct {
    fido_pin_ops_t ops;

    // The ephemeral key-agreement key (RAM only). have_key is false until
    // fido_pin_initialize() (power-on) or a getKeyAgreement succeeds.
    bool     have_key;
    uint8_t  pub[64];

    // The pinUvAuthToken (RAM only) and its permissions (0x09). The token
    // is valid until the next getPinToken/getKeyAgreement, a PIN failure,
    // or a power cycle.
    bool     token_valid;
    uint8_t  token[32];
    uint32_t token_perm;          // FIDO_PIN_PERM_* bits (0x09 tokens)
    bool     token_has_rp;
    uint8_t  token_rp_hash[32];   // SHA-256(permissions rpId)
    uint32_t token_issued_ms;     // 0 = not timed (no clock)
    uint32_t token_deadline_ms;   // 0 = no expiry

    // Failure accounting.
    uint8_t  pin_fails;           // consecutive PIN-hash mismatches
    bool     pin_auth_blocked;    // strikes exhausted; power cycle to clear
    uint32_t pin_blocked_until;   // PIN_BLOCKED window end (0 = not blocked)
} fido_pin_ctx_t;

// Initialize the state (zeroed) and install the backend. The app then
// calls fido_pin_initialize() at power-on.
void fido_pin_ctx_init(fido_pin_ctx_t *ctx, const fido_pin_ops_t *ops);

// The spec's initialize(): run at power-on. Generates the first ephemeral
// key (regenerate()) and clears the token (resetPinUvAuthToken()). A
// failed keygen leaves have_key false (the next getKeyAgreement retries).
void fido_pin_initialize(fido_pin_ctx_t *ctx);

// true when a PIN is set (reads the record; feeds the GET_INFO clientPin
// option, phase 5).
bool fido_pin_pin_set(const fido_pin_ctx_t *ctx);

// Clear all RAM state (factory reset). The app deletes the /f2_pin file
// itself; this drops the key, the token and the failure counters.
void fido_pin_wipe(fido_pin_ctx_t *ctx);

// Handle a clientPin subcommand. `req`/`req_len` is the CBOR parameter
// map — the bytes after the 0x06 command byte (may be empty). `now_ms` is
// the current clock (0 when none). On return resp[0] is the CTAP status
// byte and, on success, the CBOR response map follows at resp+1
// (*resp_len = 1 + map length). Synchronous — clientPin never defers.
void fido_pin_handle(fido_pin_ctx_t *ctx, const uint8_t *req, uint32_t req_len,
                     uint32_t now_ms, uint8_t *resp, uint32_t resp_max,
                     uint32_t *resp_len);

// Verify a makeCredential / getAssertion pinUvAuthParam (protocol 2,
// CTAP 2.1 §6.4): authenticate(token, clientDataHash) == puap, with the
// token's permission and RP scope enforced. This is the mc/ga side of
// clientPin — distinct from the subcommand pinUvAuthParam, which is keyed
// with the session HMAC key over the encrypted payload. The key here is the
// pinUvAuthToken itself (the 32 random bytes issued by getPinToken/0x09 and
// held in ctx->token). Returns 0 on success, else a CTAP status code:
// PUAT_REQUIRED when no token is live, PIN_AUTH_INVALID on an HMAC
// mismatch, UNAUTHORIZED_PERMISSION on a permission or RP-scope mismatch.
// `required_perm` is FIDO_PIN_PERM_MC or FIDO_PIN_PERM_GA; when the token
// was scoped to an RP (0x09 with permissionsRPID), `rpid`/`rpid_len` is
// the request's rpId and must hash to the token's recorded RP.
uint8_t fido_pin_verify_request(const fido_pin_ctx_t *ctx,
                                const uint8_t client_data_hash[32],
                                const uint8_t puap[32], uint32_t required_perm,
                                const uint8_t *rpid, uint32_t rpid_len);
