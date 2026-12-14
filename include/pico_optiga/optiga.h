/*
 * pico_optiga — stable, synchronous C API for the OPTIGA Trust M
 * (Infineon SLS32AIA) on the Raspberry Pi Pico II.
 *
 * Wraps the Infineon OPTIGA Trust M host library (fetched at build time)
 * and its Pico PAL (./pal) so applications never touch the IFX I2C
 * protocol.
 *
 * Threading: single-core, no OS — NOT thread-safe by design. One chip,
 * one instance, one operation at a time; a second call started while
 * another is in flight returns PICO_OPTIGA_EBUSY.
 *
 * Memory: static contexts only (one optiga_util_t instance, created in
 * pico_optiga_init). No per-call heap allocation.
 *
 * Error handling: flat int codes — 0 (PICO_OPTIGA_OK) on success,
 * negative PICO_OPTIGA_E* on failure. See pico_optiga_strerror().
 */

#ifndef PICO_OPTIGA_OPTIGA_H
#define PICO_OPTIGA_OPTIGA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------------
 * Error codes
 * ------------------------------------------------------------------- */

#define PICO_OPTIGA_OK         (0)    /* success                        */
#define PICO_OPTIGA_EINVAL     (-1)   /* invalid argument               */
#define PICO_OPTIGA_ENOTINIT   (-2)   /* pico_optiga_init() not called  */
#define PICO_OPTIGA_EBUSY      (-3)   /* another operation in flight    */
#define PICO_OPTIGA_ETIMEOUT   (-4)   /* chip did not answer in time    */
#define PICO_OPTIGA_ENODEV     (-5)   /* no chip on the bus (probe)     */
#define PICO_OPTIGA_EIO        (-6)   /* I2C / protocol error           */
#define PICO_OPTIGA_EDEVICE    (-7)   /* OPTIGA device error (0x80xx)   */
#define PICO_OPTIGA_EHANDSHAKE (-8)   /* 0x0107: shielded handshake
                                         failed - secret mismatch       */
#define PICO_OPTIGA_EUNPAIRED  (-9)   /* shielded connection: no pairing
                                         (no local secret, or the chip's
                                         0xE140 LcsO is below operational)
                                         - run the pairing flow         */

/* Human-readable description of an error code (never NULL). */
const char *pico_optiga_strerror(int err);

/*
 * The raw vendor optiga_lib_status_t from the most recent operation
 * (16-bit: [A][B][CD] — bit 15 set means an OPTIGA chip/device error
 * 0x80xx; bits 14-8 select the layer; bits 7-0 the nature). The
 * mapped PICO_OPTIGA_E* codes are lossy (e.g. EIO covers comms, cmd,
 * util and several memory-insufficient conditions), so this is the
 * diagnostic of record when an operation fails. Valid after
 * pico_optiga_init(); returns OPTIGA_LIB_SUCCESS (0) if no operation
 * has run.
 */
uint16_t pico_optiga_last_status(void);

/* ---------------------------------------------------------------------
 * Session protection mode (shielded builds only)
 * ------------------------------------------------------------------- */

/*
 * The per-session I2C protection policy applied by every public operation.
 *
 *   DEFAULT  the build default: full protection, with the PRL handshake
 *            run inline on the first protected transceive.
 *   PLAIN    unprotected command/response - the pairing flow's mode. A
 *            clean host has no secret to handshake with, and the
 *            factory ACs only permit the plain path while the LcsO is
 *            below operational.
 *
 * The mode is a session-scoped latch: the operation guard (op_begin)
 * applies it to both instances on EVERY public call, in both
 * directions (so restoring DEFAULT is as deterministic as entering
 * PLAIN, whatever the vendor's post-call reset target happens to be).
 * Functions that set the level per internal call (init,
 * handshake_test, shield_status, advance_lcso) override the latch for
 * their internal calls.
 *
 * In a plain (non-shielded) build this is a no-op that reports OK:
 * every call is unprotected there anyway.
 */
typedef enum {
    PICO_OPTIGA_PROTECTION_DEFAULT = 0,
    PICO_OPTIGA_PROTECTION_PLAIN   = 1,
} pico_optiga_protection_mode_t;

int pico_optiga_set_protection_mode(pico_optiga_protection_mode_t mode);

/* ---------------------------------------------------------------------
 * Identity
 * ------------------------------------------------------------------- */

/* Coprocessor UID length in bytes (data object 0xE0C2). */
#define PICO_OPTIGA_UID_LEN 27u

/* Chip identity, as read from the common data objects:
 *
 *   0xE0C0  Global Life Cycle Status (1 byte)
 *   0xE0C2  Coprocessor UID (27 bytes)
 *
 * Both have Read AC = ALW, so this works on factory-fresh and
 * pre-paired chips alike. The decoded fields follow the SRM table
 * "Coprocessor UID OPTIGA Trust M Family" (multi-byte integers are
 * little-endian; ESW build is BCD). */
typedef struct pico_optiga_info {
    /* Raw values */
    uint8_t lifecycle;                          /* LcsG; 0x07 = operational */
    uint8_t uid[PICO_OPTIGA_UID_LEN];           /* Coprocessor UID, raw     */

    /* Decoded UID fields */
    uint8_t  cim_id;                            /* CIM identifier          */
    uint8_t  platform_id;                       /* platform identifier     */
    uint8_t  model_id;                          /* model identifier        */
    uint16_t rom_code;                          /* ID of ROM mask          */
    uint8_t  chip_type[6];                      /* chip type               */
    uint8_t  batch_number[6];                   /* batch number            */
    uint16_t wafer_pos_x;                       /* wafer X position        */
    uint16_t wafer_pos_y;                       /* wafer Y position        */
    uint32_t fw_identifier;                     /* firmware identifier     */
    uint8_t  esw_build[2];                      /* ESW build number, BCD   */
} pico_optiga_info_t;

/* ---------------------------------------------------------------------
 * Lifecycle
 * ------------------------------------------------------------------- */

/*
 * Bring up the chip and open the IFX application:
 *
 *   1. RST pin (GP22) safe bring-up + warm reset (1 ms pulse,
 *      25 ms tSTARTUP settle);
 *   2. I2C0 on GP20 (SDA) / GP21 (SCL) at 100 kHz; the vendor stack
 *      negotiates up to 400 kHz during the open;
 *   3. create the optiga_util instance (static, one per chip);
 *   4. open the application (vendor reset sequence + IFX negotiation).
 *
 * Idempotent: a second call while initialized returns PICO_OPTIGA_OK.
 * On failure the hardware is left in a state where pico_optiga_probe()
 * and pico_optiga_deinit() still work.
 */
int pico_optiga_init(void);

/*
 * Close the application (best effort) and tear down: destroys the
 * optiga_util instance and deinits I2C. Safe to call without a prior
 * init, and after a failed init.
 *
 * Serialized like every public call: returns PICO_OPTIGA_EBUSY while an
 * operation is in flight — retry. In shielded builds the teardown also
 * zeroes the presentation-layer session state (session key, sequence
 * counters, saved context): after a successful deinit, no PRL session
 * key material remains in RAM.
 */
int pico_optiga_deinit(void);

/* ---------------------------------------------------------------------
 * Diagnostics
 * ------------------------------------------------------------------- */

/*
 * Raw I2C probe (no protocol stack): read the IFX I2C registry
 * I2C_STATE register (0x82) from address 0x30 with the datasheet
 * guard-time and retry rules. Returns PICO_OPTIGA_OK if the chip
 * answers with non-0xFF data, PICO_OPTIGA_ENODEV if not.
 *
 * Works after pico_optiga_init() regardless of whether the
 * application open succeeded.
 */
int pico_optiga_probe(void);

/*
 * Attempt the shielded-connection handshake using the secret stored in
 * the PAL datastore (0x11). Development/diagnostic hook (SHIELDED_
 * CONNECTION.md, the section 3.6 bench check): it opens the application
 * plainly (if not already open) and then issues one PROTECTED read, so
 * the presentation layer runs the full handshake inline (HELLO -> TLS-
 * PRF key setup -> FINISHED). Returns PICO_OPTIGA_OK when the handshake
 * completes, PICO_OPTIGA_EHANDSHAKE (0x0107) on a secret mismatch,
 * PICO_OPTIGA_EUNPAIRED when no secret is stored, and other E* codes on
 * bus errors. Performs NO write to the chip. Shielded builds only
 * (returns PICO_OPTIGA_EINVAL in a plain build).
 */
int pico_optiga_handshake_test(void);

/*
 * Shielded-connection status. A read-only snapshot of the pairing-relevant
 * state:
 *
 *   secret_present / secret_len  the local /shield_secret (datastore 0x11)
 *   open_ok                      the plain application open succeeded
 *   lcsG                         0xE0C0 Global Lcs (Read AC = ALW, always)
 *   lcsO_known / lcsO            0xE140 metadata byte 4 - readable while
 *                                the chip is unpaired; once the LcsO is
 *                                operational the factory Read AC (tag
 *                                D0, LcsO-based) denies the plain read,
 *                                which is itself proof of pairing
 *                                (lcsO_known stays false)
 *   paired                       lcsO >= 0x07, or the 0xE140 read denied
 *
 * Every read is PLAIN (NO_PROTECTION) - no handshake is run and nothing
 * is written to the chip.
 */
typedef struct pico_optiga_shield_status {
    bool     secret_present;
    uint16_t secret_len;
    bool     open_ok;
    uint8_t  lcsG;
    bool     lcsO_known;
    uint8_t  lcsO;
    bool     paired;
    /* Raw 0xE140 metadata (44 B), for inspection: LcsO (byte 4), the
     * Change/Read ACs, the object type, etc. Valid when lcsO_known. */
    uint8_t  metadata[44];
    uint16_t metadata_len;
} pico_optiga_shield_status_t;

/*
 * Fill `out` with the shielded-connection status (see the struct). Opens
 * the application plainly if it is not already open, then performs only
 * PLAIN reads (LcsG, and the 0xE140 metadata if the chip allows it) - no
 * handshake, no chip write. Returns PICO_OPTIGA_OK on success (fields
 * populated as far as the chip allows), PICO_OPTIGA_ENOTINIT if not
 * initialised, PICO_OPTIGA_EBUSY if an operation is in flight, and
 * PICO_OPTIGA_EINVAL in a plain (non-shielded) build.
 */
int pico_optiga_shield_status(pico_optiga_shield_status_t *out);

/*
 * Read the chip identity (0xE0C0 + 0xE0C2) and decode the UID fields
 * into *info. The application must be open (a successful init).
 */
int pico_optiga_get_info(pico_optiga_info_t *info);

/* ---------------------------------------------------------------------
 * Data objects
 * ------------------------------------------------------------------- */

/*
 * Read `len` bytes from data object `oid` (offset 0) into `buf`.
 * *out_len receives the number of bytes actually read (0 on failure).
 * `buf` must fit at least `len` bytes. The application must be open.
 */
int pico_optiga_read_data_obj(uint16_t oid, uint8_t *buf, size_t len,
                              size_t *out_len);

/*
 * Write modes for pico_optiga_write_data_obj(), mirroring the vendor's
 * OPTIGA_UTIL_WRITE_ONLY / OPTIGA_UTIL_ERASE_AND_WRITE.
 *
 * Both write only the *data payload* — never the object's metadata or
 * life cycle. The difference is what happens to the bytes we don't write:
 */
typedef enum {
    /* Overwrite `len` bytes at offset 0, leaving the rest of the object
     * untouched. One NVM program cycle (cheapest). */
    PICO_OPTIGA_WRITE_ONLY = 0,
    /* Erase the whole object first, then write `len` bytes at offset 0;
     * the remainder is left blank. Costs an extra NVM erase cycle, but
     * leaves the object's contents fully defined. */
    PICO_OPTIGA_ERASE_AND_WRITE = 1,
} pico_optiga_write_mode_t;

/*
 * Write `len` bytes from `buf` into data object `oid` at offset 0.
 * `mode` selects WRITE_ONLY (overwrite in place) or ERASE_AND_WRITE
 * (erase the object, then write). The application must be open.
 *
 * This changes only the object's *data* — never its metadata (access
 * conditions) or life cycle. It is safe and repeatable, bounded only by
 * NVM endurance (~1e5 cycles), so keep the write count low.
 */
int pico_optiga_write_data_obj(uint16_t oid, pico_optiga_write_mode_t mode,
                               const uint8_t *buf, size_t len);

/*
 * Read the TLV metadata of data object `oid` into `buf` (at most `len`
 * bytes). *out_len receives the number of bytes read (0 on failure).
 *
 * The metadata describes the object's access conditions (Read/Change/
 * Execute), its life cycle state (LcsO), and its max/used size. This is
 * a pure read — it never modifies the chip. The application must be open.
 */
int pico_optiga_read_metadata(uint16_t oid, uint8_t *buf, size_t len,
                              size_t *out_len);

/*
 * Write a TLV metadata delta to data object `oid`. Only the tags present in
 * `buf` are updated; the rest of the object's metadata is left untouched.
 * `buf` must be a well-formed metadata blob (starts with tag 0x20) of at most
 * 255 bytes. The application must be open.
 *
 * SAFETY — read this before calling (scope: the provisioning / runtime
 * contexts — the pairing lock is the one sanctioned LcsO write and goes
 * through pico_optiga_advance_lcso() below, never through this raw API):
 *   - The ONLY irreversible, brick-the-chip metadata write is advancing the
 *     life cycle (LcsO, tag 0xC0) to Termination (0x0F). NEVER include a 0xC0
 *     tag in `buf`.
 *   - Writing an access-condition tag (Change 0xD0 / Read 0xD1 / Exec 0xD3)
 *     is reversible while the object's LcsO is still in creation/init and does
 *     not brick the chip. The supported use is the vendor's initial-provision
 *     flow: open a factory-empty slot's Change/Exec ACs to ALW so a key can be
 *     generated into it (see examples/sym_keygen_probe).
 *   - Do NOT use this to write the LcsO of any object (the pairing lock uses
 *     the guarded pico_optiga_advance_lcso()), and do NOT use it on a
 *     factory-locked slot.
 */
int pico_optiga_write_metadata(uint16_t oid, const uint8_t *buf, size_t len);

/* Which metadata write form pico_optiga_advance_lcso() took (bench capture). */
typedef enum {
    PICO_OPTIGA_LCSO_FORM_DELTA = 0,  /* single-tag 0xC0 delta (preferred) */
    PICO_OPTIGA_LCSO_FORM_FULL  = 1,  /* full read-modify-write (fallback) */
} pico_optiga_lcso_form_t;

/*
 * Advance the life cycle state (LcsO, metadata tag 0xC0) of data object
 * `oid` — the guarded one-way pairing lock. THE sanctioned LcsO write
 * path: pico_optiga_write_metadata() must never be used for it.
 *
 * Invariants (all checked against the chip's current metadata, read PLAIN):
 *   - Termination (0x0F) is rejected: the only brick-the-chip write.
 *   - The advance must be strictly forward: new_state <= current is
 *     rejected (no regression, no no-op).
 *
 * Write forms: the single-tag delta `20 03 C0 01 <new_state>` first,
 * falling back to a full read-modify-write of the object's metadata with
 * byte 4 replaced (a fresh re-read precedes the fallback — a timed-out
 * write leaves state unknown; a refused write is atomic). `form_used`
 * (optional) reports which form the chip took.
 *
 * Runs PLAIN: every internal vendor call sets NO_PROTECTION explicitly
 * (the lock happens while the chip is unpaired; the factory Write AC
 * only permits the plain path then), so the function is deterministic
 * regardless of the session protection mode.
 *
 * Return value: the WRITE result — PICO_OPTIGA_OK means the flip is
 * committed (this is one-way; there is no undo). Verification is
 * informational: `verify_observed` (optional) receives byte 4 of the
 * metadata re-read after the write (0xFF if that read was denied or
 * failed — the post-lock Read AC may deny it). A denied verification
 * read does NOT change the return value: report `verify_observed` and
 * let the caller decide (run 'shield status').
 *
 * The application must be open. Available in both builds (in a plain
 * build the protection sets compile away and every call is plain
 * anyway).
 */
int pico_optiga_advance_lcso(uint16_t oid, uint8_t new_state,
                             pico_optiga_lcso_form_t *form_used,
                             uint8_t *verify_observed);

/* ---------------------------------------------------------------------
 * Random
 * ------------------------------------------------------------------- */

/*
 * Generate `len` bytes of true random from the chip's hardware TRNG into
 * `buf`. `len` must be 8..256 bytes (the chip's supported range). This is
 * a pure read — it never modifies the chip. The application must be open.
 *
 * Uses the true (hardware) random number generator, so the output is
 * suitable for keys, nonces, and other secrets.
 */
int pico_optiga_get_random(uint8_t *buf, size_t len);

/* ---------------------------------------------------------------------
 * Crypto (ECC / ECDSA)
 * ------------------------------------------------------------------- */

/* ECC curves for pico_optiga_ecc_gen_keypair() / pico_optiga_ecdsa_verify().
 * The value is the vendor's optiga_ecc_curve_t; this project needs P-256. */
#define PICO_OPTIGA_CURVE_P256  0x03u  /* NIST P-256 (secp256r1) */

/* Key usage for pico_optiga_ecc_gen_keypair() / pico_optiga_symmetric_generate_key().
 * The value is the vendor's optiga_key_usage_t; combine with | for multiple
 * usages. A key's usage is fixed at keygen time — e.g. ECDH needs
 * KEY_AGREEMENT, ECDSA needs SIGN, a symmetric AES key needs ENCRYPTION. */
#define PICO_OPTIGA_USAGE_ENCRYPTION  0x02u  /* symmetric key may encrypt/decrypt */
#define PICO_OPTIGA_USAGE_SIGN  0x10u  /* private key may sign (ECDSA) */
#define PICO_OPTIGA_USAGE_KEY_AGREEMENT  0x20u  /* private key may do ECDH */

/*
 * Generate an ECC key pair on the chip into key object `oid` (e.g. 0xE0F2).
 * `curve` is the curve (PICO_OPTIGA_CURVE_P256); `usage` the key usage
 * (PICO_OPTIGA_USAGE_SIGN). The PRIVATE key stays on the chip (never
 * exported); the PUBLIC key is written into `pub` (at most `pub_cap` bytes)
 * and its actual length returned in *out_pub_len.
 *
 * This writes key material to a slot's intended purpose and may advance the
 * slot's life cycle creation -> operational (the normal "in service" state).
 * It does NOT write metadata/access conditions and never moves toward
 * termination. `oid` must be a key object whose Change AC is already open
 * (see the metadata inventory). The application must be open.
 */
int pico_optiga_ecc_gen_keypair(uint16_t oid, uint8_t curve, uint8_t usage,
                                uint8_t *pub, size_t pub_cap, size_t *out_pub_len);

/*
 * Sign a message digest on the chip with the private key in `oid`. `digest`
 * (`digest_len` bytes, e.g. a 32-byte SHA-256) is signed and the
 * DER-encoded ECDSA signature is written into `sig` (at most `sig_cap`
 * bytes); its length is returned in *out_sig_len. The private key never
 * leaves the chip. The application must be open.
 */
int pico_optiga_ecdsa_sign(uint16_t oid, const uint8_t *digest,
                           size_t digest_len, uint8_t *sig, size_t sig_cap,
                           size_t *out_sig_len);

/*
 * Verify a DER-encoded ECDSA `sig` (`sig_len` bytes) over `digest`
 * (`digest_len` bytes) using the host-provided ECC `pub` (`pub_len` bytes —
 * the same key a keygen returned). `curve` is the curve
 * (PICO_OPTIGA_CURVE_P256). Returns PICO_OPTIGA_OK if the signature is valid,
 * a PICO_OPTIGA_E* code if it is not. The application must be open.
 */
int pico_optiga_ecdsa_verify(const uint8_t *digest, size_t digest_len,
                             const uint8_t *sig, size_t sig_len,
                             const uint8_t *pub, size_t pub_len,
                             uint8_t curve);

/* ---------------------------------------------------------------------
 * Crypto (RSA)
 * ------------------------------------------------------------------- */

/*
 * Sign a message digest on the chip with the RSA private key in `oid`
 * (e.g. a factory RSA slot). Fixed scheme: RSASSA-PKCS1-v1.5 with
 * SHA-256 (`digest` is expected to be the 32-byte digest). The
 * signature (256 bytes for RSA-2048) is written into `sig` (at most
 * `sig_cap` bytes); its actual length is returned in *out_sig_len. The
 * private key never leaves the chip. Pure crypto — no chip state
 * change. The application must be open.
 */
int pico_optiga_rsa_sign(uint16_t oid, const uint8_t *digest,
                         size_t digest_len, uint8_t *sig, size_t sig_cap,
                         size_t *out_sig_len);

/* ---------------------------------------------------------------------
 * Crypto (KDF / agreement / hash / symmetric)
 * ------------------------------------------------------------------- */

/* The on-chip session secret (e.g. the result of an ECDH that kept its
 * shared secret in the session). Pass as `secret` to pico_optiga_hkdf(). */
#define PICO_OPTIGA_KEY_SESSION 0x0000u

/* Symmetric key type for pico_optiga_symmetric_generate_key(). The value is
 * the vendor's optiga_symmetric_key_type_t. */
#define PICO_OPTIGA_SYM_AES_256  0x83u  /* AES-256 */

/* Symmetric (AES) modes for pico_optiga_symmetric_encrypt/decrypt(). The
 * value is the vendor's optiga_symmetric_encryption_mode_t. NOTE: the chip
 * offers ECB/CBC/CMAC — NOT CCM/GCM (those stay on the Pico). */
typedef enum {
    PICO_OPTIGA_SYM_ECB     = 0x08u,
    PICO_OPTIGA_SYM_CBC     = 0x09u,
    PICO_OPTIGA_SYM_CBC_MAC = 0x0Au,
    PICO_OPTIGA_SYM_CMAC    = 0x0Bu,
} pico_optiga_sym_mode_t;

/*
 * SHA-256 hashing offload: hash `data` (`len` bytes) on the chip and write
 * the 32-byte digest to `out`. The Pico's hardware SHA-256 remains the
 * default; this is for offload or cross-checking. The application must be
 * open.
 */
int pico_optiga_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/*
 * ECDH key agreement: compute the shared secret of the on-chip private key
 * in `oid` and the host-provided peer `pub` (`pub_len` bytes, the same
 * format a keygen returns). If `out` is non-NULL (`out_cap` >= 32) the
 * 32-byte secret is exported to it; if `out` is NULL the secret is kept in
 * the chip's session (usable by a later pico_optiga_hkdf() with
 * secret = PICO_OPTIGA_KEY_SESSION). The private key never leaves the chip.
 * The application must be open.
 */
int pico_optiga_ecdh(uint16_t oid, const uint8_t *pub, size_t pub_len,
                     uint8_t *out, size_t out_cap);

/*
 * HKDF-SHA256 key derivation: derive `out_len` bytes (1..32) from the
 * on-chip `secret` — an ECC key OID (e.g. 0xE0F2) or PICO_OPTIGA_KEY_SESSION
 * for the current ECDH session secret — with `salt` (`salt_len` bytes, may
 * be NULL/0) and `info` (`info_len` bytes, may be NULL/0), into `out`. The
 * secret never leaves the chip. The application must be open.
 */
int pico_optiga_hkdf(uint16_t secret, const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len);

/*
 * Symmetric key generation: have the chip generate a random symmetric key of
 * `key_type` (e.g. OPTIGA_SYMMETRIC_AES_256) with `usage` (e.g.
 * OPTIGA_KEY_USAGE_ENCRYPTION) and store it in the on-chip key store at `oid`
 * (e.g. 0xE200). If `export_key` is non-zero the key bytes are written to
 * `out` (`out_len` bytes); for a master key keep it 0 so the key never leaves
 * the chip. The application must be open.
 *
 * NOTE: whether this succeeds depends on the slot's metadata. On a slot whose
 * Change AC is NEV the vendor's flow (a metadata write first) is not possible,
 * so this can fail — the `sym_keygen_probe` example tests exactly this on
 * 0xE200 before the Vault relies on it.
 */
int pico_optiga_symmetric_generate_key(uint16_t oid, uint8_t key_type,
                                       uint8_t usage, int export_key,
                                       uint8_t *out, size_t out_len);

/*
 * Symmetric (AES) encrypt / decrypt offload. `mode` is a
 * pico_optiga_sym_mode_t; the key is the on-chip symmetric key at `key_oid`
 * (e.g. 0xE200 — it must be provisioned first). `iv` and `aad` are optional
 * (NULL/0). The result is written to `out` (capacity `out_cap`) and its
 * length returned in *out_len. The key never leaves the chip. The
 * application must be open.
 *
 * NOTE: not exercised by the `crypt` example — it needs a symmetric key at a
 * confirmed-open slot (0xE200 is not yet inventoried).
 */
int pico_optiga_symmetric_encrypt(pico_optiga_sym_mode_t mode, uint16_t key_oid,
                                  const uint8_t *plain, size_t plain_len,
                                  const uint8_t *iv, size_t iv_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len);

int pico_optiga_symmetric_decrypt(pico_optiga_sym_mode_t mode, uint16_t key_oid,
                                  const uint8_t *cipher, size_t cipher_len,
                                  const uint8_t *iv, size_t iv_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Increment the on-chip up-counter at `oid` (e.g. 0xE120) by `amount`
 * (1..255). A counter is monotonic (it only increases) — this is the FIDO2
 * sync counter. Each increment is an NVM write (bounded by endurance, ~1e5),
 * so keep the rate low. Read the current value with
 * pico_optiga_read_data_obj() (a counter is a data object). The application
 * must be open.
 */
int pico_optiga_counter_incr(uint16_t oid, uint8_t amount);

#ifdef __cplusplus
}
#endif

#endif /* PICO_OPTIGA_OPTIGA_H */
