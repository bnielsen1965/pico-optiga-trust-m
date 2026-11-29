// fido_cred.h
//
// The FIDO2 credential store — the credential metadata database of the
// FIDO2 app: one fixed-size record per credential, kept in RAM and
// persisted one record per littlefs file (/f2c_<idx>) by the app
// (fido_hid.c). In the one-key model every record's "slot" field is the
// table index (0..FIDO_CRED_MAX-1); all records sign with the single
// 0xE0F3 key, so the record stores no key material. Pure C: the record
// format, its CRC-32, and the store operations are host-tested in
// tests/test_cred.c.
//
// A record is the littlefs file image itself: a 236-byte fixed layout
// (no padding — the struct is a byte-exact serialization), the last
// four bytes being a standard reflected CRC-32 over all the bytes
// before them (the vault's /io_key.bin convention).

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// One hundred twenty-eight records — also the GET_INFO
// remainingDiscoverableCredentials capacity (FIDO_CTAP_MAX_CREDENTIALS must
// stay in sync). Not a hardware bound: each record is 236 B held in RAM
// (128 * 236 = 30 KB, well inside the RP2350's 520 KB SRAM) and mirrored
// one-file-per-record to littlefs. The cap was raised from 32 (an arbitrary
// first choice) to give real headroom; the getAssertion match-mask is a
// byte array sized to this constant, so it scales without a width limit.
#define FIDO_CRED_MAX        128

// In the one-key model the record's "slot" field is the table index
// (0..FIDO_CRED_MAX-1), not a chip key slot: every record signs with the
// single 0xE0F3 key, so the field only addresses the metadata row. The
// key backend (fido_optiga.c) ignores it. The range is DERIVED from
// FIDO_CRED_MAX so the two can never desync (a slot field is validated
// against FIDO_CRED_SLOT_MAX in record_valid()).
#define FIDO_CRED_SLOT_MIN   0
#define FIDO_CRED_SLOT_MAX   (FIDO_CRED_MAX - 1)

// Field limits (the WebAuthn entity sizes we commit to storing):
#define FIDO_CRED_CRED_ID_MAX      64   // credential ID
#define FIDO_CRED_USER_HANDLE_MAX  64   // user.id (the account ID)
#define FIDO_CRED_NAME_MAX         32   // user.name
#define FIDO_CRED_DISPLAY_NAME_MAX 32   // user.displayName
// The rp.id (the site hostname) — stored in PLAINTEXT (display-only; the
// RP binding/matching still uses rp_id_hash). 255 is the WebAuthn max rp.id
// length; the record is encrypted at rest, so this is a privacy field, not a
// protocol one.
#define FIDO_CRED_RP_ID_MAX        255  // rp.id (the site name)

typedef struct {
    uint8_t  slot;                        // the chip key slot (3-6)
    uint8_t  rp_id_hash[32];              // SHA-256(rp.id) — the RP binding
    uint8_t  cred_id_len;
    uint8_t  cred_id[FIDO_CRED_CRED_ID_MAX];
    uint8_t  user_handle_len;
    uint8_t  user_handle[FIDO_CRED_USER_HANDLE_MAX];
    uint8_t  name_len;
    char     name[FIDO_CRED_NAME_MAX];
    uint8_t  display_name_len;
    char     display_name[FIDO_CRED_DISPLAY_NAME_MAX];
    uint8_t  rp_id_len;
    char     rp_id[FIDO_CRED_RP_ID_MAX];  // the site name (display-only)
    uint32_t crc32;                       // over all preceding bytes
} fido_cred_record_t;

// The file size — the struct is the byte-exact image (the trailing 3 bytes
// of CRC-alignment padding before crc32 are part of the image).
#define FIDO_CRED_FILE_SIZE (sizeof(fido_cred_record_t))
_Static_assert(sizeof(fido_cred_record_t) == 492,
               "credential record must stay a 492-byte fixed image");

// Encode a record into the file image (computes the CRC).
void fido_cred_record_encode(const fido_cred_record_t *rec,
                             uint8_t img[FIDO_CRED_FILE_SIZE]);
// Decode a file image into a record: true when well-formed (CRC valid and
// every field within range); *rec is untouched otherwise.
bool fido_cred_record_decode(const uint8_t img[FIDO_CRED_FILE_SIZE],
                             fido_cred_record_t *rec);

// Standard reflected CRC-32 (poly 0xEDB88320, init/xorout 0xFFFFFFFF) —
// the same as the vault's /io_key.bin.
uint32_t fido_cred_crc32(const uint8_t *buf, size_t len);

// The in-RAM store: one record per table index (0..FIDO_CRED_MAX-1)
// plus optional persistence hooks the app installs (NULL in host tests =
// RAM-only). insert()/erase() persist FIRST: a failed persistence leaves
// the RAM store unchanged, so RAM and flash always agree.
typedef struct {
    fido_cred_record_t rec[FIDO_CRED_MAX];
    bool               present[FIDO_CRED_MAX];
    // Persist one record / drop one slot's file. 0 on success.
    int  (*save)(void *priv, uint8_t slot, const fido_cred_record_t *rec);
    int  (*erase)(void *priv, uint8_t slot);
    void *priv;
} fido_cred_store_t;

void fido_cred_store_init(fido_cred_store_t *s);

// Boot-load: install a (decoded) record at index idx WITHOUT touching the
// persistence hooks (the file already exists). A NULL or out-of-range
// record leaves the slot empty.
void fido_cred_store_load(fido_cred_store_t *s, int idx,
                          const fido_cred_record_t *rec);

// The first empty index (0..FIDO_CRED_MAX-1), or -1 when full.
int fido_cred_store_alloc(const fido_cred_store_t *s);

// The index of the record with this credential ID under this RP, or -1.
int fido_cred_store_find_by_cred_id(const fido_cred_store_t *s,
                                    const uint8_t rp_id_hash[32],
                                    const uint8_t *cred_id, uint8_t cred_id_len);
// The index of the record for (rp, user) — the rk-overwrite target, or -1.
int fido_cred_store_find_by_user(const fido_cred_store_t *s,
                                 const uint8_t rp_id_hash[32],
                                 const uint8_t *user_handle, uint8_t len);

// Install a record at index idx (validates range + CRC; persists first —
// a failed persistence returns -1 and leaves the store unchanged). -1 on
// a bad index or record.
int fido_cred_store_insert(fido_cred_store_t *s, int idx,
                           const fido_cred_record_t *rec);
// Remove the record at index idx (same persist-first rule). -1 when the
// index holds no record.
int fido_cred_store_erase(fido_cred_store_t *s, int idx);
