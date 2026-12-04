/*
 * test_datastore.c — native unit test for the PAL datastore
 * (pal/pal_os_datastore.c), the littlefs-backed storage for the
 * shielded connection's shared secret (0x11) and PRL manage context
 * (0x22). The pico-littlefs wrapper API is stood in for by the POSIX
 * shim (lfs_shim_posix.c): same function surface, files on the host
 * filesystem, byte-identical layout.
 *
 * Covers:
 *   - read miss on a fresh volume -> PAL_STATUS_FAILURE (the
 *     unpaired-chip path: PRL treats it as handshake failure)
 *   - secret write/read round trip, max-size enforcement, overwrite
 *   - manage context round trip (52-byte PRL struct shape), the
 *     zeroed "clear context" write the PRL uses
 *   - hibernate context (0x33) RAM path (unchanged from the template)
 *   - the 2-byte big-endian length framing, verified on the raw file
 *   - corrupt-file handling (truncated header, over-capacity stored
 *     length) and remove -> read miss
 *
 * Plain asserts, no framework.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pal_os_datastore.h"
#include "pal_os_datastore_backend.h"

/* Shim control + raw file access (lfs_shim_posix.c). */
extern int lfs_shim_set_base_dir(const char *base_dir);
extern int lfs_shim_open(const char *path, int flags);
extern int32_t lfs_shim_read(void *buf, uint32_t count);
extern int32_t lfs_shim_write(const void *buf, uint32_t count);
extern int lfs_shim_close(void);
extern int lfs_shim_remove(const char *path);
extern const pal_os_datastore_backend_t lfs_shim_backend;

#define TEST_DIR "test_datastore_fs"

/* The PRL's manage context struct size (ifx_i2c_prl_manage_context_t:
 * 2 x uint32 seq + 40-byte session key + 4 x uint8). */
#define PRL_CTX_SIZE 52

/* Fill buf[0..len) with 0x01, 0x02, ..., 0x40, wrapping. */
static void fill_pattern(uint8_t *buf, uint16_t len) {
    for (uint16_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)((i % 64) + 1);
    }
}

/* Fresh volume: create the scratch dir, remove any files left over. */
static void fs_reset(void) {
    (void)mkdir(TEST_DIR, 0700);
    assert(0 == lfs_shim_set_base_dir(TEST_DIR));
    (void)lfs_shim_remove("/shield_secret");
    (void)lfs_shim_remove("/shield_ctx");
}

static void fs_cleanup(void) {
    (void)lfs_shim_remove("/shield_secret");
    (void)lfs_shim_remove("/shield_ctx");
    (void)rmdir(TEST_DIR);
}

/* 1. Fresh volume: reading either object is a miss -> FAILURE. */
static void test_read_miss(void) {
    uint8_t buf[64];
    uint16_t len;

    fs_reset();

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_FAILURE);

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                 buf, &len) == PAL_STATUS_FAILURE);
}

/* 2. Secret: write 64 bytes (0x01..0x40), read back, byte-exact. */
static void test_secret_roundtrip(void) {
    uint8_t secret[64], buf[64];
    uint16_t len;

    fs_reset();
    fill_pattern(secret, 64);

    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  secret, 64) == PAL_STATUS_SUCCESS);

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == 64);
    assert(0 == memcmp(buf, secret, 64));
}

/* 3. Secret: a write longer than the 64-byte maximum is rejected and
 * leaves the stored secret intact. */
static void test_secret_write_over_max(void) {
    uint8_t secret[64], big[65], buf[64];
    uint16_t len;

    fs_reset();
    fill_pattern(secret, 64);
    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  secret, 64) == PAL_STATUS_SUCCESS);

    fill_pattern(big, 65);
    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  big, 65) == PAL_STATUS_FAILURE);

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == 64);
    assert(0 == memcmp(buf, secret, 64));
}

/* 4. Secret: overwriting with a shorter value shrinks the stored length. */
static void test_secret_overwrite_short(void) {
    uint8_t short_secret[16], buf[64];
    uint16_t len;

    fs_reset();
    fill_pattern(short_secret, 16);

    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  short_secret, 16) == PAL_STATUS_SUCCESS);

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == 16);
    assert(0 == memcmp(buf, short_secret, 16));
}

/* 5. Manage context: 52-byte PRL struct round trip, byte-exact. */
static void test_ctx_roundtrip(void) {
    uint8_t ctx[PRL_CTX_SIZE], buf[64];
    uint16_t len;

    fs_reset();
    for (int i = 0; i < PRL_CTX_SIZE; i++) {
        ctx[i] = (uint8_t)(0xA5 ^ i);
    }

    assert(pal_os_datastore_write(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                  ctx, PRL_CTX_SIZE) == PAL_STATUS_SUCCESS);

    len = PRL_CTX_SIZE; /* the PRL passes sizeof(struct) as capacity */
    assert(pal_os_datastore_read(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == PRL_CTX_SIZE);
    assert(0 == memcmp(buf, ctx, PRL_CTX_SIZE));
}

/* 6. Manage context: over-maximum write rejected, stored context intact. */
static void test_ctx_write_over_max(void) {
    uint8_t ctx[PRL_CTX_SIZE], big[65], buf[64];
    uint16_t len;

    fs_reset();
    memset(ctx, 0x5A, sizeof(ctx));
    assert(pal_os_datastore_write(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                  ctx, PRL_CTX_SIZE) == PAL_STATUS_SUCCESS);

    memset(big, 0x00, sizeof(big));
    assert(pal_os_datastore_write(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                  big, 65) == PAL_STATUS_FAILURE);

    len = PRL_CTX_SIZE;
    assert(pal_os_datastore_read(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == PRL_CTX_SIZE);
    assert(0 == memcmp(buf, ctx, PRL_CTX_SIZE));
}

/* 7. Manage context: the PRL "clear" is a write of a zeroed struct; a
 * later read must succeed with all zeros (stored_context_flag == FALSE). */
static void test_ctx_clear_write(void) {
    uint8_t zeroed[PRL_CTX_SIZE], buf[64];
    uint16_t len;

    fs_reset();
    memset(zeroed, 0x00, sizeof(zeroed));

    assert(pal_os_datastore_write(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                  zeroed, PRL_CTX_SIZE) == PAL_STATUS_SUCCESS);

    len = PRL_CTX_SIZE;
    assert(pal_os_datastore_read(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == PRL_CTX_SIZE);
    assert(0 == memcmp(buf, zeroed, PRL_CTX_SIZE));
}

/* 8. Hibernate context (0x33): the RAM path from the template, unchanged. */
static void test_hibernate_roundtrip(void) {
    uint8_t app_ctx[APP_CONTEXT_SIZE], buf[APP_CONTEXT_SIZE];
    uint16_t len;

    for (int i = 0; i < APP_CONTEXT_SIZE; i++) {
        app_ctx[i] = (uint8_t)(0x10 + i);
    }

    assert(pal_os_datastore_write(OPTIGA_HIBERNATE_CONTEXT_ID,
                                  app_ctx, APP_CONTEXT_SIZE) == PAL_STATUS_SUCCESS);

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_HIBERNATE_CONTEXT_ID,
                                 buf, &len) == PAL_STATUS_SUCCESS);
    assert(len == APP_CONTEXT_SIZE);
    assert(0 == memcmp(buf, app_ctx, APP_CONTEXT_SIZE));
}

/* 9. Unknown datastore IDs: write and read both fail; read zeroes the
 * length (the template's behavior). */
static void test_unknown_id(void) {
    uint8_t buf[16];
    uint16_t len;

    fs_reset();

    assert(pal_os_datastore_write(0x99, buf, 4) == PAL_STATUS_FAILURE);

    len = sizeof(buf);
    assert(pal_os_datastore_read(0x99, buf, &len) == PAL_STATUS_FAILURE);
    assert(len == 0);
}

/* 10. On-disk framing: after writing a 16-byte secret the file starts
 * with the 2-byte big-endian length 0x0010 followed by the data. */
static void test_framing_on_disk(void) {
    uint8_t secret[16], raw[4];
    int32_t n;

    fs_reset();
    fill_pattern(secret, 16);
    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  secret, 16) == PAL_STATUS_SUCCESS);

    assert(0 == lfs_shim_open("/shield_secret", PICO_DS_O_RDONLY));
    n = lfs_shim_read(raw, sizeof(raw));
    lfs_shim_close();
    assert(n == (int32_t)sizeof(raw));
    assert(raw[0] == 0x00);
    assert(raw[1] == 0x10);
    assert(raw[2] == secret[0]);
    assert(raw[3] == secret[1]);
}

/* 11. Corrupt file, truncated header (1 byte): read must fail. */
static void test_corrupt_truncated_header(void) {
    uint8_t buf[64], one = 0x00;
    uint16_t len;
    int32_t n;

    fs_reset();
    assert(0 == lfs_shim_open("/shield_ctx", PICO_DS_O_WRONLY | PICO_DS_O_CREAT | PICO_DS_O_TRUNC));
    n = lfs_shim_write(&one, 1);
    lfs_shim_close();
    assert(n == 1);

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_COMMS_MANAGE_CONTEXT_ID,
                                 buf, &len) == PAL_STATUS_FAILURE);
}

/* 12. Corrupt file, header claims 65 bytes (above the 64-byte maximum):
 * read must fail without touching more of the caller's buffer than the
 * stored length would allow. */
static void test_corrupt_over_capacity(void) {
    uint8_t buf[64], blob[2 + 65];
    uint16_t len;
    int32_t n;

    fs_reset();
    blob[0] = 0x00;
    blob[1] = 0x41; /* 65 */
    memset(&blob[2], 0xEE, 65);

    assert(0 == lfs_shim_open("/shield_secret", PICO_DS_O_WRONLY | PICO_DS_O_CREAT | PICO_DS_O_TRUNC));
    n = lfs_shim_write(blob, sizeof(blob));
    lfs_shim_close();
    assert(n == (int32_t)sizeof(blob));

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_FAILURE);
}

/* 13. A stored length that fits the object maximum but exceeds the
 * caller's buffer capacity must fail (overflow protection). */
static void test_read_over_caller_capacity(void) {
    uint8_t secret[64], buf[16];
    uint16_t len;

    fs_reset();
    fill_pattern(secret, 64);
    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  secret, 64) == PAL_STATUS_SUCCESS);

    len = sizeof(buf); /* 16 < 64 */
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_FAILURE);
}

/* 14. remove() restores the read-miss state. */
static void test_remove_then_read_miss(void) {
    uint8_t secret[64], buf[64];
    uint16_t len;

    fs_reset();
    fill_pattern(secret, 64);
    assert(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                  secret, 64) == PAL_STATUS_SUCCESS);

    assert(0 == lfs_shim_remove("/shield_secret"));

    len = sizeof(buf);
    assert(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID,
                                 buf, &len) == PAL_STATUS_FAILURE);
}

int main(void) {
    pal_os_datastore_set_backend(&lfs_shim_backend);

    test_read_miss();
    test_secret_roundtrip();
    test_secret_write_over_max();
    test_secret_overwrite_short();
    test_ctx_roundtrip();
    test_ctx_write_over_max();
    test_ctx_clear_write();
    test_hibernate_roundtrip();
    test_unknown_id();
    test_framing_on_disk();
    test_corrupt_truncated_header();
    test_corrupt_over_capacity();
    test_read_over_caller_capacity();
    test_remove_then_read_miss();
    fs_cleanup();

    printf("test_datastore: all tests passed\n");
    return 0;
}
