/*
 * pal_os_datastore.c
 *
 * Pico port of the Infineon NEW_PAL_TEMPLATE pal_os_datastore.c.
 *
 * The two shielded-connection objects are persisted as files with a
 * 2-byte big-endian length header (the vendor convention the template's
 * RAM buffers used):
 *
 *   0x11  OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID  ->  /shield_secret
 *   0x22  OPTIGA_COMMS_MANAGE_CONTEXT_ID            ->  /shield_ctx
 *   [ 2-byte big-endian data length ][ data ]
 *
 * The file layer is the injectable backend from
 * include/pal_os_datastore_backend.h: the firmware registers the
 * littlefs-backed implementation at startup, the native tests register
 * a POSIX one. With no backend registered every operation returns
 * PAL_STATUS_FAILURE.
 *
 * The hibernate context (0x33) is not used by this firmware (the chip is
 * never hibernated), so it stays in a RAM buffer as in the template.
 *
 * Read-miss semantics: a missing file, a truncated header, a stored
 * length above the per-object maximum, or a short data read all return
 * PAL_STATUS_FAILURE. The presentation layer treats a secret read
 * failure as a handshake failure (an unpaired chip) and a context read
 * failure as "no saved context" - the expected boot state until
 * the pairing flow has written /shield_secret.
 *
 * The shared secret is stored in plaintext (plan decision D3, v1).
 */

#include <string.h>

#include "pal_os_datastore.h"
#include "pal_os_datastore_backend.h"

/// @cond hidden

/// Size of length field
#define LENGTH_SIZE (0x02)
/// Maximum data size for the shielded connection manage context (the PRL
/// stores its 52-byte ifx_i2c_prl_manage_context_t; 64 keeps the template's
/// RAM-buffer capacity).
#define MANAGE_CONTEXT_MAX_SIZE (0x40)

// File paths for the persisted objects
#define SHIELD_SECRET_PATH "/shield_secret"
#define SHIELD_CTX_PATH    "/shield_ctx"

// Registered storage backend (NULL until the firmware/tests register one)
static const pal_os_datastore_backend_t *s_backend = NULL;

void
pal_os_datastore_set_backend(const pal_os_datastore_backend_t *backend) {
    s_backend = backend;
}

// Internal buffer to store the optiga application context data during hibernate(length field + Data)
uint8_t data_store_app_context_buffer[LENGTH_SIZE + APP_CONTEXT_SIZE];

/// Write [2-byte BE length][data] to the file at `path`, creating or
/// truncating it. Returns PAL_STATUS_SUCCESS only when both the header
/// and the full payload were written.
static pal_status_t
ds_write_file(const char *path, const uint8_t *p_buffer, uint16_t length) {
    uint8_t header[LENGTH_SIZE];
    int32_t n;

    if (s_backend == NULL) {
        return PAL_STATUS_FAILURE;
    }
    header[0] = (uint8_t)(length >> 8);
    header[1] = (uint8_t)(length);

    if (0 != s_backend->open(path, PICO_DS_O_WRONLY | PICO_DS_O_CREAT | PICO_DS_O_TRUNC)) {
        return PAL_STATUS_FAILURE;
    }
    n = s_backend->write(header, LENGTH_SIZE);
    if (n == LENGTH_SIZE) {
        n = s_backend->write(p_buffer, length);
    }
    s_backend->close();
    return (n == (int32_t)length) ? PAL_STATUS_SUCCESS : PAL_STATUS_FAILURE;
}

/// Read [2-byte BE length][data] from the file at `path` into `p_buffer`
/// (capacity `*p_buffer_length` on entry). On success the stored length
/// is returned in `*p_buffer_length`. A missing file, a truncated header,
/// a stored length above `max_size` or the caller's capacity, or a short
/// data read all return PAL_STATUS_FAILURE.
static pal_status_t
ds_read_file(const char *path, uint8_t *p_buffer, uint16_t *p_buffer_length,
             uint16_t max_size) {
    uint8_t header[LENGTH_SIZE];
    uint16_t data_length = 0;
    int32_t n;
    pal_status_t status = PAL_STATUS_FAILURE;

    if (s_backend != NULL
        && 0 == s_backend->open(path, PICO_DS_O_RDONLY)) {
        n = s_backend->read(header, LENGTH_SIZE);
        if (n == LENGTH_SIZE) {
            data_length = (uint16_t)(((uint16_t)header[0] << 8) | (uint16_t)header[1]);
            if (data_length <= max_size && data_length <= *p_buffer_length) {
                n = s_backend->read(p_buffer, data_length);
                if (n == (int32_t)data_length) {
                    *p_buffer_length = data_length;
                    status = PAL_STATUS_SUCCESS;
                }
            }
        }
        s_backend->close();
    }
    return status;
}

pal_status_t
pal_os_datastore_write(uint16_t datastore_id, const uint8_t *p_buffer, uint16_t length) {
    pal_status_t return_status = PAL_STATUS_FAILURE;
    uint8_t offset = 0;

    switch (datastore_id) {
        case OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID: {
            if (length <= OPTIGA_SHARED_SECRET_MAX_LENGTH) {
                return_status = ds_write_file(SHIELD_SECRET_PATH, p_buffer, length);
            }
            break;
        }
        case OPTIGA_COMMS_MANAGE_CONTEXT_ID: {
            if (length <= MANAGE_CONTEXT_MAX_SIZE) {
                return_status = ds_write_file(SHIELD_CTX_PATH, p_buffer, length);
            }
            break;
        }
        case OPTIGA_HIBERNATE_CONTEXT_ID: {
            if (length <= APP_CONTEXT_SIZE) {
                data_store_app_context_buffer[offset++] = (uint8_t)(length >> 8);
                data_store_app_context_buffer[offset++] = (uint8_t)(length);
                memcpy(&data_store_app_context_buffer[offset], p_buffer, length);
                return_status = PAL_STATUS_SUCCESS;
            }
            break;
        }
        default: {
            break;
        }
    }
    return return_status;
}

pal_status_t
pal_os_datastore_read(uint16_t datastore_id, uint8_t *p_buffer, uint16_t *p_buffer_length) {
    pal_status_t return_status = PAL_STATUS_FAILURE;
    uint16_t data_length;
    uint8_t offset = 0;

    switch (datastore_id) {
        case OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID: {
            return_status = ds_read_file(SHIELD_SECRET_PATH, p_buffer, p_buffer_length,
                                         OPTIGA_SHARED_SECRET_MAX_LENGTH);
            break;
        }
        case OPTIGA_COMMS_MANAGE_CONTEXT_ID: {
            return_status = ds_read_file(SHIELD_CTX_PATH, p_buffer, p_buffer_length,
                                         MANAGE_CONTEXT_MAX_SIZE);
            break;
        }
        case OPTIGA_HIBERNATE_CONTEXT_ID: {
            data_length = (uint16_t)(data_store_app_context_buffer[offset++] << 8);
            data_length |= (uint16_t)(data_store_app_context_buffer[offset++]);
            if (data_length <= APP_CONTEXT_SIZE && data_length <= *p_buffer_length) {
                memcpy(p_buffer, &data_store_app_context_buffer[offset], data_length);
                *p_buffer_length = data_length;
                return_status = PAL_STATUS_SUCCESS;
            }
            break;
        }
        default: {
            *p_buffer_length = 0;
            break;
        }
    }

    return return_status;
}
/// @endcond
