/*
 * pal_os_datastore_backend.h
 *
 * Storage backend for the PAL datastore (pal/pal_os_datastore.c).
 *
 * The datastore persists the shielded-connection objects
 * (/shield_secret, /shield_ctx) as files with a 2-byte big-endian
 * length header. The file layer is injectable: the embedding firmware
 * registers a backend that maps the five file operations onto its own
 * littlefs (on the Pico, the pico-littlefs wrapper); the native tests
 * register a POSIX backend.
 *
 * Why injectable: pico_optiga is linked by apps that carry no
 * filesystem (provisioning and probe utilities). Keeping the file layer
 * behind a vtable lets them link without any littlefs dependency - and
 * without the wrapper's FreeRTOS mutex dependency. With no backend
 * registered, every datastore operation returns PAL_STATUS_FAILURE, the
 * same "no stored object" state the presentation layer sees on a read
 * miss.
 *
 * Threading: a backend is single-owner (one open file at a time, no
 * locking), matching the pico-littlefs wrapper. All datastore calls
 * happen on core 0.
 */

#ifndef PICO_OPTIGA_PAL_OS_DATASTORE_BACKEND_H
#define PICO_OPTIGA_PAL_OS_DATASTORE_BACKEND_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// File open flags (a littlefs LFS_O_* subset; the backend maps them onto
/// its own open flags).
#define PICO_DS_O_RDONLY 0x0001
#define PICO_DS_O_WRONLY 0x0002
#define PICO_DS_O_CREAT  0x0100
#define PICO_DS_O_TRUNC  0x0400

/// Backend result codes (littlefs conventions: 0 = success, negative =
/// error). PICO_DS_ERR_NOENT is the read-miss signal.
#define PICO_DS_OK        0
#define PICO_DS_ERR_NOENT (-2)
#define PICO_DS_ERR_IO    (-5)
#define PICO_DS_ERR_INVAL (-22)

/// The five file operations the datastore uses. A backend implements
/// them over any single-file-at-a-time storage.
typedef struct pal_os_datastore_backend {
    /// Open the file at `path` (PICO_DS_O_* flags). 0 on success.
    int (*open)(const char *path, int flags);
    /// Read up to `count` bytes from the open file. Bytes read (0 at
    /// end of file), or a negative error.
    int32_t (*read)(void *buf, uint32_t count);
    /// Write `count` bytes to the open file. Bytes written, or a
    /// negative error.
    int32_t (*write)(const void *buf, uint32_t count);
    /// Close the open file. 0 on success.
    int (*close)(void);
    /// Delete the file at `path`. 0 on success, PICO_DS_ERR_NOENT if
    /// it does not exist.
    int (*remove)(const char *path);
} pal_os_datastore_backend_t;

/// Register the storage backend. Call once at startup, before any
/// datastore operation (i.e. before the Trust M comms can touch the
/// shielded connection). Passing NULL restores the unregistered state.
void pal_os_datastore_set_backend(const pal_os_datastore_backend_t *backend);

#ifdef __cplusplus
}
#endif

#endif /* PICO_OPTIGA_PAL_OS_DATASTORE_BACKEND_H */
