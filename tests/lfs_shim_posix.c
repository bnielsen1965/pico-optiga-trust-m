/*
 * lfs_shim_posix.c
 *
 * POSIX storage backend for the PAL datastore, used by the native tests.
 * Implements the five file operations of
 * pal_os_datastore_backend.h over files in a scratch directory, mapping
 * datastore paths ("/shield_secret") to local files. The on-disk bytes
 * are identical to what the firmware's littlefs backend stores, so the
 * tests exercise the same framing and layout the firmware sees.
 *
 * This is not a filesystem: no blocks, no wear leveling, no power-fail
 * safety. Just the file surface the datastore uses.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pal_os_datastore_backend.h"

#define SHIM_MAX_PATH 512

static char s_base_dir[SHIM_MAX_PATH];
static int s_fd = -1;

/// Map a datastore path ("/shield_secret") to a file under the base dir.
static void shim_path(const char *path, char *out, size_t out_len) {
    if (path[0] == '/') {
        path++;
    }
    snprintf(out, out_len, "%s/%s", s_base_dir, path);
}

/// Set the scratch directory the shim maps datastore paths into.
int lfs_shim_set_base_dir(const char *base_dir) {
    if (strlen(base_dir) + 1 > sizeof(s_base_dir)) {
        return -1;
    }
    memcpy(s_base_dir, base_dir, strlen(base_dir) + 1);
    return 0;
}

int lfs_shim_open(const char *path, int flags) {
    char p[SHIM_MAX_PATH];
    int oflags;

    switch (flags & PICO_DS_O_WRONLY) {
        case PICO_DS_O_WRONLY:
            oflags = O_WRONLY;
            break;
        default:
            oflags = O_RDONLY;
            break;
    }
    if (flags & PICO_DS_O_CREAT) {
        oflags |= O_CREAT;
    }
    if (flags & PICO_DS_O_TRUNC) {
        oflags |= O_TRUNC;
    }

    shim_path(path, p, sizeof(p));
    s_fd = open(p, oflags, 0644);
    if (s_fd < 0) {
        return (errno == ENOENT) ? PICO_DS_ERR_NOENT : PICO_DS_ERR_IO;
    }
    return PICO_DS_OK;
}

int32_t lfs_shim_read(void *buf, uint32_t count) {
    ssize_t n;

    if (s_fd < 0) {
        return PICO_DS_ERR_INVAL;
    }
    n = read(s_fd, buf, count);
    return (n < 0) ? PICO_DS_ERR_IO : (int32_t)n;
}

int32_t lfs_shim_write(const void *buf, uint32_t count) {
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t done = 0;

    if (s_fd < 0) {
        return PICO_DS_ERR_INVAL;
    }
    while (done < count) {
        ssize_t n = write(s_fd, p + done, count - done);
        if (n < 0) {
            return PICO_DS_ERR_IO;
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

int lfs_shim_close(void) {
    int fd = s_fd;

    if (fd < 0) {
        return PICO_DS_ERR_INVAL;
    }
    s_fd = -1;
    return (close(fd) < 0) ? PICO_DS_ERR_IO : PICO_DS_OK;
}

int lfs_shim_remove(const char *path) {
    char p[SHIM_MAX_PATH];

    shim_path(path, p, sizeof(p));
    if (0 == remove(p)) {
        return PICO_DS_OK;
    }
    return (errno == ENOENT) ? PICO_DS_ERR_NOENT : PICO_DS_ERR_IO;
}

/* The vtable the tests register with the datastore. */
const pal_os_datastore_backend_t lfs_shim_backend = {
    .open = lfs_shim_open,
    .read = lfs_shim_read,
    .write = lfs_shim_write,
    .close = lfs_shim_close,
    .remove = lfs_shim_remove,
};
