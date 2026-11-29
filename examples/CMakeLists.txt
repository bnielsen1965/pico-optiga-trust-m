#
# Examples — proof-of-concept applications built on the pico_optiga module.
#
# This is a SEPARATE CMake scope from the module: the top-level CMakeLists.txt
# builds only optiga_trust_m_lib + pico_optiga and does not reference anything in
# this directory. Keeping the examples here (and their deps as submodules
# under examples/) means embedding the module in a project never pulls in
# example-only code.
#
#   fs_audit/  read-only audit of the existing littlefs volume (Phase 7 prereq)
#   vault/     PIN-gated password store (Phase 7.1, ECC-master on 0xE0F2)
#   fido2/     FIDO2 (CTAP2) passkey authenticator (Phase 7.2, one-key on 0xE0F3)
#
# Every examples/<name>/main.c becomes a flashable .uf2. Stdio goes over
# UART0 (CP210x USB-serial bridge on the bench), not the Pico's native USB
# port.

# ---------------------------------------------------------------------------
# Example-only dependency: pico-littlefs (fetched at build time).
# Pico-side littlefs for the apps that persist to the shared volume at flash
# 0x80000 (384 x 4 KB = 1.5 MB) — the layout the sibling pico-atecc608
# project already wrote to this flash. Added only in this scope.
#
# Resolution order:
#   1. -DPICO_LITTLEFS_SOURCE_DIR=/path/to/local  (air-gapped / explicit)
#   2. FetchContent from GitHub
# ---------------------------------------------------------------------------
# When embedded in a project that already provides pico-littlefs (e.g. the
# pico-multipass top level, which add_subdirectory's libs/pico-littlefs before
# this scope), the target already exists: reuse it and do NOT fetch a second
# copy (that would create a duplicate "pico-littlefs" target). Stand up our
# own only when the embedding project did not provide one.
if(TARGET pico-littlefs)
    message(STATUS "pico-littlefs: reusing the target provided by the embedding project")
else()
    if(NOT DEFINED PICO_LITTLEFS_SOURCE_DIR)
        message(STATUS "pico-littlefs not found locally - fetching from GitHub")
        include(FetchContent)
        FetchContent_Populate(pico_littlefs
                              GIT_REPOSITORY "https://github.com/bnielsen1965/pico-littlefs.git"
                              GIT_TAG        "main"
                              GIT_SHALLOW    TRUE)
        set(PICO_LITTLEFS_DIR "${pico_littlefs_SOURCE_DIR}")
    else()
        set(PICO_LITTLEFS_DIR "${PICO_LITTLEFS_SOURCE_DIR}")
    endif()

    if(EXISTS "${PICO_LITTLEFS_DIR}/CMakeLists.txt")
        add_subdirectory("${PICO_LITTLEFS_DIR}" "${CMAKE_BINARY_DIR}/_deps/pico-littlefs-build")
    else()
        message(FATAL_ERROR
            "pico-littlefs not found at ${PICO_LITTLEFS_DIR}.\n"
            "Set -DPICO_LITTLEFS_SOURCE_DIR=/path/to/pico-littlefs for air-gapped builds.")
    endif()
endif()

# ---------------------------------------------------------------------------
# Output location: keep every example's .uf2/.elf/.hex/.bin in the top-level
# build dir (build/<preset>/), not build/<preset>/examples/. The targets live
# in this subdirectory scope, so without this CMake would emit them under
# examples/ and the flash path (build/<preset>/<name>.uf2) would silently
# serve a stale file.
#
# Two vars are needed because the SDK splits the outputs:
#   * CMAKE_RUNTIME_OUTPUT_DIRECTORY  -> the .elf (and .bin/.hex/.map/dis)
#   * CMAKE_ARCHIVE_OUTPUT_DIRECTORY  -> the .uf2: pico_add_uf2_output() in
#     the SDK reads the target's ARCHIVE_OUTPUT_DIRECTORY to place the .uf2,
#     falling back to CMAKE_CURRENT_BINARY_DIR (= examples/) if unset.
# Setting both to the top-level build dir keeps the flash path stable.
# ---------------------------------------------------------------------------
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# ---------------------------------------------------------------------------
# Example discovery: every <name>/main.c under examples/ becomes a .uf2.
# (The pico-littlefs submodule dir has no main.c, so it is skipped.)
# ---------------------------------------------------------------------------
# Examples that link pico-littlefs: the read-only fs_audit plus the Phase 7
# apps. A list so adding an app is a one-line change.
set(_pico_optiga_lfs_examples fs_audit vault fido2)
file(GLOB _example_dirs "${CMAKE_CURRENT_SOURCE_DIR}/*")
foreach(_dir IN LISTS _example_dirs)
    if(IS_DIRECTORY "${_dir}" AND EXISTS "${_dir}/main.c")
        get_filename_component(_name "${_dir}" NAME)
        # Every .c in the example dir is part of the app (main.c plus any
        # local helpers, e.g. vault/vault_gcm.c). The pico-littlefs submodule
        # has no top-level main.c, so it is skipped by the EXISTS check above.
        file(GLOB _example_srcs "${_dir}/*.c")
        # When embedded in the main project, the littlefs-linking examples pull
        # in the FreeRTOS kernel + heap (via PICO_LFS_USE_FREERTOS=ON), which
        # reference two application hooks the main firmware normally provides
        # (src/firmware/main.c). Compile in the no-op shim so the linker is
        # satisfied — the examples are single-task and never start the
        # scheduler, so the hooks are never called. Standalone builds (no
        # pico_multipass_freertos target) do not compile this file.
        if((_name IN_LIST _pico_optiga_lfs_examples) AND TARGET pico_multipass_freertos)
            list(APPEND _example_srcs "${CMAKE_CURRENT_SOURCE_DIR}/freertos_hooks.c")
        endif()
        add_executable(${_name} ${_example_srcs})
        set(_example_deps pico_stdlib hardware_i2c)
        # The Infineon stack calls into the PAL (pico_optiga), and since Phase
        # 4 pico_optiga calls into the stack (optiga_util_*) — a circular
        # archive dependency that single-pass archive resolution cannot
        # satisfy in either order, so both go into a --start-group/--end-group
        # link group.
        if(TARGET optiga_trust_m_lib AND TARGET pico_optiga)
            list(APPEND _example_deps
                 "-Wl,--start-group;optiga_trust_m_lib;pico_optiga;-Wl,--end-group")
        elseif(TARGET pico_optiga)
            list(APPEND _example_deps pico_optiga)
        endif()
        # Phase 7 examples (and the read-only fs_audit) persist to littlefs.
        if(_name IN_LIST _pico_optiga_lfs_examples AND TARGET pico-littlefs)
            list(APPEND _example_deps pico-littlefs)
            # When embedded in the main project, pico-littlefs is built with
            # PICO_LFS_USE_FREERTOS=ON, so it references FreeRTOS kernel + heap
            # symbols (pvPortMalloc/vPortFree, mutexes). Provide them via the
            # project's convenience target. The examples are single-task and
            # never start the scheduler, so the littlefs mutex is a no-op lock
            # in that pre-scheduler mode. Standalone example builds use a
            # non-FreeRTOS pico-littlefs and have no such target.
            if(TARGET pico_multipass_freertos)
                list(APPEND _example_deps pico_multipass_freertos)
            endif()
        endif()
        # The FIDO2 example is a pure-HID USB device: it links TinyUSB's marked
        # device target (the SDK's bundled TinyUSB is 0.21.0, the same commit
        # the reference pins), runs the USB task on core 1 (pico_multicore),
        # and uses the board's unique ID for the USB serial string
        # (pico_unique_id). tusb_config.h (in the example dir) must be
        # reachable as a bare include from every TU that pulls in tusb.h.
        if(_name STREQUAL "fido2")
            list(APPEND _example_deps tinyusb_device pico_multicore pico_unique_id)
            target_include_directories(${_name} PRIVATE "${_dir}")
        endif()
        target_link_libraries(${_name} PRIVATE ${_example_deps})
        pico_enable_stdio_uart(${_name} 1)
        pico_enable_stdio_usb(${_name} 0)
        pico_add_extra_outputs(${_name})
    endif()
endforeach()
