#
# pico-optiga-trust-m
#
# CMake project for a C library that talks to an Infineon OPTIGA Trust M
# (SLS32AIA) security chip from a Raspberry Pi Pico II (RP2350).
#
# Hardware:
#   - I2C0: SDA = GP20, SCL = GP21
#   - Trust M 7-bit I2C address: 0x30 (default, see datasheet Table 20/21)
#
# Layers (see PLAN.md):
#   applications  ->  pico_optiga (this project's API)
#                 ->  optiga_trust_m_lib (Infineon host library, fetched at build time)
#                 ->  PAL (./pal - Pico port of the Infineon platform layer)
#                 ->  pico-sdk i2c driver  ->  RP2350 I2C0  ->  Trust M
#
cmake_minimum_required(VERSION 3.22)

# ---------------------------------------------------------------------------
# Target board: Raspberry Pi Pico II (RP2350) by default.
# Must be set before the SDK is imported (the SDK reads it at init time).
# ---------------------------------------------------------------------------
set(PICO_BOARD "pico2" CACHE STRING "Pico SDK board name (pico2 = Raspberry Pi Pico II / RP2350)")

# ---------------------------------------------------------------------------
# Raspberry Pi Pico SDK
#
# The SDK must be located and imported *before* project(): its toolchain
# selection has to be in effect before CMake detects compilers.
#
# Resolution order:
#   1. -DPICO_SDK_PATH=/path/to/pico-sdk   (explicit)
#   2. third_party/pico-sdk                (submodule / local clone)
#   3. FetchContent of a pinned release
# ---------------------------------------------------------------------------
if(NOT DEFINED PICO_SDK_PATH)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/pico-sdk/CMakeLists.txt")
        set(PICO_SDK_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/pico-sdk")
    else()
        message(STATUS "Pico SDK not found locally - fetching pico-sdk 2.3.1")
        include(FetchContent)
        set(FETCHCONTENT_BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}/_deps" CACHE PATH "" FORCE)
        FetchContent_Populate(pico_sdk
                              GIT_REPOSITORY "https://github.com/raspberrypi/pico-sdk.git"
                              GIT_TAG        "2.3.1"
                              GIT_SHALLOW    TRUE)
        set(PICO_SDK_PATH "${pico_sdk_SOURCE_DIR}")
    endif()
endif()

message(STATUS "Using Pico SDK at: ${PICO_SDK_PATH}")
# pico-sdk 2.x uses external/, 1.x used externals/
if(EXISTS "${PICO_SDK_PATH}/external/pico_sdk_import.cmake")
    set(_pico_sdk_import "${PICO_SDK_PATH}/external/pico_sdk_import.cmake")
elseif(EXISTS "${PICO_SDK_PATH}/externals/pico_sdk_import.cmake")
    set(_pico_sdk_import "${PICO_SDK_PATH}/externals/pico_sdk_import.cmake")
else()
    message(FATAL_ERROR "pico_sdk_import.cmake not found under ${PICO_SDK_PATH}")
endif()
include("${_pico_sdk_import}")

project(pico_optiga_trust_m
        DESCRIPTION "OPTIGA Trust M (Infineon SLS32AIA) C library for the Raspberry Pi Pico II (RP2350)"
        LANGUAGES C CXX)

# Actually pull the SDK into the build (must come after project()).
pico_sdk_init()

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
option(PICO_OPTIGA_BUILD_EXAMPLES "Build the example applications" ON)
option(PICO_OPTIGA_SHIELDED_CONNECTION
       "Enable the Infineon shielded (encrypted) I2C connection. Requires Mbed TLS 4.x plus a crypto PAL (pal_crypt_*). Off by default: plain IFX I2C is sufficient for basic use."
       OFF)

option(PICO_OPTIGA_PAL_TRACE
       "Enable the PAL bench trace on the serial console: [I2C] per transaction (register, data, driver result) and [EVT] for long one-shots. Off by default (too noisy in normal operation); turn on when debugging the IFX protocol."
       OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ---------------------------------------------------------------------------
# Infineon OPTIGA Trust M host library
#
# Fetched at build time (never vendored in this repo). The upstream project
# ships no top-level CMake target, so we build the core sources (src/cmd,
# src/common, src/comms, src/crypt, src/util) into a static library ourselves.
# The PAL (platform abstraction layer) for the Pico is provided by this
# project in ./pal.
#
# Without PICO_OPTIGA_SHIELDED_CONNECTION the library does not require
# Mbed TLS at all.
#
# Resolution order:
#   1. -DOPTIGA_TRUST_M_SOURCE_DIR=/path/to/local  (air-gapped / explicit)
#   2. FetchContent from GitHub (pinned tag)
# ---------------------------------------------------------------------------
if(NOT DEFINED OPTIGA_TRUST_M_SOURCE_DIR)
    message(STATUS "OPTIGA Trust M host library not found locally - fetching from GitHub")
    include(FetchContent)
    set(FETCHCONTENT_BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}/_deps" CACHE PATH "" FORCE)
    FetchContent_Populate(optiga_trust_m
                          GIT_REPOSITORY "https://github.com/Infineon/optiga-trust-m.git"
                          GIT_TAG        "main"
                          GIT_SHALLOW    TRUE)
    set(OPTIGA_TRUST_M_DIR "${optiga_trust_m_SOURCE_DIR}")
else()
    set(OPTIGA_TRUST_M_DIR "${OPTIGA_TRUST_M_SOURCE_DIR}")
endif()

message(STATUS "Using OPTIGA Trust M host library at: ${OPTIGA_TRUST_M_DIR}")

# ---------------------------------------------------------------------------
# Patch: bump the IFX I2C data-link response-poll timeout.
#
# The vendor's default PL_TRANS_TIMEOUT_MS (10 ms) is the window the data
# link layer waits for the response-ready flag after writing a command.
# ECC P-256 keygen + the on-chip NVM write takes ~150-200 ms, so the poll
# is abandoned before the response arrives and the keygen fails. (The 0x0204
# seen during diagnosis was a separate issue - the cmd layer rejecting the
# 68-byte key TLV against a 65-byte caller buffer - fixed in src/optiga.c.)
# Sign / AES / ECDH finish under 10 ms and are unaffected. Bump the timeout
# to 1800 ms (below the 2000 ms pump deadline in src/optiga.c, so a
# genuinely stuck keygen fails cleanly in the I2C layer first). The header
# is a fetched artifact (never vendored in this repo), so patch it in place
# after the fetch via sed (CMake's own string(REPLACE) misparses the
# parentheses in the macro value). Idempotent: after the first patch the
# (10U) literal is gone, so later configures are no-ops.
# ---------------------------------------------------------------------------
set(_optiga_ifx_cfg "${OPTIGA_TRUST_M_DIR}/include/ifx_i2c/ifx_i2c_config.h")
if(EXISTS "${_optiga_ifx_cfg}")
    execute_process(
        COMMAND sed -i
                "s/#define PL_TRANS_TIMEOUT_MS (10U)/#define PL_TRANS_TIMEOUT_MS (1800U)/"
                "${_optiga_ifx_cfg}"
        RESULT_VARIABLE _optiga_ifx_cfg_rc)
    if(NOT _optiga_ifx_cfg_rc STREQUAL "0")
        message(WARNING "Failed to patch PL_TRANS_TIMEOUT_MS in ${_optiga_ifx_cfg} (rc=${_optiga_ifx_cfg_rc})")
    endif()
endif()

if(EXISTS "${OPTIGA_TRUST_M_DIR}/src")
    file(GLOB_RECURSE OPTIGA_TRUST_M_SOURCES CONFIGURE_DEPENDS
         "${OPTIGA_TRUST_M_DIR}/src/*.c")

    add_library(optiga_trust_m_lib STATIC ${OPTIGA_TRUST_M_SOURCES})
    target_include_directories(optiga_trust_m_lib PUBLIC
        "${OPTIGA_TRUST_M_DIR}/include"
        "${OPTIGA_TRUST_M_DIR}/include/cmd"
        "${OPTIGA_TRUST_M_DIR}/include/common"
        "${OPTIGA_TRUST_M_DIR}/include/comms"
        "${OPTIGA_TRUST_M_DIR}/include/ifx_i2c"
        "${OPTIGA_TRUST_M_DIR}/include/pal")
    # The upstream sources are not warning-clean under the Pico SDK flags.
    target_compile_options(optiga_trust_m_lib PRIVATE -w)
    # The Pico config (include/optiga_lib_config_pico.h, picked up via
    # OPTIGA_LIB_EXTERNAL; our include/ dir is on the search path so the
    # header resolves) is used for BOTH builds: it enables the shielded
    # connection only when the PICO_OPTIGA_SHIELDED_CONNECTION compile
    # definition is present (set in the ON branch below) and selects
    # WARM reset (VDD is hardwired on the bench board).
    target_include_directories(optiga_trust_m_lib PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_definitions(optiga_trust_m_lib PUBLIC
        OPTIGA_LIB_EXTERNAL="optiga_lib_config_pico.h")
    if(PICO_OPTIGA_SHIELDED_CONNECTION)
        # Shielded connection: the Pico config (above) defines
        # OPTIGA_COMMS_SHIELDED_CONNECTION, which compiles the
        # presentation layer (handshake + AES-128-CCM framing) into the
        # data-link. That layer calls the pal_crypt_* functions,
        # implemented in pal/pal_crypt.c on top of Mbed TLS 4.x PSA crypto -
        # the library the vendor tree bundles at external/mbedtls-4.x. Build
        # it as a plain subdirectory (no programs/tests) and expose its
        # crypto target to pico_optiga below.
        target_compile_definitions(optiga_trust_m_lib PUBLIC
            PICO_OPTIGA_SHIELDED_CONNECTION)
        set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
        set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
        # The stock config's built-in time/entropy implementations are
        # Unix/Windows-only. Our user config (included after the stock
        # psa/crypto_config.h) switches to the PSA driver entropy API and
        # the platform ms-time ALT, implemented in
        # pal/pal_os_psa_platform.c (Pico timer + RP2350 hardware TRNG).
        set(TF_PSA_CRYPTO_USER_CONFIG_FILE
            "${CMAKE_CURRENT_SOURCE_DIR}/mbedtls_user_config_pico.h"
            CACHE FILEPATH "" FORCE)
        add_subdirectory("${OPTIGA_TRUST_M_DIR}/external/mbedtls-4.x"
                         "${CMAKE_CURRENT_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)
        # The Pico platform ALTs (ms time + TRNG entropy) are compiled into
        # the crypto archive itself: tfpsacrypto's entropy_poll.o references
        # mbedtls_platform_get_entropy, and pico_optiga references
        # tfpsacrypto - defining the ALT in pico_optiga would be a circular
        # archive dependency the static linker cannot resolve.
        target_sources(tfpsacrypto PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/pal/pal_os_psa_platform.c")
        # The Pico SDK register headers use C11 (two-argument static_assert);
        # the vendored tree defaults to C99. Upstream Mbed TLS 4.x requires
        # C11, so this only widens the standard.
        set_target_properties(tfpsacrypto PROPERTIES C_STANDARD 11)
        # Pico SDK headers for the ALT (timer + TRNG register structs).
        # Pure INTERFACE targets on purpose: linking a pico impl-library
        # would also pull its INTERFACE sources (stdlib.c et al.) into
        # tfpsacrypto.
        target_link_libraries(tfpsacrypto PRIVATE
            hardware_structs hardware_base pico_platform_headers)
    endif()
else()
    message(FATAL_ERROR
        "Infineon OPTIGA Trust M host library source not found at ${OPTIGA_TRUST_M_DIR}.\n"
        "Set -DOPTIGA_TRUST_M_SOURCE_DIR=/path/to/optiga-trust-m for air-gapped builds.")
endif()

# ---------------------------------------------------------------------------
# pico_optiga - this project's library (grows across the phases in PLAN.md)
#
# src/ holds the public API (Phase 4), pal/ the Pico port of the Infineon
# PAL (Phase 2). Both go into the same archive: the stack calls into the
# PAL, and the API calls into the stack, so consumers link the pair in a
# --start-group/--end-group link group (see the examples section).
# ---------------------------------------------------------------------------
file(GLOB PICO_OPTIGA_SOURCES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c"
     "${CMAKE_CURRENT_SOURCE_DIR}/pal/*.c")
# pal_os_psa_platform.c is never part of pico_optiga: it compiles into
# tfpsacrypto itself (see the shielded-connection branch above), which keeps
# the crypto archive's reference to mbedtls_platform_get_entropy internal.
list(FILTER PICO_OPTIGA_SOURCES EXCLUDE REGEX ".*/pal_os_psa_platform\\.c$")
# pal_crypt.c only compiles with the shielded connection on: it includes
# Mbed TLS headers that are absent from the OFF build.
if(NOT PICO_OPTIGA_SHIELDED_CONNECTION)
    list(FILTER PICO_OPTIGA_SOURCES EXCLUDE REGEX ".*/pal_crypt\\.c$")
endif()

if(PICO_OPTIGA_SOURCES)
    add_library(pico_optiga STATIC ${PICO_OPTIGA_SOURCES})
    target_include_directories(pico_optiga PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include")
    # The Pico config for optiga.c and the PAL, too: they must see the
    # same OPTIGA_COMMS_SHIELDED_CONNECTION / default protection level as
    # the vendor sources they call into. pico_optiga deliberately does not
    # link optiga_trust_m_lib (archive ordering, see below), so the
    # definition does not propagate from there - it is set here directly.
    # (Before Phase 3 this target silently compiled against the vendor's
    # stock m_v3 config; optiga.c only started using config-dependent
    # macros with the shielded init, which exposed the mismatch.)
    target_compile_definitions(pico_optiga PUBLIC
        OPTIGA_LIB_EXTERNAL="optiga_lib_config_pico.h")
    # The shielded-connection switch, too: optiga.c's D6 init path and the
    # handshake test live inside #ifdef OPTIGA_COMMS_SHIELDED_CONNECTION,
    # which the Pico config only defines when PICO_OPTIGA_SHIELDED_CONNECTION
    # is present. Without it, optiga.c silently compiles the NON-shielded
    # branch (plain-open init + the handshake_test #else stub) even in an ON
    # build - the vendor lib is still shielded, so a plain open accidentally
    # rides the PRL and masks the mismatch (latent since Phase 3; exposed by
    # the section 3.6 bench check returning EINVAL).
    if(PICO_OPTIGA_SHIELDED_CONNECTION)
        target_compile_definitions(pico_optiga PUBLIC
            PICO_OPTIGA_SHIELDED_CONNECTION)
    endif()
    # The PAL implements the platform surface of the Infineon host
    # library: it consumes the library's headers but links *below* it
    # (the stack calls into the PAL). The include directories are added
    # directly instead of via a link dependency, because
    # target_link_libraries(pico_optiga ... optiga_trust_m_lib) would put
    # libpico_optiga.a *before* liboptiga_trust_m_lib.a on the final link
    # line and break single-pass archive resolution (the stack's
    # pal_* references would go unresolved).
    if(TARGET optiga_trust_m_lib)
        target_include_directories(pico_optiga SYSTEM PUBLIC
            "${OPTIGA_TRUST_M_DIR}/include"
            "${OPTIGA_TRUST_M_DIR}/include/cmd"
            "${OPTIGA_TRUST_M_DIR}/include/common"
            "${OPTIGA_TRUST_M_DIR}/include/comms"
            "${OPTIGA_TRUST_M_DIR}/include/ifx_i2c"
            "${OPTIGA_TRUST_M_DIR}/include/pal")
    endif()
    # hardware_i2c: the PAL (pal/pal_i2c.c) drives the SDK I2C driver.
    set(_pico_optiga_deps pico_stdlib hardware_i2c)
    # tfpsacrypto: the Mbed TLS 4.x PSA crypto backend for pal/pal_crypt.c
    # (shielded connection). Linked only in the ON build; the linker drops
    # the cipher objects the PAL never references (only AES/CCM, SHA-256
    # and key derivation end up in the image).
    if(PICO_OPTIGA_SHIELDED_CONNECTION)
        list(APPEND _pico_optiga_deps tfpsacrypto)
    endif()
    target_link_libraries(pico_optiga PUBLIC ${_pico_optiga_deps})
    if(PICO_OPTIGA_PAL_TRACE)
        target_compile_definitions(pico_optiga PUBLIC PICO_OPTIGA_PAL_TRACE)
    endif()
endif()

# ---------------------------------------------------------------------------
# Examples (examples/CMakeLists.txt) — a separate CMake scope so the module
# build (optiga_trust_m_lib + pico_optiga) never pulls in example-only
# dependencies (pico-littlefs now; tinyusb / command-line later). The examples
# scope adds those deps and builds every examples/<name>/main.c into a
# flashable .uf2. Stdio goes over UART0 (CP210x USB-serial bridge on the
# bench), not the Pico's native USB port.
# ---------------------------------------------------------------------------
if(PICO_OPTIGA_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
