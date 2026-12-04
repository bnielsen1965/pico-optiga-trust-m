#
# Native (host) unit tests for pico_optiga.
#
# The main project is cross-compiled for the RP2350, so the tests live in
# their own CMake project and build with the host compiler:
#
#   cmake -S tests -B build/tests
#   cmake --build build/tests
#   ctest --test-dir build/tests
#
# Only pure logic (no pico-sdk, no hardware) is tested here.

cmake_minimum_required(VERSION 3.22)
project(pico_optiga_tests C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(PICO_OPTIGA_SRC "${CMAKE_CURRENT_SOURCE_DIR}/..")

# Infineon host library headers (optiga_lib_return_codes.h et al.).
# Resolution order mirrors the main library's CMakeLists:
#   1. third_party/optiga-trust-m, if present in the checkout
#   2. FetchContent from GitHub (same repo/tag as the firmware build)
set(OPTIGA_TRUST_M_TEST_DIR "${PICO_OPTIGA_SRC}/third_party/optiga-trust-m")
if(NOT EXISTS "${OPTIGA_TRUST_M_TEST_DIR}/include/common/optiga_lib_return_codes.h")
    include(FetchContent)
    FetchContent_Populate(optiga_trust_m_test
                          GIT_REPOSITORY "https://github.com/Infineon/optiga-trust-m.git"
                          GIT_TAG        "main"
                          GIT_SHALLOW    TRUE)
    set(OPTIGA_TRUST_M_TEST_DIR "${optiga_trust_m_test_SOURCE_DIR}")
endif()

add_executable(test_optiga_status
    test_optiga_status.c
    "${PICO_OPTIGA_SRC}/src/optiga_status.c")
target_include_directories(test_optiga_status PRIVATE
    "${PICO_OPTIGA_SRC}/include"
    "${PICO_OPTIGA_SRC}/src"
    "${OPTIGA_TRUST_M_TEST_DIR}/include/common")

# Portable SHA-256 (header-only) — no other sources needed.
add_executable(test_sha256
    test_sha256.c)
target_include_directories(test_sha256 PRIVATE
    "${PICO_OPTIGA_SRC}/include")

# Vault AES-256-GCM (pure C, NIST-verified) — the source under test lives in
# the vault example (it is chip-agnostic, so it compiles identically on host).
add_executable(test_vault_gcm
    test_vault_gcm.c
    "${PICO_OPTIGA_SRC}/examples/vault/vault_gcm.c")
target_include_directories(test_vault_gcm PRIVATE
    "${PICO_OPTIGA_SRC}/examples/vault")

# Vault entry-key parameterization (determinism + wrong-PIN/name/salt
# rejection). Stands in for the chip's HKDF with a host SHA-256 of the same
# three inputs; the vault GCM (above) is the vehicle.
add_executable(test_vault_kdf
    test_vault_kdf.c
    "${PICO_OPTIGA_SRC}/examples/vault/vault_gcm.c")
target_include_directories(test_vault_kdf PRIVATE
    "${PICO_OPTIGA_SRC}/examples/vault"
    "${PICO_OPTIGA_SRC}/include")

# FIDO2 (Phase 7.2) — the chip-agnostic protocol pieces, ported from the
# sibling pico-atecc608 project (pure C, no Pico/hardware). The sources under
# test live in examples/fido2/.
set(FIDO2_SRC "${PICO_OPTIGA_SRC}/examples/fido2")

# The firmware's pure-C crypto (src/firmware/crypto): the P-256/Sweet B
# wrapper and the AES-256-CBC mode the CTAP PIN store uses.
set(FIRMWARE_CRYPT "${CMAKE_CURRENT_SOURCE_DIR}/../../../src/firmware/crypto")

# CBOR codec (fido_cbor.c).
add_executable(test_cbor
    test_cbor.c
    "${FIDO2_SRC}/fido_cbor.c")
target_include_directories(test_cbor PRIVATE "${FIDO2_SRC}")
target_compile_options(test_cbor PRIVATE -Wall -Wextra)

# CTAPHID transport (fido_ctaphid.c) — pure C, no TinyUSB.
add_executable(test_ctaphid
    test_ctaphid.c
    "${FIDO2_SRC}/fido_ctaphid.c")
target_include_directories(test_ctaphid PRIVATE "${FIDO2_SRC}")
target_compile_options(test_ctaphid PRIVATE -Wall -Wextra)

# The fido2 example's SHA-256 (fido_sha256.c).
add_executable(test_fido_sha256
    test_fido_sha256.c
    "${FIDO2_SRC}/fido_sha256.c")
target_include_directories(test_fido_sha256 PRIVATE "${FIDO2_SRC}")
target_compile_options(test_fido_sha256 PRIVATE -Wall -Wextra)

# DER ECDSA sig <-> raw r||s (fido_der.c) — the OPTIGA-signs-DER / CTAP2-wants-
# raw glue. Pure C.
add_executable(test_fido_der
    test_fido_der.c
    "${FIDO2_SRC}/fido_der.c")
target_include_directories(test_fido_der PRIVATE "${FIDO2_SRC}")
target_compile_options(test_fido_der PRIVATE -Wall -Wextra)

# Credential store (fido_cred.c) — the record format, its CRC-32, and the
# store ops (alloc/load/find/insert/erase, persist-first). Pure C.
add_executable(test_cred
    test_cred.c
    "${FIDO2_SRC}/fido_cred.c")
target_include_directories(test_cred PRIVATE "${FIDO2_SRC}")
target_compile_options(test_cred PRIVATE -Wall -Wextra)

# CTAP2 command dispatch (fido_ctap.c) — GET_INFO / MAKE_CREDENTIAL /
# GET_ASSERTION / RESET. Pulls in the codec + store + COSE + SHA-256.
# Pure C; a fake key backend stands in for the chip.
add_executable(test_ctap
    test_ctap.c
    "${FIDO2_SRC}/fido_ctap.c"
    "${FIDO2_SRC}/fido_cbor.c"
    "${FIDO2_SRC}/fido_cred.c"
    "${FIDO2_SRC}/fido_cose.c"
    "${FIDO2_SRC}/fido_pin.c"
    "${FIDO2_SRC}/fido_sha256.c")
target_include_directories(test_ctap PRIVATE "${FIDO2_SRC}")
target_compile_options(test_ctap PRIVATE -Wall -Wextra)

# clientPin (fido_pin.c) — the CTAP2 PIN/UV protocol-2 state machine. Pure C;
# a deterministic fake backend (keygen/ecdh/kdf/hmac/cbc/store/rand) stands in
# for Sweet B + the chip. Vectors cross-checked against an independent
# python implementation of the spec (DISCOVERABLE.md §5.1).
add_executable(test_pin
    test_pin.c
    "${FIDO2_SRC}/fido_pin.c"
    "${FIDO2_SRC}/fido_cbor.c"
    "${FIDO2_SRC}/fido_cose.c"
    "${FIDO2_SRC}/fido_sha256.c"
    "${PICO_OPTIGA_SRC}/examples/vault/vault_gcm.c"
    "${FIRMWARE_CRYPT}/aes_cbc.c")
target_include_directories(test_pin PRIVATE
    "${FIDO2_SRC}"
    "${PICO_OPTIGA_SRC}/examples/vault"
    "${FIRMWARE_CRYPT}")
target_compile_options(test_pin PRIVATE -Wall -Wextra)

# Sweet B (westerndigitalcorporation/sweet-b, audited by Trail of Bits) -
# submodule at libs/sweet-b, master. Compiled directly (its own CMake is not
# pulled in); the sources are self-contained, pure C (identical build on
# host and firmware).
set(SWEET_B_SRC "${CMAKE_CURRENT_SOURCE_DIR}/../../../libs/sweet-b")
set(SWEET_B_SOURCES
    "${SWEET_B_SRC}/src/sb_fe.c"
    "${SWEET_B_SRC}/src/sb_sw_lib.c"
    "${SWEET_B_SRC}/src/sb_sha256.c"
    "${SWEET_B_SRC}/src/sb_hmac_sha256.c"
    "${SWEET_B_SRC}/src/sb_hmac_drbg.c"
    "${SWEET_B_SRC}/src/sb_hkdf.c")
set(SWEET_B_INCLUDES
    "${SWEET_B_SRC}/include"
    "${SWEET_B_SRC}/src")

# P-256 wrapper (src/firmware/crypto/p256.c) over Sweet B - the CTAP 2.1+
# clientPin key agreement (DISCOVERABLE.md 3.3). The source lives in the
# firmware tree (FIRMWARE_CRYPT, defined with the other paths above) and
# compiles identically here. SB_WORD_SIZE=4 matches the 32-bit RP2350
# firmware.
add_executable(test_p256
    test_p256.c
    "${FIRMWARE_CRYPT}/p256.c"
    ${SWEET_B_SOURCES})
target_include_directories(test_p256 PRIVATE
    "${FIRMWARE_CRYPT}"
    ${SWEET_B_INCLUDES})
target_compile_definitions(test_p256 PRIVATE
    SB_WORD_SIZE=4
    SB_FE_ASM=0)
target_compile_options(test_p256 PRIVATE -Wall -Wextra)

# Sweet B's own unit test suite (its sources compiled with -DSB_TEST, per
# the recipe in libs/sweet-b/CMakeLists.txt). Loads the NIST CAVP vector
# files from ./cavp/ at runtime, so the test runs from the source dir.
add_executable(sweet_b
    "${SWEET_B_SRC}/src/sb_test.c"
    "${SWEET_B_SRC}/src/sb_test_cavp.c"
    "${SWEET_B_SRC}/wycheproof/sb_wycheproof_ecdh_test.c"
    "${SWEET_B_SRC}/wycheproof/sb_wycheproof_ecdsa_test.c"
    "${SWEET_B_SRC}/wycheproof/sb_wycheproof_hmac_test.c"
    ${SWEET_B_SOURCES})
target_include_directories(sweet_b PRIVATE ${SWEET_B_INCLUDES})
target_compile_definitions(sweet_b PRIVATE
    SB_TEST
    SB_WORD_SIZE=2
    SB_FE_VERIFY_QR=1
    SB_FE_ASM=0
    SB_TIME=0
    SB_UNROLL=3
    SB_HMAC_DRBG_RESEED_INTERVAL=18
    SB_HMAC_DRBG_MAX_BYTES_PER_REQUEST=128
    SB_HMAC_DRBG_MAX_ENTROPY_INPUT_LENGTH=256)
target_compile_options(sweet_b PRIVATE -Wall)

# HKDF-SHA256 (sb_hkdf) - RFC 5869 vectors plus the CTAP 2.3 protocol-2 KDF
# form. This is the KDF the firmware will use for the clientPin keys
# (DISCOVERABLE.md 3.3).
add_executable(test_hkdf
    test_hkdf.c
    "${SWEET_B_SRC}/src/sb_hkdf.c"
    "${SWEET_B_SRC}/src/sb_hmac_sha256.c"
    "${SWEET_B_SRC}/src/sb_sha256.c")
target_include_directories(test_hkdf PRIVATE ${SWEET_B_INCLUDES})
target_compile_options(test_hkdf PRIVATE -Wall -Wextra)

# AES-256-CBC mode (src/firmware/crypto/aes_cbc.c) over the vault GCM core -
# the CTAP PIN-store cipher (DISCOVERABLE.md 3.4). NIST SP 800-38A F.2.5/F.2.6.
add_executable(test_aes_cbc
    test_aes_cbc.c
    "${PICO_OPTIGA_SRC}/examples/vault/vault_gcm.c"
    "${FIRMWARE_CRYPT}/aes_cbc.c")
target_include_directories(test_aes_cbc PRIVATE
    "${PICO_OPTIGA_SRC}/examples/vault"
    "${FIRMWARE_CRYPT}")
target_compile_options(test_aes_cbc PRIVATE -Wall -Wextra)

# Crypto PAL (pal/pal_crypt.c) - the Mbed TLS 4.x PSA backend for the
# shielded connection: AES-128-CCM framing (NIST CAVP vectors) and the
# TLS-PRF key setup (RFC 5246). Compiled against the vendor tree's bundled
# Mbed TLS 4.1.0 (tfpsacrypto) - the same target the firmware links when
# PICO_OPTIGA_SHIELDED_CONNECTION=ON.
set(OPTIGA_MBEDTLS_DIR "${OPTIGA_TRUST_M_TEST_DIR}/external/mbedtls-4.x")
if(EXISTS "${OPTIGA_MBEDTLS_DIR}/CMakeLists.txt")
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${OPTIGA_MBEDTLS_DIR}"
                     "${CMAKE_CURRENT_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)

    add_executable(test_pal_crypt
        test_pal_crypt.c
        "${PICO_OPTIGA_SRC}/pal/pal_crypt.c"
        "${PICO_OPTIGA_SRC}/pal/pal_os_memory.c")
    target_include_directories(test_pal_crypt PRIVATE
        "${OPTIGA_TRUST_M_TEST_DIR}/include/pal"
        "${OPTIGA_TRUST_M_TEST_DIR}/include/common")
    target_link_libraries(test_pal_crypt PRIVATE tfpsacrypto)
    target_compile_options(test_pal_crypt PRIVATE -Wall -Wextra)
endif()

# Datastore PAL (pal/pal_os_datastore.c) - the file-backed storage for the
# shielded connection's shared secret (0x11 -> /shield_secret) and PRL
# manage context (0x22 -> /shield_ctx). The file layer is the injectable
# backend (include/pal_os_datastore_backend.h); the POSIX backend
# (lfs_shim_posix.c) maps it onto files in a scratch directory,
# byte-identical layout to the firmware's littlefs backend.
add_executable(test_datastore
    test_datastore.c
    lfs_shim_posix.c
    "${PICO_OPTIGA_SRC}/pal/pal_os_datastore.c")
target_include_directories(test_datastore PRIVATE
    "${PICO_OPTIGA_SRC}/include"
    "${OPTIGA_TRUST_M_TEST_DIR}/include/pal"
    "${OPTIGA_TRUST_M_TEST_DIR}/include/common")
target_compile_options(test_datastore PRIVATE -Wall -Wextra)

enable_testing()
add_test(NAME status_mapping COMMAND test_optiga_status)
add_test(NAME sha256 COMMAND test_sha256)
add_test(NAME vault_gcm COMMAND test_vault_gcm)
add_test(NAME vault_kdf COMMAND test_vault_kdf)
add_test(NAME cbor COMMAND test_cbor)
add_test(NAME ctaphid COMMAND test_ctaphid)
add_test(NAME fido_sha256 COMMAND test_fido_sha256)
add_test(NAME fido_der COMMAND test_fido_der)
add_test(NAME cred COMMAND test_cred)
add_test(NAME ctap COMMAND test_ctap)
add_test(NAME pin COMMAND test_pin)
add_test(NAME p256 COMMAND test_p256)
add_test(NAME sweet_b COMMAND sweet_b WORKING_DIRECTORY "${SWEET_B_SRC}")
add_test(NAME hkdf COMMAND test_hkdf)
add_test(NAME aes_cbc COMMAND test_aes_cbc)
if(TARGET test_pal_crypt)
    add_test(NAME pal_crypt COMMAND test_pal_crypt)
endif()
if(TARGET test_datastore)
    add_test(NAME datastore COMMAND test_datastore)
endif()
