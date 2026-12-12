# Changelog

Notable changes to `pico-optiga-trust-m`, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and (once tagged)
[Semantic Versioning](https://semver.org/).

## [Unreleased]

The work since the previously published `main` (`5a0828a`): the opt-in
shielded (encrypted) I2C connection, an expanded crypto API, a much larger
native host test suite, and FIDO2 example-app hardening.

### Added

- **Shielded (encrypted) I2C connection** — opt-in via
  `PICO_OPTIGA_SHIELDED_CONNECTION` (off by default; the plain build needs
  no Mbed TLS). Backed by a crypto PAL (`pal/pal_crypt.c`: TLS-PRF SHA-256
  + AES-128-CCM) on Mbed TLS 4.x PSA, a Pico PSA platform
  (`pal/pal_os_psa_platform.c`: RP2350 hardware TRNG + timer), and a
  file-backed datastore for the shielded-connection objects.
- **RSA sign** — `pico_optiga_rsa_sign()`: RSASSA-PKCS1-v1.5 with SHA-256;
  the private key never leaves the chip.
- **Vendor status accessor** — `pico_optiga_last_status()` returns the raw
  chip status of the most recent operation (e.g. `0x800B`), so rejections
  are diagnosable against the SRM device-error table.
- **Protection-level latch** — `pico_optiga_set_protection_mode()`
  (`PICO_OPTIGA_PROTECTION_DEFAULT` / `PICO_OPTIGA_PROTECTION_PLAIN`):
  the requested level is latched and re-applied at the start of every
  operation window, because the vendor stack resets the chip to FULL
  protection after every service-layer call.
- **Guarded life-cycle advance** — `pico_optiga_advance_lcso()`: the
  sanctioned one-way pairing lock for a data object's life-cycle state
  (LcsO, metadata tag `0xC0`). Rejects Termination (`0x0F`) and any
  non-forward transition; writes the single-tag delta first
  (`20 03 C0 01 <state>`), falls back to a full read-modify-write, and
  verifies the read-back (`pico_optiga_lcso_form_t` reports which form
  was taken).
- **Native host unit tests** (`tests/`) — AES-CBC, datastore, crypto PAL,
  PIN and credential tests that run without a chip or Pico SDK.
- **`crypto/aes_cbc`** — AES-256-CBC with PKCS#7 convenience wrappers, over
  the vault GCM core (`examples/vault/vault_gcm.c`); host-verified against
  NIST SP 800-38A. Backs the FIDO2 clientPin CBC backend.
- **FIDO2 example app** — UV/clientPin, ECDH-ES key agreement, a
  128-credential store, `GET_INFO 0x24`, per-record `rp_id` with a
  vault-lock gate, an optional CTAP `reset_window_ms` hook, and
  `fido_optiga_rekey()` for stale-cache recovery.

### Fixed

- **ECC key generation** now works reliably (pass-through of the 68-byte
  response plus an 1800 ms I2C poll).
- **`pico_optiga_get_info()` failed with `0x0107`** — the vendor stack
  resets the protection level to FULL after every service-layer call, so
  the second (UID) read ran at FULL and was rejected; the latched level
  is now re-applied before each of the two reads.
- **`pico_optiga_init()`** re-establishes NO_PROTECTION before the
  metadata read — the same latent gap, previously masked while a valid
  secret made the inline handshake succeed.
- **Spin-lock leak across repeated `pico_optiga_init()`/
  `pico_optiga_deinit()` cycles** — every init claimed a fresh
  exclusive-claim spin lock (the RP2350 pool holds 8) and deinit never
  released it; once the pool was exhausted the next claimant anywhere in
  the system panicked with "No spinlocks are available". The
  operation-guard critical section is now initialized once and reserved
  for the lifetime of the device.

### Changed

- `pal/pal_crypt.c` and `pal/pal_os_psa_platform.c` are excluded from the
  default `pico_optiga` target and compile only when
  `PICO_OPTIGA_SHIELDED_CONNECTION=ON`.
- The `tests/` project resolves the Infineon host library the same way the
  firmware build does: `-DOPTIGA_TRUST_M_SOURCE_DIR=/path` (air-gapped) or
  FetchContent. It no longer references paths outside the repo.

### Removed

- **Embedder-crypto host tests** (`test_p256`, `test_hkdf`, `sweet_b`) —
  these covered an embedding project's P-256/HKDF wrappers and the Sweet B
  vendor library, not module code; they now live in that project.
- **FreeRTOS adaptation in the examples** (`examples/freertos_hooks.c` and
  the embedding-project target check) — the module examples assume the
  module-fetched, non-FreeRTOS pico-littlefs. Building the examples against
  an embedding project's FreeRTOS-based `pico-littlefs`
  (`PICO_LFS_USE_FREERTOS=ON`) now fails at configure time with an explicit
  message instead of cryptic linker errors; embedded projects build their
  own apps against the library.