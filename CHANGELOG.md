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
- **Native host unit tests** (`tests/`) — P-256, HKDF, AES-CBC, datastore,
  crypto PAL, PIN and credential tests that run without a chip or Pico SDK.
- **FIDO2 example app** — UV/clientPin, ECDH-ES key agreement, a
  128-credential store, `GET_INFO 0x24`, per-record `rp_id` with a
  vault-lock gate, an optional CTAP `reset_window_ms` hook, and
  `fido_optiga_rekey()` for stale-cache recovery.

### Fixed

- **ECC key generation** now works reliably (pass-through of the 68-byte
  response plus an 1800 ms I2C poll).

### Changed

- `pal/pal_crypt.c` and `pal/pal_os_psa_platform.c` are excluded from the
  default `pico_optiga` target and compile only when
  `PICO_OPTIGA_SHIELDED_CONNECTION=ON`.