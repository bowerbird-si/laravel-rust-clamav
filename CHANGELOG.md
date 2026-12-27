# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update both dependencies if you use the Laravel adapter.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-clamav = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-clamav = "0.4"
```

If you use only `laravel-rust-clamav-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands in the README and the getting-started guide name the current version.

### Migration from 0.2

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-clamav = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-clamav = "0.3"
```

If you use only `laravel-rust-clamav-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).
- Framework 0.4 compatibility: fix: migrate InputValue pattern matches to accessor methods.

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-clamav = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-clamav = "0.2"
```

If you use only `laravel-rust-clamav-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.1] - 2026-12-13

### Added

- Deterministic tests that verify a premature `OK` is rejected when either a data chunk or the
  `INSTREAM` terminator fails to write.
- Adapter conformance assertions for detection, daemon errors, connection failures, timeouts and
  malformed replies alongside the existing HTTP status checks.

## [0.1.0] - 2026-12-12

Requires `laravel-rust` 0.3.

### Added

- Framework-free `laravel-rust-clamav-core` crate implementing the `clamd` wire protocol (`INSTREAM`, `PING`, and `VERSION`) over Unix domain sockets and TCP sockets with `z` (NUL-terminated) and `n` (newline-terminated) framing, bounded chunked streaming, `StreamMaxLength` enforcement, finite timeouts, Unix nonblocking file-descriptor validation, and strict reply parsing.
- `laravel-rust-clamav` adapter crate for Laravel for Rust 0.3 with `ClamAvConfig`, `ClamAvClient`, `ClamAvServiceProvider`, the `ClamAv` validation rule for `UploadedFile` and `Vec<UploadedFile>` inputs, fail-closed error handling with opt-in `client_exceptions` and `pass_on_error`, and a per-application `testing::fake()` helper.
- 39 PHP conformance fixtures generated from `sunspikes/clamav-validator` v4.0.0 (`full` parity: 20 covered, 4 diverged, 0 planned), threat model (`design/threat-model.md`), libFuzzer targets with seed corpora, and full documentation in `docs/`.
