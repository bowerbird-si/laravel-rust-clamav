# laravel-rust-clamav

Rust port of [`sunspikes/clamav-validator`](https://github.com/sunspikes/clamav-validator): ClamAV virus scan validation for uploaded files in Laravel for Rust.

It streams uploaded files to a ClamAV daemon (`clamd`) over a Unix domain socket or TCP socket using chunked `INSTREAM` transfers, fails closed by default on scanner outages or malformed replies, and ships a framework-free core crate (`laravel-rust-clamav-core`) plus an in-process testing fake.

| If you want to… | Read |
| --- | --- |
| Install the package and validate your first upload | [Getting started](getting-started.md) |
| Configure sockets, timeouts, framing, limits, and error policies | [Configuration](configuration.md) |
| Test upload routes without a running ClamAV daemon | [Testing](testing.md) |
| Follow end-to-end recipes for single files, batches, and direct client scans | [Cookbook](cookbook.md) |
| Map PHP config keys, rules, and exceptions to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose connection, timeout, size-limit, or startup errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, fail-closed guarantees, and daemon isolation | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of every deliberate difference from the PHP package.

Community package, not affiliated with Laravel.
