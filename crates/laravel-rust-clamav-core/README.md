# laravel-rust-clamav-core

Framework-free ClamAV (`clamd`) protocol client and scan result types for [`laravel-rust-clamav`](https://github.com/bowerbird-si/laravel-rust-clamav), the Rust port of [`sunspikes/clamav-validator`](https://github.com/sunspikes/clamav-validator).

Implements `INSTREAM`, `PING`, and `VERSION` over Unix domain sockets and TCP sockets with `z` (NUL-terminated) and `n` (newline-terminated) framing, bounded chunked streaming (`StreamMaxLength`), finite timeouts, and strict reply parsing.

MIT licensed, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Community package, not affiliated with Laravel.
