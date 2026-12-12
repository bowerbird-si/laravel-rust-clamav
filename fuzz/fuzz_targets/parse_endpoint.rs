#![no_main]

use laravel_rust_clamav_core::{PreferredSocket, parse_tcp_endpoint};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_tcp_endpoint(text);
        let _ = text.parse::<PreferredSocket>();
    }
});
