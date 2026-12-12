#![no_main]

use laravel_rust_clamav_core::{
    Framing, parse_ping_reply, parse_scan_reply, parse_version_reply,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for framing in [Framing::Null, Framing::Newline] {
        let _ = parse_scan_reply(data, framing);
        let _ = parse_ping_reply(data, framing);
        let _ = parse_version_reply(data, framing);
    }
});
