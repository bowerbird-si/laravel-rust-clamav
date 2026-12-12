#![no_main]

use laravel_rust_clamav_core::{
    Framing, MAX_REPLY_BYTES, ScanResult, parse_ping_reply, parse_scan_reply,
    parse_scan_reply_stream, parse_version_reply,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for framing in [Framing::Null, Framing::Newline] {
        let term = framing.terminator();
        if let Ok(ScanResult::Ok { target }) = parse_scan_reply(data, framing) {
            assert!(!target.is_empty());
            assert!(data.len() <= MAX_REPLY_BYTES);
            assert_eq!(data.last().copied(), Some(term));
            assert!(
                data.iter().filter(|&&b| b == term).count() == 1,
                "single-record Ok must contain exactly one terminator"
            );
        }
        if let Ok(ScanResult::Ok { target }) = parse_scan_reply_stream(data, framing) {
            assert!(!target.is_empty());
            assert!(data.len() <= MAX_REPLY_BYTES);
            assert_eq!(data.last().copied(), Some(term));
            assert!(
                data.iter().filter(|&&b| b == term).count() == 1,
                "stream Ok must contain exactly one record"
            );
        }
        let _ = parse_ping_reply(data, framing);
        let _ = parse_version_reply(data, framing);
    }
});
