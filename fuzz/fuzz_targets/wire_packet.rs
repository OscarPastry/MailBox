#![no_main]
use app_proto::WirePacket;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Anything that parses must re-encode to the same bytes.
    if let Ok(p) = WirePacket::decode(data) {
        assert_eq!(p.encode().ok().as_deref(), Some(data));
    }
});
