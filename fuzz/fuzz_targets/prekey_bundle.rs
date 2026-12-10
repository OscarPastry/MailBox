#![no_main]
use app_proto::PreKeyBundle;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = PreKeyBundle::decode(data) {
        assert_eq!(b.encode().ok().as_deref(), Some(data));
        let _ = app_crypto::verify_bundle(&b);
    }
});
