#![no_main]
use app_crypto::LocalKeys;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(k) = LocalKeys::from_bytes(data) {
        assert_eq!(&k.to_bytes()[..], data);
    }
});
