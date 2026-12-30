//! One request through the real mecfeed-serve router; see `src/fuzz.rs`.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    mecfeed_serve_fuzz::fuzz::request(data);
});
