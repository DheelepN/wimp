#![no_main]
use libfuzzer_sys::fuzz_target;
use wimp_core::check_source;
use wimp_core::codegen::emit_rust_crate_from_source;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = core::str::from_utf8(data) {
        if src.len() <= 8192 {
            let res = check_source(src, "fuzz.wimp");
            if res.is_ok() {
                let _ = emit_rust_crate_from_source(&res, "fuzz", src);
            }
        }
    }
});
