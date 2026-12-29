#![no_main]
use libfuzzer_sys::fuzz_target;
use wimp_runtime::parser_api::{parse_to_json, SUPPORTED_PROTOCOLS};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let proto = SUPPORTED_PROTOCOLS[(data[0] as usize) % SUPPORTED_PROTOCOLS.len()];
    let _ = parse_to_json(proto, &data[1..]);
});
