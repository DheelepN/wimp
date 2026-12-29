#![no_main]
use libfuzzer_sys::fuzz_target;
use wimp_runtime::{dns_validate_message_zeroalloc, CanonicalMode, DnsMessage, Hostname};

fuzz_target!(|data: &[u8]| {
    let _ = dns_validate_message_zeroalloc(data, CanonicalMode::CanonicalBuild, 4096, true, 256);
    let _ = dns_validate_message_zeroalloc(data, CanonicalMode::Strict, 4096, true, 256);
    if let Ok(msg) = DnsMessage::parse(data, CanonicalMode::CanonicalBuild, 4096, true, 256) {
        if let Some(q) = msg.questions.first() {
            let _ = Hostname::parse_labels(&q.labels);
        }
    }
});
