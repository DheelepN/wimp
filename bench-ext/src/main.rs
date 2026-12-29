// SPDX-License-Identifier: MIT OR Apache-2.0
//! External competitor benchmarks & differential parity harness (separate from zero-dep wimp-rs).
//! Compares wimp-runtime against pinned hickory-proto, httparse, nom, and deku.

use std::hint::black_box;
use std::time::Instant;

use deku::prelude::*;
use hickory_proto::op::Message as HickoryMessage;
use hickory_proto::serialize::binary::BinDecodable;
use nom::number::complete::be_u16;
use nom::IResult;
use wimp_runtime::{
    dns_validate_message_zeroalloc, http1_parse_stream, CanonicalMode, DnsMessage, StreamStatus,
};

#[derive(Debug, DekuRead)]
#[deku(endian = "big")]
struct DekuDnsHeader {
    _id: u16,
    _flags: u16,
    _qdcount: u16,
    _ancount: u16,
    _nscount: u16,
    _arcount: u16,
}

fn nom_dns_header(input: &[u8]) -> IResult<&[u8], (u16, u16, u16, u16, u16, u16)> {
    let (r, id) = be_u16(input)?;
    let (r, flags) = be_u16(r)?;
    let (r, qd) = be_u16(r)?;
    let (r, an) = be_u16(r)?;
    let (r, ns) = be_u16(r)?;
    let (r, ar) = be_u16(r)?;
    Ok((r, (id, flags, qd, an, ns, ar)))
}

fn main() {
    let dns = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let http = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
    let n = 500_000usize;
    let mut sink = 0usize;

    // Differential parity spot checks (accept valid, reject hostile smuggling/loops)
    let loop_pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01";
    let wimp_valid_dns = dns_validate_message_zeroalloc(dns, CanonicalMode::CanonicalBuild, 4096, true, 16).is_ok();
    let hickory_valid_dns = HickoryMessage::from_bytes(dns).is_ok();
    let wimp_reject_loop = dns_validate_message_zeroalloc(loop_pkt, CanonicalMode::CanonicalBuild, 4096, true, 16).is_err();
    let hickory_reject_loop = HickoryMessage::from_bytes(loop_pkt).is_err();

    let clte = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let wimp_reject_clte = http1_parse_stream(clte, 4096, 32, 4096).is_err();

    // Benchmarks (black_box prevents LLVM constant-folding on literal slices)
    let dns_b = black_box(dns.as_slice());
    let http_b = black_box(http.as_slice());

    let t = Instant::now();
    for _ in 0..n {
        if let Ok((q, _)) = dns_validate_message_zeroalloc(black_box(dns_b), CanonicalMode::CanonicalBuild, 4096, true, 16) {
            sink = sink.wrapping_add(black_box(q as usize));
        }
    }
    let wimp_dns_za_pps = n as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..n {
        if let Ok(m) = DnsMessage::parse(black_box(dns_b), CanonicalMode::CanonicalBuild, 4096, true, 16) {
            sink = sink.wrapping_add(black_box(m.questions.len()));
        }
    }
    let wimp_dns_msg_pps = n as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..n {
        if let Ok(m) = HickoryMessage::from_bytes(black_box(dns_b)) {
            sink = sink.wrapping_add(black_box(m.query_count() as usize));
        }
    }
    let hickory_dns_pps = n as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..n {
        if let Ok((rest, _)) = nom_dns_header(black_box(dns_b)) {
            sink = sink.wrapping_add(black_box(rest.len()));
        }
    }
    let nom_hdr_pps = n as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..n {
        if let Ok(((rest, _), _)) = DekuDnsHeader::from_bytes((black_box(dns_b), 0)) {
            sink = sink.wrapping_add(black_box(rest.len()));
        }
    }
    let deku_hdr_pps = n as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..n {
        if let Ok(StreamStatus::Complete(req, _)) = http1_parse_stream(black_box(http_b), 4096, 32, 4096) {
            sink = sink.wrapping_add(black_box(req.body.len()));
        }
    }
    let wimp_http1_pps = n as f64 / t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..n {
        let mut hdrs = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut hdrs);
        if let Ok(httparse::Status::Complete(sz)) = req.parse(black_box(http_b)) {
            sink = sink.wrapping_add(black_box(sz));
        }
    }
    let httparse_pps = n as f64 / t.elapsed().as_secs_f64();

    println!(
        "{{\"iters\":{n},\"sink\":{sink},\"parity\":{{\"wimp_valid_dns\":{wimp_valid_dns},\"hickory_valid_dns\":{hickory_valid_dns},\"wimp_reject_loop\":{wimp_reject_loop},\"hickory_reject_loop\":{hickory_reject_loop},\"wimp_reject_clte\":{wimp_reject_clte}}},\"pps\":{{\"wimp_dns_zeroalloc\":{wimp_dns_za_pps:.1},\"wimp_dns_message\":{wimp_dns_msg_pps:.1},\"hickory_proto_dns\":{hickory_dns_pps:.1},\"nom_dns_hdr_only\":{nom_hdr_pps:.1},\"deku_dns_hdr_only\":{deku_hdr_pps:.1},\"wimp_http1\":{wimp_http1_pps:.1},\"httparse_http1_hdr_only\":{httparse_pps:.1}}}}}"
    );
}
