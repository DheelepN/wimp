// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ready-to-use universal wire-protocol parser API (`wimp_runtime::parser_api`).
//!
//! Dispatches any of 26 hardened zero-copy parsers and returns sanitized JSON
//! (control chars, ANSI escapes, and Trojan Source bidi marks stripped via `LogSafeText`).
//! Exposes a panic-safe C ABI export `wimp_parse_json`.

use std::panic::catch_unwind;
use std::slice;

use crate::protocols::{
    parse_pcap, parse_pcapng, ArpPacket, Asn1DerTlv, BgpHeader, DhcpHeader, Dnp3LinkHeader,
    Elf64Header, Http2Frame, IPv6Header, IcmpHeader, ModbusTcp, MqttPacket, NtpHeader,
    PeCoffHeader, QuicLongHeader, Smb2Header, SshPacket, UdpHeader, ZipLocalHeader,
};
use crate::{
    http1_parse_stream, tls_extract_sni, tls_parse_stream, CanonicalMode, DnsMessage, EthFrame,
    Hostname, IPv4Header, LogSafeText, SecBuf, StreamStatus, TcpHeader,
};

pub const SUPPORTED_PROTOCOLS: &[&str] = &[
    "dns", "http1", "tls", "eth", "ipv4", "tcp", "udp", "ipv6", "arp", "icmp",
    "dhcp", "ntp", "bgp", "quic", "ssh", "http2", "mqtt", "modbus", "dnp3",
    "smb2", "asn1", "elf64", "pe", "zip", "pcap", "pcapng",
];

fn json_esc(s: &str) -> String {
    let safe = LogSafeText::sanitize(s);
    let mut out = String::with_capacity(safe.as_str().len());
    for c in safe.as_str().chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn hex_of(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2);
    for &byte in b {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b':' && *b != b'-').collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex input must have an even number of digits");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_chunks::<2>().0 {
        let txt = core::str::from_utf8(pair).map_err(|_| "invalid hex character")?;
        let val = u8::from_str_radix(txt, 16).map_err(|_| "invalid hex digit")?;
        out.push(val);
    }
    Ok(out)
}

/// Ready-to-use entry point: parses `data` according to `proto` and returns sanitized JSON.
pub fn parse_to_json(proto: &str, data: &[u8]) -> Result<String, &'static str> {
    match proto.to_ascii_lowercase().as_str() {
        "dns" => {
            let msg = DnsMessage::parse(data, CanonicalMode::CanonicalBuild, 4096, true, 128)?;
            let mut qs = Vec::new();
            for q in &msg.questions {
                let host = Hostname::parse_labels(&q.labels)?;
                qs.push(format!(
                    "{{\"name\":\"{}\",\"qtype\":{},\"qclass\":{}}}",
                    json_esc(host.as_str()), q.qtype, q.qclass
                ));
            }
            Ok(format!(
                "{{\"proto\":\"dns\",\"status\":\"ok\",\"id\":{},\"qr\":{},\"rd\":{},\"qdcount\":{},\"ancount\":{},\"questions\":[{}]}}",
                msg.header.id, msg.header.qr, msg.header.rd, msg.header.qdcount, msg.header.ancount, qs.join(",")
            ))
        }
        "http1" => match http1_parse_stream(data, 16_384, 100, 1_048_576)? {
            StreamStatus::NeedMore(n) => Ok(format!("{{\"proto\":\"http1\",\"status\":\"need_more\",\"hint\":{}}}", n.map(|v| v.to_string()).unwrap_or_else(|| "null".into()))),
            StreamStatus::Complete(req, consumed) => Ok(format!(
                "{{\"proto\":\"http1\",\"status\":\"ok\",\"consumed\":{},\"method\":\"{}\",\"target\":\"{}\",\"version\":\"{}\",\"headers\":{},\"body_len\":{}}}",
                consumed, json_esc(req.method), json_esc(req.target), json_esc(req.version), req.headers.len(), req.body.len()
            )),
        },
        "tls" => match tls_parse_stream(data, 64)? {
            StreamStatus::NeedMore(n) => Ok(format!("{{\"proto\":\"tls\",\"status\":\"need_more\",\"hint\":{}}}", n.map(|v| v.to_string()).unwrap_or_else(|| "null".into()))),
            StreamStatus::Complete(h, consumed) => {
                let sni = tls_extract_sni(&h)?.map(|x| format!("\"{}\"", json_esc(x.as_str()))).unwrap_or_else(|| "null".into());
                Ok(format!(
                    "{{\"proto\":\"tls\",\"status\":\"ok\",\"consumed\":{},\"record_version\":{},\"cipher_suites\":{},\"extensions\":{},\"sni\":{}}}",
                    consumed, h.record_version, h.cipher_suites.len(), h.extensions.len(), sni
                ))
            }
        },
        "eth" => {
            let f = EthFrame::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"eth\",\"status\":\"ok\",\"dst\":\"{}\",\"src\":\"{}\",\"ethertype\":{},\"payload_len\":{}}}",
                hex_of(f.dst), hex_of(f.src), f.ethertype, f.payload.len()
            ))
        }
        "ipv4" => {
            let (h, consumed) = IPv4Header::parse(data, true)?;
            Ok(format!(
                "{{\"proto\":\"ipv4\",\"status\":\"ok\",\"consumed\":{},\"ihl\":{},\"total_len\":{},\"protocol\":{},\"src\":\"{}.{}.{}.{}\",\"dst\":\"{}.{}.{}.{}\"}}",
                consumed, h.ihl, h.total_len, h.protocol,
                h.src[0], h.src[1], h.src[2], h.src[3],
                h.dst[0], h.dst[1], h.dst[2], h.dst[3]
            ))
        }
        "tcp" => {
            let h = TcpHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"tcp\",\"status\":\"ok\",\"src_port\":{},\"dst_port\":{},\"flags\":{},\"options_len\":{},\"payload_len\":{}}}",
                h.src_port, h.dst_port, h.flags, h.options.len(), h.payload.len()
            ))
        }
        "udp" => {
            let h = UdpHeader::parse(data, false)?;
            Ok(format!(
                "{{\"proto\":\"udp\",\"status\":\"ok\",\"src_port\":{},\"dst_port\":{},\"length\":{},\"payload_len\":{}}}",
                h.src_port, h.dst_port, h.length, h.payload.len()
            ))
        }
        "ipv6" => {
            let h = IPv6Header::parse(data, false)?;
            Ok(format!(
                "{{\"proto\":\"ipv6\",\"status\":\"ok\",\"traffic_class\":{},\"flow_label\":{},\"payload_len\":{},\"next_header\":{},\"hop_limit\":{}}}",
                h.traffic_class, h.flow_label, h.payload_len, h.next_header, h.hop_limit
            ))
        }
        "arp" => {
            let p = ArpPacket::parse(data, false)?;
            Ok(format!(
                "{{\"proto\":\"arp\",\"status\":\"ok\",\"htype\":{},\"ptype\":{},\"oper\":{},\"spa\":\"{}\",\"tpa\":\"{}\"}}",
                p.htype, p.ptype, p.oper, hex_of(p.spa), hex_of(p.tpa)
            ))
        }
        "icmp" => {
            let h = IcmpHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"icmp\",\"status\":\"ok\",\"type\":{},\"code\":{},\"checksum\":{},\"payload_len\":{}}}",
                h.icmp_type, h.code, h.checksum, h.payload.len()
            ))
        }
        "dhcp" => {
            let h = DhcpHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"dhcp\",\"status\":\"ok\",\"op\":{},\"htype\":{},\"xid\":{},\"options_len\":{}}}",
                h.op, h.htype, h.xid, h.options.len()
            ))
        }
        "ntp" => {
            let h = NtpHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"ntp\",\"status\":\"ok\",\"li\":{},\"version\":{},\"mode\":{},\"stratum\":{},\"tx_ts\":{}}}",
                h.li, h.version, h.mode, h.stratum, h.tx_ts
            ))
        }
        "bgp" => match BgpHeader::parse(data)? {
            StreamStatus::NeedMore(n) => Ok(format!("{{\"proto\":\"bgp\",\"status\":\"need_more\",\"hint\":{}}}", n.map(|v| v.to_string()).unwrap_or_else(|| "null".into()))),
            StreamStatus::Complete(h, c) => Ok(format!(
                "{{\"proto\":\"bgp\",\"status\":\"ok\",\"consumed\":{},\"length\":{},\"msg_type\":{},\"body_len\":{}}}",
                c, h.length, h.msg_type, h.body.len()
            )),
        },
        "quic" => {
            let h = QuicLongHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"quic\",\"status\":\"ok\",\"packet_type\":{},\"version\":{},\"dcid\":\"{}\",\"scid\":\"{}\"}}",
                h.packet_type, h.version, hex_of(h.dcid), hex_of(h.scid)
            ))
        }
        "ssh" => match SshPacket::parse_stream(data, 35_000)? {
            StreamStatus::NeedMore(n) => Ok(format!("{{\"proto\":\"ssh\",\"status\":\"need_more\",\"hint\":{}}}", n.map(|v| v.to_string()).unwrap_or_else(|| "null".into()))),
            StreamStatus::Complete(h, c) => Ok(format!(
                "{{\"proto\":\"ssh\",\"status\":\"ok\",\"consumed\":{},\"packet_length\":{},\"padding_length\":{},\"payload_len\":{}}}",
                c, h.packet_length, h.padding_length, h.payload.len()
            )),
        },
        "http2" => match Http2Frame::parse_stream(data, 16_384)? {
            StreamStatus::NeedMore(n) => Ok(format!("{{\"proto\":\"http2\",\"status\":\"need_more\",\"hint\":{}}}", n.map(|v| v.to_string()).unwrap_or_else(|| "null".into()))),
            StreamStatus::Complete(h, c) => Ok(format!(
                "{{\"proto\":\"http2\",\"status\":\"ok\",\"consumed\":{},\"frame_type\":{},\"flags\":{},\"stream_id\":{},\"payload_len\":{}}}",
                c, h.frame_type, h.flags, h.stream_id, h.payload.len()
            )),
        },
        "mqtt" => match MqttPacket::parse(data, 268_435_455)? {
            StreamStatus::NeedMore(n) => Ok(format!("{{\"proto\":\"mqtt\",\"status\":\"need_more\",\"hint\":{}}}", n.map(|v| v.to_string()).unwrap_or_else(|| "null".into()))),
            StreamStatus::Complete(h, c) => Ok(format!(
                "{{\"proto\":\"mqtt\",\"status\":\"ok\",\"consumed\":{},\"packet_type\":{},\"flags\":{},\"remaining_len\":{}}}",
                c, h.packet_type, h.flags, h.remaining_len
            )),
        },
        "modbus" => {
            let h = ModbusTcp::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"modbus\",\"status\":\"ok\",\"tx_id\":{},\"unit_id\":{},\"function_code\":{},\"data_len\":{}}}",
                h.tx_id, h.unit_id, h.function_code, h.data.len()
            ))
        }
        "dnp3" => {
            let h = Dnp3LinkHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"dnp3\",\"status\":\"ok\",\"length\":{},\"control\":{},\"dst\":{},\"src\":{},\"crc\":{}}}",
                h.length, h.control, h.dst, h.src, h.crc
            ))
        }
        "smb2" => {
            let h = Smb2Header::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"smb2\",\"status\":\"ok\",\"structure_size\":{},\"command\":{},\"status_code\":{},\"message_id\":{}}}",
                h.structure_size, h.command, h.status, h.message_id
            ))
        }
        "asn1" => {
            let t = Asn1DerTlv::parse(data, 65_536)?;
            Ok(format!(
                "{{\"proto\":\"asn1\",\"status\":\"ok\",\"tag_class\":{},\"constructed\":{},\"tag_number\":{},\"value_len\":{},\"consumed\":{}}}",
                t.tag_class, t.constructed, t.tag_number, t.value.len(), t.consumed
            ))
        }
        "elf64" => {
            let h = Elf64Header::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"elf64\",\"status\":\"ok\",\"little_endian\":{},\"e_type\":{},\"e_machine\":{},\"e_entry\":{}}}",
                h.is_le, h.e_type, h.e_machine, h.e_entry
            ))
        }
        "pe" => {
            let h = PeCoffHeader::parse(data)?;
            Ok(format!(
                "{{\"proto\":\"pe\",\"status\":\"ok\",\"machine\":{},\"num_sections\":{},\"opt_header_size\":{}}}",
                h.machine, h.num_sections, h.opt_header_size
            ))
        }
        "zip" => {
            let h = ZipLocalHeader::parse(data, 4096)?;
            let name = String::from_utf8_lossy(h.filename);
            Ok(format!(
                "{{\"proto\":\"zip\",\"status\":\"ok\",\"compression\":{},\"compressed_size\":{},\"uncompressed_size\":{},\"filename\":\"{}\"}}",
                h.compression, h.compressed_size, h.uncompressed_size, json_esc(&name)
            ))
        }
        "pcap" => {
            let (linktype, recs) = parse_pcap(data, 100_000, 262_144)?;
            Ok(format!(
                "{{\"proto\":\"pcap\",\"status\":\"ok\",\"linktype\":{},\"packets\":{}}}",
                linktype, recs.len()
            ))
        }
        "pcapng" => {
            let blocks = parse_pcapng(data, 100_000, 262_144)?;
            Ok(format!(
                "{{\"proto\":\"pcapng\",\"status\":\"ok\",\"blocks\":{}}}",
                blocks.len()
            ))
        }
        "strict_json" | "safe_url" | "strict_utf8" | "email_addr" | "public_ip" | "ip_addr" | "cidr" => {
            crate::validators_ext::validate_ext_to_json(proto, data)
        }
        _ => Err("unsupported protocol (use --list)"),
    }
}

/// Parses `data` and, when `strict_eof` is true, rejects any trailing unconsumed bytes
/// (closing the streaming `consumed < data.len()` caveat for single-frame callers).
pub fn parse_to_json_strict(proto: &str, data: &[u8], strict_eof: bool) -> Result<String, &'static str> {
    let json = parse_to_json(proto, data)?;
    if strict_eof && !json.contains("\"status\":\"need_more\"") {
        if let Some(pos) = json.find("\"consumed\":") {
            let rest = &json[pos + "\"consumed\":".len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(consumed) = digits.parse::<usize>() {
                if consumed < data.len() {
                    return Err("trailing unconsumed bytes rejected (--strict-eof)");
                }
            }
        }
    }
    Ok(json)
}

/// Panic-safe C ABI / Wasm-friendly entry point returning sanitized JSON in `out`.
/// Caller MUST release `out` with `wimp_free_buf`.
///
/// # Safety
/// `proto_ptr` must be valid for `proto_len` bytes, `data_ptr` valid for `data_len` bytes,
/// and `out` must be a valid writable pointer to `SecBuf` (or null, returning `-1`).
#[no_mangle]
pub unsafe extern "C" fn wimp_parse_json(
    proto_ptr: *const u8,
    proto_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut SecBuf,
) -> i32 {
    if proto_ptr.is_null() || data_ptr.is_null() || out.is_null() {
        return -1;
    }
    match catch_unwind(|| {
        let proto = core::str::from_utf8(slice::from_raw_parts(proto_ptr, proto_len)).map_err(|_| "utf8")?;
        let data = slice::from_raw_parts(data_ptr, data_len);
        let json = parse_to_json(proto, data)?;
        let mut bytes = json.into_bytes();
        let buf = SecBuf { ptr: bytes.as_mut_ptr(), len: bytes.len(), cap: bytes.capacity() };
        core::mem::forget(bytes);
        *out = buf;
        Ok::<(), &'static str>(())
    }) {
        Ok(Ok(())) => 0,
        Ok(Err(_)) => -2,
        Err(_) => -99,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn universal_parser_dns_http_and_rejections() {
        let dns = decode_hex("5749010000010000000000000477696d7004746573740000010001").unwrap();
        let out = parse_to_json("dns", &dns).unwrap();
        assert!(out.contains("\"name\":\"wimp.test\""));
        assert!(out.contains("\"id\":22345"));

        let bad_dns = decode_hex("574901000001000000000000c00c00010001").unwrap();
        assert!(parse_to_json("dns", &bad_dns).is_err());

        let http = b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let ho = parse_to_json("http1", http).unwrap();
        assert!(ho.contains("\"method\":\"GET\""));

        let partial = parse_to_json("http1", b"GET /").unwrap();
        assert!(partial.contains("\"need_more\""));

        let smuggled = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(parse_to_json("http1", smuggled).is_err());
    }
}
