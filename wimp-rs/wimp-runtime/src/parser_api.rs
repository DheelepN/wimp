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

    #[test]
    fn universal_parser_all_protocols_and_strict_eof() {
        // decode_hex edge cases & json_esc
        assert_eq!(decode_hex("0a:0b-0c 0d").unwrap(), vec![0x0a, 0x0b, 0x0c, 0x0d]);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        assert_eq!(json_esc("a\"b\\c\n\r\t"), "a\\\"b\\\\c   ");

        // eth, ipv4, tcp, udp, ipv6, arp, icmp, dhcp, ntp
        let mut eth = vec![0u8; 14];
        eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert!(parse_to_json("eth", &eth).unwrap().contains("\"ethertype\":2048"));

        let mut ipv4 = vec![0u8; 20];
        ipv4[0] = 0x45;
        ipv4[2..4].copy_from_slice(&20u16.to_be_bytes());
        let sum: u32 = 0x4500 + 0x0014;
        let csum = !(sum as u16);
        ipv4[10..12].copy_from_slice(&csum.to_be_bytes());
        assert!(parse_to_json("ipv4", &ipv4).unwrap().contains("\"ihl\":5"));
        assert!(parse_to_json_strict("ipv4", &ipv4, true).is_ok());
        let mut ipv4_trail = ipv4.clone();
        ipv4_trail.push(0x99);
        assert!(parse_to_json_strict("ipv4", &ipv4_trail, true).is_err());

        let mut tcp = vec![0u8; 20];
        tcp[12] = 0x50;
        assert!(parse_to_json("tcp", &tcp).unwrap().contains("\"proto\":\"tcp\""));
        assert!(parse_to_json("udp", &[0, 53, 0, 53, 0, 8, 0, 0]).unwrap().contains("\"length\":8"));

        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert!(parse_to_json("ipv6", &v6).unwrap().contains("\"proto\":\"ipv6\""));

        let mut arp = vec![0u8; 28];
        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
        assert!(parse_to_json("arp", &arp).unwrap().contains("\"htype\":1"));

        assert!(parse_to_json("icmp", &[8, 0, 0, 0, 0, 0, 0, 0]).unwrap().contains("\"type\":8"));

        let mut dhcp = vec![0u8; 240];
        dhcp[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
        assert!(parse_to_json("dhcp", &dhcp).unwrap().contains("\"proto\":\"dhcp\""));

        assert!(parse_to_json("ntp", &[0u8; 48]).unwrap().contains("\"proto\":\"ntp\""));

        // tls, bgp, quic, ssh, http2, mqtt (complete + need_more + strict_eof)
        assert!(parse_to_json("tls", &[0x16, 0x03]).unwrap().contains("\"need_more\""));
        assert!(parse_to_json_strict("tls", &[0x16, 0x03], true).unwrap().contains("\"need_more\""));
        let mut tls_ch = vec![0x16, 0x03, 0x01, 0x00, 0x3c]; // record len 60
        tls_ch.extend_from_slice(&[0x01, 0x00, 0x00, 0x38]); // ClientHello len 56
        tls_ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        tls_ch.extend_from_slice(&[0u8; 32]); // random
        tls_ch.push(0); // session_id_len
        tls_ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        tls_ch.extend_from_slice(&[0x01, 0x00]); // compression
        // extensions: server_name (0x0000) for "a.io" (len 4 -> entry 7 -> list 9 -> ext 13)
        tls_ch.extend_from_slice(&[0x00, 0x0d, 0x00, 0x00, 0x00, 0x09, 0x00, 0x07, 0x00, 0x00, 0x04]);
        tls_ch.extend_from_slice(b"a.io");
        let tls_out = parse_to_json("tls", &tls_ch).unwrap();
        assert!(tls_out.contains("\"sni\":\"a.io\""));

        let mut bgp = vec![0xFFu8; 19];
        bgp[16..18].copy_from_slice(&19u16.to_be_bytes());
        bgp[18] = 4;
        assert!(parse_to_json("bgp", &bgp[..8]).unwrap().contains("\"need_more\""));
        assert!(parse_to_json("bgp", &bgp).unwrap().contains("\"msg_type\":4"));

        let quic = [0xC0, 0, 0, 0, 1, 2, 0xAA, 0xBB, 1, 0xCC];
        assert!(parse_to_json("quic", &quic).unwrap().contains("\"dcid\":\"aabb\""));

        let ssh = [0, 0, 0, 6, 2, 0x14, 1, 2, 0, 0];
        assert!(parse_to_json("ssh", &ssh[..3]).unwrap().contains("\"need_more\""));
        assert!(parse_to_json("ssh", &ssh).unwrap().contains("\"consumed\":10"));

        let h2 = [0, 0, 3, 0, 1, 0, 0, 0, 1, b'x', b'y', b'z'];
        assert!(parse_to_json("http2", &h2[..4]).unwrap().contains("\"need_more\""));
        assert!(parse_to_json("http2", &h2).unwrap().contains("\"stream_id\":1"));

        assert!(parse_to_json("mqtt", &[0x10]).unwrap().contains("\"need_more\""));
        assert!(parse_to_json("mqtt", &[0x10, 0x02, 1, 2]).unwrap().contains("\"remaining_len\":2"));

        // modbus, dnp3, smb2, asn1, elf64, pe, zip, pcap, pcapng
        assert!(parse_to_json("modbus", &[0, 1, 0, 0, 0, 2, 1, 3]).unwrap().contains("\"function_code\":3"));
        assert!(parse_to_json("dnp3", &[0x05, 0x64, 5, 0xC4, 1, 0, 2, 0, 0, 0]).unwrap().contains("\"src\":2"));

        let mut smb = vec![0u8; 64];
        smb[0..4].copy_from_slice(b"\xfeSMB");
        smb[4..6].copy_from_slice(&64u16.to_le_bytes());
        assert!(parse_to_json("smb2", &smb).unwrap().contains("\"structure_size\":64"));

        assert!(parse_to_json("asn1", &[0x04, 0x02, b'h', b'i']).unwrap().contains("\"value_len\":2"));

        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        assert!(parse_to_json("elf64", &elf).unwrap().contains("\"little_endian\":true"));

        let mut pe = vec![0u8; 24];
        pe[0..4].copy_from_slice(b"PE\0\0");
        assert!(parse_to_json("pe", &pe).unwrap().contains("\"proto\":\"pe\""));

        let mut zip = vec![0u8; 30];
        zip[0..4].copy_from_slice(b"PK\x03\x04");
        zip[26..28].copy_from_slice(&3u16.to_le_bytes());
        zip.extend_from_slice(b"a.c");
        assert!(parse_to_json("zip", &zip).unwrap().contains("\"filename\":\"a.c\""));

        let pcap = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
        assert!(parse_to_json("pcap", &pcap).unwrap().contains("\"packets\":0"));

        let ng = [0x0a, 0x0d, 0x0d, 0x0a, 16, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 16, 0, 0, 0];
        assert!(parse_to_json("pcapng", &ng).unwrap().contains("\"blocks\":1"));

        // extended validators & unknown protocol
        assert!(parse_to_json("strict_json", br#"{"ok":1}"#).unwrap().contains("\"status\":\"ok\""));
        assert!(parse_to_json("safe_url", b"https://example.com").is_ok());
        assert!(parse_to_json("strict_utf8", b"hello").is_ok());
        assert!(parse_to_json("email_addr", b"user@example.com").is_ok());
        assert!(parse_to_json("public_ip", b"93.184.216.34").is_ok());
        assert!(parse_to_json("ip_addr", b"10.0.0.1").is_ok());
        assert!(parse_to_json("cidr", b"10.0.0.0/8").is_ok());
        assert!(parse_to_json("unknown_proto", b"").is_err());
    }

    #[test]
    fn c_abi_wimp_parse_json_paths() {
        let mut out = SecBuf { ptr: core::ptr::null_mut(), len: 0, cap: 0 };
        let proto = b"ntp";
        let data = [0u8; 48];
        unsafe {
            assert_eq!(wimp_parse_json(core::ptr::null(), 0, data.as_ptr(), data.len(), &mut out), -1);
            assert_eq!(wimp_parse_json(proto.as_ptr(), proto.len(), core::ptr::null(), 0, &mut out), -1);
            assert_eq!(wimp_parse_json(proto.as_ptr(), proto.len(), data.as_ptr(), data.len(), core::ptr::null_mut()), -1);

            let bad_utf8 = [0xFFu8];
            assert_eq!(wimp_parse_json(bad_utf8.as_ptr(), bad_utf8.len(), data.as_ptr(), data.len(), &mut out), -2);
            let bad_proto = b"nope";
            assert_eq!(wimp_parse_json(bad_proto.as_ptr(), bad_proto.len(), data.as_ptr(), data.len(), &mut out), -2);

            assert_eq!(wimp_parse_json(proto.as_ptr(), proto.len(), data.as_ptr(), data.len(), &mut out), 0);
            assert!(!out.ptr.is_null() && out.len > 0);
            let slice = slice::from_raw_parts(out.ptr, out.len);
            let text = core::str::from_utf8(slice).unwrap();
            assert!(text.contains("\"proto\":\"ntp\""));
            crate::wimp_free_buf(out);
        }
    }
}
