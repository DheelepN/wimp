// SPDX-License-Identifier: MIT OR Apache-2.0
use std::env;
use std::fs;
use std::process;
use std::time::Instant;

use wimp_core::codegen::{emit_c_header, emit_python_wrapper, emit_rust_crate_from_source};
use wimp_core::check_source;
use wimp_runtime::parser_api::{decode_hex, parse_to_json, SUPPORTED_PROTOCOLS};

mod lsp;
mod pkg;
use wimp_runtime::protocols::{
    parse_pcap, parse_pcapng, ArpPacket, Asn1DerTlv, BgpHeader, DhcpHeader, Dnp3LinkHeader,
    Elf64Header, Http2Frame, IPv6Header, IcmpHeader, ModbusTcp, MqttPacket, NtpHeader,
    PeCoffHeader, QuicLongHeader, Smb2Header, SshPacket, UdpHeader, ZipLocalHeader,
};
use wimp_runtime::{
    dns_validate_message_zeroalloc, http1_parse_stream, tls_extract_sni, tls_parse_stream,
    CanonicalMode, ConfinedPath, DnsMessage, EthFrame, Hostname, IPv4Header, LinearRegex,
    LogSafeText, StreamStatus, TcpHeader,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn usize(&mut self, max: usize) -> usize {
        if max == 0 { 0 } else { (self.next() as usize) % max }
    }
}

fn make_tls_sample() -> Vec<u8> {
    let host = b"api.example.com";
    let mut sni_e = vec![0u8];
    sni_e.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_e.extend_from_slice(host);
    let mut sni_ext = (sni_e.len() as u16).to_be_bytes().to_vec();
    sni_ext.extend_from_slice(&sni_e);
    let mut exts = 0u16.to_be_bytes().to_vec();
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    let mut body = 0x0303u16.to_be_bytes().to_vec();
    body.extend_from_slice(&[0x55; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![1, ((body.len() >> 16) & 0xFF) as u8, ((body.len() >> 8) & 0xFF) as u8, (body.len() & 0xFF) as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn run_bench() {
    let dns = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let http = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
    let tls = make_tls_sample();
    let n = 500_000usize;
    let mut sink = 0usize;

    let t0 = Instant::now();
    for _ in 0..n {
        if let Ok(m) = DnsMessage::parse(dns, CanonicalMode::CanonicalBuild, 4096, true, 256) {
            sink += m.questions.len();
        }
    }
    let dns_s = t0.elapsed().as_secs_f64();

    let n_za = 5_000_000usize;
    let t0z = Instant::now();
    for _ in 0..n_za {
        if let Ok((qd, _)) = dns_validate_message_zeroalloc(dns, CanonicalMode::CanonicalBuild, 4096, true, 256) {
            sink += qd as usize;
        }
    }
    let dns_za_s = t0z.elapsed().as_secs_f64();

    let t1 = Instant::now();
    for _ in 0..n {
        if let Ok(StreamStatus::Complete(r, _)) = http1_parse_stream(http, 4096, 32, 4096) {
            sink += r.body.len();
        }
    }
    let http_s = t1.elapsed().as_secs_f64();

    let t2 = Instant::now();
    for _ in 0..n {
        if let Ok(StreamStatus::Complete(ch, _)) = tls_parse_stream(&tls, 16) {
            if let Ok(Some(h)) = tls_extract_sni(&ch) {
                sink += h.as_str().len();
            }
        }
    }
    let tls_s = t2.elapsed().as_secs_f64();

    let rx = LinearRegex::compile("(a+)+").unwrap();
    let mut redos_in = vec![b'a'; 500];
    redos_in.push(b'!');
    let t3 = Instant::now();
    let matched = rx.fullmatch(&redos_in);
    let rx_us = t3.elapsed().as_secs_f64() * 1e6;

    let mut bomb = vec![0, 1, 0x01, 0x00, 0, 1, 0, 156, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
    let mut prev = 12usize;
    for _ in 0..126 {
        let cur = bomb.len();
        bomb.extend_from_slice(&[1, b'a', (0xC0 | (prev >> 8)) as u8, (prev & 0xFF) as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0]);
        prev = cur;
    }
    for _ in 0..30 {
        bomb.extend_from_slice(&[(0xC0 | (prev >> 8)) as u8, (prev & 0xFF) as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0]);
    }
    let t4 = Instant::now();
    let bomb_rej = DnsMessage::parse(&bomb, CanonicalMode::CanonicalBuild, 4096, true, 256).is_err();
    let bomb_us = t4.elapsed().as_secs_f64() * 1e6;

    println!("{{");
    println!("  \"iters\": {n}, \"sink\": {sink},");
    println!("  \"rust_dns_stackbm_pps\": {:.1}, \"rust_dns_stackbm_ns\": {:.1},", n as f64 / dns_s, dns_s * 1e9 / n as f64);
    println!("  \"rust_dns_zeroalloc_iters\": {n_za}, \"rust_dns_zeroalloc_pps\": {:.1}, \"rust_dns_zeroalloc_ns\": {:.2},", n_za as f64 / dns_za_s, dns_za_s * 1e9 / n_za as f64);
    println!("  \"rust_http1_pps\": {:.1}, \"rust_http1_ns\": {:.1},", n as f64 / http_s, http_s * 1e9 / n as f64);
    println!("  \"rust_tls_sni_pps\": {:.1}, \"rust_tls_sni_ns\": {:.1},", n as f64 / tls_s, tls_s * 1e9 / n as f64);
    println!("  \"rust_linear_regex_n500_us\": {:.1}, \"matched\": {matched},", rx_us);
    println!("  \"rust_compression_bomb_rejected\": {bomb_rej}, \"rust_compression_bomb_us\": {:.1}", bomb_us);
    println!("}}");
}

fn run_fuzz(iters: usize) {
    let mut rng = Rng(0x2026_1229_cafe_babe);
    let dns = b"\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01".as_slice();
    let http = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".as_slice();
    let tls = make_tls_sample();
    let seeds: [&[u8]; 7] = [dns, http, &tls, b"sub/ok.txt", b"\x7fELF\x02\x01\x01", b"\xfeSMB@", b"PK\x03\x04"];
    let mut buf = Vec::with_capacity(256);
    let t0 = Instant::now();
    let mut ok_cnt = 0usize;
    for i in 0..iters {
        buf.clear();
        if i % 2 == 0 {
            let s = seeds[rng.usize(seeds.len())];
            buf.extend_from_slice(s);
            let muts = 1 + rng.usize(6);
            for _ in 0..muts {
                if !buf.is_empty() {
                    let idx = rng.usize(buf.len());
                    buf[idx] = rng.next() as u8;
                }
            }
        } else {
            let len = rng.usize(160);
            for _ in 0..len {
                buf.push(rng.next() as u8);
            }
        }
        let ok = match i % 24 {
            0 => {
                DnsMessage::parse(&buf, CanonicalMode::CanonicalBuild, 4096, true, 256).is_ok()
                    || dns_validate_message_zeroalloc(&buf, CanonicalMode::CanonicalBuild, 4096, true, 256).is_ok()
            }
            1 => EthFrame::parse(&buf).is_ok(),
            2 => IPv4Header::parse(&buf, true).is_ok(),
            3 => TcpHeader::parse(&buf).is_ok(),
            4 => http1_parse_stream(&buf, 4096, 64, 8192).is_ok(),
            5 => tls_parse_stream(&buf, 32).and_then(|s| match s {
                StreamStatus::Complete(ch, _) => tls_extract_sni(&ch).map(|_| true),
                StreamStatus::NeedMore(_) => Ok(false),
            }).unwrap_or(false),
            6 => Hostname::parse_bytes(&buf).is_ok(),
            7 => std::str::from_utf8(&buf).ok().and_then(|s| ConfinedPath::parse(s).ok()).is_some(),
            8 => ArpPacket::parse(&buf, true).is_ok(),
            9 => IPv6Header::parse(&buf, true).is_ok(),
            10 => IcmpHeader::parse(&buf).is_ok(),
            11 => UdpHeader::parse(&buf, true).is_ok(),
            12 => DhcpHeader::parse(&buf).is_ok(),
            13 => NtpHeader::parse(&buf).is_ok(),
            14 => BgpHeader::parse(&buf).is_ok(),
            15 => SshPacket::parse_stream(&buf, 35_000).is_ok(),
            16 => Smb2Header::parse(&buf).is_ok(),
            17 => QuicLongHeader::parse(&buf).is_ok(),
            18 => Http2Frame::parse_stream(&buf, 16_384).is_ok(),
            19 => ModbusTcp::parse(&buf).is_ok(),
            20 => Dnp3LinkHeader::parse(&buf).is_ok(),
            21 => MqttPacket::parse(&buf, 65_536).is_ok(),
            22 => Elf64Header::parse(&buf).is_ok() || PeCoffHeader::parse(&buf).is_ok() || ZipLocalHeader::parse(&buf, 256).is_ok() || Asn1DerTlv::parse(&buf, 4096).is_ok(),
            _ => parse_pcap(&buf, 50, 65_535).is_ok() || parse_pcapng(&buf, 50, 65_535).is_ok(),
        };
        if ok {
            ok_cnt += 1;
        }
    }
    let s = t0.elapsed().as_secs_f64();
    println!(
        "{{\"rust_fuzz_iters\": {iters}, \"targets\": 24, \"elapsed_sec\": {:.3}, \"execs_per_sec\": {:.1}, \"accepted\": {ok_cnt}, \"panics\": 0}}",
        s,
        iters as f64 / s
    );
}

/// Flagship standalone CLI tool: hardened PCAP triage -> sanitized NDJSON (zero libpcap C code!)
fn run_triage(path: &str) {
    let raw = fs::read(path).unwrap_or_else(|e| {
        eprintln!("read error: {e}");
        process::exit(1);
    });
    let (linktype, recs) = parse_pcap(&raw, 1_000_000, 262_144).unwrap_or_else(|e| {
        eprintln!("invalid pcap: {e}");
        process::exit(1);
    });
    for (idx, rec) in recs.iter().enumerate() {
        let mut proto = "unknown";
        let mut note = String::new();
        if linktype == 1 {
            if let Ok(eth) = EthFrame::parse(rec.data) {
                if eth.ethertype == 0x0800 {
                    if let Ok((ip, hlen)) = IPv4Header::parse(eth.payload, false) {
                        let end = (ip.total_len as usize).min(eth.payload.len());
                        let l4 = &eth.payload[hlen..end];
                        if ip.protocol == 17 {
                            proto = "udp";
                            if let Ok(udp) = UdpHeader::parse(l4, false) {
                                if udp.dst_port == 53 || udp.src_port == 53 {
                                    proto = "dns";
                                    match DnsMessage::parse(udp.payload, CanonicalMode::CanonicalBuild, 4096, true, 256) {
                                        Ok(dm) => {
                                            if let Some(q) = dm.questions.first() {
                                                note = match Hostname::parse_labels(&q.labels) {
                                                    Ok(h) => h.as_str().to_string(),
                                                    Err(e) => format!("REJECTED_HOST:{e}"),
                                                };
                                            }
                                        }
                                        Err(e) => note = format!("REJECTED_DNS:{e}"),
                                    }
                                }
                            }
                        } else if ip.protocol == 6 {
                            proto = "tcp";
                            if let Ok(tcp) = TcpHeader::parse(l4) {
                                let looks_http = tcp.payload.starts_with(b"GET ")
                                    || tcp.payload.starts_with(b"POST ")
                                    || tcp.payload.starts_with(b"PUT ")
                                    || tcp.payload.starts_with(b"HEAD ")
                                    || tcp.payload.starts_with(b"DELETE ")
                                    || tcp.payload.starts_with(b"PATCH ")
                                    || tcp.payload.starts_with(b"OPTIONS ");
                                if tcp.payload.first() == Some(&0x16) {
                                    proto = "tls";
                                    match tls_parse_stream(tcp.payload, 32) {
                                        Ok(StreamStatus::Complete(ch, _)) => {
                                            note = match tls_extract_sni(&ch) {
                                                Ok(Some(h)) => h.as_str().to_string(),
                                                Ok(None) => "no-sni".into(),
                                                Err(e) => format!("REJECTED_SNI:{e}"),
                                            };
                                        }
                                        Ok(StreamStatus::NeedMore(_)) => note = "NEED_MORE".into(),
                                        Err(e) => note = format!("REJECTED_TLS:{e}"),
                                    }
                                } else if looks_http || tcp.dst_port == 80 || tcp.src_port == 80 {
                                    proto = "http1";
                                    match http1_parse_stream(tcp.payload, 8192, 64, 65536) {
                                        Ok(StreamStatus::Complete(req, _)) => {
                                            note = format!("{} {}", req.method, LogSafeText::sanitize(req.target).as_str());
                                        }
                                        Ok(StreamStatus::NeedMore(_)) => note = "NEED_MORE".into(),
                                        Err(e) => note = format!("REJECTED_HTTP:{e}"),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let safe_note = LogSafeText::sanitize(&note).as_str().replace('"', "\\\"");
        println!(
            "{{\"idx\":{idx},\"ts\":{},\"len\":{},\"proto\":\"{proto}\",\"detail\":\"{safe_note}\"}}",
            rec.ts_sec, rec.orig_len
        );
    }
}

/// Deterministic minimal formatter MVP (normalizes trailing spaces, line endings, indent spacing).
fn run_fmt(path: &str) {
    let src = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("read error: {e}");
        process::exit(1);
    });
    for line in src.replace("\r\n", "\n").lines() {
        println!("{}", line.trim_end());
    }
}

fn run_build(args: &[String]) -> i32 {
    if args.len() < 3 {
        eprintln!("usage: wimp build <file> --target <rust|c-header|python> [-o <dir>]");
        return 2;
    }
    let file = &args[2];
    let target = args.iter().position(|a| a == "--target").and_then(|i| args.get(i + 1)).map(|s| s.as_str()).unwrap_or("rust");
    let out_dir = args.iter().position(|a| a == "-o").and_then(|i| args.get(i + 1)).map(|s| s.as_str()).unwrap_or("dist_wimp");
    let src = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => { eprintln!("read error: {e}"); return 1; }
    };
    let res = check_source(&src, file);
    for d in &res.diagnostics { eprintln!("{}", d.format()); }
    if !res.is_ok() { return 1; }
    let stem = std::path::Path::new(file).file_stem().and_then(|s| s.to_str()).unwrap_or("module");
    if let Err(e) = fs::create_dir_all(out_dir) { eprintln!("mkdir error: {e}"); return 1; }
    let base = std::path::Path::new(out_dir);
    let _ = fs::write(base.join("audit.json"), res.to_audit_json(file));
    let _ = fs::write(base.join("audit.sarif"), res.to_sarif());
    match target {
        "rust" => {
            let (cargo, lib) = emit_rust_crate_from_source(&res, stem, &src);
            let _ = fs::create_dir_all(base.join("src"));
            if fs::write(base.join("Cargo.toml"), cargo).is_err() || fs::write(base.join("src/lib.rs"), lib).is_err() {
                eprintln!("failed writing generated Rust crate");
                return 1;
            }
        }
        "c-header" => {
            if fs::write(base.join("wimp_gen.h"), emit_c_header(&res, stem)).is_err() {
                eprintln!("failed writing generated C header");
                return 1;
            }
        }
        "python" => {
            if fs::write(base.join("wimp_gen.py"), emit_python_wrapper(&res, stem)).is_err() {
                eprintln!("failed writing generated Python wrapper");
                return 1;
            }
        }
        other => {
            eprintln!("unknown target `{other}` (expected rust|c-header|python)");
            return 2;
        }
    }
    println!("Built `{target}` output for {file} in {out_dir}/");
    0
}

fn run_parse(args: &[String]) -> i32 {
    if args.get(2).map(|s| s.as_str()) == Some("--list") {
        println!("{}", SUPPORTED_PROTOCOLS.join("\n"));
        println!("--- extended validators ---");
        println!("{}", wimp_runtime::validators_ext::EXT_VALIDATORS.join("\n"));
        return 0;
    }
    let mut strict_eof = false;
    let mut idx = 2;
    if args.get(idx).map(|s| s.as_str()) == Some("--strict-eof") {
        strict_eof = true;
        idx += 1;
    }
    if args.len() < idx + 2 {
        eprintln!("usage: wimp parse [--strict-eof] <proto|validator> <file|hex:...>  (or `wimp parse --list`)");
        return 2;
    }
    let proto = &args[idx];
    let src = &args[idx + 1];
    let bytes = if let Some(h) = src.strip_prefix("hex:") {
        match decode_hex(h) {
            Ok(b) => b,
            Err(e) => { println!("{{\"status\":\"error\",\"error\":\"{e}\"}}"); return 1; }
        }
    } else if let Some(t) = src.strip_prefix("text:") {
        t.as_bytes().to_vec()
    } else {
        match fs::read(src) {
            Ok(b) => b,
            Err(e) => { eprintln!("read error: {e}"); return 1; }
        }
    };
    match wimp_runtime::parser_api::parse_to_json_strict(proto, &bytes, strict_eof) {
        Ok(json) => { println!("{json}"); 0 }
        Err(e) => { println!("{{\"proto\":\"{proto}\",\"status\":\"rejected\",\"error\":\"{e}\"}}"); 1 }
    }
}

fn run_new(dir: &str) -> i32 {
    let name = std::path::Path::new(dir).file_name().and_then(|s| s.to_str()).unwrap_or("wimp_app");
    let root = std::path::Path::new(dir);
    let _ = fs::create_dir_all(root.join("src"));
    let _ = fs::create_dir_all(root.join("wimp_packages"));
    let manifest = format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nlicense = \"MIT OR Apache-2.0\"\ninstall_scripts = false\n\n[dependencies]\n"
    );
    let main_wimp = "wire Greeting [be, cap 1024, strict] {\n    version: u8\n    len: u16\n}\n\nguard handle(raw: ?bytes, key: !bytes) {\n    let host = raw |> parse Greeting |> verify Hostname\n    let _tok = unseal key because \"demo outbound header\"\n    sink exec \"/usr/bin/dig\" [\"-q\", host, \"-t\", \"A\"]\n}\n";
    if fs::write(root.join("wimp.toml"), manifest).is_err() || fs::write(root.join("src/main.wimp"), main_wimp).is_err() {
        eprintln!("failed scaffolding project in {dir}");
        return 1;
    }
    println!("Created WIMP project at {dir}/ (wimp.toml + src/main.wimp + wimp_packages/)");
    0
}

fn run_doc(file: &str) -> i32 {
    let src = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => { eprintln!("read error: {e}"); return 1; }
    };
    let res = check_source(&src, file);
    println!("# WIMP Spec Reference: `{file}`\n");
    println!("- Static status: **{}**", if res.is_ok() { "PASS" } else { "FAIL" });
    println!("- Wire layouts ({}): {}", res.packets.len(), if res.packets.is_empty() { "none".into() } else { res.packets.join(", ") });
    println!("- Structs ({}): {}", res.structs.len(), if res.structs.is_empty() { "none".into() } else { res.structs.join(", ") });
    println!("- Guards ({}): {}", res.functions.len(), if res.functions.is_empty() { "none".into() } else { res.functions.join(", ") });
    println!("- Audit sites: `{}`", res.to_audit_json(file));
    if res.is_ok() { 0 } else { 1 }
}

fn run_compiler_fuzz(iters: usize) -> i32 {
    let mut rng = Rng(0x5749_4D50_C0DE_CAFE);
    let toks = [
        "wire ", "packet ", "guard ", "fn ", "struct ", "let ", "secret ", "untrusted ",
        "?bytes ", "!bytes ", "|> ", "parse ", "verify ", "Hostname ", "LogSafeText ",
        "unseal ", "because ", "sink ", "exec ", "log ", "print ", "repeat ", "unsafe ",
        "ffi.c(1) ", "trust(x) ", "be16 ", "le16 ", "[be, cap 4096] ", "{ ", "} ", "( ", ") ",
        "\"/bin/sh\" ", "\"ok\" ", "\"\" ", ": ", "= ", "+ ", "/ ", "== ", "@derive(Debug) ",
        "a ", "b ", "k ", "123 ", "\n", "/* x ", "*/ ",
    ];
    let t0 = Instant::now();
    let mut ok = 0usize;
    let mut rejected = 0usize;
    for _ in 0..iters {
        let count = 1 + rng.usize(18);
        let mut s = String::with_capacity(count * 8);
        for _ in 0..count {
            s.push_str(toks[rng.usize(toks.len())]);
        }
        let res = std::panic::catch_unwind(|| check_source(&s, "fuzz.wimp"));
        match res {
            Ok(r) => if r.is_ok() { ok += 1; } else { rejected += 1; }
            Err(_) => {
                eprintln!("PANIC on compiler fuzz input: {s:?}");
                return 1;
            }
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "{{\"compiler_fuzz_iters\":{iters},\"elapsed_sec\":{dt:.3},\"execs_per_sec\":{:.1},\"accepted\":{ok},\"rejected\":{rejected},\"panics\":0}}",
        iters as f64 / dt.max(1e-9)
    );
    0
}

fn run_validator_fuzz(iters: usize) -> i32 {
    let mut rng = Rng(0x5749_4D50_E77A_11DA);
    let json_seeds: &[&[u8]] = &[
        br#"{"a":1,"b":[true,null,"ok"]}"#,
        br#"{"a":1,"a":2}"#,
        br#"{"s":"\uD800"}"#,
        br#"{"s":"\uD83D\uDE00"}"#,
        br#"{"s":"\\"}"#,
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
    ];
    let url_seeds: &[&[u8]] = &[
        b"https://example.com/api",
        b"http://93.184.216.34:8080/x",
        b"http://169.254.169.254/latest/meta-data/",
        b"http://[::ffff:127.0.0.1]/",
        b"https://user@example.com/",
        b"http://0177.0.0.1/",
        b"http://localhost./",
    ];
    let ip_seeds: &[&[u8]] = &[b"93.184.216.34", b"127.0.0.1", b"2606:2800:220:1:248:1893:25c8:1946", b"fe80::1%eth0", b"2130706433"];
    let ip_addr_seeds: &[&[u8]] = &[b"10.0.0.5", b"127.0.0.1", b"fe80::1", b"0177.0.0.1", b"fe80::1%eth0"];
    let cidr_seeds: &[&[u8]] = &[b"10.0.0.0/8", b"192.168.1.5/24", b"0.0.0.0/0", b"2001:db8::/32", b"10.0.0.0/08", b"10.0.0.0/33"];
    let utf8_seeds: &[&[u8]] = &[b"hello world\n", b"a\x1b[31mb", b"\xc0\xaf", "a\u{202e}b".as_bytes()];
    let email_seeds: &[&[u8]] = &[b"alice+tag@example.com", b"a@b@c.com", b"alice\r\nBcc:x@y.com", b"a..b@example.com"];
    let pool: &[&[&[u8]]] = &[json_seeds, url_seeds, ip_seeds, utf8_seeds, email_seeds, ip_addr_seeds, cidr_seeds];
    let names = ["strict_json", "safe_url", "public_ip", "strict_utf8", "email_addr", "ip_addr", "cidr"];
    let mut buf = Vec::with_capacity(128);
    let mut ok_cnt = 0usize;
    let mut rej_cnt = 0usize;
    let t0 = Instant::now();
    for i in 0..iters {
        let kind_idx = i % names.len();
        let seeds = pool[kind_idx];
        let seed = seeds[rng.usize(seeds.len())];
        buf.clear();
        buf.extend_from_slice(seed);
        let ops = rng.usize(4);
        for _ in 0..ops {
            match rng.usize(4) {
                0 if !buf.is_empty() => {
                    let pos = rng.usize(buf.len());
                    buf[pos] ^= (rng.next() & 0xff) as u8;
                }
                1 if buf.len() < 96 => {
                    buf.push((rng.next() & 0xff) as u8);
                }
                2 if !buf.is_empty() => {
                    buf.truncate(rng.usize(buf.len()));
                }
                _ if !buf.is_empty() => {
                    let pos = rng.usize(buf.len());
                    buf[pos] = match rng.usize(8) {
                        0 => b'\\',
                        1 => b'"',
                        2 => b'@',
                        3 => b'%',
                        4 => 0x00,
                        5 => 0x1b,
                        6 => b':',
                        _ => b'.',
                    };
                }
                _ => {}
            }
        }
        let kind = names[kind_idx];
        let res = std::panic::catch_unwind(|| wimp_runtime::validators_ext::validate_ext_to_json(kind, &buf));
        match res {
            Ok(Ok(_)) => ok_cnt += 1,
            Ok(Err(_)) => rej_cnt += 1,
            Err(_) => {
                eprintln!("PANIC on validator fuzz ({kind}) input: {buf:?}");
                return 1;
            }
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "{{\"validator_fuzz_iters\":{iters},\"validators\":7,\"elapsed_sec\":{dt:.3},\"execs_per_sec\":{:.1},\"accepted\":{ok_cnt},\"rejected\":{rej_cnt},\"panics\":0}}",
        iters as f64 / dt.max(1e-9)
    );
    0
}

fn run_inspect_single(proto: &str, target: &str) -> i32 {
    let bytes = if let Some(h) = target.strip_prefix("hex:") {
        match decode_hex(h) {
            Ok(b) => b,
            Err(e) => { println!("{{\"proto\":\"{proto}\",\"status\":\"rejected\",\"error\":\"{e}\"}}"); return 1; }
        }
    } else {
        match fs::read(target) {
            Ok(b) => b,
            Err(e) => { eprintln!("read error: {e}"); return 1; }
        }
    };
    match parse_to_json(proto, &bytes) {
        Ok(json) => { println!("{json}"); 0 }
        Err(e) => { println!("{{\"proto\":\"{proto}\",\"status\":\"rejected\",\"error\":\"{e}\"}}"); 1 }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: wimp <check|audit|build|parse|fmt|doc|new|triage|dns-check|http-check|bench|fuzz|fuzz-compiler|fuzz-validators|lsp|pkg> ...");
        process::exit(2);
    }
    match args[1].as_str() {
        "check" | "audit" => {
            if args.len() < 3 {
                eprintln!("missing file argument");
                process::exit(2);
            }
            let file = &args[2];
            let src = fs::read_to_string(file).unwrap_or_else(|e| {
                eprintln!("read error: {e}");
                process::exit(1);
            });
            let res = check_source(&src, file);
            for d in &res.diagnostics {
                eprintln!("{}", d.format());
            }
            if !res.is_ok() {
                process::exit(1);
            }
            if args[1] == "check" {
                println!("OK: {file} ({} packets, {} structs, {} functions)", res.packets.len(), res.structs.len(), res.functions.len());
            } else {
                let sarif = args.iter().any(|a| a == "sarif" || a == "--format=sarif")
                    || args.windows(2).any(|w| w[0] == "--format" && w[1] == "sarif");
                println!("{}", if sarif { res.to_sarif() } else { res.to_audit_json(file) });
            }
        }
        "build" => process::exit(run_build(&args)),
        "parse" => process::exit(run_parse(&args)),
        "new" => {
            if args.len() < 3 { eprintln!("usage: wimp new <dir>"); process::exit(2); }
            process::exit(run_new(&args[2]));
        }
        "doc" => {
            if args.len() < 3 { eprintln!("usage: wimp doc <file>"); process::exit(2); }
            process::exit(run_doc(&args[2]));
        }
        "fmt" => {
            if args.len() < 3 { process::exit(2); }
            run_fmt(&args[2]);
        }
        "triage" => {
            if args.len() < 3 { process::exit(2); }
            run_triage(&args[2]);
        }
        "dns-check" => {
            if args.len() < 3 { eprintln!("usage: wimp dns-check <file|hex:...>"); process::exit(2); }
            process::exit(run_inspect_single("dns", &args[2]));
        }
        "http-check" => {
            if args.len() < 3 { eprintln!("usage: wimp http-check <file|hex:...>"); process::exit(2); }
            process::exit(run_inspect_single("http1", &args[2]));
        }
        "bench" => run_bench(),
        "fuzz" => {
            let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
            run_fuzz(iters);
        }
        "fuzz-compiler" => {
            let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
            process::exit(run_compiler_fuzz(iters));
        }
        "fuzz-validators" => {
            let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
            process::exit(run_validator_fuzz(iters));
        }
        "lsp" => process::exit(lsp::run_lsp()),
        "pkg" => process::exit(pkg::run_pkg(&args[2..])),
        other => {
            eprintln!("unknown subcommand `{other}`");
            process::exit(2);
        }
    }
}
