// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hardened declarative package manager for WIMP (`seclang pkg` / `wpm`).
//!
//! Design invariants:
//! - Pure declarative `.sec` spec packages: ZERO install-time code execution.
//! - Content-addressed SHA-256 verification (FIPS 180-4, pure Rust, zero deps).
//! - Mandatory static capability check (`check_source`) on install: rejects
//!   `exec`, `unsafe`, `ffi`, or `reveal` unless explicitly allowed by flag.
//! - Strict package-name validation rejecting traversal (`..`, `/`, `\`) and
//!   leading option characters (`-`, `@`, `+`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use seclang_core::{check_source, CheckResult};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn validate_pkg_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 64 {
        return Err("package name must be 1..=64 characters");
    }
    if name.starts_with('-') || name.starts_with('@') || name.starts_with('+') || name.starts_with('.') {
        return Err("package name cannot start with option/dot character");
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err("path traversal characters rejected in package name");
    }
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
        return Err("package name must match [a-z0-9_-]+");
    }
    Ok(())
}

fn cap_counts(res: &CheckResult) -> (usize, usize, usize, usize) {
    let cnt = |k: &str| res.audit.iter().filter(|e| e.kind == k).count();
    (cnt("reveal"), cnt("unsafe"), cnt("exec"), cnt("ffi"))
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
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

pub fn build_registry_index(specs_dir: &Path, out_file: &Path) -> Result<usize, String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(specs_dir)
        .map_err(|e| format!("read dir {}: {e}", specs_dir.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| matches!(p.extension().and_then(|s| s.to_str()), Some("sec" | "wimp" | "wsec")))
        .collect();
    entries.sort();

    let mut pkgs = Vec::new();
    for path in &entries {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("sec");
        if validate_pkg_name(stem).is_err() {
            continue;
        }
        let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let text = String::from_utf8(bytes.clone()).map_err(|e| format!("utf8 {}: {e}", path.display()))?;
        let digest = sha256_hex(&bytes);
        let res = check_source(&text, stem);
        let (reveal, unsf, exec, ffi) = cap_counts(&res);
        pkgs.push(format!(
            "    {{\"name\":\"{}\",\"version\":\"0.1.0\",\"license\":\"MIT OR Apache-2.0\",\"file\":\"specs/{}.{}\",\"bytes\":{},\"sha256\":\"{}\",\"packets\":{},\"structs\":{},\"functions\":{},\"static_ok\":{},\"capabilities\":{{\"reveal\":{},\"unsafe\":{},\"exec\":{},\"ffi\":{}}}}}",
            json_esc(stem),
            json_esc(stem),
            json_esc(ext),
            bytes.len(),
            digest,
            res.packets.len(),
            res.structs.len(),
            res.functions.len(),
            res.is_ok(),
            reveal,
            unsf,
            exec,
            ffi
        ));
    }

    let json = format!(
        "{{\n  \"registry\": \"wimp-static-v1\",\n  \"base_url\": \"https://raw.githubusercontent.com/DheelepN/wimp/main/\",\n  \"install_scripts\": \"forbidden\",\n  \"packages\": [\n{}\n  ]\n}}\n",
        pkgs.join(",\n")
    );
    if let Some(parent) = out_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(out_file, json).map_err(|e| format!("write {}: {e}", out_file.display()))?;
    Ok(pkgs.len())
}

pub fn load_lock(lock_path: &Path) -> BTreeMap<String, (String, String)> {
    let mut map = BTreeMap::new();
    let Ok(txt) = fs::read_to_string(lock_path) else {
        return map;
    };
    for line in txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() == 3 {
            map.insert(parts[0].to_owned(), (parts[1].to_owned(), parts[2].to_owned()));
        }
    }
    map
}

fn save_lock(lock_path: &Path, map: &BTreeMap<String, (String, String)>) -> Result<(), String> {
    let mut buf = String::from("# wimp.lock — content-addressed SHA-256 lockfile (no install scripts)\n# name\tversion\tsha256\n");
    for (k, (v, h)) in map {
        buf.push_str(&format!("{k}\t{v}\t{h}\n"));
    }
    fs::write(lock_path, buf).map_err(|e| format!("write {}: {e}", lock_path.display()))
}

pub fn run_pkg(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: seclang pkg <init|index|add|verify|list|audit> ...");
        return 2;
    }
    match args[0].as_str() {
        "init" => {
            let name = args.get(1).map(|s| s.as_str()).unwrap_or("my_wimp_app");
            if let Err(e) = validate_pkg_name(name) {
                eprintln!("error: {e}");
                return 1;
            }
            let manifest = format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nlicense = \"MIT OR Apache-2.0\"\ninstall_scripts = false\n\n[dependencies]\n# Managed in wimp.lock via `seclang pkg add <path.sec>`\n"
            );
            if let Err(e) = fs::write("wimp.toml", manifest) {
                eprintln!("write error: {e}");
                return 1;
            }
            if let Err(e) = fs::create_dir_all("wimp_packages") {
                eprintln!("mkdir error: {e}");
                return 1;
            }
            println!("Initialized wimp.toml for `{name}` (install scripts permanently disabled).");
            0
        }
        "index" => {
            if args.len() < 3 {
                eprintln!("usage: seclang pkg index <specs_dir> <out_index.json>");
                return 2;
            }
            match build_registry_index(Path::new(&args[1]), Path::new(&args[2])) {
                Ok(n) => {
                    println!("Indexed {n} WIMP packages into {}", args[2]);
                    0
                }
                Err(e) => {
                    eprintln!("index error: {e}");
                    1
                }
            }
        }
        "add" => {
            if args.len() < 2 {
                eprintln!("usage: seclang pkg add <spec_path.sec> [--allow-exec] [--allow-unsafe] [--allow-ffi] [--allow-reveal] [--pin-sha256 <hex>]");
                return 2;
            }
            let src_path = Path::new(&args[1]);
            let stem = src_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if let Err(e) = validate_pkg_name(stem) {
                eprintln!("error: {e}");
                return 1;
            }
            let bytes = match fs::read(src_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("read error: {e}");
                    return 1;
                }
            };
            let digest = sha256_hex(&bytes);
            if let Some(pos) = args.iter().position(|a| a == "--pin-sha256") {
                let want = args.get(pos + 1).map(|s| s.as_str()).unwrap_or("");
                if want.is_empty() || !digest.eq_ignore_ascii_case(want) {
                    eprintln!("SHA-256 mismatch: expected {want}, got {digest}");
                    return 1;
                }
            }
            let text = match String::from_utf8(bytes.clone()) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("UTF-8 error: {e}");
                    return 1;
                }
            };
            let res = check_source(&text, stem);
            if !res.is_ok() {
                for d in &res.diagnostics {
                    eprintln!("{}", d.format());
                }
                eprintln!("BLOCKED: package `{stem}` failed static checks.");
                return 1;
            }
            let (reveal, unsf, exec, ffi) = cap_counts(&res);
            let allow = |flag: &str| args.iter().any(|a| a == flag);
            if (exec > 0 && !allow("--allow-exec"))
                || (unsf > 0 && !allow("--allow-unsafe"))
                || (ffi > 0 && !allow("--allow-ffi"))
                || (reveal > 0 && !allow("--allow-reveal"))
            {
                eprintln!(
                    "BLOCKED: `{stem}` requires capabilities (reveal={reveal}, unsafe={unsf}, exec={exec}, ffi={ffi}). Re-run with explicit --allow-* flags after review."
                );
                return 1;
            }
            if let Err(e) = fs::create_dir_all("wimp_packages") {
                eprintln!("mkdir error: {e}");
                return 1;
            }
            let dest = PathBuf::from("wimp_packages").join(format!("{stem}.sec"));
            if let Err(e) = fs::write(&dest, &bytes) {
                eprintln!("write error: {e}");
                return 1;
            }
            let mut lock = load_lock(Path::new("wimp.lock"));
            lock.insert(stem.to_owned(), ("0.1.0".to_owned(), digest.clone()));
            if let Err(e) = save_lock(Path::new("wimp.lock"), &lock) {
                eprintln!("{e}");
                return 1;
            }
            println!("Installed `{stem}@0.1.0` sha256:{digest} (0 install scripts executed)");
            0
        }
        "verify" => {
            let lock = load_lock(Path::new("wimp.lock"));
            if lock.is_empty() {
                println!("wimp.lock empty or absent (0 packages verified).");
                return 0;
            }
            let mut bad = 0usize;
            for (name, (_ver, expected)) in &lock {
                if validate_pkg_name(name).is_err() {
                    eprintln!("FAIL invalid name in lockfile: {name}");
                    bad += 1;
                    continue;
                }
                let p = PathBuf::from("wimp_packages").join(format!("{name}.sec"));
                match fs::read(&p) {
                    Ok(bytes) => {
                        let actual = sha256_hex(&bytes);
                        if actual != *expected {
                            eprintln!("FAIL {name}: hash mismatch (expected {expected}, got {actual})");
                            bad += 1;
                        } else {
                            println!("OK {name} sha256:{actual}");
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL {name}: missing ({e})");
                        bad += 1;
                    }
                }
            }
            if bad > 0 { 1 } else { 0 }
        }
        "list" => {
            let lock = load_lock(Path::new("wimp.lock"));
            for (name, (ver, digest)) in &lock {
                println!("{name}@{ver} sha256:{}", &digest[..12.min(digest.len())]);
            }
            0
        }
        "audit" => {
            let lock = load_lock(Path::new("wimp.lock"));
            let mut rows = Vec::new();
            for (name, (ver, digest)) in &lock {
                let p = PathBuf::from("wimp_packages").join(format!("{name}.sec"));
                let Ok(txt) = fs::read_to_string(&p) else { continue };
                let res = check_source(&txt, name);
                let (reveal, unsf, exec, ffi) = cap_counts(&res);
                rows.push(format!(
                    "{{\"name\":\"{}\",\"version\":\"{}\",\"sha256\":\"{}\",\"reveal\":{},\"unsafe\":{},\"exec\":{},\"ffi\":{}}}",
                    json_esc(name), json_esc(ver), digest, reveal, unsf, exec, ffi
                ));
            }
            println!("[{}]", rows.join(","));
            0
        }
        other => {
            eprintln!("unknown pkg subcommand `{other}`");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn rejects_traversal_pkg_names() {
        assert!(validate_pkg_name("../etc").is_err());
        assert!(validate_pkg_name("-f/etc/passwd").is_err());
        assert!(validate_pkg_name("a/b").is_err());
        assert!(validate_pkg_name("DNS").is_err());
        assert!(validate_pkg_name("dns").is_ok());
        assert!(validate_pkg_name("tls_client_hello").is_ok());
    }
}
