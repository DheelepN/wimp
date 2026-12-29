// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hardened declarative package manager for WIMP (`wimp pkg`).
//!
//! Design invariants:
//! - Pure declarative `.wsec`/`.wimp` spec packages: ZERO install-time code execution.
//! - Content-addressed SHA-256 verification (FIPS 180-4, pure Rust, zero deps).
//! - Remote HTTPS installs from the Cloudflare Worker registry
//!   (`https://wimp-registry.dsgj1235.workers.dev`, overridable via `WIMP_REGISTRY_URL`)
//!   with pinned origin checks, 1 MB cap, and mandatory SHA-256 verification before write.
//! - Mandatory static capability check (`check_source`) on install: rejects
//!   `exec`, `unsafe`, `ffi`, or `reveal` unless explicitly allowed by flag.
//! - Strict package-name validation rejecting traversal (`..`, `/`, `\`) and
//!   leading option characters (`-`, `@`, `+`, `.`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use wimp_core::{check_source, CheckResult};

const DEFAULT_REGISTRY_URL: &str = "https://wimp-registry.dsgj1235.workers.dev";
const ALLOWED_RAW_PREFIX: &str = "https://raw.githubusercontent.com/DheelepN/wimp/";
const MAX_PKG_BYTES: usize = 1_048_576;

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

pub fn validate_ext(ext: &str) -> Result<&'static str, &'static str> {
    match ext {
        "wsec" => Ok("wsec"),
        "wimp" => Ok("wimp"),
        _ => Err("package file extension must be `.wsec` or `.wimp` (`.sec` is not allowed)"),
    }
}

pub fn find_installed_pkg(name: &str) -> Option<PathBuf> {
    for ext in ["wsec", "wimp"] {
        let p = PathBuf::from("wimp_packages").join(format!("{name}.{ext}"));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub struct RemotePkgMeta {
    pub version: String,
    pub file: String,
    pub ext: &'static str,
    pub sha256: String,
    pub download_url: String,
}

pub fn parse_and_validate_remote_meta(json: &str, expected_name: &str) -> Result<RemotePkgMeta, String> {
    let file = extract_json_str(json, "file")
        .ok_or_else(|| "registry response missing `file` field".to_string())?;
    let sha256 = extract_json_str(json, "sha256")
        .ok_or_else(|| "registry response missing `sha256` field".to_string())?;
    let download_url = extract_json_str(json, "download_url")
        .ok_or_else(|| "registry response missing `download_url` field".to_string())?;
    let version = extract_json_str(json, "version").unwrap_or_else(|| "0.1.0".to_string());

    if !file.starts_with("specs/") || file.contains("..") || file.contains('\\') {
        return Err(format!("unsafe package file path `{file}` in registry metadata"));
    }
    let file_path = Path::new(&file);
    let stem = file_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem != expected_name {
        return Err(format!("registry metadata mismatch: requested `{expected_name}`, got `{stem}`"));
    }
    let raw_ext = file_path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let ext = validate_ext(raw_ext).map_err(|e| e.to_string())?;

    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid SHA-256 digest in registry metadata".to_string());
    }
    if !download_url.starts_with(ALLOWED_RAW_PREFIX)
        || !download_url.ends_with(&file)
        || download_url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("untrusted download_url `{download_url}` rejected"));
    }
    Ok(RemotePkgMeta {
        version,
        file,
        ext,
        sha256: sha256.to_ascii_lowercase(),
        download_url,
    })
}

fn registry_base_url() -> Result<String, String> {
    let raw = env::var("WIMP_REGISTRY_URL").unwrap_or_else(|_| DEFAULT_REGISTRY_URL.to_string());
    let trimmed = raw.trim_end_matches('/').to_string();
    if !trimmed.starts_with("https://")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("WIMP_REGISTRY_URL must be a valid https:// URL".to_string());
    }
    Ok(trimmed)
}

fn https_get(url: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") || url.starts_with('-') || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("refusing non-HTTPS or unsafe URL `{url}`"));
    }
    let out = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--",
            url,
        ])
        .output()
        .map_err(|e| format!("failed invoking `curl` for HTTPS fetch: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("HTTPS fetch failed for {url}: {}", stderr.trim()));
    }
    if out.stdout.len() > MAX_PKG_BYTES {
        return Err(format!("downloaded payload exceeds limit ({MAX_PKG_BYTES} bytes)"));
    }
    Ok(out.stdout)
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
        .filter(|p| matches!(p.extension().and_then(|s| s.to_str()), Some("wimp" | "wsec")))
        .collect();
    entries.sort();

    let mut pkgs = Vec::new();
    for path in &entries {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("wsec");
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
        "{{\n  \"registry\": \"wimp-static-v1\",\n  \"base_url\": \"{ALLOWED_RAW_PREFIX}main/\",\n  \"install_scripts\": \"forbidden\",\n  \"packages\": [\n{}\n  ]\n}}\n",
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
        eprintln!("usage: wimp pkg <init|index|search|add|verify|list|audit> ...");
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
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nlicense = \"MIT OR Apache-2.0\"\ninstall_scripts = false\n\n[dependencies]\n# Managed in wimp.lock via `wimp pkg add <name|path.wsec|path.wimp>`\n"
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
                eprintln!("usage: wimp pkg index <specs_dir> <out_index.json>");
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
        "search" => {
            let base = match registry_base_url() {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("registry error: {e}");
                    return 1;
                }
            };
            let url = if let Some(q) = args.get(1) {
                if !q.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
                    eprintln!("error: search query must match [a-z0-9_-]*");
                    return 1;
                }
                format!("{base}/packages?q={q}")
            } else {
                format!("{base}/packages")
            };
            match https_get(&url) {
                Ok(bytes) => {
                    print!("{}", String::from_utf8_lossy(&bytes));
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "add" => {
            if args.len() < 2 {
                eprintln!("usage: wimp pkg add <name|path.wsec|path.wimp> [--allow-exec] [--allow-unsafe] [--allow-ffi] [--allow-reveal] [--pin-sha256 <hex>]");
                return 2;
            }
            let target = &args[1];
            let local_path = Path::new(target);

            let (stem, ext, version, bytes, source_label, expected_registry_sha) = if local_path.is_file() {
                let s = local_path.file_stem().and_then(|x| x.to_str()).unwrap_or("").to_owned();
                if let Err(e) = validate_pkg_name(&s) {
                    eprintln!("error: {e}");
                    return 1;
                }
                let raw_ext = local_path.extension().and_then(|x| x.to_str()).unwrap_or("");
                let e = match validate_ext(raw_ext) {
                    Ok(v) => v,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        return 1;
                    }
                };
                let b = match fs::read(local_path) {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("read error: {err}");
                        return 1;
                    }
                };
                (s, e, "0.1.0".to_string(), b, "local".to_string(), None)
            } else {
                if let Err(e) = validate_pkg_name(target) {
                    eprintln!("error: `{target}` is not an existing local file and not a valid remote package name ({e})");
                    return 1;
                }
                let base = match registry_base_url() {
                    Ok(u) => u,
                    Err(e) => {
                        eprintln!("registry error: {e}");
                        return 1;
                    }
                };
                let meta_url = format!("{base}/packages/{target}");
                let meta_bytes = match https_get(&meta_url) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("remote lookup failed for `{target}`: {e}");
                        return 1;
                    }
                };
                let meta_text = match String::from_utf8(meta_bytes) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("registry UTF-8 error: {e}");
                        return 1;
                    }
                };
                let meta = match parse_and_validate_remote_meta(&meta_text, target) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("registry metadata rejected: {e}");
                        return 1;
                    }
                };
                let pkg_bytes = match https_get(&meta.download_url) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("remote download failed for `{target}`: {e}");
                        return 1;
                    }
                };
                (
                    target.to_owned(),
                    meta.ext,
                    meta.version,
                    pkg_bytes,
                    meta.download_url,
                    Some(meta.sha256),
                )
            };

            let digest = sha256_hex(&bytes);
            if let Some(ref reg_sha) = expected_registry_sha {
                if !digest.eq_ignore_ascii_case(reg_sha) {
                    eprintln!("BLOCKED: remote SHA-256 mismatch for `{stem}` (registry={reg_sha}, downloaded={digest})");
                    return 1;
                }
            }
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
            let res = check_source(&text, &format!("{stem}.{ext}"));
            if !res.is_ok() {
                for d in &res.diagnostics {
                    eprintln!("{}", d.format());
                }
                eprintln!("BLOCKED: package `{stem}.{ext}` failed static checks.");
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
                    "BLOCKED: `{stem}.{ext}` requires capabilities (reveal={reveal}, unsafe={unsf}, exec={exec}, ffi={ffi}). Re-run with explicit --allow-* flags after review."
                );
                return 1;
            }
            if let Err(e) = fs::create_dir_all("wimp_packages") {
                eprintln!("mkdir error: {e}");
                return 1;
            }
            let dest = PathBuf::from("wimp_packages").join(format!("{stem}.{ext}"));
            if let Err(e) = fs::write(&dest, &bytes) {
                eprintln!("write error: {e}");
                return 1;
            }
            let mut lock = load_lock(Path::new("wimp.lock"));
            lock.insert(stem.to_owned(), (version.clone(), digest.clone()));
            if let Err(e) = save_lock(Path::new("wimp.lock"), &lock) {
                eprintln!("{e}");
                return 1;
            }
            println!(
                "Installed `{stem}@{version}` -> {} sha256:{digest} (from {source_label}, 0 install scripts executed)",
                dest.display()
            );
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
                let Some(p) = find_installed_pkg(name) else {
                    eprintln!("FAIL {name}: missing wimp_packages/{name}.wsec or .wimp");
                    bad += 1;
                    continue;
                };
                match fs::read(&p) {
                    Ok(bytes) => {
                        let actual = sha256_hex(&bytes);
                        if actual != *expected {
                            eprintln!("FAIL {name}: hash mismatch (expected {expected}, got {actual})");
                            bad += 1;
                        } else {
                            println!("OK {} sha256:{actual}", p.display());
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL {}: unreadable ({e})", p.display());
                        bad += 1;
                    }
                }
            }
            if bad > 0 { 1 } else { 0 }
        }
        "list" => {
            let lock = load_lock(Path::new("wimp.lock"));
            for (name, (ver, digest)) in &lock {
                let ext = find_installed_pkg(name)
                    .and_then(|p| p.extension().and_then(|s| s.to_str()).map(str::to_owned))
                    .unwrap_or_else(|| "missing".to_string());
                println!("{name}.{ext}@{ver} sha256:{}", &digest[..12.min(digest.len())]);
            }
            0
        }
        "audit" => {
            let lock = load_lock(Path::new("wimp.lock"));
            let mut rows = Vec::new();
            for (name, (ver, digest)) in &lock {
                let Some(p) = find_installed_pkg(name) else { continue };
                let Ok(txt) = fs::read_to_string(&p) else { continue };
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or(name);
                let res = check_source(&txt, fname);
                let (reveal, unsf, exec, ffi) = cap_counts(&res);
                rows.push(format!(
                    "{{\"name\":\"{}\",\"file\":\"{}\",\"version\":\"{}\",\"sha256\":\"{}\",\"reveal\":{},\"unsafe\":{},\"exec\":{},\"ffi\":{}}}",
                    json_esc(name), json_esc(fname), json_esc(ver), digest, reveal, unsf, exec, ffi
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

    #[test]
    fn preserves_wsec_wimp_and_rejects_sec() {
        assert_eq!(validate_ext("wsec").unwrap(), "wsec");
        assert_eq!(validate_ext("wimp").unwrap(), "wimp");
        assert!(validate_ext("sec").is_err());
        assert!(validate_ext("exe").is_err());
    }

    #[test]
    fn validates_remote_registry_metadata() {
        let good = r#"{"name":"arp","version":"0.1.0","file":"specs/arp.wsec","sha256":"2ea6ec75c01dea916180c86e3ec4fb4a652fd3ec691bd8d7f5662609f2b3ece6","download_url":"https://raw.githubusercontent.com/DheelepN/wimp/main/specs/arp.wsec"}"#;
        let m = parse_and_validate_remote_meta(good, "arp").unwrap();
        assert_eq!(m.ext, "wsec");
        assert_eq!(m.version, "0.1.0");

        let bad_host = good.replace("raw.githubusercontent.com/DheelepN/wimp", "evil.example.com/wimp");
        assert!(parse_and_validate_remote_meta(&bad_host, "arp").is_err());

        let bad_ext = good.replace("arp.wsec", "arp.sec");
        assert!(parse_and_validate_remote_meta(&bad_ext, "arp").is_err());

        let bad_trav = good.replace("specs/arp.wsec", "specs/../arp.wsec");
        assert!(parse_and_validate_remote_meta(&bad_trav, "arp").is_err());
    }
}
