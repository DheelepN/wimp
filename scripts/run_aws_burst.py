"""Orchestrate a minimal, self-terminating AWS x86_64 (c6i.xlarge) + ARM64 Graviton3 (c7g.xlarge)
benchmark + 1-billion-iteration cumulative fuzz burst using `--profile seclang-bench`.

Security properties:
- Zero inbound ports (no SSH key or SG ingress needed).
- Zero AWS credentials placed on EC2 instances (1-hour boto3 pre-signed S3 GET/PUT URLs only).
- Private S3 bucket (`seclang-bench-<hex>`) with Block All Public Access ON.
- IMDSv2 required, gp3 20 GB DeleteOnTermination=true, Project=seclang-bench tags.
- `InstanceInitiatedShutdownBehavior=terminate` + `shutdown -h +30` failsafe.
"""

from __future__ import annotations

import ast
import json
import secrets
import sys
import tarfile
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

PROFILE = "seclang-bench"
REGION = "us-east-1"
ROOT = Path(r"c:\Users\dheel\Documents\Phd\Research\seclang")
OUT_DIR = ROOT / "benchmarks" / "aws_burst"
OUT_DIR.mkdir(parents=True, exist_ok=True)
STATE_FILE = OUT_DIR / "aws_state.json"

USER_DATA_TEMPLATE = r"""#!/usr/bin/env bash
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
shutdown -h +30 "seclang auto-termination failsafe" || true

mkdir -p /tmp/seclang_job
cd /tmp/seclang_job
exec > /tmp/seclang_job/run.log 2>&1
echo "=== START __ARCH_LABEL__ $(date -u) ==="

export PUT_URL="__PUT_URL__"
upload_fallback() {
  if [ -f /tmp/seclang_job/report.json ]; then
    curl -sSf -X PUT -H "Content-Type: application/json" --upload-file /tmp/seclang_job/report.json "$PUT_URL" || true
  else
    python3 -c 'import json, pathlib; p=pathlib.Path("/tmp/seclang_job/run.log"); print(json.dumps({"error":"aborted_before_report","log_tail":p.read_text(errors="replace")[-3000:] if p.exists() else ""}))' > /tmp/seclang_job/report.json || true
    curl -sSf -X PUT -H "Content-Type: application/json" --upload-file /tmp/seclang_job/report.json "$PUT_URL" || true
  fi
}
trap 'upload_fallback; echo "=== EXIT __ARCH_LABEL__ $(date -u) ==="; shutdown -h now' EXIT

apt-get update -y
apt-get install -y --no-install-recommends build-essential gcc g++ clang python3 python3-dnspython z3 dnsutils curl ca-certificates tar gzip

curl -sSfL "__GET_URL__" -o payload.tar.gz
mkdir -p repo
tar -xzf payload.tar.gz -C repo
cd repo

export RUSTUP_HOME=/tmp/rustup
export CARGO_HOME=/tmp/cargo
export PATH="/tmp/cargo/bin:$PATH"
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --component clippy

export CARGO_TARGET_DIR=/tmp/seclang-target
export ARCH_LABEL="__ARCH_LABEL__"

python3 - << 'PY'
import json, os, platform, shutil, struct, subprocess, sys, tempfile, time
from pathlib import Path

arch_label = os.environ["ARCH_LABEL"]
repo = Path("/tmp/seclang_job/repo")
report = {
    "arch_label": arch_label,
    "machine": platform.machine(),
    "platform": platform.platform(),
    "python": sys.version.split()[0],
    "cpu_count": os.cpu_count(),
}

def sh(cmd, timeout=600):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(repo))
    return {"rc": p.returncode, "stdout": p.stdout[-3500:], "stderr": p.stderr[-1500:]}

def step(name, fn):
    t0 = time.monotonic()
    try:
        report[name] = fn()
    except Exception as exc:
        report[name] = {"error": f"{type(exc).__name__}: {exc}"}
    report.setdefault("timings_sec", {})[name] = round(time.monotonic() - t0, 3)

step("env", lambda: {
    "lscpu": sh(["lscpu"])["stdout"][:1200],
    "rustc": sh(["rustc", "--version"])["stdout"].strip(),
    "gcc": sh(["gcc", "--version"])["stdout"].splitlines()[0] if shutil.which("gcc") else None,
    "clang": sh(["clang", "--version"])["stdout"].splitlines()[0] if shutil.which("clang") else None,
    "z3": sh(["z3", "--version"])["stdout"].strip() if shutil.which("z3") else None,
    "dig": (sh(["dig", "-v"])["stdout"] + sh(["dig", "-v"])["stderr"]).strip() if shutil.which("dig") else None,
})

step("python_unittest", lambda: sh([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"]))
step("z3_14_proofs", lambda: sh([sys.executable, "proofs/all_kernels_z3.py"]))
step("cargo_test", lambda: sh(["cargo", "test", "--manifest-path", "seclang-rs/Cargo.toml", "--release"]))
step("cargo_clippy_deny", lambda: sh(["cargo", "clippy", "--manifest-path", "seclang-rs/Cargo.toml", "--all-targets", "--", "-D", "warnings"]))
step("cargo_build", lambda: sh(["cargo", "build", "--manifest-path", "seclang-rs/Cargo.toml", "--release", "--workspace"]))

def check_specs():
    ok = fail = 0
    bad = []
    for sf in sorted((repo / "specs").glob("*.sec")):
        r = sh(["/tmp/seclang-target/release/seclang", "check", str(sf)])
        if r["rc"] == 0:
            ok += 1
        else:
            fail += 1
            bad.append(sf.name)
    return {"passed": ok, "failed": fail, "bad": bad}
step("specs_rust_check", check_specs)

def rust_bench():
    r = sh(["/tmp/seclang-target/release/seclang", "bench"])
    return json.loads(r["stdout"]) if r["rc"] == 0 else r
step("rust_bench", rust_bench)

def rust_fuzz():
    r = sh(["/tmp/seclang-target/release/seclang", "fuzz", "500000000"], timeout=480)
    return json.loads(r["stdout"]) if r["rc"] == 0 else r
step("rust_fuzz_500m", rust_fuzz)

def abi_san():
    cd = sh(["rustc", "--edition=2021", "--crate-type=cdylib", "-O", "dist_rust/src/lib.rs", "-o", "/tmp/libseclang_gen.so"])
    c_p = Path("/tmp/test_abi.c")
    c_p.write_text('''#include <stdio.h>
#include <stdint.h>
#include "dist_c/seclang_gen.h"
int main(void) {
    const uint8_t ok[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    SecBuf out = {0,0,0};
    if (seclang_dns_validate_query(ok, sizeof(ok), 4096, &out) != 0) return 1;
    seclang_free_buf(out);
    const uint8_t loop[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,0xc0,0x0c,0,1,0,1};
    if (seclang_dns_validate_query(loop, sizeof(loop), 4096, &out) != -2) return 2;
    const uint8_t inj[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,13,'-','f','/','e','t','c','/','p','a','s','s','w','d',0,0,1,0,1};
    if (seclang_dns_validate_query(inj, sizeof(inj), 4096, &out) != -2) return 3;
    if (seclang_dns_validate_query(NULL, 0, 4096, &out) != -1) return 4;
    puts("ALL_C_ABI_OK");
    return 0;
}
''')
    cc = sh(["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(c_p), "-I.", "-L/tmp", "-lseclang_gen", "-Wl,-rpath,/tmp", "-o", "/tmp/test_abi_san"])
    rr = sh(["/tmp/test_abi_san"]) if cc["rc"] == 0 else cc
    return {"rustc_rc": cd["rc"], "clang_rc": cc["rc"], "run": rr}
step("clang_asan_ubsan_c_abi", abi_san)

def c11_bench():
    cf = Path("/tmp/dns_c_full.c")
    cf.write_text('''#define _POSIX_C_SOURCE 199309L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
static int dns_full(const uint8_t *m, size_t n, int64_t b) {
    if (n < 12 || n > 512) return -1;
    uint16_t qd = (uint16_t)((m[4] << 8) | m[5]);
    if (qd == 0) return -1;
    uint8_t bm[512]; memset(bm, 0, n);
    size_t p = 12, run = 12, w = 1;
    for (;;) {
        if (p >= n) return -1;
        uint8_t k = m[p] >> 6;
        if (k == 0) {
            uint8_t l = m[p] & 63; bm[p] = 1;
            if (l == 0) { b -= 1; return b < 0 ? -1 : (int)(p + 1); }
            if (p + 1 + l > n) return -1;
            w += l + 1; b -= l + 1;
            if (w > 255 || b < 0) return -1;
            p += 1 + l;
        } else if (k == 3) {
            if (p + 1 >= n) return -1;
            size_t o = (((size_t)(m[p] & 63)) << 8) | m[p + 1];
            if (o < 12 || o >= run || !bm[o]) return -1;
            p = run = o;
        } else return -1;
    }
}
int main(void) {
    const uint8_t pkt[] = {0x12,0x34,0x01,0x20,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    const int I = 10000000; volatile int s = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < I; i++) s += dns_full(pkt, sizeof(pkt), 4096);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double dt = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    printf("{\\"iters\\":%d,\\"pps\\":%.1f,\\"ns_per_op\\":%.2f,\\"sink\\":%d}\\n", I, I/dt, (dt/I)*1e9, s);
    return 0;
}
''')
    cc = sh(["gcc", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", str(cf), "-o", "/tmp/dns_c_full"])
    rr = sh(["/tmp/dns_c_full"]) if cc["rc"] == 0 else cc
    return json.loads(rr["stdout"]) if rr["rc"] == 0 else rr
step("c11_o3_full_dns", c11_bench)

def diff_and_triage():
    sys.path.insert(0, str(repo))
    sys.path.insert(0, str(repo / "seclang-rs/bindings/python"))
    from seclang_native import SeclangNative, SeclangNativeError
    from seclang.runtime import DnsMessage, Hostname, SecError, ConfinedPath
    import dns.message
    nat = SeclangNative("/tmp/seclang-target/release/libseclang_runtime.so")
    def enc(s): return bytes([len(s)]) + s
    corpus = [
        struct.pack("!HHHHHH", 1, 0x0120, 1, 0, 0, 0) + enc(b"example") + enc(b"com") + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 2, 0x0120, 1, 0, 0, 0) + enc(b"-f/etc/passwd") + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 3, 0x0120, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 4, 0x0120, 1, 0, 0, 0) + enc(b"a"*63)*3 + enc(b"d"*61) + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 5, 0x0120, 1, 0, 0, 0) + enc(b"a"*63)*3 + enc(b"d"*62) + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 6, 0x0120, 1, 0, 0, 0) + enc(b"a_b") + enc(b"com") + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 7, 0x0120, 1, 0, 0, 0) + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 8, 0x0120, 1, 0, 0, 0) + enc(b"xn--bcher-kva") + enc(b"example") + b"\x00\x00\x01\x00\x01",
        struct.pack("!HHHHHH", 9, 0x0120, 1, 0, 0, 0) + enc(b"example") + enc(b"com") + b"\x00\x00\x01\x00\x01\xff",
        b"\x01\x02",
    ]
    py_rs_match = 0
    dp_notes = []
    for i, pkt in enumerate(corpus):
        try: py_h = Hostname.parse(DnsMessage.parse(pkt).questions[0].labels).value; py_ok = True
        except (SecError, IndexError): py_h, py_ok = None, False
        try: rs_h = nat.validate_dns_query(pkt); rs_ok = True
        except SeclangNativeError: rs_h, rs_ok = None, False
        if py_ok == rs_ok and py_h == rs_h: py_rs_match += 1
        try: dp = dns.message.from_wire(pkt); dp_ok = True; dp_q = str(dp.question[0].name).rstrip(".") if dp.question else ""
        except Exception as e: dp_ok = False; dp_q = type(e).__name__
        if dp_ok != rs_ok:
            dp_notes.append({"case": i, "seclang_ok": rs_ok, "dnspython_ok": dp_ok, "dnspython": dp_q})
    with tempfile.TemporaryDirectory() as td:
        rp = Path(td); (rp / "ok.txt").write_bytes(b"ok"); os.symlink("/etc/passwd", rp / "evil")
        with ConfinedPath.parse("ok.txt").open_beneath(rp, "rb") as fh: assert fh.read() == b"ok"
        blocked = False
        try: ConfinedPath.parse("evil").open_beneath(rp, "rb")
        except (OSError, SecError): blocked = True
        def eth_udp(pl):
            udp = struct.pack("!HHHH", 1234, 53, 8+len(pl), 0) + pl
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(udp), 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
            return b"\xff"*6 + b"\x11"*6 + struct.pack("!H", 0x0800) + ip + udp
        def eth_tcp(pl):
            tcp = struct.pack("!HHIIBBHHH", 1234, 80, 1, 1, 0x50, 0x18, 4096, 0, 0) + pl
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(tcp), 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
            return b"\xff"*6 + b"\x11"*6 + struct.pack("!H", 0x0800) + ip + tcp
        p1 = eth_udp(corpus[0]); p2 = eth_udp(corpus[1]); p3 = eth_tcp(b"GET /bad\x1b[31m\xe2\x80\xae HTTP/1.1\r\nHost: a\r\n\r\n")
        pcap = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, p in enumerate((p1, p2, p3), 1):
            pcap.extend(struct.pack("<IIII", ts, 0, len(p), len(p)) + p)
        pp = rp / "t.pcap"; pp.write_bytes(pcap)
        tri = sh(["/tmp/seclang-target/release/seclang", "triage", str(pp)])
    return {"py_rs_exact": py_rs_match, "total": len(corpus), "dnspython_diff_notes": dp_notes, "linux_symlink_blocked": blocked, "triage_rc": tri["rc"], "triage_out": tri["stdout"].strip().splitlines()}
step("diff_parity_and_triage", diff_and_triage)

Path("/tmp/seclang_job/report.json").write_text(json.dumps(report, indent=2))
print("=== REPORT WRITTEN OK ===")
PY
"""


def get_latest_ubuntu_ami(ec2, arch: str) -> str:
    filt = f"ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-{arch}-server-*"
    resp = ec2.describe_images(
        Owners=["099720109477"],
        Filters=[
            {"Name": "name", "Values": [filt]},
            {"Name": "state", "Values": ["available"]},
        ],
    )
    imgs = sorted(resp["Images"], key=lambda x: x["CreationDate"])
    if not imgs:
        raise RuntimeError(f"No Ubuntu 24.04 AMI found for {arch}")
    return imgs[-1]["ImageId"]


def pack_payload(dest: Path) -> None:
    with tarfile.open(dest, mode="w:gz") as tf:
        for sub in ("seclang", "seclang-rs", "specs", "tests", "proofs", "dist_c", "dist_rust", "bridges"):
            p_sub = ROOT / sub
            if p_sub.exists():
                for p in sorted(p_sub.rglob("*")):
                    if p.is_file() and "__pycache__" not in p.parts and "target" not in p.parts:
                        tf.add(p, arcname=p.relative_to(ROOT).as_posix())


def make_user_data(arch_label: str, get_url: str, put_url: str) -> str:
    script = (
        USER_DATA_TEMPLATE
        .replace("__ARCH_LABEL__", arch_label)
        .replace("__GET_URL__", get_url)
        .replace("__PUT_URL__", put_url)
    )
    py_part = script.split("python3 - << 'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    ast.parse(py_part)
    raw_len = len(script.encode("utf-8"))
    if raw_len > 15500:
        raise RuntimeError(f"user-data too large: {raw_len} bytes (>15500 safety cap)")
    return script


def main() -> None:
    session = boto3.Session(profile_name=PROFILE, region_name=REGION)
    s3 = session.client("s3", config=Config(signature_version="s3v4"))
    ec2 = session.client("ec2")

    bucket = f"seclang-bench-{secrets.token_hex(6)}"
    sg_id = None
    instances: list[dict] = []
    state = {"bucket": bucket, "sg_id": None, "instances": instances}

    def save_state() -> None:
        STATE_FILE.write_text(json.dumps(state, indent=2))

    print(f"1. Creating private S3 bucket: {bucket}")
    s3.create_bucket(Bucket=bucket)
    save_state()
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    payload_path = OUT_DIR / "payload.tar.gz"
    pack_payload(payload_path)
    print(f"2. Uploading payload ({payload_path.stat().st_size} bytes)")
    s3.upload_file(str(payload_path), bucket, "payload.tar.gz")

    get_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": bucket, "Key": "payload.tar.gz"},
        ExpiresIn=3600,
    )

    vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
    if not vpcs:
        raise RuntimeError("No default VPC in us-east-1")
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]
    if not subnets:
        raise RuntimeError(f"No subnets in default VPC {vpc_id}")

    sg_name = f"seclang-bench-sg-{secrets.token_hex(4)}"
    print(f"3. Creating zero-ingress SG: {sg_name} in {vpc_id}")
    sg_resp = ec2.create_security_group(
        GroupName=sg_name,
        Description="Temporary zero-ingress SG for seclang dual-arch benchmark burst",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Project", "Value": "seclang-bench"}]}
        ],
    )
    sg_id = sg_resp["GroupId"]
    state["sg_id"] = sg_id
    save_state()

    jobs = [
        ("x86_64_c6i_xlarge", "amd64", "c6i.xlarge"),
        ("arm64_c7g_xlarge", "arm64", "c7g.xlarge"),
    ]
    for label, arch, itype in jobs:
        ami = get_latest_ubuntu_ami(ec2, arch)
        put_url = s3.generate_presigned_url(
            "put_object",
            Params={"Bucket": bucket, "Key": f"report_{label}.json", "ContentType": "application/json"},
            ExpiresIn=3600,
        )
        ud = make_user_data(label, get_url, put_url)
        print(f"4. Launching {label} ({itype}, {ami}, user-data={len(ud.encode('utf-8'))} B)")
        launched_id = None
        last_err = None
        for sn in subnets:
            try:
                resp = ec2.run_instances(
                    ImageId=ami,
                    InstanceType=itype,
                    MinCount=1,
                    MaxCount=1,
                    SubnetId=sn["SubnetId"],
                    SecurityGroupIds=[sg_id],
                    InstanceInitiatedShutdownBehavior="terminate",
                    MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
                    BlockDeviceMappings=[
                        {
                            "DeviceName": "/dev/sda1",
                            "Ebs": {"VolumeSize": 20, "VolumeType": "gp3", "DeleteOnTermination": True},
                        }
                    ],
                    TagSpecifications=[
                        {
                            "ResourceType": "instance",
                            "Tags": [
                                {"Key": "Project", "Value": "seclang-bench"},
                                {"Key": "Name", "Value": f"seclang-{label}"},
                            ],
                        }
                    ],
                    UserData=ud,
                )
                launched_id = resp["Instances"][0]["InstanceId"]
                print(f"   -> LAUNCHED {launched_id} in {sn['AvailabilityZone']} ({sn['SubnetId']})")
                instances.append({
                    "label": label,
                    "arch": arch,
                    "itype": itype,
                    "ami": ami,
                    "instance_id": launched_id,
                    "az": sn["AvailabilityZone"],
                    "report_key": f"report_{label}.json",
                })
                save_state()
                break
            except ClientError as exc:
                last_err = exc
                code = exc.response.get("Error", {}).get("Code", "")
                if code in ("Unsupported", "InsufficientInstanceCapacity"):
                    print(f"   (skip {sn['AvailabilityZone']}: {code})")
                    continue
                raise
        if not launched_id:
            raise RuntimeError(f"Could not launch {itype} in any default-VPC subnet: {last_err}")

    print("DONE LAUNCHING:", STATE_FILE)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
