"""Collect S3 reports (if present), terminate tagged EC2 instances, delete temp SG, and delete S3 bucket."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

PROFILE = "seclang-bench"
REGION = "us-east-1"
OUT_DIR = Path(r"c:\Users\dheel\Documents\Phd\Research\seclang\benchmarks\aws_burst")
STATE_FILE = OUT_DIR / "aws_state.json"

SESSION = boto3.Session(profile_name=PROFILE, region_name=REGION)
S3 = SESSION.client("s3")
EC2 = SESSION.client("ec2")


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "status"
    state = json.loads(STATE_FILE.read_text())
    bucket = state["bucket"]
    sg_id = state.get("sg_id")
    insts = state.get("instances", [])
    iids = [x["instance_id"] for x in insts]

    if mode == "status":
        objs = S3.list_objects_v2(Bucket=bucket).get("Contents", [])
        keys = [o["Key"] for o in objs]
        print("S3:", bucket, keys)
        if iids:
            desc = EC2.describe_instances(InstanceIds=iids)
            for r in desc["Reservations"]:
                for ins in r["Instances"]:
                    print(f"EC2 {ins['InstanceId']} ({ins['InstanceType']}): {ins['State']['Name']}")
        return

    if mode == "console":
        for x in insts:
            out = EC2.get_console_output(InstanceId=x["instance_id"], Latest=True).get("Output", "")
            print(f"=== CONSOLE {x['label']} ({x['instance_id']}) ===\n{out[-2000:]}")
        return

    if mode == "collect_and_teardown":
        # 1. Download any finished reports
        objs = S3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for o in objs:
            k = o["Key"]
            if k.startswith("report_") and k.endswith(".json"):
                dst = OUT_DIR / k
                S3.download_file(bucket, k, str(dst))
                print(f"DOWNLOADED: {dst} ({dst.stat().st_size} bytes)")

        # 2. Terminate instances
        if iids:
            print("TERMINATING:", iids)
            EC2.terminate_instances(InstanceIds=iids)
            for _ in range(30):
                desc = EC2.describe_instances(InstanceIds=iids)
                states = [ins["State"]["Name"] for r in desc["Reservations"] for ins in r["Instances"]]
                print("  states:", states)
                if all(s == "terminated" for s in states):
                    break
                time.sleep(5)

        # 3. Delete temporary SG
        if sg_id:
            for attempt in range(10):
                try:
                    EC2.delete_security_group(GroupId=sg_id)
                    print("DELETED SG:", sg_id)
                    break
                except ClientError as exc:
                    if attempt == 9:
                        print("WARN SG DELETE:", exc)
                    else:
                        time.sleep(4)

        # 4. Empty & delete S3 bucket
        objs = S3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if objs:
            S3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
        S3.delete_bucket(Bucket=bucket)
        print("DELETED BUCKET:", bucket)

        # 5. Confirm 0 running tagged instances
        rem = EC2.describe_instances(
            Filters=[
                {"Name": "tag:Project", "Values": ["seclang-bench"]},
                {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
            ]
        )["Reservations"]
        rem_ids = [i["InstanceId"] for r in rem for i in r["Instances"]]
        print("REMAINING_RUNNING_TAGGED:", rem_ids)
        return

    raise SystemExit(f"unknown mode {mode}")


if __name__ == "__main__":
    main()
