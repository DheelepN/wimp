# AWS Setup Steps (Least-Privilege `$10` Benchmark & Fuzz Burst)

Use this **only after** finishing local PC + WSL2 + Kaggle work. Goal: run clean `x86_64` + `aarch64` (Graviton) benchmarks and a multi-core `cargo-fuzz` (`ASan`/`UBSan`/`MSan`/`TSan`) burst, then **terminate everything immediately** so total spend stays under `$10`.

## Step 1 — Set a hard `$10` billing alarm FIRST
1. Sign in to AWS Console as root (or billing admin) → **Billing and Cost Management** → **Budgets** → **Create budget**.
2. Choose **Cost budget** → set monthly amount to **`$10.00`**.
3. Add alerts at **50% (`$5`)**, **80% (`$8`)**, and **100% (`$10`)** emailed to your address.
   *(Note: AWS Budgets alerts do not auto-stop EC2 instances—always terminate manually or via `shutdown -h +120` + instance-initiated shutdown behavior = `terminate`!)*

## Step 2 — Create the least-privilege IAM policy (no manual bucket needed)
No database is needed for this `$10` benchmark + fuzz burst. The updated policy lets me create and clean up a private S3 bucket named `seclang-bench-*` automatically (with Block Public Access enabled), while leaving all your other buckets untouched.

1. IAM → **Policies** → **Create policy** → **JSON** tab.
2. Paste the contents of [`docs/aws_iam_policy_level45.json`](aws_iam_policy_level45.json).
3. Notice what it allows and blocks:
   - **Allows:** read-only EC2 discovery, scoped key pair/SG setup, launching **only** `t3.medium/large`, `c6i.large/xlarge/2xlarge`, or `c7g.large/xlarge/2xlarge` (ARM64 Graviton), terminating **only** instances tagged `Project=seclang-bench`, and creating/using/deleting **only** `seclang-bench-*` S3 buckets.
   - **Explicitly Denies:** `iam:*`, `organizations:*`, `account:*`, `budgets:*`, `aws-portal:*`, `route53:*`, `kms:*`, deleting CloudTrail.
4. Name it `SeclangBenchFuzzMinimal` → **Create policy**.

## Step 3 — Create a temporary IAM user
1. IAM → **Users** → **Create user** → name: `seclang-bench-runner`.
2. **Do NOT** enable AWS Management Console access (CLI/API only).
3. **Attach policies directly** → select `SeclangBenchFuzzMinimal` → **Create user**.

## Step 4 — Create and configure the access key (DO NOT paste keys into chat!)
1. Open `seclang-bench-runner` → **Security credentials** → **Create access key** → choose **Command Line Interface (CLI)**.
2. On your local machine (PowerShell or WSL2), configure a **named profile** — never paste the Secret Access Key into this chat or commit it to git:
   ```bash
   aws configure --profile seclang-bench
   # Region: e.g. us-east-1
   # Output: json
   ```
3. Verify it works and is restricted (this command should succeed, and `aws iam list-users --profile seclang-bench` should return `AccessDenied`):
   ```bash
   aws ec2 describe-regions --profile seclang-bench --query "Regions[].RegionName" --output table
   ```
4. Once ready, tell me **"profile `seclang-bench` is ready in `<region>`"** so I can run the scoped benchmark/fuzz burst without ever seeing your raw key!

## Step 5 — Immediate teardown after the burst
1. Verify **0 running instances** tagged `Project=seclang-bench`.
2. Delete the key pair, security group, and temporary bucket contents if unused.
3. IAM → **Users** → `seclang-bench-runner` → **Security credentials** → **Deactivate & Delete** the access key, then **Delete user**.
