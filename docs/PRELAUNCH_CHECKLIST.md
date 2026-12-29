# Pre-Launch Checklist (Manual Steps Before Flipping Public)

Everything below is local-only until **you** choose the permanent name, GitHub host, and confirm pushing public.

## 1. Lock Permanent Identity (`WIMP` — Wire Integrity & Memory-safe Programming)
- [x] Selected **`WIMP` — Wire Integrity & Memory-safe Programming** (renamed off `seclang` to avoid ModSecurity `SecLang` collision; lead with full form in all outreach emails).
- [ ] Run trademark check (IP India / USPTO / EUIPO / WIPO) for `WIMP` in software Class 9/42 before buying a standalone domain.
- [ ] Rename internal `seclang/` / `seclang-rs/` crates (`wimp-lang`, `wimp-runtime`, `wimp` CLI) before publishing to `crates.io` / `PyPI`.
- [ ] Update copyright owner line in `LICENSE-MIT` and `CITATION.cff` if desired (personal legal name vs org).
- [ ] Create a neutral **GitHub Organization** (`github.com/wimp-lang/...` or chosen org) rather than personal-account-only URL if planning enterprise outreach.

## 2. Initialize & Push Repository (ONLY when ready)
```bash
cd seclang
git init -b main
# Confirm .gitignore excludes secrets, aws_state.json, wave_tracker.csv, suppression_list.csv
git status
git add .
git commit -s -m "chore: initial public alpha release (MIT OR Apache-2.0)"
# git remote add origin https://github.com/<ORG>/<REPO>.git
# git push -u origin main
```

## 3. Configure GitHub Security & Free Tier Supply Chain (`$0`)
- [ ] **Settings → Security → Private Vulnerability Reporting:** Enable.
- [ ] **Settings → Branches → Branch protection (`main`):** Require PR review + CI checks (`test`, `c-and-rust-abi`, `rust-workspace`, `scorecard`).
- [ ] Install **DCO** GitHub App (enforces `Signed-off-by:` on PRs).
- [ ] **Settings → Pages → Source:** GitHub Actions (uses `.github/workflows/pages.yml`).
- [ ] **Optional `wimp.dheelep.page` subdomain:** In **Cloudflare** (`jessica.ns.cloudflare.com` / `leif.ns.cloudflare.com`, **personal** account — NOT Name.com!), add a `CNAME` record (`Name: wimp`, `Target: <ORG>.github.io`, **Proxy status: `DNS only` grey cloud** initially), then set Custom Domain = `wimp.dheelep.page` in Pages Settings and enable **Enforce HTTPS**. *(Switch to a dedicated neutral domain later with 301 redirect before Wave 1–3 outreach.)*
- [ ] Confirm `rust-workspace` CI job passes (`libclang-rt-dev` vs `libclang-rt-18-dev` on Ubuntu 24.04).
- [ ] Tag release `v0.2.0-alpha.1` and connect GitHub repo to **Zenodo** to mint your DOI.

## 4. Start Free Support / Audit / Adoption Loop
- [ ] Send scoped community beta post (`outreach/templates/03_community_beta_post.md`).
- [ ] Contact 5–10 university security/PL/LangSec labs (`outreach/templates/01_university_lab_audit_pitch.md`).
- [ ] Draft & submit NLnet grant proposal (`outreach/templates/02_nlnet_grant_outline.md`).
- [ ] Land 2–3 real external OSS integrations + recruit ≥1 co-maintainer.
- [ ] Apply to Google OSS-Fuzz + OSTIF / Alpha-Omega once adoption qualifies.
- [ ] Register dedicated outreach domain + warm SPF/DKIM/DMARC → run compliant `50 → 150 → 300+` waves.
