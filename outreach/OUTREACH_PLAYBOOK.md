# Support, Audit & 500+ Company Outreach Playbook — WIMP (Wire Integrity & Memory-safe Programming)

> **Email branding rule:** Always spell out **`Wire Integrity & Memory-safe Programming (WIMP)`** in email subjects/openings so CISOs, grant reviewers, and academic labs immediately read the serious technical full form.
> **Private working directory.** `wave_tracker.csv` and `suppression_list.csv` are gitignored so contact data is never committed publicly. **Nothing has been sent.**

## Execution Order (Do NOT reverse this order!)

1. **Step 1 — Public Launch + Zenodo DOI** *(using `docs/PRELAUNCH_CHECKLIST.md`)*
   - Host alpha docs at `wimp.dheelep.page` (or `*.github.io`).
   - Confirm CI passes on GitHub Actions (`x86_64`, `aarch64`, Windows, macOS).
2. **Step 2 — Ask for Free Reviews & Audit Support**
   - Post `templates/03_community_beta_post.md` to Rust/AppSec/LangSec/CTF communities (`G7.3` ≥10 reviewers + recruit co-maintainer `G8.2`).
   - Email 5–10 relevant **university security / PL / LangSec labs** individually using `templates/01_university_lab_audit_pitch.md`.
   - Submit **1 grant proposal** (e.g., NLnet NGI0-class) using `templates/02_nlnet_grant_outline.md` *(verify current open call & eligibility first!)*.
   - Land **2–3 real external OSS drop-in integrations** (`G8.3`) before starting broad corporate outreach.
3. **Step 3 — Warm Dedicated Outreach Domain** *(NEVER use `dheelep.page` or personal Gmail!)*
   - Register `<finalname>.org` / `<finalname>.dev` (neutral project identity).
   - Set up SPF, DKIM, DMARC (`p=quarantine`→`reject`), mailbox warming (small daily volume ramping up over 2–4 weeks), real physical mailing address, instant unsubscribe, and global suppression check before every send.
4. **Step 4 — Recorded 500+ Companies Worldwide Waves (`G8.4`)**
   - **Wave 1 (`50` highest-fit teams):** DNS/firewall/proxy/SOC/DFIR/Rust-security vendors & OSS maintainers with a matching parser pain point. Personalized one-by-one using `templates/04_wave1_company_email.md`. Stop & measure: reply rate, bounce rate, spam complaints (**must stay `<1%`**).
   - **Wave 2 (`150` teams):** only after addressing Wave 1 technical objections, docs gaps, and packaging friction.
   - **Wave 3 (`300+` global NA/EU/APAC/LATAM):** segmented by language (`Python`, `Rust`, `C/Go`, `OT/ICS`).

## Compliance Checklist (Before Every Wave)
- Confirm applicable regional law (e.g., US **CAN-SPAM**, EU/UK **GDPR Art. 6(1)(f) + PECR**, Canada **CASL** — note CASL is strict opt-in for commercial emails! Consult counsel before sending).
- Valid non-deceptive `From:` and `Subject:` line.
- Real physical postal address in footer.
- Working one-click or reply `"unsubscribe"` opt-out honored permanently inside `suppression_list.csv`.
- **Never** buy scraped consumer lists, rotate sender domains to evade blocks, or send identical unsegmented blasts.

## Tracking
- Log every prospect in `outreach/wave_tracker.csv`.
- Before sending any follow-up or wave, remove every domain/email present in `outreach/suppression_list.csv`.
