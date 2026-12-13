# GuardedParts Roadmap & Planned GitHub Issues

Future production enhancements and open operational governance tasks identified during the security audit ([`audit-report.md`](audit-report.md) and [`risk-register.md`](risk-register.md)).

## Ready GitHub Issue Drafts

### 1. External Object-Locked S3 Storage (`OFFSITE_*` Configuration)
- **Spec ID:** `3-3` (High)
- **Summary:** Configure an external Object-Locked S3-compatible bucket (Backblaze B2, AWS S3, or Cloudflare R2) via `OFFSITE_ENDPOINT`, `OFFSITE_BUCKET`, `OFFSITE_REGION`, `OFFSITE_KEY`, `OFFSITE_SECRET`, and `OFFSITE_CA_FILE=` so the backup worker writes off-host immutable copies.

### 2. Provision Production Google reCAPTCHA v3 Keys & Live Email Verification Check
- **Spec ID:** `1.2-3`, `1.2-2` (High / Medium-High)
- **Summary:** Register production domain keys at Google reCAPTCHA v3 admin (local domain / Vercel origin), configure `RECAPTCHA_SITE_KEY` / `RECAPTCHA_SECRET` / `RECAPTCHA_MIN_SCORE`, and verify end-to-end activation via SMTP.

### 3. Hosted Demo Durable File Uploads (S3 / R2 Attachment Backend)
- **Spec ID:** Architecture enhancement for cloud demo
- **Summary:** Support storing encrypted spare-part datasheets in external S3-compatible object storage when `UPLOAD_DIR` is ephemeral on container PaaS hosts (such as Render Free tier).

### 4. Enforce Mandatory Hardware/Platform WebAuthn for Privileged Roles (`R2`)
- **Spec ID:** Accepted risk `R2` enhancement
- **Summary:** Add configurable policy requiring at least one registered phishing-resistant WebAuthn passkey for `ADMIN` and `AUDITOR` logins rather than relying on TOTP alone.

### 5. Operations Governance & Pre-Production Sign-Off Tasks
- **Spec IDs:** `5.1-2`, `5.2-3`, `5.2-4`, `6.1-3`, `6.3-2`, `8-1`, `8-3`, `8-5`
- **Checklist:**
  - Complete independent peer security review in [`code-review.md`](code-review.md)
  - Populate live staff emergency roster in [`incident-response.md`](incident-response.md)
  - Verify official *Federal Negarit Gazette* PDF article texts in [`compliance.md`](compliance.md)
  - Conduct real staff security awareness & simulated phishing exercise ([`training.md`](training.md)) and record signed review minutes
  - Execute independent external penetration test ([`pentest-report.md`](pentest-report.md))
