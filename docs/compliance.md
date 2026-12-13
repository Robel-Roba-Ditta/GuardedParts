# Compliance and governance

## Applicable law

> [!CAUTION]
> **Verification Status (`8-1` Partial — `REQUIRES HUMAN ACTION`):** Official government portal URLs and proclamation publication records below were verified against publicly accessible pages of the Ethiopian Communications Authority (`https://eca.et`), INSA (`https://insa.gov.et` / `https://ethiocert.insa.gov.et`), and the Ministry of Justice (`https://www.justice.gov.et`), together with legal commentary citing the *Federal Negarit Gazette*. Direct line-by-line inspection of the official *Federal Negarit Gazette* PDF texts for both proclamations has **not** been completed in this repository; specific statutory article citations and applicability clauses not read verbatim in official Gazette PDFs are explicitly marked **`UNVERIFIED, check against the official Gazette`** below. This summary is not formal legal advice.

| Law & Official Reference | Verified Publication Metadata | Summary Claims & Gazette Verification Status | How GuardedParts Responds |
|---|---|---|---|
| **Personal Data Protection Proclamation No. 1321/2024**<br>Regulator: **Ethiopian Communications Authority (ECA)** (`https://eca.et`)<br>Ministry reference: `https://www.justice.gov.et` | Published in the *Federal Negarit Gazette* on **24 July 2024**; designates the Ethiopian Communications Authority as data protection regulator. | Secondary legal summaries cite lawful & minimal collection, security safeguards, storage limitation, data subject rights (access, rectification, erasure, restriction, portability), data localization conditions, and breach notification within 72 hours. **Exact Gazette article numbers, statutory thresholds, exemptions, and effective/transitional dates: `UNVERIFIED, check against the official Gazette`.** | Registration collects minimal fields (`username`, `email`, `fullName`, `password`); Argon2id + AES-256-GCM encryption + RBAC + MFA; configurable retention; users edit profile and erasure/retention policies exist in `data-classification.md`; breach notification workflow documented in `incident-response.md`. |
| **Computer Crime Proclamation No. 958/2016**<br>Cyber/regulatory portals: **INSA** (`https://insa.gov.et`), **Ethio-CERT** (`https://ethiocert.insa.gov.et`), **Ministry of Justice** (`https://www.justice.gov.et`) | Published in the *Federal Negarit Gazette* on **7 July 2016** (Year 22, No. 83). Listed among official Ethiopian cyber/legal frameworks on INSA and Ministry of Justice resources. | **Article 24 (`Retention of Computer Data`)** read with **Article 2(5)** (`traffic data`) mandates that **service providers** retain computer traffic data for **one (1) year** confidentially unless ordered otherwise by a court. **Legal applicability of service-provider retention duties to a private/internal spare-parts warehouse system, as well as exact wording of incident-reporting/investigation articles: `UNVERIFIED, check against the official Gazette`.** | Encrypted, SHA-256 hash-chained audit logs retained for 365 days in DB and Grafana Loki (`365d` retention); external reporting guidance to INSA/Ethio-CERT and police documented in `incident-response.md`. |

### Legal Verification Checklist (`REQUIRES HUMAN ACTION`)
1. Download the official *Federal Negarit Gazette* PDFs for **Proclamation No. 1321/2024** (via `https://eca.et` / `https://www.justice.gov.et`) and **Proclamation No. 958/2016** (via `https://insa.gov.et` / `https://www.justice.gov.et`).
2. Verify exact article numbers for breach notification timelines, lawful basis, cross-border/localization rules, and data-subject erasure under Proclamation No. 1321/2024.
3. Confirm with legal counsel whether GuardedParts triggers service-provider obligations under Proclamation No. 958/2016 Article 24 or strictly organizational cybercrime cooperation duties, then remove `UNVERIFIED, check against the official Gazette` tags once checked.

Standards followed (voluntary): OWASP ASVS and OWASP Top 10.

## Policies

- Security policy and acceptable use: `security-policy.md`
- Access control: `access-control.md`
- Data classification and retention: `data-classification.md`

## Security reviews and audits

| Activity | How often | Owner | Evidence |
|---|---|---|---|
| Review open alerts | Daily | Auditor | Alerts page |
| Verify audit log integrity | Weekly | Auditor | `logs.verified` entry |
| Restore test (automatic) | Weekly | Administrator | Backups page |
| Dependency and static scans | Every change and weekly | Developer | CI run |
| Access review | Quarterly | Auditor | `access.*` entries |
| Disaster recovery drill | Twice a year | Administrator | Drill record in `backup-and-recovery.md` |
| Penetration test | Before each major release | Tester | `pentest-report.md` |
| Policy and risk register review | Yearly | Auditor and management | Signed minutes |

## Periodic Security Review Minutes Template (`REQUIRES HUMAN ACTION` — 8-3)

**Instructions:** Hold the initial management & Security Auditor review meeting to walk through all open audit findings below. Record real attendees, actual decisions, owners, and due dates, then obtain real signatures. Do **not** fabricate meeting minutes or backdate signatures.

- **Review Date:** `____________________`
- **Chair / Facilitator (Security Auditor):** `____________________`
- **Attendees (Full Names & Roles):** `________________________________________`
- **Baseline Reference:** Branch `hardening` — `docs/audit-report.md`

### Pre-Filled First Review Agenda (From Security Hardening Audit)
1. **reCAPTCHA v3 Production Keys (`1.2-3`):** Confirm creation of domain-bound keys at `https://www.google.com/recaptcha/admin` (`localhost` / production hostname) and removal of test/PoW reliance in production `.env`.
2. **Registration Activation Live Proof (`1.2-2`):** Review live interactive browser verification or reCAPTCHA-test-key staging validation of full registration -> email activation -> login flow.
3. **External Off-Premise S3 / B2 / R2 Object-Lock Bucket (`3-3`):** Review provisioning of an off-host S3-compatible bucket (`OFFSITE_ENDPOINT`, credentials, Object Lock) to satisfy physical 3-2-1 separation beyond single-host SeaweedFS.
4. **Host BitLocker Verification (`4.4-1`):** Verify elevated administrator `manage-bde -status` output on host workstations/servers (non-elevated query returned Access Denied; WMI Shell status showed `1`).
5. **Human Peer Security Code Review (`5.1-2`):** Assign reviewer to complete the checklist and sign `docs/code-review.md` Review 2.
6. **Independent Penetration Test (`5.2-3`):** Decide whether an external tester will execute an independent pentest prior to release (current ZAP/audit scan is a self-assessment).
7. **GitHub Actions Remote CI Execution (`5.2-4`):** Confirm repository push to GitHub and verify green CI workflow (`semgrep`, `gitleaks`, `npm audit`, `jest`, `zap-baseline`).
8. **Incident Response Live Roster (`6.1-3`):** Replace demo contact placeholders in `docs/incident-response.md` with verified real staff names, phone numbers, and emails.
9. **Awareness Campaign & Simulated Phishing Launch (`6.3-2`):** Approve authorization, schedule, and non-punitive debrief rules for Q2/Q4 exercise in `docs/training.md`.
10. **Gazette Legal Verification (`8-1`):** Review official *Federal Negarit Gazette* PDFs of Proclamations No. 1321/2024 and No. 958/2016 and clear `UNVERIFIED, check against the official Gazette` tags above.
11. **Risk Register & Accepted Risks (`8-4`):** Review all Open/Accepted risks in `docs/risk-register.md` (`R6`, `R10`, `R14`, `R16`, `R20`–`R24`, etc.) and approve compensating controls or remediation deadlines.

### Decisions, Action Items & Sign-Off (`REQUIRES HUMAN ACTION`)
| Agenda # | Decision / Discussion Notes | Action Owner | Target Date | Status |
|---|---|---|---|---|
| 1 | | | | Open |
| 2 | | | | Open |
| 3 | | | | Open |
| 4 | | | | Open |
| 5 | | | | Open |
| 6 | | | | Open |
| 7 | | | | Open |
| 8 | | | | Open |
| 9 | | | | Open |
| 10 | | | | Open |
| 11 | | | | Open |

| Role | Full Name | Signature | Date |
|---|---|---|---|
| Security Auditor | | | |
| System Administrator | | | |
| Operations Management / Project Sponsor | | | |

## Risk tracking

See `risk-register.md`. New findings from scans, incidents or audits are added within one week with an owner and due date.

## Change management for security-relevant changes

Security-relevant means authentication, authorisation, cryptography, logging, backups, network exposure, dependencies or deployment settings.

1. **Request:** open a pull request describing the change, risk and rollback.
2. **Review:** a second person completes the security checklist in the pull request template. The author cannot approve their own change.
3. **Test:** CI must pass; run the end-to-end tests on staging.
4. **Approve:** the Security Auditor approves.
5. **Release:** `scripts/deploy.sh` (verified backup, deploy, health check, automatic rollback).
6. **Record:** the commit history is the record. The application raises a *configuration-change* alert when security settings differ from the last start.

Emergency fixes may be released with one reviewer and must get the full review within two working days.
