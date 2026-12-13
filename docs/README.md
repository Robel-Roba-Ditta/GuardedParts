# GuardedParts Documentation Index

This directory contains architecture specifications, security policies, governance records, test evidence, and the full 85-requirement traceability audit for GuardedParts.

## Architecture, API & Reports

- [API Specification](api.md) — All 57 endpoints, cookie/CSRF/step-up rules, rate limits, and permission gates.
- [Comprehensive Security Audit & Hardening Report](audit-report.md) — Executive BEFORE/AFTER summary (`59/85` -> `74/85`), bug fixes, and remaining human/external actions.
- [85-Requirement Traceability Matrix](requirement-mapping.md) — Detailed item-by-item mapping across Sections 1–6 & 8 (no Section 7 in specification).
- [Submission Report PDF](report.pdf) — Formatted 27-page academic report with architecture diagram, screenshots, and full matrix.
- [Interactive UI Wireframe Mockup](design/mockup.html) — Initial wireframe prototype covering login, MFA, dashboard, parts, and audit screens.
- [Roadmap & Planned Issues](ROADMAP.md) — Backlog of remaining external/governance items and future enhancements.
- [Assignment Requirements Schema](requirements.json) — Machine-readable list of all 85 course specification items.

## Security Governance & Operations Policies

- [Access Control & RBAC Policy](access-control.md) — Job roles, 18 granular permissions, separation of duties, quarterly reviews, and dual-Auditor break-glass procedure.
- [Information Security & Acceptable Use Policy](security-policy.md) — Organizational security baseline and acceptable use rules.
- [Data Classification, Encryption & Retention](data-classification.md) — Classification of all database columns (`Restricted`/`Confidential`/`Internal`/`Public`), key separation, and retention windows.
- [Backup, Recovery & Business Continuity](backup-and-recovery.md) — Daily full / hourly incremental backup design, `30d` Object Lock, measured RTO/RPO drills (`11 s`), failover architecture, and media sanitization.
- [Incident Response Plan](incident-response.md) — Severity tiers, webhook/SMTP/timer escalation paths, containment steps, and production roster template.
- [Security Awareness & Phishing Training](training.md) — User training content, quarterly awareness schedule, and simulated phishing exercise template.
- [Secure Development Standards](secure-development.md) — OWASP Top 10 / ASVS design alignment and secret management rules.
- [Security Code Review Record](code-review.md) — Automated audit summary and OWASP ASVS human peer review checklist template.
- [Penetration Testing & DAST Report](pentest-report.md) — Author/tool self-assessment, OWASP ZAP baseline (`60 PASS`), and Ajax active DAST (`114 PASS`, `0` High/Med/Low).
- [Compliance & Legal Governance](compliance.md) — Ethiopian Personal Data Protection Proclamation No. 1321/2024 & Computer Crime Proclamation No. 958/2016 mapping, change management, and review minutes template.
- [Risk Register](risk-register.md) — Tracked risks `R1`–`R23` with likelihood, impact, mitigations, owners, and review dates.

## Verification & Scan Artifacts

- [Release-Prep Stage 0 Baseline](test-results/baseline-before-release-prep.md) — Full baseline snapshot prior to public release cleanup.
- [Hardening Stage 0 Baseline](test-results/baseline-before-hardening.md) — Initial audit baseline snapshot (`cd95144`).
- [Static Scans Summary](test-results/static-scans.md) — Semgrep SAST, Gitleaks git-history scan, and `npm audit` summaries.
- [Ops Verification Matrix (`ops.tsv`)](test-results/ops.tsv) — Machine-readable PASS/FAIL results from `tests/ops.sh`.
- [OWASP ZAP Active DAST Report](test-results/zap-active-report.html) ([JSON](test-results/zap-active-report.json)) — Full Ajax Spider active scan across staging (`114 PASS`, `0` High/Med/Low).
- [OWASP ZAP Passive Baseline Report](test-results/zap-report.html) — Passive security header & content baseline across staging (`60 PASS`).
- [Audit & Regression Test Suite README](../tests/audit/README.md) — Guide to the 29 automated runtime & infrastructure security verification scripts.
