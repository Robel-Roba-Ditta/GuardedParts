# GuardedParts Security Verification & Regression Suite (`tests/audit/`)

Run against a running local Docker Compose stack (`https://localhost:8443` and `http://localhost:8025`) with `NODE_EXTRA_CA_CERTS=certs/ca.crt`.

| File | Description |
|---|---|
| `lib.mjs` | Shared HTTP/TLS client, Mailpit API helper, Docker DB query helper, and TOTP signer (`NODE_EXTRA_CA_CERTS=certs/ca.crt`). |
| `run_regression.ps1` | PowerShell runner executing header check, `phase2_app_checks.mjs`, `phase2_browser_checks.mjs`, `smoke_roles.mjs`, and `phase2_infra_checks.mjs`. |
| `phase2_app_checks.mjs` | Live 13-check application security suite (TLS, auth/cookies/CSRF, RBAC/SoD, SQLi/XSS/uploads, audit integrity, offsite restore). |
| `phase2_browser_checks.mjs` | Live 3-check headless Chrome verification (storage hygiene, XSS neutralization, Auditor log integrity UI). |
| `phase2_infra_checks.mjs` | Live 9-check infrastructure suite (DB PII/Argon2 encryption, `gp_app`/triggers, tamper test, `mask.sql`, S3 Object Lock, mTLS, ports, 500 handling, rate limits). |
| `smoke_roles.mjs` | Verifies TOTP login and role permissions across all 6 seeded demo accounts. |
| `test_stage1_1_mfa_reset.mjs` | Verifies email MFA recovery resets `totpLastStep: 0` so immediate re-enrollment works. |
| `test_stage1_2_password_limit.mjs` | Verifies password policy validation runs before credential failure rate limiting on `PUT /api/account/password`. |
| `test_stage1_3_login_oracle.mjs` | Verifies uniform `401` responses and timing behavior across invalid password, disabled, and unverified login states. |
| `test_stage1_4_reg_enum.mjs` | Verifies registration collisions return identical responses without mailing attacker-supplied addresses. |
| `test_stage1_5_validation.mjs` | Verifies strict Zod validation on WebAuthn passkey payloads and `GET /api/reports/stock.csv?kind=`. |
| `test_stage1_6_readme.mjs` | Verifies unit test execution from clean state via `npm test` (`pretest` Prisma generation) and README test instructions. |
| `test_stage1_7_second_auditor.mjs` | Verifies seeded secondary Security Auditor account (`rahel.auditor`) and break-glass documentation. |
| `test_stage2_1_containers.mjs` | Verifies non-root UIDs, `no-new-privileges`, `cap_drop`, and `read_only` hardening across running containers. |
| `test_stage2_2_corp_header.mjs` | Verifies `Cross-Origin-Resource-Policy: same-origin` and `Cross-Origin-Opener-Policy: same-origin` edge headers. |
| `test_stage2_3_s3_lifecycle.mjs` | Verifies S3 offsite lifecycle expiration rules enforce `max(31, BACKUP_KEEP_DAYS)` days safely beyond 30-day Object Lock. |
| `test_stage2_4_audit.mjs` | Verifies `npm audit` cleanly reports zero high/critical/moderate vulnerabilities across packages. |
| `test_stage2_5_scanners.mjs` | Executes `bash tests/ops.sh --scans` and verifies unit tests, `npm audit`, Semgrep SAST, and Gitleaks outputs. |
| `test_stage3_docs.mjs` | Verifies cross-document consistency across `backup-and-recovery.md`, `requirement-mapping.md`, `pentest-report.md`, and `risk-register.md`. |
| `test_stage4_1_hibp_offline.mjs` | Verifies bundled 101k breached-password fallback check on an isolated offline API network. |
| `test_stage4_2_rate_limit_ip.mjs` | Verifies trusted-proxy CIDR checking, `X-Forwarded-For` anti-spoofing, and per-account rate-limit isolation. |
| `test_stage4_3_csp.mjs` | Verifies zero `'unsafe-inline'` directives in CSP (`style-src 'self'`) with zero browser console CSP violations. |
| `test_stage4_4_captcha_hardening.mjs` | Verifies registration anti-bot challenge metadata, honeypot blocking, minimum submit timing, and fallback notice. |
| `test_stage5_2_webauthn.mjs` | Verifies end-to-end WebAuthn passkey registration, passkey sign-in, TOTP fallback, and `@StepUp()` removal via Chrome CDP. |
| `test_stage6_1_offsite_tls.mjs` | Verifies TLSv1.3 HTTPS-only offsite SeaweedFS backup connectivity and plain HTTP refusal. |
| `test_stage6_2_alert_routing.mjs` | Verifies severity alert routing, signed HMAC webhook dispatch, and timed escalation behavior. |
| `test_stage6_3_dast_ci.mjs` | Verifies `.github/workflows/ci.yml` structure and OWASP ZAP baseline/active scan artifact integrity. |
| `test_stage6_4_centralized_logging.mjs` | Verifies live Grafana Loki ingestion, Grafana API auth enforcement, dashboard provisioning, and alert rules. |
| `test_stage6_5_redundancy.mjs` | Verifies zero-downtime `web`/`api` replica failover under traffic and measures encrypted offsite restore duration. |
| `test_stage6_6_encryption.mjs` | Verifies AES-256-GCM encryption at rest on `Session.csrf`, `Session.challenge`, and `Session.userAgent`. |
| `test_stage7_docs.mjs` | Verifies Stage 7 human-action templates, Ethiopian legal citations/caveats, and 85-row audit tally math. |
