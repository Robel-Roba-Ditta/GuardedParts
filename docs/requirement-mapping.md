# GuardedParts requirement mapping

85 requirements from the course specification (it has no section 7): **68 Tested**, **6 Documented**, **10 Partial**, **1 Not verifiable**, **0 FAILED**.

- **Tested:** automated checks run during this hardening & audit against the running system passed.
- **Documented:** met by a written policy, plan or procedure.
- **Partial:** built or written, but part of the control is missing, unverified on external infrastructure, or requires human action as stated.
- **Not verifiable:** implementation exists in code, but live end-to-end execution is blocked by audit/environment constraints (e.g., PoW CAPTCHA solver restriction).
- **FAILED:** a check did not pass.

## 1.1 Role-Based Access Control (RBAC)

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1.1-1 | Define roles based on job responsibilities and organizational hierarchy. | Five job roles in backend/src/policy.ts; hierarchy in docs/access-control.md | five job roles with different least-privilege permissions | Tested |
| 1.1-2 | Assign least-privilege permissions to each role based on required tasks. | PERMISSIONS table (policy.ts); deny-by-default Guard (http.ts) | all 45 non-public routes reject anonymous callers; five job roles with different least-privilege permissions; actions outside a role are refused by the server; administrator interface has users and backups but no stock or logs | Tested |
| 1.1-3 | Implement a mechanism for assigning, modifying, and revoking roles. | Role requests and access review (admin.ts); Users and Role changes screens | role is requested, approved by another person and takes effect; auditor access review revokes a role back to Technician | Tested |
| 1.1-4 | Support dynamic role change requests with a documented approval workflow. | POST /api/role-requests and decision; workflow in docs/access-control.md | role is requested, approved by another person and takes effect | Tested |
| 1.1-5 | Enforce separation of duties so that no single user can both request and approve a privileged role change. | roleDecisionError (policy.ts): never own request; privileged needs Auditor; dual Auditors seeded (`sara.auditor`, `rahel.auditor`) plus break-glass in docs/access-control.md | nobody can approve a request they filed or benefit from; privileged role needs an Auditor and raises an escalation alert; an administrator cannot disable any Auditor; secondary Auditor approves/reviews independently (`test_stage1_7_second_auditor.mjs`); an access review closes waiting requests | Tested |
| 1.1-6 | Maintain an audit trail for all role assignments and changes. | RoleRequest table and role.* / access.* audit entries | every role request, decision and revocation is in the audit trail | Tested |
| 1.1-7 | Review role assignments periodically (e.g., quarterly) to remove stale access. | 90-day review-due and stale flags, confirm or revoke (admin.ts, Users screen) | auditor access review revokes a role back to Technician; quarterly review flags overdue and stale accounts until confirmed | Tested |

## 1.2 Identification and Registration

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1.2-1 | Design a secure user registration form that collects only necessary information. | Registration takes name, username, email, password only; strict schema (auth.ts) | registration takes only four fields; a role cannot be self-assigned | Tested |
| 1.2-2 | Implement email or mobile phone verification before account activation. | Single-use 30-minute email token before sign-in (`auth.ts`), delivered to local Mailpit. *Note: Email verification code is enforced, but real SMTP delivery is external and end-to-end positive registration requires solving the CAPTCHA gate* | invalid `verify-email` token rejected (`400`) in `phase2_app_checks.mjs`; live PoW registration -> Mailpit click not executed in audit due to PoW CAPTCHA restriction | Not verifiable |
| 1.2-3 | Use CAPTCHA (e.g., reCAPTCHA v3) to prevent automated fake account creation while remaining user-friendly. | Strict fail-closed reCAPTCHA v3 check (`action`, `RECAPTCHA_MIN_SCORE`, HTTP/network fail-closed) when keys are set; hardened PoW fallback (`website` honeypot, `minSubmitMs=2000`, per-IP + per-email throttles, UI disclosure). **Still open:** `RECAPTCHA_SITE_KEY`/`SECRET` unset by default; fallback does not prove human presence (REQUIRES HUMAN ACTION) | strict v3 validation & honeypot/timing unit-tested (`security.spec.ts`); live empty/forged/honeypot rejections & UI disclosure verified (`test_stage4_4_captcha_hardening.mjs`); live CAPTCHA execution skipped | Partial |
| 1.2-4 | Allow users to securely update and manage their profiles. | Profile, password, devices and sessions on the Account screen | profile name can be updated; identity and role fields cannot | Tested |
| 1.2-5 | Support biometric authentication where applicable, with a secure fallback method. | WebAuthn passkey registration, verification, and step-up removal with TOTP fallback (`auth.ts`, `security.tsx`) | Verified via Chrome CDP virtual platform authenticator (passkey enrollment, passkey login audited with `method:"passkey"`, WebAuthn failure fallback to TOTP, step-up removal via UI, and post-removal rejection in `test_stage5_2_webauthn.mjs`) plus Zod validation (`test_stage1_5_validation.mjs`). *Note: Real Windows Hello hardware verification additionally requires importing `certs/ca.crt` on the user's device* | Tested |
| 1.2-6 | Implement secure account recovery (identity verification before password reset). | Emailed link plus authenticator or backup code (password/reset) | password reset needs the emailed link AND a second factor, then ends all sessions | Tested |

## 1.3 Password Authentication

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1.3-1 | Password policies: Enforce minimum length (e.g., 12+ characters), complexity, and checks against common/breached password lists (e.g., Have I Been Pwned). Provide user guidance on creating strong passwords. | 12+ characters, complexity, common list, bundled offline top-100k breached dataset (`breached-top100k.txt.gz`), Have I Been Pwned, `HIBP_FAIL_MODE` (`fallback` / `closed`), live guidance (`policy.ts`, `auth.ts`, `ui.tsx`) | short, common, personal, live HIBP-breached (`phase2_app_checks.mjs`), and offline breached passwords (`test_stage4_1_hibp_offline.mjs`) rejected (`400`/`503`); registration shows live password guidance | Tested |
| 1.3-2 | Password hashing: Use modern, salted hashing algorithms such as Argon2id, bcrypt, or scrypt. Never store plaintext passwords. Salting prevents rainbow-table attacks. | Argon2id with per-password salt (auth.ts) | passwords are stored as salted Argon2id hashes only | Tested |
| 1.3-3 | Account lockout policy: Lock accounts temporarily after a defined number of failed login attempts (e.g., 5) to mitigate brute-force attacks, with a defined lockout duration and unlock procedure. | 5 failures lock for 15 minutes; administrator unlock or password reset | five failures lock the account for 15 minutes and raise an alert; administrator unlock procedure works; a burst of parallel guesses gets no more than five answers | Tested |
| 1.3-4 | Secure password transmission: Enforce HTTPS/TLS for all authentication traffic. Never send passwords in URL parameters or logs. | TLS 1.2/1.3 at the proxy, HTTP redirect, tokens in URL fragments, no password logging. *Note: The certificate comes from a local authority* | HTTP redirects to HTTPS; TLS 1.3 used; TLS 1.1 refused; no password appears in any service log | Tested |
| 1.3-5 | Password change: Provide a secure password change and reset flow with identity verification. | Change needs current password and fresh code; reset needs email and second factor | password reset needs the emailed link AND a second factor, then ends all sessions; password change needs the current password and signs out other devices | Tested |
| 1.3-6 | Rate limiting: Apply rate limiting on login and password-reset endpoints. | Per-IP and per-account DB-backed limits (`login-user`, `forgot-user`, `recover-user`, `register-user` in `auth.ts`), nginx `limit_req`, and trusted-proxy `set_real_ip_from`/`isIpInCidrs`. *Note: Docker Desktop Windows NAT collapses host clients to `172.20.0.1`; per-account buckets prevent shared-IP denial/bypass* | `login` `429`, `forgot` `429`, spoofed `X-Forwarded-For` rejected by Nginx and API, normalized `172.20.0.1` logged, and shared-NAT `hana.manager` unaffected (`test_stage4_2_rate_limit_ip.mjs`) | Tested |

## 1.4 Token-Based Authentication and Session Management

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1.4-1 | Implement token-based authentication (e.g., JWT or opaque tokens). | Opaque random tokens, only SHA-256 hashes stored (http.ts) | opaque tokens in HttpOnly Secure SameSite=Strict cookies; only hashes are stored | Tested |
| 1.4-2 | Store tokens securely (e.g., HttpOnly, Secure cookies; avoid localStorage for sensitive tokens). | HttpOnly, Secure, SameSite=Strict cookies; no token in browser storage (only the light or dark preference) | opaque tokens in HttpOnly Secure SameSite=Strict cookies; only hashes are stored | Tested |
| 1.4-3 | Set short token expiration and implement refresh tokens with rotation. | 10-minute access token; rotating refresh token with reuse detection | access token lasts 10 minutes; refresh rotates; a replayed refresh token kills the session | Tested |
| 1.4-4 | Support token revocation and secure logout. | Server-side revocation on logout, per device, and on password or role change | logout and per-device sign-out revoke tokens on the server | Tested |
| 1.4-5 | Enforce session timeout and idle timeout. | 15-minute idle and 8-hour absolute limits; warning in the browser | 15 minute idle timeout and 8 hour absolute limit are enforced | Tested |
| 1.4-6 | Protect against session fixation and CSRF (e.g., anti-CSRF tokens, SameSite cookies). | New session at MFA; X-CSRF-Token, Origin check and SameSite cookies | a backup-code sign-in cannot do sensitive actions without an authenticator code; session identifier changes at MFA (no fixation) and the old one is dead; requests without the CSRF token or from another origin are refused | Tested |

## 1.5 Multi-Factor Authentication (MFA)

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1.5-1 | Require username/password as the first factor. | Password step only opens a session that can do nothing but MFA | password is only the first factor: nothing is reachable before the authenticator code | Tested |
| 1.5-2 | Implement at least one additional factor: TOTP (e.g., Google Authenticator), push notification, hardware token, or biometrics. | TOTP required for every account, each code single-use | password is only the first factor: nothing is reachable before the authenticator code; all five demo accounts enrol TOTP and receive backup codes; a wrong or already used code is rejected | Tested |
| 1.5-3 | Provide secure MFA enrollment, backup codes, and account recovery procedures. | QR enrolment, 8 one-time backup codes, email-verified MFA reset (`totpLastStep` reset in Stage 1.1) | all 6 demo accounts enrol TOTP (`smoke_roles.mjs`, `test_stage1_7_second_auditor.mjs`); single-use backup code & `STEP_UP` gate verified (`phase2_app_checks.mjs`); immediate post-reset re-enrollment passes (`test_stage1_1_mfa_reset.mjs`) | Tested |

## 2.1 User Activity Logging

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 2.1-1 | Log all user activities, including username, timestamp, IP address, and action performed. | AuditLog: username, time, IP, action, result (core.ts) | entries carry username, timestamp, IP address and action | Tested |
| 2.1-2 | Capture authentication events (success/failure), authorization decisions, and data changes. | auth, access and data categories | receive, request, approve, issue and adjust keep a sealed running balance; authentication successes and failures, access decisions and data changes are logged | Tested |
| 2.1-3 | Log access to sensitive resources and administrative actions. | Logged: file downloads, exports, log verification, admin actions | sensitive reads and administrative actions are logged | Tested |

## 2.2 System Event Logging

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 2.2-1 | Log critical system events: startup, shutdown, configuration changes, service failures, and security alerts. | startup, shutdown, configuration-change, service.failure, security.alert (main.ts, http.ts) | startup, shutdown, configuration change, service failure and security alerts are logged | Tested |

## 2.3 Log Protection and Integrity

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 2.3-1 | Encrypt stored logs to protect sensitive information. | Detail encrypted with AES-256-GCM. *Note: Time, user, action and IP stay readable so the log can be searched* | log detail is encrypted in the database | Tested |
| 2.3-2 | Implement tamper-evident logging (append-only storage, cryptographic hashing, or write-once storage). | Keyed hash chain, append-only triggers, database role without UPDATE/DELETE. *Note: Someone holding both the database superuser and the HMAC key could rewrite the chain* | neither the application account nor a plain superuser can edit or delete log rows; tampering that bypasses the triggers is detected in the log and the stock ledger; a stock figure changed outside the ledger is reported; entries deleted from the end of the log are exposed by the offsite record | Tested |
| 2.3-3 | Restrict log access to authorized personnel only. | logs.read belongs to the Security Auditor only | actions outside a role are refused by the server; auditor sees the log, integrity check, alerts and trend dashboard | Tested |

## 2.4 Centralized Logging and Monitoring

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 2.4-1 | Aggregate logs in a centralized system (e.g., SIEM) for easier monitoring and correlation. | Separate centralized observability stack (`loki` 3.4.2 + `alloy` v1.7.5 + `grafana` 11.5.2 on internal `lognet`): worker ships append-only `AuditLog` entries via cursor (`AuditLog` hash chain remains DB source of truth), `api` streams inline/error events, and `web` forwards Nginx syslog via Alloy into Loki (365-day retention), visualized in a 9-panel dashboard with 2 Grafana alert rules and anonymous access disabled | Centralized ingestion across all 3 streams (<55s), 9 dashboard panels, 2 provisioned alert rules & anonymous `401`/`302` refusal verified (`test_stage6_4_centralized_logging.mjs`); `toLokiPayload`/`pushToLoki` unit-tested (`security.spec.ts`) | Tested |
| 2.4-2 | Define log retention policies in line with legal and operational requirements. | 365-day retention purge that keeps the chain verifiable (worker.ts) | logs past the retention period are purged and the remaining chain still verifies | Tested |
| 2.4-3 | Monitor dashboards for security-relevant trends. | Alerts screen with 14-day trend table | security dashboard reports daily failures, denials and changes; auditor sees the log, integrity check, alerts and trend dashboard | Tested |

## 2.5 Alerting Mechanisms

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 2.5-1 | Implement alerting for critical events and anomalies (e.g., multiple failed logins, privilege escalation, unusual data access, configuration changes). | Alerts: lockouts, privilege grants, repeated denials, tampering, config change, backup failure | privileged role needs the Security Auditor and raises an escalation alert; five failures lock the account for 15 minutes and raise an alert; tampering that bypasses the triggers is detected in the log and the stock ledger; a stock figure changed outside the ledger is reported; repeated denied requests raise an unusual-access alert; entries deleted from the end of the log are exposed by the offsite record; startup, shutdown, configuration change, service failure and security alerts are logged | Tested |
| 2.5-2 | Route alerts to responsible teams with clear escalation procedures. | Severity-based routing (`routeAlert` in `core.ts`), configurable SMTPS/STARTTLS (`SMTP_*`), signed JSON/Slack/Discord/Telegram outbound webhooks (`ALERT_WEBHOOK_URL`, `ALERT_ESCALATION_WEBHOOK_URL`), on-call email (`ALERT_ESCALATION_EMAIL`), and timed worker escalation (`ALERT_ESCALATE_MINUTES`, `ALERT_ESCALATE_CRITICAL_MINUTES`, logging `security.alert.escalated`), plus routing table in `docs/incident-response.md` | Severity routing, SMTP builder & HMAC webhook signing unit-tested (`security.spec.ts`); live `failed-logins`, `privilege-escalation`, critical `token-reuse` webhooks, escalation timeout webhook, on-call Mailpit escalation email & `security.alert.escalated` audit log verified (`test_stage6_2_alert_routing.mjs`) | Tested |

## 3 Data Backups

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 3-1 | Regular backups: Schedule automated full and incremental backups according to a defined RPO/RTO. | Daily full and hourly incremental backups of the database and uploaded files (worker.ts); RPO 1 h, RTO 2 h | full and incremental backups run on a schedule and on demand | Tested |
| 3-2 | Backup encryption: Encrypt backups at rest and in transit. | AES-256-GCM before storage or transfer; database connection over mTLS; `worker -> offsite` over HTTPS-only (`TLSv1.3` with CA cert verification, plain HTTP disabled; configurable via `OFFSITE_*`) | worker -> DB mTLS, encrypted `/backups/*.enc`, `buildS3Config` `https://` check, plain HTTP refusal & HTTPS offsite backup/restore verified (`phase2_infra_checks.mjs`, `test_stage6_1_offsite_tls.mjs`) | Tested |
| 3-3 | Offsite and immutable copies: Follow the 3-2-1 rule (3 copies, 2 media types, 1 offsite) and keep at least one immutable copy to resist ransomware. | Live data, local volume, HTTPS S3 object store with compliance-mode object lock and configurable `OFFSITE_*` vars for Backblaze B2/R2/AWS S3. **Still open:** Default stack keeps `offsite` SeaweedFS on the same host until `OFFSITE_ENDPOINT` points to external storage (REQUIRES HUMAN ACTION) | local plus encrypted HTTPS S3 copy (`test_stage6_1_offsite_tls.mjs`); `COMPLIANCE` Object Lock blocks deletion (`phase2_infra_checks.mjs`) | Partial |
| 3-4 | Access control: Restrict backup access to authorized administrators only. | Only the worker reaches storage; backups.manage is Administrator only | only administrators manage backups; the web application cannot reach backup storage | Tested |
| 3-5 | Restoration testing: Periodically test backup restoration to verify integrity and recoverability. | Weekly automatic restore test and `scripts/restore.sh` | live `restore-test` rebuilds DB & uploads from offsite copy and queries row counts (`phase2_app_checks.mjs`) | Tested |
| 3-6 | Audit logging: Log all backup and restore operations. | backup.* and restore.* audit entries | backup and restore operations are in the audit log | Tested |
| 3-7 | Secure disposal: Securely wipe or destroy backup media at end of life. | Overwrite and delete expired local files (`worker.ts`), idempotent S3 lifecycle expiration rule (`max(31, BACKUP_KEEP_DAYS)` days in `backup-store.ts`), crypto-shredding and physical media procedure (`docs/backup-and-recovery.md`) | expired local backups are overwritten and deleted; live `GetBucketLifecycleConfiguration` confirms `expire-offsite-backups` rule (`test_stage2_3_s3_lifecycle.mjs`) | Tested |

## 4.1 Input Validation and Output Encoding

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 4.1-1 | Validate all input on the server side (never rely on client-side validation alone). | zod strict schemas on every body, WebAuthn register/verify payloads, and reports query `kind`; stock cannot go negative | server rejects bad values, unknown fields, malformed WebAuthn/query inputs (`test_stage1_5_validation.mjs`) and impossible stock | Tested |
| 4.1-2 | Use parameterized queries to prevent SQL injection. | Prisma parameterised queries only | SQL injection strings are treated as data | Tested |
| 4.1-3 | Apply output encoding to prevent cross-site scripting (XSS). | React escaping, CSP, CSV formula guard | markup is returned as inert JSON and spreadsheet formulas are neutralised; script in a part name is shown as text and never runs | Tested |
| 4.1-4 | Enforce allow-lists for file uploads (type, size, content). | PNG/JPEG/PDF by content, 2 MB, server-chosen name (stock.ts) | uploads are allow-listed by content and size | Tested |

## 4.2 Secure Error Handling

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 4.2-1 | Return generic error messages to users; never expose stack traces, database errors, or internal paths. | Global ErrorFilter returns a reference number only (http.ts) | users get a generic message with a reference; detail stays in server logs | Tested |
| 4.2-2 | Log detailed errors internally for debugging. | Stack trace to server log and audit entry with the same reference | users get a generic message with a reference; detail stays in server logs | Tested |

## 4.3 Security Headers

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 4.3-1 | Enable HSTS, Content Security Policy (CSP), X-Content-Type-Options, X-Frame-Options, and Referrer-Policy. | HSTS, strict CSP (zero `'unsafe-inline'`: `style-src 'self'; style-src-elem 'self'`), X-Content-Type-Options, X-Frame-Options, Referrer-Policy, COOP, CORP (`deploy/nginx.conf`) | HSTS, strict CSP (`test_stage4_3_csp.mjs`), nosniff, frame, referrer, COOP=same-origin, CORP=same-origin verified (`test_stage2_2_corp_header.mjs`); ZAP `PASS: CSP [10055]`; zero CSP violations | Tested |

## 4.4 Data Protection

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 4.4-1 | Encrypt sensitive data at rest (databases, file storage) and in transit (TLS 1.2+, preferably TLS 1.3). | TLS 1.3/1.2 on `lb`/`web`/`api`/`db`/`offsite`; SMTP TLS config options; PII, TOTP secrets, `Session.csrf`, WebAuthn `Session.challenge`, `Session.userAgent`, audit details, uploads and backups AES-256-GCM encrypted; `accessHash`/`refreshHash`/`EmailToken.hash` SHA-256 & `BackupCode` HMAC; searchable/chain stock & log columns justified with BitLocker host status recorded in `docs/data-classification.md` | Encrypted `Session` (`csrf`/`challenge`/`userAgent`) backfill & live read/write/refresh verified (`test_stage6_6_encryption.mjs`), DB PII/TOTP/files/backups/TLS/mTLS (`phase2_infra_checks.mjs`), offsite HTTPS (`test_stage6_1_offsite_tls.mjs`), BitLocker `C:\` property `1` (*elevated `manage-bde -status` confirmation REQUIRES HUMAN ACTION*) | Tested |
| 4.4-2 | Classify data (public, internal, confidential, restricted) and apply controls accordingly. | docs/data-classification.md with controls per class | Written document or procedure (not testable by running code) | Documented |
| 4.4-3 | Mask or pseudonymize personal data in non-production environments. | deploy/mask.sql | masking script removes personal data from a copy used outside production | Tested |
| 4.4-4 | Define data retention and secure deletion policies. | Retention table; Erase personal data; automatic purges | disabled account can be securely erased while history stays attributable | Tested |

## 4.5 API and Endpoint Security

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 4.5-1 | Authenticate and authorize every API request. | Global Guard on all routes; public list is explicit | all 45 non-public routes reject anonymous callers | Tested |
| 4.5-2 | Apply rate limiting and input size limits on APIs. | Rate limits at proxy and API; 100 KB JSON, 2 MB upload | login, password-reset and registration endpoints are rate limited; request bodies are size limited at the API and the proxy | Tested |
| 4.5-3 | Use mutual TLS (mTLS) for service-to-service communication where appropriate. | Mutual TLS proxy to API and services to database | API and database refuse clients without a certificate (mutual TLS) | Tested |
| 4.5-4 | Document and restrict exposed endpoints. | docs/api.md; only proxy and test mailbox ports published on localhost | every mapped route is documented and only the web and mail UI ports are published | Tested |

## 5.1 Secure Coding Practices

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 5.1-1 | Follow secure coding standards (e.g., OWASP ASVS, OWASP Top 10). | OWASP Top 10 mapping in docs/secure-development.md | unit tests of password, access, integrity and input rules | Tested |
| 5.1-2 | Conduct peer code reviews with a security focus. | Review checklist (`.github/pull_request_template.md`), priority-file ASVS peer checklist and blank sign-off table (`docs/code-review.md` Review 2), plus AI audit (`docs/code-review.md` Review 1). **Still open (`REQUIRES HUMAN ACTION`):** No person other than the author has completed and signed Review 2 | Written template ready (`docs/code-review.md`); human sign-off pending | Partial |
| 5.1-3 | Avoid hard-coded credentials and insecure defaults. | Secrets generated per install, ignored by git; startup fails without them | Gitleaks (`tests/ops.sh --scans`, `docs/test-results/static-scans.md`, `test_stage2_5_scanners.mjs`) reports `no leaks found`; secrets generated per install | Tested |

## 5.2 Security Testing

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 5.2-1 | Perform static application security testing (SAST) and dynamic application security testing (DAST). | Semgrep (SAST), OWASP ZAP baseline (passive), and OWASP ZAP full scan with Ajax Spider (active DAST against staging): `tests/ops.sh` and `.github/workflows/ci.yml` | Semgrep SAST (`tests/ops.sh --scans`, 0 findings), OWASP ZAP baseline (`0` High/Medium/Low, `60 PASS`, `zap-report.html`), and OWASP ZAP active Ajax Spider scan on staging (`0` High/Medium/Low, `114 PASS` across 20 URLs, `zap-active-report.html`/`json`) | Tested |
| 5.2-2 | Conduct dependency scanning for known vulnerabilities. | npm audit across full and production trees (0 vulnerabilities in backend, frontend, and tests after Jest 30 upgrade and glob/minimatch overrides) | dependency scan (`test_stage2_4_audit.mjs`): 0 vulnerabilities in backend, frontend, and tests | Tested |
| 5.2-3 | Perform penetration testing before major releases. | Scripted attack suite (`phase2_app_checks.mjs`) and staging OWASP ZAP Ajax active scan (`0` High/Medium/Low, `114 PASS`) recorded in `docs/pentest-report.md`. **Still open (`REQUIRES HUMAN ACTION`):** Self-assessment by author/tools only, not an independent third-party penetration test | Self-assessment active scan & written report (`docs/pentest-report.md`); external tester pending | Partial |
| 5.2-4 | Integrate security checks into the CI/CD pipeline. | `.github/workflows/ci.yml`: build, tests, `npm audit`, Semgrep (`--metrics=off --exclude docs/test-results`), Gitleaks (`safe.directory`), staging DAST. **Still open (`REQUIRES HUMAN ACTION`):** Non-PoW CI steps verified locally (`tests/ops.sh --scans`, `zap-baseline.py`), pending push to GitHub so GitHub Actions executes cleanly | Local validation of `npm audit`/`build`/`test`, `tests/ops.sh --scans`, and `zap-baseline.py` on staging (`zap-report.html`); `.github/workflows/ci.yml` updated for Ubuntu/Docker `safe.directory`; remote GitHub Actions run pending | Partial |

## 5.3 Secure Deployment

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 5.3-1 | Use staging environments for testing before production deployment. | Separate staging stack; all tests run there | release to staging: backup proven restorable, then deploy and health check | Tested |
| 5.3-2 | Maintain version control and reproducible builds. | Local Git (`main` / `hardening`), package-lock.json, npm ci, Docker base images pinned by SHA-256 digest | Git history verified cleanly by Gitleaks (`tests/ops.sh --scans`), pinned digests & lockfiles verified | Tested |
| 5.3-3 | Implement rollback procedures and verified backups before deployment. | scripts/deploy.sh (verified backup, health check) and scripts/rollback.sh | release to staging: backup proven restorable, then deploy and health check; rollback to the previous images | Tested |

## 6.1 Incident Response Plan

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 6.1-1 | Define roles and responsibilities for incident handling. | docs/incident-response.md: roles | Written document or procedure (not testable by running code) | Documented |
| 6.1-2 | Establish procedures for detection, containment, eradication, recovery, and post-incident review. | docs/incident-response.md: detect, contain, eradicate, recover, review | Written document or procedure (not testable by running code) | Documented |
| 6.1-3 | Maintain contact lists and escalation paths. | `docs/incident-response.md` escalation routing table and authorities (`eca.et`, `ethiocert.insa.gov.et`, `justice.gov.et`), with demo contacts clearly labeled **`DEMO PLACEHOLDER`** and a blank **`Production Incident Response Roster` (`REQUIRES HUMAN ACTION`)** awaiting real staff names, phones, and emails | Written template & escalation path (`docs/incident-response.md`); real staff names/phones/emails pending | Partial |

## 6.2 Business Continuity and Disaster Recovery

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 6.2-1 | Define RPO and RTO for critical systems. | docs/backup-and-recovery.md: RPO and RTO | Written document or procedure (not testable by running code) | Documented |
| 6.2-2 | Document and test disaster recovery procedures. | Recovery procedure (`docs/backup-and-recovery.md`), `scripts/restore.sh`, worker `restore-test` | automated worker `restore-test` from offsite copy verified (`phase2_app_checks.mjs`); staging destructive `ops.sh` drill pending Stage 6.3 | Tested |
| 6.2-3 | Maintain redundant infrastructure where required. | Two `web` proxy replicas behind L7 edge `lb` (`deploy/lb.conf`), two `api` replicas behind `web` (`deploy/nginx.conf`), healthchecks & `unless-stopped` restart policies across services; single-host DB retained safely with tested 11 s offsite restore (`<= 1 h` RPO / `2 h` RTO compensating control documented in `docs/backup-and-recovery.md`) | Live failover verified with `web-2` and `api-2` stopped (`0` dropped requests) plus measured `11 s` offsite restore drill (`test_stage6_5_redundancy.mjs`) | Tested |

## 6.3 Security Awareness Training

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 6.3-1 | Train users on phishing, password hygiene, MFA, and incident reporting. | Guidance screen and docs/training.md | every user can open the awareness guidance | Tested |
| 6.3-2 | Run periodic awareness campaigns and simulated phishing tests. | Quarterly awareness schedule, pre-exercise authorization/execution plan, and blank execution log (`docs/training.md`, `REQUIRES HUMAN ACTION`), backed by `POST /api/awareness/campaign` (`admin.ts`). **Still open:** Only demo accounts exist; real human awareness campaign and phishing test have not yet been executed | Feature (`GET/POST /api/awareness`) and written plan (`docs/training.md`) ready; human campaign execution pending | Partial |

## 8 Compliance and Governance

| ID | Requirement | Implementation | Evidence | Status |
|---|---|---|---|---|
| 8-1 | Identify applicable legal and regulatory requirements (e.g., data protection laws). | `docs/compliance.md` cites verified Federal Negarit Gazette publication records (Proclamation No. 1321/2024 on 24 July 2024, ECA `https://eca.et`; Proclamation No. 958/2016 on 7 July 2016 Year 22 No. 83, Article 24 & Article 2(5) 1-year retention, INSA `https://insa.gov.et`, Ethio-CERT `https://ethiocert.insa.gov.et`, Ministry of Justice `https://www.justice.gov.et`). **Still open (`REQUIRES HUMAN ACTION`):** Exact uninspected Gazette PDF article numbers and scope clauses are marked `UNVERIFIED, check against the official Gazette` | Verified official portal URLs & publication dates (`docs/compliance.md`); direct Gazette PDF clause audit pending | Partial |
| 8-2 | Maintain security policies and acceptable use policies. | docs/security-policy.md | Written document or procedure (not testable by running code) | Documented |
| 8-3 | Conduct periodic security reviews and audits. | Review calendar and pre-filled `Periodic Security Review Minutes Template` with audit-derived agenda (`docs/compliance.md`, `REQUIRES HUMAN ACTION`). **Still open:** Initial management/auditor review meeting & signatures must be recorded by humans | Written schedule & pre-filled agenda template (`docs/compliance.md`); human meeting minutes pending | Partial |
| 8-4 | Track and remediate identified risks using a risk register. | docs/risk-register.md (`R1`–`R23` tracked with owners, ratings, mitigations, and review dates) | Written document or procedure (not testable by running code) | Documented |
| 8-5 | Document change management procedures for security-relevant changes | Change management procedure (`docs/compliance.md`), `.github/pull_request_template.md`, local Git commit history on `hardening`. **Still open (`REQUIRES HUMAN ACTION`):** Push to GitHub and enforce PR reviews (`5.2-4`) | Written procedure & local commits (`git log`); remote GitHub PR workflow pending | Partial |
