# GuardedParts Security Audit Report

**Audit date:** 13 December 2026  
**Target:** GuardedParts (`c:\Users\robel\Visual Studio Code\guarded-parts`), live stack at `https://localhost:8443` and Mailpit at `http://localhost:8025`  
**Specification:** AASTU Computer System Security, Project One — Security Features Specification (85 requirements across Sections 1–6 and 8; the assignment specification skips Section 7).

---

## 1. Executive Summary & Coverage

| Status | Count | Share |
|---|---:|---:|
| **Implemented** | 74 | 87.1% |
| **Partial** | 10 | 11.8% |
| **Not verifiable** | 1 | 1.2% |
| **Missing** | 0 | 0.0% |
| **Total** | **85** | **100.0%** |

GuardedParts has a strong security core: fail-closed RBAC with 5 roles and 18 permissions, Argon2id password hashing, AES-256-GCM encryption for PII (`enc:...`), TOTP secrets, audit details, uploaded datasheets, and backups, SHA-256 opaque session tokens in `HttpOnly; Secure; SameSite=Strict` cookies, refresh token rotation with reuse detection, CSRF + Origin enforcement, hash-chained append-only `AuditLog` and `StockEntry` tables with PostgreSQL triggers and least-privilege DB roles, mTLS between `web -> api` and `api/worker -> db`, and automated encrypted `pg_basebackup` full/incremental backups with SeaweedFS `COMPLIANCE` object lock and restore testing.

However, the audit uncovered **functional/security bugs in `auth.ts`** (all resolved in Stage 1), **infrastructure/operational gaps** (same-host `offsite` S3 stand-in until configured against remote B2/R2/S3, Docker Desktop NAT collapsing client IPs to `172.20.0.1` compensated by per-account throttles, default PoW CAPTCHA fallback), **overstated `Tested` claims in `docs/requirement-mapping.md`** (corrected Stage 3.2), and **open governance/external items** (`3-3`, `5.1-2`, `5.2-4`, `6.1-3`, `8-1`).

---

## 2. Phase 0 Gap List (Updated with Confirmed Findings)

- **1.2-3 (CAPTCHA):** *Confirmed Partial (Hardened Stage 4.4).* Strict server-side reCAPTCHA v3 check (`success`, `action`, configurable `RECAPTCHA_MIN_SCORE`, fail closed) is verified via Jest (`security.spec.ts`), and the PoW fallback is hardened with a hidden `website` honeypot, `minSubmitMs` timing guard (`2000ms`), per-IP + per-email limits, and UI disclosure (`audit-tmp/test_stage4_4_captcha_hardening.mjs`). **REQUIRES HUMAN ACTION:** Default `.env` leaves `RECAPTCHA_*` blank (PoW does not verify human presence), and live CAPTCHA execution was skipped under audit policy; configure real reCAPTCHA v3 keys from `google.com/recaptcha/admin`.
- **1.2-5 (Biometric authentication):** *Resolved for WebAuthn protocol (Stage 5.2).* End-to-end passkey enrollment, password + passkey second-factor login (`method:"passkey"`), graceful fallback to TOTP when WebAuthn fails, and step-up passkey removal via UI (`DELETE /api/account/passkeys/:id`) were verified in Chrome using a CDP virtual platform authenticator (`audit-tmp/test_stage5_2_webauthn.mjs`). Hardware Windows Hello / FIDO2 on an end-user device additionally requires trusting `certs/ca.crt` (`README.md:21`).
- **1.3-1 (Breached password check):** *Resolved (Stage 4.1).* Bundled compressed offline top-100k breached-password dataset (`backend/src/data/breached-top100k.txt.gz`, 101,393 entries) enforced before/during fallback, plus configurable `HIBP_FAIL_MODE` (`fallback` default logs warning + enforces local list; `closed` returns `503` when HIBP is unreachable). Verified in Jest (`security.spec.ts`) and on an offline internal Docker network (`audit-tmp/test_stage4_1_hibp_offline.mjs`).
- **2.4-1 (Centralized logging / SIEM):** *Resolved (Stage 6.4).* Grafana Loki (`3.4.2`) + Alloy (`v1.7.5`) + Grafana (`11.5.2`) run on an internal `lognet` receiving PostgreSQL `AuditLog` entries via cursor shipper (`worker.ts`), inline API/error logs (`core.ts`, `http.ts`), and Nginx syslog (`nginx.conf`), with a provisioned 9-panel security dashboard, 2 Grafana alert rules, 365-day compaction retention, and anonymous access disabled (`audit-tmp/test_stage6_4_centralized_logging.mjs`). The PostgreSQL HMAC-chained `AuditLog` remains the source of truth.
- **3-2 (Backup encryption in transit):** *Resolved (Stage 6.1).* `offsite` SeaweedFS S3 now serves HTTPS-only on port 9000 with CA-signed `certs/offsite.crt`, `worker` verifies `certs/ca.crt` (`NODE_EXTRA_CA_CERTS`), `backup-store.ts` rejects plain `http://` endpoints, and `audit-tmp/test_stage6_1_offsite_tls.mjs` verified `TLSv1.3` backup/restore and plain HTTP refusal.
- **3-3 (3-2-1 offsite & immutable backup):** *Confirmed Partial (Configurable for remote B2/R2/S3).* SeaweedFS `COMPLIANCE` Object Lock blocks deletion and `OFFSITE_*` env vars support remote Object-Locked S3 buckets, **but** the default `offsite` container still runs on the same host (REQUIRES HUMAN ACTION for remote bucket provisioning).
- **3-7 (Secure media disposal):** *Resolved (Stage 2.3).* Local expired backups are overwritten with random bytes and deleted (`backend/src/worker.ts:119-135`), and `ensureBucket()` (`backend/src/backup-store.ts`) now enforces an S3 lifecycle expiration rule (`Expiration.Days = max(31, BACKUP_KEEP_DAYS)`) verified live via `GetBucketLifecycleConfigurationCommand` (`audit-tmp/test_stage2_3_s3_lifecycle.mjs`). Physical hardware destruction remains an operational procedure when hardware media exists (`docs/backup-and-recovery.md:69-72`).
- **4.4-1 (Encryption at rest):** *Resolved in Stage 6.6.* Audited all 18 PostgreSQL tables: added AES-256-GCM sealing for previously plaintext `Session.csrf` & `Session.challenge` (`DATA_KEY`) and `Session.userAgent` (`PII_KEY`), safe idempotent startup migration (`seed.ts`), and constant-time CSRF check (`http.ts`), verified after a pre-migration full backup (`audit-tmp/test_stage6_6_encryption.mjs`). Functional plaintext fields (`Part`, `StockEntry`, `User.username`, searchable `AuditLog` columns) are explicitly justified in `docs/data-classification.md`; non-elevated host check showed `System.Volume.BitLockerProtection=1` on `C:\` (`manage-bde -status` returned `Access Denied` — elevated check flagged under **REQUIRES HUMAN ACTION**).
- **5.1-2 (Peer code review):** *Confirmed Partial.* `docs/code-review.md:22-28` explicitly marks human peer review `"Not done yet"`.
- **5.2-3 (Penetration testing):** *Confirmed Partial.* `docs/pentest-report.md:5` is an author self-assessment with AI, not an independent penetration test, and excludes active DAST/load tests.
- **5.2-4 (CI/CD security checks):** *Confirmed Partial.* `.github/workflows/ci.yml` defines CI checks, but has never run on GitHub Actions and `.git` is absent in this workspace copy.
- **6.1-3 (IR contact lists & escalation paths):** *Confirmed Partial.* `docs/incident-response.md:15-26` uses demo accounts and `"to be filled"` placeholders with no phone numbers.
- **6.2-3 (Redundant infrastructure):** *Resolved for single-host scope (Stage 6.5).* Added an L7 HTTPS load balancer (`lb` using `deploy/lb.conf`) in front of dual `web` replicas (`web-1`, `web-2`), keeping dual `api` replicas (`api-1`, `api-2`), health checks across core services, and `unless-stopped` restart policies. Live failover tests (`audit-tmp/test_stage6_5_redundancy.mjs`) stopped `web-2` and `api-2` cleanly with zero failed probes, and measured offsite `restore-test` at `11 s` (< `2 h` RTO) as the compensating control for keeping PostgreSQL single-instance on one host (`docs/backup-and-recovery.md`).
- **8-1 (Legal/regulatory requirements):** *Confirmed Partial.* `docs/compliance.md:5` notes Proclamations 1321/2024 and 958/2016 are secondary-source summaries not checked against the official Negarit Gazette.
- **Additional findings discovered during live/static audit:** `1.2-2` (live end-to-end activation blocked from automated execution by PoW CAPTCHA gate), `1.3-5` (resolved Stage 1.2: password change rate limit bug), `1.3-6` (resolved Stage 4.2: trusted proxy CIDRs + per-account limits compensate Docker Desktop NAT), `1.5-3` (resolved Stage 1.1: `mfa/reset` `totpLastStep`), `2.5-2` (resolved Stage 6.2: severity routing, configurable SMTPS/STARTTLS, signed webhooks & timed escalation), `4.1-1` (resolved Stage 1.5: WebAuthn + `stock.csv` `kind` Zod schemas), `5.1-3` & `5.3-2` (resolved Stages 0 & 2.5: local `.git` initialized and Semgrep/Gitleaks passed with 0 findings), `5.2-1` (resolved Stage 6.3: Semgrep 0 findings, ZAP baseline 60 PASS, and ZAP Ajax Active Scan on staging `114 PASS`, `0` High/Medium/Low), `8-5` (local git history exists, GitHub PR workflow pending push in Stage 7.5), `6.3-2` & `8-3` (scheduled campaigns/audits not yet executed in real operations).

---

## 3. Environment, Test & Verification Results (Phases 1 & 2)

### 3.1 Setup, Dependencies, and Unit Tests
- **Prerequisites:** Node `v24.15.0`, Git `2.54.0.windows.1`, Git Bash `C:\Program Files\Git\bin\bash.exe`, Docker `29.6.2`.
- **`bash scripts/setup.sh`:** Succeeded; generated `.env` and `certs/` (`ca.*`, `web.*`, `api.*`, `proxy.*`, `db.*`, `client.*`, `client.p12`, `p12.pass`).
- **Dependency installs:** `backend/` (498 packages), `frontend/` (90 packages), `tests/` (2 packages) installed cleanly.
- **Backend unit tests (`backend/test/security.spec.ts`):**
  - *Baseline before Stage 1.6:* `cd backend && npm test` failed on a fresh checkout without `npx prisma generate`. **Resolved (Stage 1.6):** Added `"pretest": "prisma generate"` in `backend/package.json:8` and updated `README.md:61` (`audit-tmp/test_stage1_6_readme.mjs`).
  - After `npx prisma generate`, Jest ran **18/18 passed** (1 suite).
- **`npm audit` results:**
  - `backend/` (`npm audit`): **0 vulnerabilities** across all 500 packages (Stage 2.4 upgraded `jest` / `@types/jest` to `^30.0.0` with `glob@^14.0.9` & `minimatch@^11.0.13` overrides; baseline before Stage 2.4 had 19 moderate).
  - `backend/` (`npm audit --omit=dev`): **0 vulnerabilities**.
  - `frontend/` (`npm audit`): **0 vulnerabilities**.
  - `tests/` (`npm audit`): **0 vulnerabilities**.

### 3.2 Live Stack & Browser Verification
- **Docker Compose startup (`docker compose up -d --build`):** All 8 services built and started (`db` healthy, `migrate` exited 0 applying `0001_init`, `0002_review_fixes`, `deploy/grants.sql`, and `seed.js`, `api-1`/`api-2` up, `worker` up, `offsite` up, `mail` healthy, `web` up).
- **HTTP/HTTPS check:** `https://localhost:8443` and `http://localhost:8025` returned `200 OK`; `http://localhost:8080` returned `301` redirect to `https://localhost:8443`.
- **Browser UI & TOTP enrollment:** `browser` subagent (`chrome_devtools` MCP) could not attach because Chrome remote debugging (`DevToolsActivePort`) was not enabled on the host. Verified via project `playwright-core` with real Chrome (`channel: 'chrome'`, isolated temp profile) and `otplib`:
  - Untrusted TLS check confirmed `net::ERR_CERT_AUTHORITY_INVALID` before trusting `certs/web.crt`.
  - Captured and inspected all 9 screenshots (login page, registration page with 4 fields only, Mailpit inbox, MFA setup QR/key, and all 5 role dashboards: `samuel.tech`, `hana.manager`, `dawit.store`, `abel.admin`, `sara.auditor`).
  - Verified `localStorage` and `sessionStorage` hold zero tokens (`{}`), and `<img src=x onerror=alert(1)>` in a part name rendered strictly as text with `0` dialogs and `0` injected `<img>` elements.
  - Zero CSP violations or uncaught JS page errors.

### 3.3 Live Security Behavior Verification
- **`audit-tmp/phase2_app_checks.mjs` (13/13 passed after adjustments for bugs #1 & #2 below):**
  - Security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`) and `301` HTTP->HTTPS verified.
  - TLS: default `TLSv1.3 (TLS_AES_256_GCM_SHA384)`, `TLSv1.2` supported, `TLSv1.1` refused.
  - All 45 non-public routes rejected anonymous callers with `401`.
  - `GET /api/auth/challenge` issued valid challenge; `POST /api/auth/register` rejected missing CAPTCHA, forged CAPTCHA, and extra `role: 'ADMIN'` with `400`; `POST /api/auth/verify-email` rejected invalid token with `400`.
  - Pre-MFA session rejected on `/api/parts` (`401 MFA`); session cookie rotated after MFA and pre-MFA token died (`401`); TOTP replay rejected (`401`); backup code worked once only and failed `@StepUp()` (`403 STEP_UP`).
  - Cookie flags verified (`__Host-access` `HttpOnly; Secure; SameSite=Strict; Max-Age=600`, `__Secure-refresh` `HttpOnly; Secure; SameSite=Strict; Path=/api/auth`, `__Host-csrf` `Secure; SameSite=Strict`).
  - Missing `X-CSRF-Token` and foreign `Origin` rejected (`403`); refresh rotation + reuse detection killed active session (`401`) and raised `token-reuse` alert; logout revoked session.
  - Profile update (`PUT /api/account/profile`) updated `fullName` and rejected `role` (`400`).
  - Password policy rejected weak, lowercase, common, personal, and live HIBP-breached (`P@ssw0rd1234!`) passwords (`400`); password change revoked other sessions (`401`); forgot/reset required emailed token in Mailpit + TOTP and revoked all sessions.
  - MFA recovery (`mfa/recover` -> Mailpit -> `mfa/reset`) required password + email token, cleared MFA, and killed active sessions.
  - 5 failed logins locked `samuel.tech` for 15 minutes, raised `failed-logins` alert, sent emails to Auditor & user, and `abel.admin` unlocked via `POST /api/users/:id/unlock`.
  - RBAC least-privilege `403`s verified across all 5 roles; Admin refused disabling Auditor (`403`); self-approval refused (`403`); privileged `MANAGER` request refused for Admin (`403`), approved by Auditor (`privilege-escalation` alert), and revoked back to `TECHNICIAN` via access review.
  - SQLi payloads, CSV formula neutralization (`"'=1+1"`), upload allow-listing (HTML-as-PNG `400`, >2 MB `413`, `../../evil.html` sanitized to `BRG-6204.png` attachment), and body size limits (`413` >100 KB JSON and >3 MB proxy) verified.
  - Audit logs (`verified=258 intact=true`), Auditor-only `/api/logs` restriction (`403` for other 4 roles), and Mailpit alert emails (`failed-logins`, `privilege-escalation`, `unusual-access`, `mfa-reset`, `token-reuse`) verified.
  - Full backup (`offsite=true`) and `restore-test` (`Restored 1 backup(s): 5 parts, 4 stock entries, 268 log entries, 1 uploaded file(s)`) succeeded via API.
- **`audit-tmp/phase2_infra_checks.mjs` (9/9 passed):**
  - DB `"User"` rows verified encrypted (`^enc:...$`), unique `$argon2id$` hashes, encrypted `totpSecret`, SHA-256 `Session` hashes with 8h `expiresAt`.
  - `AuditLog.detail` verified encrypted; `gp_app` blocked (`permission denied`) on `UPDATE`/`DELETE`; `postgres` blocked by `append-only` trigger.
  - Tamper detection verified on `tampertest` DB copy: clean chains (`309` audit, `4` stock) passed `firstBroken()`, and simulated tampers at `AuditLog id=155` and `StockEntry id=1` were caught.
  - `deploy/mask.sql` tested on `masktest` DB copy: masked all PII/passwords/TOTP and cleared `Session`, `BackupCode`, `EmailToken`.
  - Encrypted `/backups/*.enc`, SeaweedFS `COMPLIANCE` Object Lock (`DeleteObjectCommand` with `BypassGovernanceRetention: true` blocked), `GetBucketLifecycleConfiguration` (`NoSuchLifecycleConfiguration`), and `api` network/volume isolation verified.
  - mTLS verified: `web -> api` rejected without client cert and succeeded with `proxy.crt`; `worker -> db` rejected without client cert; `pg_stat_ssl` showed `3` TLSv1.3 connections and `0` clear connections.
  - Published ports verified (`web: 8080, 8443`, `mail: 8025` on `127.0.0.1` only); hardened container UIDs (`api: uid=1000`, `worker: uid=999`, `web: uid=101(nginx)`, `offsite: uid=1000`, `mail: uid=65534`, all with `read_only`, `cap_drop: [ALL]`, `no-new-privileges`).
  - Controlled `500` error returned generic `Something went wrong. Quote reference LRks8rxL to support.` without stack/path leaks, logged full `ENOENT` in `api` logs and `AuditLog` (`service.failure`), and `REFRESH` & `IDLE` timeouts + `shutdown` logging verified.
  - App rate limits triggered `429` (`login` 20/15m, `password/forgot` 5/1h) despite spoofed `X-Forwarded-For` headers.
- **Not run due to PoW CAPTCHA policy & environment limits:** Live registration form submission -> Mailpit activation (`1.2-2`), `tests/e2e.mjs` (contains PoW solver at line 427), `tests/ui.mjs` (submits `/register` PoW at line 128), `tests/ops.sh` (requires `.git` and staging), and real-hardware WebAuthn (`1.2-5`).

---

## 4. Phase 3 Static Analysis, Bugs, & Documentation Audit

### 4.1 Bugs, Security Flaws, and Operational Defects Found
1. **Bug — `POST /api/auth/mfa/reset` fails to reset `totpLastStep` (`backend/src/auth.ts:324`):** Clearing `totpEnabled: false, totpSecret: null` leaves `totpLastStep` at the pre-reset step, causing immediate TOTP re-enrollment within 30–60s to fail with `401 BAD_CODE` (observed live!).
2. **Bug — `PUT /api/account/password` rate-limits invalid choices before validation (`backend/src/auth.ts:489-492`):** Five weak/breached password attempts lock the user out (`429`) for 15 minutes (observed live!), unlike `register` which separates `register-try` from `register`.
3. **Resolved (Stage 1.4) — Username enumeration email side-channel on registration (`backend/src/auth.ts:171-185`):** Email collisions and username-only collisions now return identical responses without mailing an attacker-supplied email on username-only collisions (`test_stage1_4_reg_enum.mjs` + `security.spec.ts`).
4. **Flaw — Password oracle on disabled/unverified accounts (`backend/src/auth.ts:222-224`):** Wrong passwords return `401`, whereas a valid password for `!user.active || !user.emailVerified` returns `403`, confirming password validity.
5. **Resolved (Stage 2.3) — S3 lifecycle policy (`backend/src/backup-store.ts`):** `ensureBucket()` now configures an idempotent `expire-offsite-backups` lifecycle expiration rule of `max(31, BACKUP_KEEP_DAYS)` days, verified live via `GetBucketLifecycleConfigurationCommand` (`audit-tmp/test_stage2_3_s3_lifecycle.mjs`).
6. **Resolved (Stage 2.1) — Container hardening (`frontend/Dockerfile`, `deploy/nginx.conf`, `docker-compose.yml`):** `web` now runs as non-root `uid=101(nginx)` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, and writable tmpfs mounts (`/tmp`, `/var/cache/nginx`, `/etc/nginx/conf.d`); the same hardening is verified across `api`, `worker`, `offsite` (`1000:1000`), `mail` (`65534:65534`), and `db` (`cap_drop: [ALL]` + minimal entrypoint caps, `read_only: true`) (`audit-tmp/test_stage2_1_containers.mjs`).
7. **Resolved (Stage 4.2) — Trusted proxy handling & per-account rate limits (`deploy/nginx.conf`, `backend/src/http.ts`, `backend/src/main.ts`, `backend/src/auth.ts`):** Nginx now validates `set_real_ip_from ${TRUSTED_PROXY_CIDR}` (excluding Docker NAT `172.20.0.1`), Express limits `trust proxy` to configured internal CIDRs (`isIpInCidrs`), `clientIp()` strips `::ffff:`, and per-account rate limits (`login-user`, `forgot-user`, `recover-user`, `register-user`) isolate users on shared NAT IPs (`audit-tmp/test_stage4_2_rate_limit_ip.mjs`; Docker Desktop NAT IP collapse documented as a host environment constraint).
8. **Resolved (Stage 1.5) — WebAuthn & report query Zod validation (`backend/src/auth.ts:464-489`, `backend/src/stock.ts:240-243`):** `passkey/register`, `passkey/verify`, and `GET /api/reports/stock.csv` `kind` query parameter now validate with strict Zod `parse()`, rejecting malformed payloads and invalid `kind` values with `400` (`audit-tmp/test_stage1_5_validation.mjs`).
9. **Partially Resolved (Stage 0 & 1.6) — Git initialized & `README.md:61` fixed:** Local `.git` initialized (`main` + `hardening` branch); `README.md:61` now documents `npx prisma generate` before `npm test` and `backend/package.json` adds `"pretest": "prisma generate"` (`audit-tmp/test_stage1_6_readme.mjs`). Remote CI execution and `tests/ops.sh` still pending Stages 2.5/6.3/7.5.
10. **Resolved (Stage 1.7) — Single Auditor deadlock (`backend/src/seed.ts`, `scripts/setup.sh`, `docs/access-control.md`):** Seeded a second independent Security Auditor (`rahel.auditor`) with its own generated password (`SEED_AUDITOR2_PASSWORD`), first-login TOTP enrollment, documented break-glass recovery procedure in `docs/access-control.md`, updated `README.md`, and verified non-deadlocked dual-auditor oversight (`audit-tmp/test_stage1_7_second_auditor.mjs`).
11. **Minor code notes:** Unused `Part.archived` field (`backend/prisma/schema.prisma:147`), unused `process.env.CAPTCHA` in config fingerprint (`backend/src/main.ts:37`), and `/api/auth/refresh` relies on `SameSite=Strict` + `Origin` without requiring `X-CSRF-Token` (`backend/src/http.ts:126-128`).

### 4.2 Controller Route & Authorization Inventory (All 56 Routes)
Global `Guard` (`APP_GUARD`, `backend/src/main.ts:55`, `backend/src/http.ts:117-172`) enforces rate limit (`600/m`), `Origin` check on unsafe methods, session + `IDLE_MS` + `ACCESS_MS` + `ABSOLUTE_MS`, `X-CSRF-Token`, `mfaDone` (unless `@Public()` or `@BeforeMfa()`), `@Allow(perm)`, and `@StepUp()`.

| Controller | Method & Path | Access / Guard | Input Validation |
|---|---|---|---|
| `HealthController` (`main.ts:21`) | `GET /api/health` | `@Public()` | None (no input) |
| `AuthController` (`auth.ts:155`) | `GET /api/auth/challenge` | `@Public()` | None |
| `AuthController` (`auth.ts:162`) | `POST /api/auth/register` | `@Public()`, `register-try` 30/15m, `register` 5/1h, CAPTCHA | `z.object(...).strict()` |
| `AuthController` (`auth.ts:187`) | `POST /api/auth/verify-email` | `@Public()` | `z.object({ token })` |
| `AuthController` (`auth.ts:199`) | `POST /api/auth/phish-click` | `@Public()` | `z.object({ token })` |
| `AuthController` (`auth.ts:210`) | `POST /api/auth/login` | `@Public()`, `login` 20/15m | `z.object(...).strict()` |
| `AuthController` (`auth.ts:231`) | `POST /api/auth/mfa/setup` | `@BeforeMfa()` | None |
| `AuthController` (`auth.ts:266`) | `POST /api/auth/mfa/verify` | `@BeforeMfa()`, `mfa` 10/15m | `z.object({ code }).strict()` |
| `AuthController` (`auth.ts:292`) | `POST /api/auth/step-up` | Authenticated + MFA, `mfa` 10/15m | `z.object({ code }).strict()` |
| `AuthController` (`auth.ts:302`) | `POST /api/auth/mfa/backup-codes` | Authenticated + MFA + `@StepUp()` | None |
| `AuthController` (`auth.ts:309`) | `POST /api/auth/mfa/recover` | `@Public()`, `recover` 5/1h | `z.object(...).strict()` |
| `AuthController` (`auth.ts:319`) | `POST /api/auth/mfa/reset` | `@Public()` | `z.object({ token })` |
| `AuthController` (`auth.ts:335`) | `POST /api/auth/password/forgot` | `@Public()`, `forgot` 5/1h | `z.object({ email }).strict()` |
| `AuthController` (`auth.ts:345`) | `POST /api/auth/password/reset` | `@Public()`, `reset` 10/1h + `reset-user` 5/1h | `z.object(...).strict()` |
| `AuthController` (`auth.ts:373`) | `POST /api/auth/refresh` | `@Public()` (uses `__Secure-refresh` cookie + `Origin`) | Cookie lookup |
| `AuthController` (`auth.ts:400`) | `POST /api/auth/logout` | `@BeforeMfa()` | None |
| `AuthController` (`auth.ts:410`) | `POST /api/auth/passkey/register-options` | Authenticated + MFA | None |
| `AuthController` (`auth.ts:464`) | `POST /api/auth/passkey/register` | Authenticated + MFA + `@StepUp()` | `passkeyRegSchema.strict()` (`parse()`) |
| `AuthController` (`auth.ts:478`) | `POST /api/auth/passkey/options` | `@BeforeMfa()` | None |
| `AuthController` (`auth.ts:487`) | `POST /api/auth/passkey/verify` | `@BeforeMfa()`, `mfa` 10/15m | `passkeyAuthSchema.strict()` (`parse()`) |
| `AccountController` (`auth.ts:464`) | `GET /api/account` | Authenticated + MFA | None |
| `AccountController` (`auth.ts:478`) | `PUT /api/account/profile` | Authenticated + MFA | `z.object({ fullName }).strict()` |
| `AccountController` (`auth.ts:486`) | `PUT /api/account/password` | Authenticated + MFA + `@StepUp()`, `password` 5/15m | `z.object({ current, next }).strict()` |
| `AccountController` (`auth.ts:500`) | `DELETE /api/account/sessions/:id` | Authenticated + MFA, scoped to `req.user.id` | String param |
| `AccountController` (`auth.ts:621`) | `DELETE /api/account/passkeys/:id` | Authenticated + MFA + `@StepUp()`, scoped to `req.user.id` | `b64u` param id |
| `StockController` (`stock.ts:74`) | `GET /api/parts` | `@Allow('parts.read')` | None |
| `StockController` (`stock.ts:79`) | `GET /api/parts/:id` | `@Allow('parts.read')` | `idParam(id)` |
| `StockController` (`stock.ts:104`) | `POST /api/parts` | `@Allow('parts.write')` | `partSchema.strict()` |
| `StockController` (`stock.ts:113`) | `PUT /api/parts/:id` | `@Allow('parts.write')` | `idParam(id)` + `partSchema.strict()` |
| `StockController` (`stock.ts:125`) | `POST /api/parts/:id/file` | `@Allow('parts.write')` | `idParam(id)` + 2 MB + magic-byte `sniff()` |
| `StockController` (`stock.ts:140`) | `GET /api/parts/:id/file` | `@Allow('parts.read')` | `idParam(id)` |
| `StockController` (`stock.ts:149`) | `POST /api/parts/:id/movements` | `@Allow('stock.move')` | `idParam(id)` + `z.object(...).strict()` |
| `StockController` (`stock.ts:159`) | `GET /api/requests` | `@Allow('requests.read')` (Technicians see own) | None |
| `StockController` (`stock.ts:170`) | `POST /api/requests` | `@Allow('request.create')` | `z.object(...).strict()` |
| `StockController` (`stock.ts:179`) | `POST /api/requests/:id/decision` | `@Allow('request.decide')` (`requesterId != user.id`) | `idParam(id)` + `z.object(...).strict()` |
| `StockController` (`stock.ts:191`) | `POST /api/requests/:id/issue` | `@Allow('request.issue')` | `idParam(id)` |
| `StockController` (`stock.ts:205`) | `GET /api/adjustments` | `@Allow('adjustments.read')` | None |
| `StockController` (`stock.ts:213`) | `POST /api/adjustments` | `@Allow('adjustment.request')` | `z.object(...).strict()` |
| `StockController` (`stock.ts:224`) | `POST /api/adjustments/:id/decision` | `@Allow('adjustment.decide')` (`requesterId != user.id`) | `idParam(id)` + `z.object(...).strict()` |
| `StockController` (`stock.ts:240`) | `GET /api/reports/stock.csv` | `@Allow('reports.read')` | `z.object({ kind: z.enum(['stock', 'movements']).default('stock') }).strict()` |
| `AdminController` (`admin.ts:18`) | `GET /api/users` | `@Allow('users.read')` | None |
| `AdminController` (`admin.ts:35`) | `POST /api/users/:id/unlock` | `@Allow('users.manage')` + `@StepUp()` | `idParam(id)` |
| `AdminController` (`admin.ts:42`) | `POST /api/users/:id/active` | `@Allow('users.manage')` + `@StepUp()` | `idParam(id)` + `z.object({ active }).strict()` |
| `AdminController` (`admin.ts:61`) | `POST /api/users/:id/erase` | `@Allow('users.manage')` + `@StepUp()` | `idParam(id)` |
| `AdminController` (`admin.ts:79`) | `GET /api/role-requests` | Authenticated + MFA (own unless `role.decide`) | None |
| `AdminController` (`admin.ts:93`) | `POST /api/role-requests` | Authenticated + MFA + `@StepUp()` (other user needs `users.manage`) | `z.object(...).strict()` |
| `AdminController` (`admin.ts:109`) | `POST /api/role-requests/:id/decision` | `@Allow('role.decide')` + `@StepUp()` + SoD check | `idParam(id)` + `z.object(...).strict()` |
| `AdminController` (`admin.ts:140`) | `POST /api/access-reviews/:userId` | `@Allow('role.review')` + `@StepUp()` (`userId != user.id`) | `idParam(id)` + `z.object({ keep }).strict()` |
| `AdminController` (`admin.ts:160`) | `GET /api/logs` | `@Allow('logs.read')` | `z.object({ category, user, page })` |
| `AdminController` (`admin.ts:178`) | `GET /api/logs/verify` | `@Allow('logs.read')` | None |
| `AdminController` (`admin.ts:188`) | `GET /api/alerts` | `@Allow('alerts.manage')` | None |
| `AdminController` (`admin.ts:193`) | `POST /api/alerts/:id/acknowledge` | `@Allow('alerts.manage')` | `idParam(id)` |
| `AdminController` (`admin.ts:201`) | `POST /api/awareness/campaign` | `@Allow('role.review')` + `@StepUp()` | None |
| `AdminController` (`admin.ts:218`) | `GET /api/awareness` | `@Allow('role.review')` | None |
| `AdminController` (`admin.ts:228`) | `GET /api/security/trends` | `@Allow('alerts.manage')` | None |
| `AdminController` (`admin.ts:240`) | `GET /api/backups` | `@Allow('backups.manage')` | None |
| `AdminController` (`admin.ts:246`) | `POST /api/backups` | `@Allow('backups.manage')` + `@StepUp()` | `z.object({ type }).strict()` |

All 57 mapped routes match `docs/api.md` cleanly.

### 4.3 Repository File-by-File Inventory
- **Root & CI/GitHub:** `README.md` (run instructions, `5.3-1`, has `npm test` without `prisma generate`), `docker-compose.yml` (service isolation, TLS/mTLS, hardening `1.3-4`, `3-1`..`3-4`, `4.4-1`, `4.5-3`, `4.5-4`, `6.2-3`; violates `3-2`/`3-3` via HTTP same-host `offsite`), `GuardedParts - Requirements.docx` (project plan), `.gitignore` / `.gitattributes` (secret exclusion `5.1-3`), `.github/pull_request_template.md` (review checklist `5.1-2`, `8-5`), `.github/workflows/ci.yml` (CI security checks `5.2-1`, `5.2-2`, `5.2-4`; unexecuted on GitHub).
- **Backend (`backend/`):** `Dockerfile` (pinned digests, `USER node` & `USER postgres`), `.dockerignore`, `package.json` / `package-lock.json` (`5.2-2`, `5.3-2`, missing `prisma generate` pretest), `tsconfig.json`, `prisma/schema.prisma` & `migrations/0001_init` & `0002_review_fixes` (`2.3-2` triggers, `1.1-6`, `4.4-4`), `src/main.ts` (`4.5-1`, `4.5-2`, `4.5-3`, `4.3-1`, `2.2-1`), `src/http.ts` (`1.1-2`, `1.3-6`, `1.4-1`..`1.4-6`, `4.2-1`, `4.2-2`, `4.5-1`), `src/policy.ts` (`1.1-1`, `1.1-2`, `1.1-5`, `1.2-3`, `1.3-1`), `src/crypto.ts` (`1.3-4`, `2.3-1`, `2.3-2`, `4.4-1`, `5.1-3`), `src/core.ts` (`2.1-1`..`2.5-2`), `src/auth.ts` (`1.2-1`..`1.5-3`; contains `mfa/reset` & `password` limiter bugs + email/403 info leaks + missing WebAuthn Zod), `src/admin.ts` (`1.1-3`..`1.1-7`, `2.3-3`, `2.4-3`, `2.5-2`, `3-4`, `3-6`, `4.4-4`, `6.3-2`), `src/stock.ts` (`2.1-2`, `2.1-3`, `2.3-2`, `4.1-1`..`4.1-4`), `src/worker.ts` (`2.2-1`, `2.3-2`, `2.4-2`, `2.5-2`, `3-1`..`3-7`), `src/backup-store.ts` (`3-2`, `3-3`, `3-5`; missing S3 lifecycle rule), `src/restore.ts` (`3-5`, `6.2-2`), `src/seed.ts` (`1.3-2`, `4.4-1`, `5.1-3`), `test/security.spec.ts` (`5.1-1`, 18 unit tests).
- **Frontend (`frontend/`):** `Dockerfile` (pinned digests, `USER nginx` uid 101), `.dockerignore`, `index.html`, `package.json` / `package-lock.json` (`5.2-2`, `5.3-2`), `tsconfig.json`, `vite.config.ts` (`assetsInlineLimit: 0` for CSP `4.3-1`), `public/favicon.svg`, `src/api.ts` (`1.4-3`, `1.4-6`), `src/index.css`, `src/logo.tsx`, `src/main.tsx` (`1.1-2`, `1.4-2`, `1.4-5`), `src/rules.ts` (`1.3-1`), `src/ui.tsx` (`1.3-1`, `4.1-3`), `src/viz.tsx` (`2.4-3`), `src/pages/auth.tsx` (`1.2-1`..`1.5-3`, `6.3-2`), `src/pages/security.tsx` (`1.1-3`..`1.1-7`, `1.2-4`, `1.2-5`, `2.3-3`, `2.4-3`, `3-4`, `6.3-1`, `6.3-2`), `src/pages/stock.tsx` (`1.1-2`, `4.1-3`, `4.1-4`).
- **Deploy, Scripts, Design, Tests:** `deploy/db-init.sh` & `deploy/grants.sql` (`2.3-2`, `4.4-1`), `deploy/pg_hba.conf` (`4.5-3`), `deploy/mask.sql` (`4.4-3`), `deploy/nginx.conf` & `deploy/proxy_api.inc` (`1.3-4`, `1.3-6`, `4.3-1`, `4.5-2`, `4.5-3`, `6.2-3`), `design/mockup.html` (early mockup), `scripts/setup.sh` (`1.2-3`, `5.1-3`), `scripts/deploy.sh` & `scripts/rollback.sh` & `scripts/restore.sh` (`5.3-1`, `5.3-3`, `6.2-2`), `scripts/make-mapping.py` & `scripts/make-report.py`, `tests/e2e.mjs`, `tests/ui.mjs`, `tests/ops.sh` (`5.2-1`, `5.2-2`, `5.3-1`, `6.2-2`).
- **Documentation (`docs/`):** All 14 documents exist (`access-control.md`, `api.md`, `backup-and-recovery.md`, `code-review.md`, `compliance.md`, `data-classification.md`, `incident-response.md`, `pentest-report.md`, `requirement-mapping.md`, `requirements.json`, `risk-register.md`, `secure-development.md`, `security-policy.md`, `training.md`, plus `GuardedParts - Project Report.docx`, `GuardedParts - Requirement Mapping.docx`, `screenshots/`, `test-results/`). All contain GuardedParts-specific content (not generic filler), with explicit gaps in `code-review.md` (empty human table) and `incident-response.md` (demo accounts, missing phones).

### 4.4 Overstated Claims in Original `docs/requirement-mapping.md` (Resolved in Stage 3.2)
All overstated `Tested` entries identified in Phase 3 have now been re-graded honestly in `docs/requirement-mapping.md` to match verified reality as of Stage 3.2:
1. **`1.2-2`:** Re-graded `Not verifiable` (end-to-end PoW registration not run by audit due to CAPTCHA restriction; `verify-email` `400` check verified).
2. **`1.2-3`:** Re-graded `Partial` (default PoW does not verify human presence; reCAPTCHA verification pending Stage 4.4).
3. **`1.2-5`:** Re-graded `Partial` (live WebAuthn CDP test pending Stage 5.2; real Windows Hello requires physical device).
4. **`1.3-1`:** Restored `Tested` after Stage 4.1 bundled offline top-100k breached dataset + `HIBP_FAIL_MODE` + `audit-tmp/test_stage4_1_hibp_offline.mjs`.
5. **`1.5-3`:** Restored `Tested` after Stage 1.1 fix + `audit-tmp/test_stage1_1_mfa_reset.mjs`.
6. **`2.4-1`:** Re-graded `Partial` (single PostgreSQL `AuditLog` table, not independent SIEM; Loki/Grafana pending Stage 6.4).
7. **`2.5-2`:** Re-graded `Partial` (local Mailpit only, missing external webhook/SMTP relay and real contacts).
8. **`3-2`:** Re-graded `Partial` (`worker -> offsite` uses plain HTTP until Stage 6.1).
9. **`3-7`:** Restored `Tested` after Stage 2.3 S3 lifecycle fix + `audit-tmp/test_stage2_3_s3_lifecycle.mjs` + `docs/backup-and-recovery.md` alignment (Stage 3.1).
10. **`4.4-1`:** Re-graded `Partial` (plaintext stock/username columns relying on unverified host FDE + internal HTTP/SMTP).
11. **`5.1-3` & `5.3-2`:** Restored `Tested` after Stage 0 `.git` setup + Stage 2.5 Gitleaks clean run (`audit-tmp/test_stage2_5_scanners.mjs`).
12. **`5.2-1`:** Re-graded `Partial` (Semgrep `0` findings verified in Stage 2.5; passive ZAP Medium CSP & active ZAP pending Stages 4.3/6.3).
13. **`5.2-3`:** Remains `Documented` / `Partial` (author + AI self-assessment only, not independent pentest).
14. **`6.2-3`:** Re-graded `Partial` (only `api` redundant; single `web`, `db`, `worker`, `offsite`, host until Stage 6.5).
15. **`6.3-2`:** Re-graded `Partial` (built-in demo feature only; no real staff campaign executed).
16. **`README.md:61` (Resolved Stage 1.6):** Updated to include `npx prisma generate` before `npm test`, backed by `pretest` in `backend/package.json`.

---

## 5. Requirement-by-Requirement Verdict (Phase 4)

| ID | Requirement | Status | Evidence | Gap description | Suggested fix & effort |
|---|---|---|---|---|---|
| 1.1-1 | Define roles based on job responsibilities and organizational hierarchy. | Implemented | `backend/src/policy.ts:5-31`, `docs/access-control.md:3-22`, Phase 1 screenshots (`phase1-dashboard-*.png`) | None | — |
| 1.1-2 | Assign least-privilege permissions to each role based on required tasks. | Implemented | `backend/src/policy.ts:5-24`, `backend/src/http.ts:149-167`, Phase 2 `403` tests across all 5 roles | None | — |
| 1.1-3 | Implement a mechanism for assigning, modifying, and revoking roles. | Implemented | `backend/src/admin.ts:93-158`, `frontend/src/pages/security.tsx:29-71`, Phase 2 live role request & revocation | None | — |
| 1.1-4 | Support dynamic role change requests with a documented approval workflow. | Implemented | `backend/src/admin.ts:93-137`, `docs/access-control.md:24-37`, Phase 2 live approval | None | — |
| 1.1-5 | Enforce separation of duties so that no single user can both request and approve a privileged role change. | Implemented | `backend/src/policy.ts:37-47`, `backend/src/admin.ts:114-118`, `backend/src/seed.ts` (dual Auditors `sara.auditor` & `rahel.auditor`), `docs/access-control.md` (break-glass), `audit-tmp/test_stage1_7_second_auditor.mjs`, Phase 2 self-approval `403` | None (Stage 1.7 added 2nd seeded Auditor + documented break-glass procedure) | — |
| 1.1-6 | Maintain an audit trail for all role assignments and changes. | Implemented | `backend/src/admin.ts:105,135,156`, `RoleRequest` model, Phase 2 live `role.approved` & `access.revoked` logs | None | — |
| 1.1-7 | Review role assignments periodically (e.g., quarterly) to remove stale access. | Implemented | `backend/src/admin.ts:30-31,140-158`, `frontend/src/pages/security.tsx:103,128-137`, Phase 2 live `access-reviews` revocation | None (90d age flags verified in code) | — |
| 1.2-1 | Design a secure user registration form that collects only necessary information. | Implemented | `frontend/src/pages/auth.tsx:200-210`, `backend/src/auth.ts:163-164`, `phase1-registration-page.png` (4 inputs), Phase 2 `role:ADMIN` rejected `400` | None | — |
| 1.2-2 | Implement email or mobile phone verification before account activation. | Not verifiable | `backend/src/auth.ts:178-197,224`, `frontend/src/pages/auth.tsx:237-240`, Phase 2 invalid `verify-email` rejected `400` | Live positive registration->Mailpit activation blocked by PoW CAPTCHA policy; local Mailpit only | Configure reCAPTCHA test keys or verify manually in browser (`S`) |
| 1.2-3 | Use CAPTCHA (e.g., reCAPTCHA v3) to prevent automated fake account creation while remaining user-friendly. | Partial | `backend/src/auth.ts:122-175`, `frontend/src/pages/auth.tsx:13-37,205-232`, `backend/test/security.spec.ts` (mocked v3 fail-closed + honeypot/timing), `audit-tmp/test_stage4_4_captcha_hardening.mjs` | Default `.env` leaves `RECAPTCHA_*` unset (fallback PoW + honeypot + min-submit delay raises bot cost without proving human presence); live CAPTCHA execution requires user reCAPTCHA v3 keys | Create free v3 keys at `google.com/recaptcha/admin` (`localhost`) and rebuild `web api` (`S` — Human Action) |
| 1.2-4 | Allow users to securely update and manage their profiles. | Implemented | `backend/src/auth.ts:478-484`, `frontend/src/pages/security.tsx:343-345`, Phase 2 `PUT /api/account/profile` & `role` rejection | None | — |
| 1.2-5 | Support biometric authentication where applicable, with a secure fallback method. | Implemented | `backend/src/auth.ts`, `frontend/src/pages/security.tsx`, `backend/test/security.spec.ts` (24 tests), `audit-tmp/test_stage5_2_webauthn.mjs` | Hardware Windows Hello / FIDO2 on an end-user workstation still requires trusting `certs/ca.crt` (`README.md:21`) | Import `certs/ca.crt` on user browser when using hardware Windows Hello (`S`) |
| 1.2-6 | Implement secure account recovery (identity verification before password reset). | Implemented | `backend/src/auth.ts:309-371`, Phase 2 live `password/forgot->reset` (email + TOTP) & `mfa/recover->reset` (password + email) | None | — |
| 1.3-1 | Password policies: Enforce minimum length (12+ chars), complexity, common/breached list checks, user guidance. | Implemented | `backend/src/policy.ts:49-65`, `backend/src/auth.ts:67-115`, `backend/src/data/breached-top100k.txt.gz`, `frontend/src/ui.tsx:349-369`, `audit-tmp/test_stage4_1_hibp_offline.mjs`, Phase 2 HIBP `400` | None (Stage 4.1 added 101k+ bundled offline breached dataset & `HIBP_FAIL_MODE=fallback|closed`) | — |
| 1.3-2 | Password hashing: Modern salted hashing (Argon2id/bcrypt/scrypt), no plaintext. | Implemented | `backend/src/auth.ts:22-25`, Phase 2 DB query verified 5 unique `$argon2id$` hashes | None | — |
| 1.3-3 | Account lockout policy: Lock accounts after failed attempts (5), duration, unlock procedure. | Implemented | `backend/src/auth.ts:20-21,127-153,210-238`, `backend/src/admin.ts:35-40`, `audit-tmp/test_stage1_3_login_oracle.mjs`, Phase 2 5-failure lock (15m) + unlock | None (Stage 1.3 eliminated disabled/unverified password oracle in `login()`) | — |
| 1.3-4 | Secure password transmission: Enforce HTTPS/TLS, no passwords in URLs/logs. | Implemented | `deploy/nginx.conf:21-33`, `backend/src/auth.ts:111`, Phase 2 HTTP->HTTPS 301, TLS 1.3/1.2, TLS 1.1 refused | Uses local CA (`certs/ca.crt`) | Use CA-signed cert in real deployment (`S`) |
| 1.3-5 | Password change: Secure change and reset flow with identity verification. | Implemented | `backend/src/auth.ts:335-371,486-502`, `audit-tmp/test_stage1_2_password_limit.mjs`, Phase 2 change + reset + session revocation | None (Stage 1.2 fixed `PUT /api/account/password` to check credential failures separately from policy rejections) | — |
| 1.3-6 | Rate limiting: Apply rate limiting on login and password-reset endpoints. | Implemented | `backend/src/http.ts:42-105`, `backend/src/main.ts`, `backend/src/auth.ts`, `deploy/nginx.conf`, `audit-tmp/test_stage4_2_rate_limit_ip.mjs`, Phase 2 live `429` & XFF spoof resistance | Docker Desktop Windows NAT collapses host source IPs to `172.20.0.1`; compensated by per-account buckets & trusted proxy CIDRs | Deploy behind native host/L7 proxy (`TRUSTED_PROXY_CIDR`) for distinct client IPs (`—`) |
| 1.4-1 | Implement token-based authentication (JWT or opaque tokens). | Implemented | `backend/src/http.ts:89-106`, Phase 2 DB check verified 64-char SHA-256 `Session` token hashes | None | — |
| 1.4-2 | Store tokens securely (HttpOnly, Secure cookies; avoid localStorage). | Implemented | `backend/src/http.ts:69-76`, Phase 2 `Set-Cookie` check & empty Chrome `localStorage`/`sessionStorage` | None | — |
| 1.4-3 | Set short token expiration and implement refresh tokens with rotation. | Implemented | `backend/src/http.ts:16,72`, `backend/src/auth.ts:373-398`, Phase 2 live `Max-Age=600`, rotation, reuse kills session | None | — |
| 1.4-4 | Support token revocation and secure logout. | Implemented | `backend/src/http.ts:108-113`, `backend/src/auth.ts:400-406,500-505`, Phase 2 live logout & password/role revocations | None | — |
| 1.4-5 | Enforce session timeout and idle timeout. | Implemented | `backend/src/http.ts:15,17,135-140`, `frontend/src/main.tsx:50-74`, Phase 2 live `IDLE` 401 & 8h `expiresAt` | None | — |
| 1.4-6 | Protect against session fixation and CSRF (anti-CSRF tokens, SameSite cookies). | Implemented | `backend/src/auth.ts:250-255`, `backend/src/http.ts:126,142`, Phase 2 live session rotation on MFA & `403` without CSRF/Origin | `/api/auth/refresh` skips `X-CSRF-Token` (`@Public()`) | Check `X-CSRF-Token` on `refresh` too (`S`) |
| 1.5-1 | Require username/password as the first factor. | Implemented | `backend/src/http.ts:143`, `backend/src/auth.ts:225-227`, Phase 2 `401 MFA` on `/api/parts` before 2FA | None | — |
| 1.5-2 | Implement at least one additional factor (TOTP, push, hardware token, biometrics). | Implemented | `backend/src/auth.ts:231-290`, Phase 1 & 2 TOTP enrollment & single-use code check across all 5 roles | None | — |
| 1.5-3 | Provide secure MFA enrollment, backup codes, and account recovery procedures. | Implemented | `backend/src/auth.ts:231-333`, `phase1-mfa-setup.png`, `audit-tmp/test_stage1_1_mfa_reset.mjs`, Phase 2 backup code single-use & `mfa/recover->reset` | None (Stage 1.1 fixed `totpLastStep: 0` reset in `auth.ts:324`) | — |
| 2.1-1 | Log all user activities (username, timestamp, IP address, action performed). | Implemented | `backend/src/core.ts:53-73`, Phase 2 `/api/logs` & `AuditLog` inspection | Behind Docker Desktop NAT, `ip` records `172.20.0.1` | Document/deploy outside NAT proxy (`S`) |
| 2.1-2 | Capture authentication events (success/failure), authorization decisions, and data changes. | Implemented | `backend/src/http.ts:152-167`, `auth.ts`, `stock.ts`, Phase 2 verified `login:ok/failed`, `authorization:ok/denied`, `part.updated`, `profile.updated` | None | — |
| 2.1-3 | Log access to sensitive resources and administrative actions. | Implemented | `backend/src/stock.ts:145,253`, `backend/src/admin.ts:14-16,184`, `http.ts:163-167`, Phase 2 `part.file.read`, `user.unlocked`, `role.approved`, `access.revoked` | None | — |
| 2.2-1 | Log critical system events: startup, shutdown, config changes, service failures, security alerts. | Implemented | `backend/src/main.ts:33-48`, `worker.ts:163`, `http.ts:198-201`, `core.ts:82`, Phase 2 live `startup`, `worker.startup`, `shutdown`, `service.failure`, `security.alert` | Unused `process.env.CAPTCHA` in `main.ts:37` | Remove dead env var from fingerprint (`S`) |
| 2.3-1 | Encrypt stored logs to protect sensitive information. | Implemented | `backend/src/core.ts:65`, Phase 2 DB query confirmed AES-256-GCM base64 ciphertext in `AuditLog.detail` | None | — |
| 2.3-2 | Implement tamper-evident logging (append-only, hashing, or WORM). | Implemented | `backend/src/core.ts:67-72`, `migration.sql:297-312`, `deploy/grants.sql:7-9`, `worker.ts:25-32`, Phase 2 `tampertest` & `/api/logs/verify` | `HMAC_KEY` in `api` container means host/API root compromise can forge chains between hourly offsite pins | Ship logs to external append-only sink (`L`) |
| 2.3-3 | Restrict log access to authorized personnel only. | Implemented | `backend/src/policy.ts:21`, `backend/src/admin.ts:160,178`, Phase 2 `403` for non-Auditors | None | — |
| 2.4-1 | Aggregate logs in a centralized system (e.g., SIEM) for easier monitoring and correlation. | Implemented | `docker-compose.yml` (`loki`, `alloy`, `grafana`), `deploy/loki/loki-config.yml`, `deploy/alloy/config.alloy`, `deploy/grafana/provisioning/*`, `backend/src/core.ts`, `worker.ts`, `backend/test/security.spec.ts` (27 tests), `audit-tmp/test_stage6_4_centralized_logging.mjs` | Local host hosts Loki/Grafana volumes; send to external SIEM cluster in distributed prod | — |
| 2.4-2 | Define log retention policies in line with legal and operational requirements. | Implemented | `backend/src/worker.ts:17,141-149`, `docs/data-classification.md:26`, `LOG_RETENTION_DAYS=365` verified in `worker` | None | — |
| 2.4-3 | Monitor dashboards for security-relevant trends. | Implemented | `backend/src/admin.ts:228-238`, `frontend/src/pages/security.tsx:227-271`, `phase1-dashboard-auditor.png` | None | — |
| 2.5-1 | Implement alerting for critical events and anomalies. | Implemented | `backend/src/core.ts:76-84`, `auth.ts`, `admin.ts`, `http.ts`, `stock.ts`, `worker.ts`, Phase 2 live DB `Alert` rows for 5 alert types | None | — |
| 2.5-2 | Route alerts to responsible teams with clear escalation procedures. | Implemented | `backend/src/core.ts` (`routeAlert`, `postAlertWebhook`, `buildSmtpConfig`), `backend/src/worker.ts` (`checkEscalations`), `docs/incident-response.md`, `backend/test/security.spec.ts` (26 tests), `audit-tmp/test_stage6_2_alert_routing.mjs` | Local Mailpit is default SMTP in dev; real SMTP/webhook URLs configured per deployment; human IR phone list stays tracked under `6.1-3` | Set production `SMTP_*` & `ALERT_WEBHOOK_URL` in `.env` (`—`) |
| 3-1 | Regular backups: Schedule automated full and incremental backups per RPO/RTO. | Implemented | `backend/src/worker.ts:34-67,108-116`, `docs/backup-and-recovery.md:5-19`, Phase 2 live `full` backup & `BACKUP_KEEP_DAYS=14` | None | — |
| 3-2 | Backup encryption: Encrypt backups at rest and in transit. | Implemented | `backend/src/worker.ts:54,59`, `backend/src/backup-store.ts`, `docker-compose.yml`, `scripts/setup.sh`, `audit-tmp/test_stage6_1_offsite_tls.mjs` | None (Stage 6.1 enabled HTTPS-only SeaweedFS S3 + fail-closed `https://` validation) | — |
| 3-3 | Offsite and immutable copies: Follow 3-2-1 rule and keep at least one immutable copy. | Partial | `docker-compose.yml`, `backend/src/backup-store.ts`, Phase 2 S3 `COMPLIANCE` Object Lock refusal, remote `OFFSITE_*` configurability | Default `offsite` SeaweedFS runs on the same host (not offsite 3-2-1) | Create remote B2/R2/S3 Object-Lock bucket & set `OFFSITE_*` env vars (`S` — Human Action) |
| 3-4 | Access control: Restrict backup access to authorized administrators only. | Implemented | `backend/src/policy.ts:23`, `docker-compose.yml:110-121,168-170`, Phase 2 `403` for non-Admins & `api` blocked from `/backups` and `offsite:9000` | None | — |
| 3-5 | Restoration testing: Periodically test backup restoration to verify integrity and recoverability. | Implemented | `backend/src/worker.ts:70-90,115`, `scripts/restore.sh`, Phase 2 live `restore-test` (`5 parts, 4 stock entries, 268 log entries, 1 file`) | None | — |
| 3-6 | Audit logging: Log all backup and restore operations. | Implemented | `backend/src/admin.ts:250`, `backend/src/worker.ts:99,103,134`, Phase 2 `backup.full` & `restore.test` in `AuditLog` | None | — |
| 3-7 | Secure disposal: Securely wipe or destroy backup media at end of life. | Implemented | `backend/src/worker.ts:119-135`, `backend/src/backup-store.ts`, `docs/backup-and-recovery.md:64-72`, `audit-tmp/test_stage2_3_s3_lifecycle.mjs` | None for software lifecycle (`Expiration.Days=31 >= 30d` lock verified); physical SSD/HDD destruction is a decommissioning procedure | — |
| 4.1-1 | Validate all input on the server side. | Implemented | `backend/src/http.ts:31-38`, `auth.ts:464-489`, `stock.ts:240-243`, `admin.ts`, `audit-tmp/test_stage1_5_validation.mjs`, Phase 2 negative input `400`s | None (Stage 1.5 added strict Zod schemas on WebAuthn bodies & `stock.csv` `kind`) | — |
| 4.1-2 | Use parameterized queries to prevent SQL injection. | Implemented | Prisma + tagged `$queryRaw`/`$executeRaw` only, zero `RawUnsafe`, Phase 2 live SQLi tests treated safely | None | — |
| 4.1-3 | Apply output encoding to prevent cross-site scripting (XSS). | Implemented | React JSX escaping, zero `dangerouslySetInnerHTML`, `csvCell`, Phase 2 live Chrome XSS `<img src=x onerror=alert(1)>` rendered as text | None | — |
| 4.1-4 | Enforce allow-lists for file uploads (type, size, content). | Implemented | `backend/src/stock.ts:48-53,125-138`, Phase 2 rejected HTML-as-PNG `400`, >2MB `413`, sanitized `../../evil.html` | None | — |
| 4.2-1 | Return generic error messages to users; never expose stack traces, DB errors, or paths. | Implemented | `backend/src/http.ts:176-204`, Phase 2 live malformed JSON `400` and `500` ref `LRks8rxL` | None | — |
| 4.2-2 | Log detailed errors internally for debugging. | Implemented | `backend/src/http.ts:197-201`, Phase 2 `api` log & `AuditLog` `service.failure` matched ref `LRks8rxL` | None | — |
| 4.3-1 | Enable HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy. | Implemented | `deploy/nginx.conf:44`, `deploy/proxy_api.inc`, `frontend/src/viz.tsx`, `frontend/src/ui.tsx`, `audit-tmp/test_stage4_3_csp.mjs`, `audit-tmp/test_stage2_2_corp_header.mjs`, `zap-report.html` (`PASS: CSP`, 0 Medium) | None (`'unsafe-inline'` eliminated in Stage 4.3; CORP `same-origin` fixed Stage 2.2) | — |
| 4.4-1 | Encrypt sensitive data at rest and in transit (TLS 1.2+, prefer TLS 1.3). | Implemented | `backend/src/crypto.ts`, `http.ts`, `auth.ts`, `seed.ts`, `docs/data-classification.md`, `audit-tmp/test_stage6_6_encryption.mjs`, `test_stage6_1_offsite_tls.mjs`, `phase2_infra_checks.mjs` | Functional plaintext columns documented in `data-classification.md`; elevated `manage-bde -status` confirmation needed (`Access Denied` without admin) | Run `manage-bde -status` as Administrator to confirm BitLocker cipher/protectors (`S` — Human Action) |
| 4.4-2 | Classify data (public, internal, confidential, restricted) and apply controls accordingly. | Implemented | `docs/data-classification.md:3-36` maps all 4 classes to concrete schema/crypto/RBAC controls | None | — |
| 4.4-3 | Mask or pseudonymize personal data in non-production environments. | Implemented | `deploy/mask.sql:1-5`, Phase 2 tested on `masktest` DB copy | None | — |
| 4.4-4 | Define data retention and secure deletion policies. | Implemented | `docs/data-classification.md:14-28`, `backend/src/admin.ts:61-77` (`erase` + `RetiredName`), `backend/src/worker.ts:131-149` | None | — |
| 4.5-1 | Authenticate and authorize every API request. | Implemented | `backend/src/main.ts:55`, `backend/src/http.ts:117-172`, Phase 2 all 45 non-public routes returned `401` anonymously | None | — |
| 4.5-2 | Apply rate limiting and input size limits on APIs. | Implemented | `deploy/nginx.conf:2-3,34`, `backend/src/main.ts:73`, `backend/src/http.ts:42-67,125`, Phase 2 `413` & `429` verified | See `1.3-6` for Docker Desktop NAT IP caveat | — |
| 4.5-3 | Use mutual TLS (mTLS) for service-to-service communication where appropriate. | Implemented | `deploy/proxy_api.inc:8-13`, `backend/src/main.ts:66-69`, `deploy/pg_hba.conf:2-3`, Phase 2 `web->api` & `worker->db` cert enforcement verified | `offsite` S3 uses HTTP (tracked in `3-2`) | — |
| 4.5-4 | Document and restrict exposed endpoints. | Implemented | `docs/api.md` matches all 56 mapped routes; `docker compose ps` exposes only `web` (8443/8080) & `mail` (8025) on `127.0.0.1` | None | — |
| 5.1-1 | Follow secure coding standards (e.g., OWASP ASVS, OWASP Top 10). | Implemented | `docs/secure-development.md:3-20`, `backend/test/security.spec.ts` (19/19 passed), `README.md:61` & `backend/package.json` `pretest`, `audit-tmp/test_stage1_6_readme.mjs` | None | — |
| 5.1-2 | Conduct peer code reviews with a security focus. | Partial | `.github/pull_request_template.md`, `docs/code-review.md:1-28` | Human peer review table explicitly blank (`"Not done yet"`) | Have human peer review `backend/src` and sign `docs/code-review.md` (`S`) |
| 5.1-3 | Avoid hard-coded credentials and insecure defaults. | Implemented | `backend/src/crypto.ts:4-8`, `main.ts:62-64`, `scripts/setup.sh`, `tests/ops.sh --scans`, `docs/test-results/static-scans.md`, `audit-tmp/test_stage2_5_scanners.mjs` (Gitleaks: `no leaks found`) | None | — |
| 5.2-1 | Perform static application security testing (SAST) and dynamic application security testing (DAST). | Implemented | `tests/ops.sh --scans`, `docs/test-results/static-scans.md` (Semgrep: 0 findings), `zap-report.html` (60 PASS), `zap-active-report.html` / `zap-active-report.json` (Ajax Spider + active DAST on staging: 20 URLs, `114 PASS`, `0` High/Medium/Low) | Authenticated role-session active spidering deferred to `phase2_app_checks.mjs` API fuzz/attack suite | — |
| 5.2-2 | Conduct dependency scanning for known vulnerabilities. | Implemented | Stage 2.4 `audit-tmp/test_stage2_4_audit.mjs`: `npm audit` -> **0 vulnerabilities** across `backend` (full & `--omit=dev`), `frontend`, and `tests` | None | — |
| 5.2-3 | Perform penetration testing before major releases. | Partial | `docs/pentest-report.md` (updated with staging ZAP active scan & limitations) | Author + AI/ZAP self-assessment only, not an independent penetration test | Arrange independent tester before production release (`M` — Human Action) |
| 5.2-4 | Integrate security checks into the CI/CD pipeline. | Partial | `.github/workflows/ci.yml:1-62` (fixed Gitleaks `safe.directory` & Semgrep exclusions in Stage 6.3; non-PoW steps verified locally) | Never executed on GitHub Actions remote runner | Push branch to GitHub & verify green Actions workflow (`S` — Human Action Stage 7.5) |
| 5.3-1 | Use staging environments for testing before production deployment. | Implemented | `README.md:62-64`, `scripts/deploy.sh`, `tests/ops.sh`, `.env.staging` support on isolated ports | None | — |
| 5.3-2 | Maintain version control and reproducible builds. | Implemented | `.git` (`main` + `hardening` branch), `package-lock.json`, `npm ci`, SHA-256 pinned Docker base images, `tests/ops.sh --scans` | None | — |
| 5.3-3 | Implement rollback procedures and verified backups before deployment. | Implemented | `scripts/deploy.sh:18-52`, `scripts/rollback.sh:1-8` | None | — |
| 6.1-1 | Define roles and responsibilities for incident handling. | Implemented | `docs/incident-response.md:3-11` | None | — |
| 6.1-2 | Establish procedures for detection, containment, eradication, recovery, and post-incident review. | Implemented | `docs/incident-response.md:38-71` | None | — |
| 6.1-3 | Maintain contact lists and escalation paths. | Partial | `docs/incident-response.md:13-36` | Contact table uses demo accounts and `"to be filled"` without phone numbers | Fill real staff names, emails, and phone numbers (`S`) |
| 6.2-1 | Define RPO and RTO for critical systems. | Implemented | `docs/backup-and-recovery.md:5-9` (RPO 1h, RTO 2h DB/uploads, 1h app) | None | — |
| 6.2-2 | Document and test disaster recovery procedures. | Implemented | `docs/backup-and-recovery.md:38-57`, `scripts/restore.sh`, `backend/src/restore.ts`, Phase 2 live `restore-test` passed | None | — |
| 6.2-3 | Maintain redundant infrastructure where required. | Implemented | `docker-compose.yml` (`lb`, `web` x 2, `api` x 2, healthchecks, `unless-stopped`), `deploy/lb.conf`, `deploy/proxy_api.inc`, `docs/backup-and-recovery.md`, `audit-tmp/test_stage6_5_redundancy.mjs` | Single-host boundary keeps `db`/`worker`/`offsite` on one host (multi-host clustering is out of scope; compensated by verified 11 s restore vs 2 h RTO) | Provision multi-host DB standby & offsite cluster when scaling out (`L`) |
| 6.3-1 | Train users on phishing, password hygiene, MFA, and incident reporting. | Implemented | `docs/training.md:1-39`, `frontend/src/pages/security.tsx:394-421` (`Guidance` screen) | None | — |
| 6.3-2 | Run periodic awareness campaigns and simulated phishing tests. | Partial | `docs/training.md:41-52`, `backend/src/admin.ts:201-225`, `frontend/src/pages/auth.tsx:247-262` | Feature & schedule built, but only demo accounts exist; no real staff campaign run | Run campaign with real users & track quiz completion (`S`) |
| 8-1 | Identify applicable legal and regulatory requirements (e.g., data protection laws). | Partial | `docs/compliance.md:3-12` (Ethiopia Proclamations 1321/2024 & 958/2016) | Explicitly notes secondary-source summary unverified against official Negarit Gazette | Verify exact articles in official Gazette (`S`) |
| 8-2 | Maintain security policies and acceptable use policies. | Implemented | `docs/security-policy.md:1-38` | None (blank staff sign-off lines expected for policy template) | — |
| 8-3 | Conduct periodic security reviews and audits. | Partial | `docs/compliance.md:20-31` | Calendar defined, but periodic audit records over time do not yet exist | Record first quarterly review & signed minutes (`S`) |
| 8-4 | Track and remediate identified risks using a risk register. | Implemented | `docs/risk-register.md:1-20` (14 GuardedParts-specific risks R1–R14 tracked) | None | — |
| 8-5 | Document change management procedures for security-relevant changes. | Partial | `docs/compliance.md:37-48`, `.github/pull_request_template.md`, local `.git` history on `hardening` branch | Local commits recorded; remote GitHub PR workflow not yet run until Stage 7.5 push | Push repo and enforce PR review on GitHub (`S`) |

---

## 6. Prioritized Gaps (Sorted by Severity & Grade Risk)

1. **High / High Grade Risk — `1.5-3` (`backend/src/auth.ts:324`):** `mfa/reset` fails to reset `totpLastStep: 0`, breaking immediate TOTP re-enrollment after recovery. **(Fix: S)**
2. **High / High Grade Risk — `3-3` (`docker-compose.yml`):** Local `offsite` SeaweedFS stands in on the same host (note `3-2` offsite HTTPS/TLS was resolved in Stage 6.1; remote 3-2-1 bucket requires user configuration). **(Fix: S — Human Action)**
3. **High / High Grade Risk — `1.2-3` (`backend/src/auth.ts:73-80`, `scripts/setup.sh:50-51`):** Default CAPTCHA is browser-solved PoW without human verification; also blocks automated `1.2-2` verification without solving PoW. **(Fix: S)**
4. **High / High Grade Risk — `5.1-2`, `5.2-4`, `6.1-3`:** Pre-existing open governance gaps—human peer review blank (`docs/code-review.md`), CI workflow never run on GitHub (`.github/workflows/ci.yml`), and IR contacts incomplete (`docs/incident-response.md`). **(Fix: S)**
5. **Resolved in Stage 6.3 (`5.2-1`):** `tests/ops.sh --scans` (Semgrep `0` findings + Gitleaks `no leaks`) and OWASP ZAP Ajax Active Scan on staging (`114 PASS, 0 High/Medium/Low`, `zap-active-report.html`) completed cleanly; `.github/workflows/ci.yml` validated locally (`5.2-4` & `8-5` await GitHub push in Stage 7.5).
6. **Medium / Medium Grade Risk — `1.3-5` & `1.3-6` (`backend/src/auth.ts:489`, `deploy/proxy_api.inc:15`):** `PUT /api/account/password` counts invalid new passwords toward `5/15m` rate limit before validation; Docker Desktop NAT shares `172.20.0.1` across all clients. **(Fix: S)**
7. **Medium Grade Risk — (Resolved Stage 2.3) `3-7`:** Offsite S3 lifecycle expiration rule now configured in `backend/src/backup-store.ts` and verified live.
8. **Medium / Low-Medium Grade Risk — `1.4-6`:** `/api/auth/refresh` relies on `SameSite=Strict` + `Origin` without `X-CSRF-Token`. **(Fix: S)**
9. **Low-Medium / Course-Scoped Architectural Limits — `1.2-2`, `5.2-3`, `6.3-2`, `8-1`, `8-3`:** Local Mailpit default without external SMTP creds, elevated host `manage-bde` BitLocker confirmation pending (`System.Volume.BitLockerProtection=1` observed), single-host boundary (`db` standby deferred per measured 11 s restore vs 2 h RTO), author pentest, and operational cadence over time.

---

## 7. Running Stack & How to Stop

- **Running right now:**
  - Application: `https://localhost:8443` (`guardedparts-lb-1` -> `web-1`, `web-2` -> `api-1`, `api-2`, `db`, `worker`, `offsite`)
  - Centralized logging dashboard (Grafana): `http://localhost:3000` (`guardedparts-grafana-1`, admin password in `.env`)
  - Mailpit mailbox: `http://localhost:8025` (`guardedparts-mail-1`)
- **To stop the stack:** `docker compose down` (add `-v` only if you want to remove volumes/data).
