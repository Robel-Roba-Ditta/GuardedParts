# Code review record

How code is reviewed: the checklist in `.github/pull_request_template.md`, applied to every security-relevant change.

## Review 1: independent AI code review (December 2026)

A second AI agent, given the code without the author's conclusions, reviewed the backend and operations scripts. This is not a substitute for a review by a person.

| Finding | Fix |
|---|---|
| Parallel wrong guesses could all be answered before the account locked | Each attempt is reserved atomically before it is judged |
| Rate limits could be exceeded by simultaneous requests | Counting and recording happen under a database lock |
| A backup-code sign-in counted as a fresh authenticator code | Only an authenticator code grants step-up freshness |
| An administrator could disable the Security Auditor | Refused; disabling privileged accounts raises an alert |
| A waiting role request could restore access an audit had just revoked | Reviews close waiting requests; approval requires the role to be unchanged |
| A stock figure edited directly in the database went unnoticed | Compared with the sealed ledger, alert on mismatch |
| Deleting the newest log entries left the chain valid | The newest entry is pinned in the locked backup store |
| Offsite listing stopped after 1000 objects | All pages are read |
| A failed restore could destroy the current data | Restores into a separate volume first and keeps a safety copy |
| A failed release could leave the service down | Rolls back to the last healthy images |

## Review 2: peer review by a person (`REQUIRES HUMAN ACTION` — 5.1-2)

**Status:** Not done yet. Requirement 5.1-2 requires an independent security-focused peer code review by a human reviewer (classmate/teammate) before sign-off. Do **not** fabricate reviewer names, findings, or signatures.

### Reviewer Instructions
1. Check out the target commit on the `hardening` (or `main`) branch.
2. Walk through every priority file below and record each checklist item as `PASS`, `FINDING`, or `N/A` in your notes.
3. Log any defects discovered (severity, file/line, reproduction, recommended fix) and sign the blank table at the bottom only after finishing the review.

### Priority Files to Read
| Area | Files to inspect |
|---|---|
| Authentication, Passwords, MFA, Crypto | `backend/src/auth.ts`, `backend/src/policy.ts`, `backend/src/crypto.ts` |
| Authorization, RBAC, SoD, Rate Limits | `backend/src/http.ts`, `backend/src/admin.ts`, `backend/src/core.ts` |
| Inventory, Uploads, Reports | `backend/src/stock.ts`, `backend/src/main.ts`, `backend/prisma/schema.prisma` |
| Backups, Alert Routing, Log Shipping | `backend/src/worker.ts`, `backend/src/backup-store.ts`, `backend/src/restore.ts` |
| Frontend Security Controls | `frontend/src/api.ts`, `frontend/src/main.tsx`, `frontend/src/rules.ts`, `frontend/src/ui.tsx`, `frontend/src/pages/*.tsx` |
| Proxy, DB Grants & Container Hardening | `deploy/nginx.conf`, `deploy/lb.conf`, `deploy/proxy_api.inc`, `deploy/grants.sql`, `deploy/pg_hba.conf`, `docker-compose.yml` |

### OWASP ASVS / Top 10 Peer Review Checklist
- [ ] **Auth & Passwords (ASVS V2):** 12+ character policy, HIBP + local 100k breached-password fallback (`HIBP_FAIL_MODE`), Argon2id hashing, lockout after 5 failures, no username/account-state enumeration oracle in login or registration, rate limits on login/reset/password change.
- [ ] **MFA & Session Management (ASVS V2/V3):** TOTP `totpLastStep` anti-replay and reset handling, one-time backup codes, WebAuthn challenge verification and removal step-up, `HttpOnly`/`Secure`/`SameSite=Strict` cookies, encrypted session secrets (`csrf`, `challenge`, `userAgent`), refresh token reuse revocation, CSRF double-submit check, idle & absolute timeouts.
- [ ] **Access Control & Separation of Duties (ASVS V4):** Every route in `http.ts`, `admin.ts`, and `stock.ts` enforces `@Roles(...)` or explicit ownership/auth guards; requester cannot approve their own role request (`policy.ts` / `admin.ts`); two seeded auditors (`sara.auditor`, `rahel.auditor`); break-glass auditability.
- [ ] **Validation, Injection, XSS & Uploads (ASVS V5/V12):** Zod validation on all request bodies/queries; zero raw SQL string interpolation; CSV export neutralization; magic-byte + MIME + size + filename sanitization on uploads; generic user-facing errors without stack traces.
- [ ] **Crypto, Logging & Privacy (ASVS V6/V7/V8):** Separate `DATA_KEY`, `PII_KEY`, `LOG_KEY` from `.env`; AES-256-GCM authenticated encryption for PII/restricted session fields and audit entries; SHA-256 tamper-evident audit hash chain; PII masking script (`deploy/mask.sql`) clean.
- [ ] **Deployment, Backups & Supply Chain (ASVS V14):** Non-root containers, dropped capabilities, read-only root filesystems where configured, internal-only DB/Loki/offsite networks, TLS 1.2/1.3 & CSP without `'unsafe-inline'`, HTTPS SeaweedFS offsite backup + Object Lock + retention sweep, clean Semgrep/Gitleaks/`npm audit`.

### Human Peer Review Sign-Off (`REQUIRES HUMAN ACTION`)

| Reviewer (Full Name & ID) | Date | Branch / Commit | Files / Areas Reviewed | Findings Summary (or None) | Outcome (Approve / Changes Requested) | Signature |
|---|---|---|---|---|---|---|
| | | | | | | |
| | | | | | | |
