# Baseline Before Hardening (Stage 0)

**Date:** 13 December 2026  
**Branch:** `hardening` (branched from baseline `main` commit `cd95144`)  
**Target:** `https://localhost:8443` and `http://localhost:8025`

## 1. Specification Coverage Baseline (from `docs/audit-report.md`)
- **Implemented:** 59 / 85 (69.4%)
- **Partial:** 24 / 85 (28.2%)
- **Not verifiable:** 2 / 85 (2.4%)
- **Missing:** 0 / 85 (0.0%)

## 2. Container Health (`docker compose ps`)
- `guardedparts-db-1`: Up (healthy)
- `guardedparts-mail-1`: Up (healthy) — `127.0.0.1:8025->8025/tcp`
- `guardedparts-web-1`: Up — `127.0.0.1:8080->8080/tcp`, `127.0.0.1:8443->8443/tcp` (running as `uid=0(root)`)
- `guardedparts-api-1`, `guardedparts-api-2`: Up (`uid=1000(node)`)
- `guardedparts-worker-1`: Up (`uid=999(postgres)`)
- `guardedparts-offsite-1`: Up (plain HTTP `:9000` on `offsitenet`)

## 3. Unit Tests
Command: `cd backend && npx prisma generate && npm test`  
Result: **1 suite passed, 18 / 18 tests passed** (`test/security.spec.ts`). *(Note: running `npm test` without `npx prisma generate` fails on fresh checkout.)*

## 4. `npm audit` Summary
- `backend` (`npm audit`): **19 moderate** (all in `glob <=14.0.5` via `jest` / `ts-jest` devDependencies), 0 high, 0 critical.
- `backend` (`npm audit --omit=dev`): **0 vulnerabilities**.
- `frontend` (`npm audit`): **0 vulnerabilities**.
- `tests` (`npm audit`): **0 vulnerabilities**.

## 5. HTTP Security Headers (`curl.exe -k -I https://localhost:8443`)
- `HTTP/1.1 200 OK`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `Content-Security-Policy: default-src 'self'; script-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; frame-src https://www.google.com/recaptcha/; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://www.google.com/recaptcha/; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Opener-Policy: same-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- Missing: `Cross-Origin-Resource-Policy`

## 6. Live Regression Suites & Role Logins
- `audit-tmp/phase2_app_checks.mjs`: **13 / 13 passed** (`551` intact audit log entries observed in browser check; `478` verified during app check; full backup + restore-test succeeded).
- `audit-tmp/phase2_infra_checks.mjs`: **9 / 9 passed** (DB PII `enc:...`, unique `$argon2id$`, `tampertest` chain detection, `masktest` masking, S3 `COMPLIANCE` object lock, mTLS `web->api` and `worker->db`, generic `500`, timeouts, `429` rate limits + XFF spoof resistance).
- `audit-tmp/phase2_browser_checks.mjs`: **3 / 3 passed** (empty `localStorage`/`sessionStorage`, `<img src=x onerror=alert(1)>` escaped safely, Auditor UI integrity check `551 entries intact`).
- `audit-tmp/smoke_roles.mjs`: **5 / 5 passed** (`samuel.tech` -> `TECHNICIAN`, `dawit.store` -> `STOREKEEPER`, `hana.manager` -> `MANAGER`, `abel.admin` -> `ADMIN`, `sara.auditor` -> `AUDITOR`, all with TOTP).
