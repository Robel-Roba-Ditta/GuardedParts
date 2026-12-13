# Baseline Before Release Preparation (Stage 0)

**Date:** 13 December 2026  
**Branch:** `release-prep` (branched from `hardening` at commit `957b715`)  
**Sibling Backup:** `../GuardedParts-backup-2026-12-13` (includes `.env`, `.env.staging`, `certs/`)  
**Target:** `https://localhost:8443` and `http://localhost:8025`

## 1. Repository Size & Dependency Baseline

- **Tracked files (`git ls-files`):** 150
- **Non-ignored working files (excluding `.git/`, `node_modules/`, `.scan/`, `dist/`):** 198 files (`7,492,696` bytes)
- **`backend/package.json`:** 16 `dependencies`, 11 `devDependencies`
- **`frontend/package.json`:** 6 `dependencies`, 7 `devDependencies`
- **`tests/package.json`:** 0 `dependencies`, 2 `devDependencies`
- **`npm audit` (all 3 packages):** 0 vulnerabilities

## 2. Container Health (`docker compose ps`)

All 12 active containers running (plus completed one-shot `migrate`):

- `alloy`: running
- `api` (x2): running (healthy)
- `db`: running (healthy)
- `grafana`: running (healthy)
- `lb`: running (healthy)
- `loki`: running (healthy)
- `mail`: running (healthy)
- `offsite`: running
- `web` (x2): running (healthy)
- `worker`: running (healthy)

## 3. Unit Tests & Frontend Build

- **`cd backend && npm test` (runs `pretest: prisma generate` + `jest`):** 1 suite passed, **28 / 28 tests passed** (`test/security.spec.ts`)
- **`cd frontend && npm run build` (`tsc --noEmit && vite build`):** Passed cleanly (`dist/assets/index-DPe0xNdf.js`, `365.99 kB`)

## 4. Security Headers (`curl.exe -k -I https://localhost:8443`)

- `HTTP/1.1 200 OK`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `Content-Security-Policy: default-src 'self'; script-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; frame-src https://www.google.com/recaptcha/; style-src 'self'; style-src-elem 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://www.google.com/recaptcha/; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`

## 5. Live Security & Regression Suites

- **`audit-tmp/phase2_app_checks.mjs`:** **13 / 13 passed** (`6,830` audit rows intact, offsite backup + `restore-test` verified)
- **`audit-tmp/phase2_browser_checks.mjs`:** **3 / 3 passed** (`localStorage`/`sessionStorage` empty, `<img src=x onerror=alert(1)>` neutralized, `6,873` audit rows verified intact in Auditor UI, 19 Mailpit messages)
- **`audit-tmp/smoke_roles.mjs`:** **6 / 6 passed** (`samuel.tech`, `dawit.store`, `hana.manager`, `abel.admin`, `sara.auditor`, `rahel.auditor` logged in with TOTP)
- **`audit-tmp/phase2_infra_checks.mjs`:** **9 / 9 passed** (encrypted PII/Argon2id/TOTP, append-only `AuditLog`/`StockEntry`, tamper detection on `tampertest`, `mask.sql` on `masktest`, S3 `COMPLIANCE` Object Lock, `web->api` & `worker->db` mTLS, non-root containers, generic 500 ref, rate limits + spoofed `X-Forwarded-For` blocked)
