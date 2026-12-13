<div align="center">

<img src="docs/assets/banner.svg" alt="GuardedParts — Multi-Factor-Protected Spare Parts and Tamper-Evident Stock Tracking" width="100%" />

<p>
  <strong>A multi-factor-protected spare parts and tamper-evident stock tracking system</strong><br/>
  Computer System Security (Project One) · Department of Software Engineering · Addis Ababa Science and Technology University
</p>

<p>
  <a href="https://github.com/Robel-Roba-Ditta/GuardedParts/actions/workflows/ci.yml"><img src="https://github.com/Robel-Roba-Ditta/GuardedParts/actions/workflows/ci.yml/badge.svg" alt="Security Pipeline" /></a>
  <img src="https://img.shields.io/badge/Node.js-22.x-339933?logo=nodedotjs&logoColor=white" alt="Node.js 22.x" />
  <img src="https://img.shields.io/badge/NestJS-11-E0234E?logo=nestjs&logoColor=white" alt="NestJS 11" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 17" />
  <img src="https://img.shields.io/badge/Docker%20Compose-12%20Services-2496ED?logo=docker&logoColor=white" alt="Docker Compose 12 Services" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B" alt="MIT License" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-0F172A" alt="Security Policy" /></a>
</p>

<p>
  <a href="#overview">Overview</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security-controls">Security Controls</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#demo-accounts">Demo Accounts</a> ·
  <a href="#testing--verification">Testing &amp; Verification</a> ·
  <a href="#documentation">Documentation</a>
</p>

</div>

---

## Overview

**GuardedParts** secures physical spare-parts inventory operations against unauthorized stock modifications, silent ledger tampering, credential attacks, and single-administrator abuse. Every state-changing request flows through an HTTPS edge load balancer, strict mutual TLS, a deny-by-default NestJS permission guard, and an append-only PostgreSQL + offsite-anchored cryptographic ledger.

| Pillar | What GuardedParts Enforces |
|---|---|
| **Identity & MFA** | Argon2id password hashing, 12+ character policy checked against a bundled 101k breached dataset + live HIBP, mandatory single-use TOTP + backup codes, WebAuthn biometric passkeys, short-lived `HttpOnly` / `Secure` / `SameSite=Strict` cookies with rotating refresh tokens + reuse revocation, and a 5-minute `@StepUp()` TOTP gate for sensitive actions. |
| **Least-Privilege SoD** | 5 job roles mapped across 18 granular permissions and 57 endpoints. Self-approval is blocked on role requests and stock adjustments, privileged promotions require an independent Security Auditor, two independent Auditors (`sara.auditor`, `rahel.auditor`) prevent deadlock, and stale access is reviewed every 90 days. |
| **Tamper-Evident Ledger** | `StockEntry` and `AuditLog` maintain keyed HMAC-SHA256 hash chains protected by PostgreSQL `BEFORE UPDATE/DELETE` triggers, revoked `UPDATE`/`DELETE` privileges for `gp_app`, AES-256-GCM encrypted log details/PII/session secrets, and offsite head-hash anchoring. |
| **Resilience & Observability** | 12 hardened containers (`read_only`, `cap_drop: [ALL]`, `no-new-privileges`) with dual `web` and `api` replicas behind an L7 Nginx load balancer, TLSv1.3 S3 offsite encrypted `pg_basebackup` full/incremental backups with 30-day `COMPLIANCE` Object Lock, and Grafana + Loki + Alloy SIEM (`365d` retention) with signed alert webhooks. |

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/01-sign-in.png" alt="GuardedParts sign-in screen" />
      <br /><sub><strong>Sign-In</strong> — Split-screen authentication with rack status motif</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/02-mfa-step.png" alt="Multi-factor verification step" />
      <br /><sub><strong>Second Factor</strong> — Single-use TOTP, backup codes, and WebAuthn passkeys</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03-dashboard-manager.png" alt="Store Manager Today dashboard and rack map" />
      <br /><sub><strong>Manager Dashboard</strong> — Valuation KPIs, reorder alerts, and live rack bay map</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-parts.png" alt="Spare parts inventory table" />
      <br /><sub><strong>Parts Catalog</strong> — Shelf locations, stock-level thresholds, and ETB pricing</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-requests.png" alt="Part requests and stock corrections queue" />
      <br /><sub><strong>Requests &amp; Corrections</strong> — Separated Technician request, Manager approval, and Storekeeper issue flow</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-audit-log.png" alt="Auditor tamper-evident audit log view" />
      <br /><sub><strong>Audit Log</strong> — Encrypted event details with one-click HMAC hash-chain verification</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-backups.png" alt="Administrator encrypted offsite backups console" />
      <br /><sub><strong>Encrypted Backups</strong> — Daily full, hourly incremental, and weekly offsite restore tests</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/08-access-review.png" alt="Auditor users and 90-day access review view" />
      <br /><sub><strong>Access Review &amp; Training</strong> — 90-day role review, dual Auditors, and simulated phishing exercise</sub>
    </td>
  </tr>
</table>

---

## Architecture

GuardedParts runs as a segmented 12-service Docker Compose stack across internal networks (`data`, `offsitenet`, `mailnet`, `lognet`) with strict TLS boundaries at every hop:

```mermaid
flowchart LR
    U["Browser / Client"] -->|"HTTPS 8443 / HTTP 301"| LB["lb (Nginx L7 LB)"]
    LB -->|"HTTPS TLSv1.2+"| WEB["web x2 (Nginx + React 19 SPA)"]
    WEB -->|"mTLS TLSv1.3 (proxy.crt)"| API["api x2 (NestJS 11 REST API)"]
    API -->|"mTLS verify-ca (gp_app)"| DB[("db (PostgreSQL 17)")]
    WRK["worker (Backup & SIEM)"] -->|"mTLS verify-ca (gp_worker)"| DB
    WRK -->|"HTTPS TLSv1.3 + AES-GCM"| S3["offsite (SeaweedFS S3 / Object Lock)"]
    API -->|"SMTP"| MAIL["mail (Mailpit / SMTPS)"]
    WRK -->|"SMTP + Signed Webhooks"| MAIL
    WEB -->|"Syslog"| ALLOY["alloy (Grafana Alloy)"]
    ALLOY --> LOKI["loki (365d SIEM)"]
    API -->|"Inline Events"| LOKI
    WRK -->|"Cursor AuditLog"| LOKI
    LOKI --> GRAF["grafana (Security Ops UI)"]
```

### Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 19, TypeScript 5.9, Vite 7, Tailwind CSS v4, `@simplewebauthn/browser`, Lucide Icons |
| **Backend API** | NestJS 11, Prisma 6, Zod v4, Argon2id (`argon2`), `otplib` v12, `@simplewebauthn/server` v14, Helmet 8, Nodemailer 10 |
| **Database** | PostgreSQL 17 with `scram-sha-256` + mandatory client certificates (`clientcert=verify-ca`), append-only SQL triggers, least-privilege roles (`gp_app`, `gp_worker`) |
| **Edge & HA** | Dual Nginx 1.29 `web` replicas + dual `api` replicas behind L7 `lb` (`deploy/lb.conf`), strict CSP without `'unsafe-inline'`, `COOP`/`CORP` `same-origin` |
| **Backups & Mail** | `pg_basebackup` full & incremental chains, AES-256-GCM archives, SeaweedFS S3 (`HTTPS TLSv1.3` + 30-day `COMPLIANCE` Object Lock), Mailpit local inbox |
| **Observability** | Grafana Loki + Grafana Alloy + Grafana (`http://localhost:3000`, anonymous access disabled, 9-panel dashboard & 2 alert rules) |

---

## Security Controls

### Purpose-Separated Cryptography & Database Least Privilege

- **`DATA_KEY`** (32-byte AES-256-GCM): Seals TOTP secrets, uploaded datasheets, WebAuthn challenges, and `Session.csrf`.
- **`LOG_KEY`** (32-byte AES-256-GCM): Encrypts `AuditLog.detail` JSON payloads while keeping timestamps, usernames, IPs, and actions searchable.
- **`PII_KEY`** (32-byte AES-256-GCM): Encrypts `User.fullName`, `User.email` (deterministic HMAC-derived IV for unique lookups), and `Session.userAgent`.
- **`HMAC_KEY`** (32-byte HMAC-SHA256): Chains `AuditLog` and `StockEntry` rows (`prevHash -> hash`), anchors PoW challenges, and prevents silent row edits/deletions.
- **`BACKUP_KEY`** (32-byte AES-256-GCM): Encrypts database and datasheet backup archives inside `worker` before writing locally or offsite.
- **Database Account Separation** (`deploy/db-init.sh`, `deploy/grants.sql`): `postgres` runs schema migrations only; `gp_app` cannot `UPDATE` or `DELETE` `AuditLog`, `StockEntry`, or `RetiredName`, and cannot write `ChainAnchor`.

<details>
<summary><strong>Role &amp; Permission Matrix (5 Roles · 18 Permissions · Separation of Duties)</strong></summary>

| Role | Scope & Key Permissions (`backend/src/policy.ts`) | Built-In Guardrails |
|---|---|---|
| **Technician** | `parts.read`, `requests.read` (own), `request.create` | Cannot view stock adjustments, approve requests, manage users, or read logs/backups. |
| **Storekeeper** | `parts.read`, `requests.read`, `request.issue`, `stock.move`, `adjustments.read`, `adjustment.request` | Can issue only Manager-approved requests and propose stock corrections; cannot self-approve adjustments. |
| **Store Manager** | `parts.read`, `parts.write`, `requests.read`, `request.decide`, `adjustments.read`, `adjustment.decide`, `reports.read` | Creates/edits parts, uploads datasheets, exports CSVs (formula-neutralized), decides requests/adjustments (never own). |
| **System Administrator** | `users.read`, `users.manage`, `role.decide` (non-privileged), `alerts.manage`, `backups.manage` | Manages accounts, backups, and non-privileged roles; **cannot** view stock, approve privileged roles, disable any Auditor, or read audit logs. |
| **Security Auditor** | `users.read`, `role.decide`, `role.review`, `logs.read`, `alerts.manage` | Sole reader of `AuditLog` and integrity verification; exclusively approves privileged role promotions and performs 90-day access reviews & phishing drills. |

</details>

---

## Quick Start

### Prerequisites

- **Docker Desktop** with Docker Compose v2
- **Node.js 22+** (see `.nvmrc`)
- **Git Bash** (required on Windows to run `.sh` scripts)

### 1. Generate Certificates & Secrets, Then Launch

```bash
bash scripts/setup.sh            # once: creates local CA, mTLS certs (certs/), and random secrets (.env)
docker compose up -d --build     # builds and starts the 12-service stack
```

Or using the root npm scripts:

```bash
npm run setup
npm run up
```

### 2. Service Endpoints

| Service | Address | Notes |
|---|---|---|
| **GuardedParts Application** | https://localhost:8443 | Served via L7 `lb` (`http://localhost:8080` redirects `301` to HTTPS) |
| **Mailpit Test Mailbox** | http://localhost:8025 | Email verification, password/MFA reset links, phishing exercise, and alert emails |
| **Grafana Security Dashboard** | http://localhost:3000 | Loki SIEM dashboard (`GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD` in `.env`) |

> [!NOTE]
> Local certificates are signed by a generated local CA (`certs/ca.crt`). Either accept the browser warning on first visit, or import `certs/ca.crt` into your OS/browser **Trusted Root Certification Authorities** (required for WebAuthn biometric passkeys such as Windows Hello or Touch ID).
>
> **Keep an offline backup of `.env` and `certs/`.** Without `BACKUP_KEY`, encrypted backups cannot be restored.

---

## Demo Accounts

All seeded accounts except `rahel.auditor` use `SEED_PASSWORD` in `.env`; `rahel.auditor` uses `SEED_AUDITOR2_PASSWORD` (both generated randomly by `scripts/setup.sh`). On first sign-in, each account enrolls a TOTP authenticator app (e.g., Google Authenticator) and receives 8 single-use backup codes.

| Username | Role | What to Explore |
|---|---|---|
| `samuel.tech` | Technician | Browse parts, inspect bin cards, submit a part request |
| `hana.manager` | Store Manager | Approve requests/adjustments, add parts, upload datasheets, export CSV reports |
| `dawit.store` | Storekeeper | Receive stock, issue approved requests, submit stock adjustment requests |
| `abel.admin` | System Administrator | Manage user lock/active status, request non-privileged role changes, run encrypted backups |
| `sara.auditor` | Security Auditor | Search audit logs, run hash-chain integrity check, triage alerts, run access reviews & phishing exercise |
| `rahel.auditor` | Security Auditor (secondary) | Independent dual-auditor oversight preventing single-auditor deadlock in SoD approvals |

---

## Environment Configuration

Default local settings work out of the box after `scripts/setup.sh`. See [`.env.example`](.env.example) for the full documented template.

<details>
<summary><strong>Environment Variables Reference (<code>.env</code>)</strong></summary>

| Variable(s) | Purpose |
|---|---|
| `RECAPTCHA_SITE_KEY`, `RECAPTCHA_SECRET`, `RECAPTCHA_MIN_SCORE` | Optional Google reCAPTCHA v3 keys (`google.com/recaptcha/admin`, default min score `0.5`). Without keys, registration uses a hardened PoW + honeypot + min-timing fallback (`docker compose up -d --build web api` after updating `.env`). |
| `PII_KEY` | 32-byte Base64 AES-256-GCM key encrypting `User.fullName`, `User.email`, and `Session.userAgent`. |
| `HIBP`, `HIBP_FAIL_MODE` | `HIBP=off` skips online HIBP lookups; `HIBP_FAIL_MODE=fallback` (default) enforces the bundled top-100k breached list + warns on outage, or `closed` fails closed (`503`). |
| `TRUSTED_PROXY_CIDR`, `TRUSTED_API_PROXIES` | Trusted upstream proxy CIDRs for `X-Forwarded-For` (`127.0.0.1` in Nginx and internal Docker subnets in API by default), paired with per-account rate-limit buckets. |
| `BACKUP_KEEP_DAYS`, `LOG_RETENTION_DAYS` | Retention windows in days (defaults: `14` local backups, `365` audit logs & Loki). |
| `OFFSITE_ENDPOINT`, `OFFSITE_BUCKET`, `OFFSITE_REGION`, `OFFSITE_CA_FILE`, `OFFSITE_FORCE_PATH_STYLE`, `OFFSITE_KEY`, `OFFSITE_SECRET` | HTTPS S3 offsite store (default: local SeaweedFS at `https://offsite:9000` using `certs/ca.crt`). Point to AWS S3 / Backblaze B2 / Cloudflare R2 with Object Lock for true off-host 3-2-1 backups (`OFFSITE_CA_FILE=` for public CAs). |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_REQUIRE_TLS`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | Outbound mail server settings (defaults to internal Mailpit `mail:1025`). |
| `ALERT_WEBHOOK_URL`, `ALERT_ESCALATION_WEBHOOK_URL`, `ALERT_WEBHOOK_SECRET`, `ALERT_WEBHOOK_CHAT_ID`, `ALERT_WEBHOOK_MIN_SEVERITY`, `ALERT_ESCALATION_EMAIL`, `ALERT_ESCALATE_MINUTES`, `ALERT_ESCALATE_CRITICAL_MINUTES` | Severity-based alert routing (JSON/Slack/Discord/Telegram with optional HMAC `X-GuardedParts-Signature`) and unacknowledged escalation timers (`30` / `15` min defaults). |
| `GRAFANA_PORT`, `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD`, `LOKI_URL` | Grafana + Loki SIEM settings (`http://localhost:3000`, anonymous access disabled). |

</details>

---

## Testing & Verification

### Unit Tests, Linting & Build

```bash
cd backend && npm install && npx prisma generate && npm test
```

Root package helpers (after `npm ci` in `backend/` and `frontend/`):

```bash
npm run lint         # ESLint across backend/ and frontend/
npm run typecheck    # Prisma generate + tsc --noEmit
npm run build        # Backend TypeScript compile + frontend Vite production bundle
npm run audit:sec    # Production dependency vulnerability check (--omit=dev)
```

### Live Staging, Scans & Audit Regression Suite

```bash
# 1. Start isolated staging stack (HTTPS 9443, HTTP 9080, Mailpit 9025, Grafana 3300)
bash scripts/setup.sh .env.staging 9443 9080 9025
docker compose -p guardedparts-staging --env-file .env.staging up -d --build

# 2. Static & secret scans (Jest, npm audit, Semgrep OWASP rules, Gitleaks git history)
bash tests/ops.sh --scans

# 3. Full end-to-end suite (staging only; takes several minutes)
NODE_EXTRA_CA_CERTS=certs/ca.crt node tests/e2e.mjs
```

On Windows against the running local stack (`https://localhost:8443`), run the regression suite in [`tests/audit/README.md`](tests/audit/README.md):

```powershell
powershell -ExecutionPolicy Bypass -File tests/audit/run_regression.ps1
```

### Verified Security Posture

| Verification Area | Outcome | Evidence |
|---|---|---|
| **Requirements Coverage** | **74 / 85 Implemented** (`68 Tested`, `6 Documented`, `10 Partial` human/external actions, `1 Not verifiable` policy boundary, `0 FAILED`) | [Requirement Mapping](docs/requirement-mapping.md) · [Audit Report](docs/audit-report.md) |
| **Backend Security Unit Suite** | **28 / 28 tests passing** (`backend/test/security.spec.ts`) | [Audit Report](docs/audit-report.md) |
| **SAST, Secrets & Dependencies** | **0** Semgrep findings · **0** Gitleaks leaks · **0** `npm audit` vulnerabilities | [Static Scans](docs/test-results/static-scans.md) |
| **Dynamic Security (OWASP ZAP)** | **114 PASS** (Ajax active scan, `0` High/Med/Low) · **60 PASS** (passive baseline) | [Pentest Report](docs/pentest-report.md) |
| **Resilience & Restore Drill** | Zero-downtime `web`/`api` replica failover · **`11 s`** encrypted offsite restore (`< 2 h` RTO) | [Backup & Recovery](docs/backup-and-recovery.md) |

---

## Project Structure

```text
.
├── .github/                 # CI security pipeline (ci.yml), Dependabot config, PR/issue templates
├── backend/                 # NestJS 11 API, Prisma 6 schema & migrations, backup worker, Jest tests
├── frontend/                # React 19 + Tailwind CSS v4 SPA
├── deploy/                  # Edge LB (lb.conf), Nginx TLS/CSP, pg_hba.conf, least-privilege grants, Grafana/Loki/Alloy
├── scripts/                 # Provisioning (setup.sh), zero-downtime deploy/rollback, offsite disaster restore
├── tests/                   # E2E suite, ops/DR/DAST harness (ops.sh), and 29 regression scripts (tests/audit/)
├── docs/                    # Architecture, policies, audit reports, ZAP artifacts, PDF report, mockup, screenshots
├── docker-compose.yml       # 12-service defense-in-depth stack + migrate init job
├── .env.example             # Documented environment template
├── CONTRIBUTING.md          # Developer setup, checks, and commit rules
├── SECURITY.md              # Private vulnerability disclosure policy
└── LICENSE                  # MIT License
```

---

## Documentation

Full documentation index: [`docs/README.md`](docs/README.md)

| Architecture, API & Reports | Security Governance & Operations |
|---|---|
| [API Specification (57 endpoints)](docs/api.md) | [Access Control & RBAC Policy](docs/access-control.md) |
| [Security Audit & Hardening Report](docs/audit-report.md) | [Information Security & Acceptable Use Policy](docs/security-policy.md) |
| [85-Requirement Traceability Matrix](docs/requirement-mapping.md) | [Data Classification & Encryption](docs/data-classification.md) |
| [Formatted Submission Report (PDF)](docs/report.pdf) | [Backup, Recovery & Continuity](docs/backup-and-recovery.md) |
| [Penetration Testing & OWASP ZAP Report](docs/pentest-report.md) | [Incident Response & Alert Escalation](docs/incident-response.md) |
| [Risk Register (`R1`–`R23`)](docs/risk-register.md) | [Security Awareness & Phishing Training](docs/training.md) |
| [Roadmap & Open Issues](docs/ROADMAP.md) | [Secure Development Standards](docs/secure-development.md) |
| [Early Clickable Wireframe](docs/design/mockup.html) | [Security Code Review Record](docs/code-review.md) |
| [Audit & Regression Suite Guide](tests/audit/README.md) | [Compliance & Legal Governance](docs/compliance.md) |

---

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Reporting Vulnerabilities:** Do not open public issues for security bugs. Follow [SECURITY.md](SECURITY.md).
- **License:** Released under the [MIT License](LICENSE).
