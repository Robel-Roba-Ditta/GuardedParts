# GuardedParts

A multi-factor-protected spare parts and stock tracking system. Computer System Security, Project One, Department of Software Engineering, Addis Ababa Science and Technology University.

**Stack:** React + Tailwind, NestJS, PostgreSQL 17, Docker Compose, Nginx.

## Start it

Needs Docker Desktop, Node 22+ and Git Bash.

```bash
bash scripts/setup.sh            # once: certificates and random secrets (.env, certs/)
docker compose up -d --build
```

| What | Address |
|---|---|
| Application | https://localhost:8443 |
| Test mailbox (verification, reset and alert emails) | http://localhost:8025 |

The certificate is signed by a local authority, so the browser warns. Either continue past the warning, or import `certs/ca.crt` into "Trusted Root Certification Authorities" (needed for fingerprint or face sign-in).

## Demo accounts

All use the password in `.env` under `SEED_PASSWORD`. At first sign-in each one sets up an authenticator app (Google Authenticator or similar).

| Username | Role | Try |
|---|---|---|
| `samuel.tech` | Technician | open a part, request it |
| `hana.manager` | Store Manager | approve requests and adjustments, add parts, export reports |
| `dawit.store` | Storekeeper | issue approved requests, receive stock, request adjustments |
| `abel.admin` | System Administrator | users, role requests, backups |
| `sara.auditor` | Security Auditor | audit log, integrity check, alerts, access review, phishing exercise |

## Layout

```
backend/    NestJS API, backup worker, database schema
frontend/   React application
deploy/     Nginx, database access rules, masking script
scripts/    setup, deploy, rollback, restore
tests/      end-to-end and attack tests
docs/       policies, plans, API reference, test results, requirement mapping
design/     early clickable mockup
```

## Settings

| Variable in `.env` | Purpose |
|---|---|
| `RECAPTCHA_SITE_KEY`, `RECAPTCHA_SECRET` | Optional reCAPTCHA v3 keys. Without them registration uses the built-in check. Add them and rebuild |
| `PII_KEY` | Encrypts names and email addresses. `scripts/setup.sh` adds it to an older `.env` |
| `HIBP` | `off` disables the online breached-password check |
| `BACKUP_KEEP_DAYS`, `LOG_RETENTION_DAYS` | retention (defaults 14 and 365) |

Keep an offline copy of `.env` and `certs/`. Without `BACKUP_KEY` the backups cannot be read.

## Test

```bash
cd backend && npm install && npx prisma generate && npm test          # unit tests
cd .. && bash scripts/setup.sh .env.staging 9443 9080 9025
docker compose -p guardedparts-staging --env-file .env.staging up -d --build
NODE_EXTRA_CA_CERTS=certs/ca.crt node tests/e2e.mjs   # staging only, takes several minutes
```

## Documents

[Requirement mapping](docs/requirement-mapping.md) ·
[API](docs/api.md) ·
[Access control](docs/access-control.md) ·
[Security and acceptable use policy](docs/security-policy.md) ·
[Data classification](docs/data-classification.md) ·
[Backup and recovery](docs/backup-and-recovery.md) ·
[Incident response](docs/incident-response.md) ·
[Training](docs/training.md) ·
[Secure development](docs/secure-development.md) ·
[Code review record](docs/code-review.md) ·
[Compliance](docs/compliance.md) ·
[Risk register](docs/risk-register.md) ·
[Penetration test report](docs/pentest-report.md)
