# Secure development, testing and deployment

## Coding standard

OWASP ASVS and OWASP Top 10 (2021):

| Risk | Control in the code |
|---|---|
| A01 Broken access control | Deny by default guard, `@Allow` permissions, ownership checks (`http.ts`, `policy.ts`) |
| A02 Cryptographic failures | Argon2id, AES-256-GCM, TLS 1.2+, mutual TLS inside |
| A03 Injection | Prisma parameterised queries, zod validation, React output encoding, CSV formula guard |
| A04 Insecure design | Separation of duties, append-only ledger |
| A05 Misconfiguration | No default secrets (startup fails), security headers, read-only containers |
| A06 Vulnerable components | Lock files, `npm audit` in CI |
| A07 Authentication failures | MFA, lockout, rate limits, rotation |
| A08 Integrity failures | Hash chains, reproducible `npm ci` builds |
| A09 Logging failures | Central tamper-evident log and alerts |
| A10 SSRF | The server calls only two fixed addresses (password breach list, reCAPTCHA) |

Rules: validate on the server; never build SQL from strings; never log secrets; no secret in the repository; every new route states its permission.

## Code review

Every change is a pull request reviewed by a second person using `.github/pull_request_template.md`. The author cannot approve their own change.

## Testing

| Type | Tool | Command |
|---|---|---|
| Unit | Jest | `cd backend && npm test` |
| End to end and attack cases | `tests/e2e.mjs` | `NODE_EXTRA_CA_CERTS=certs/ca.crt node tests/e2e.mjs` |
| SAST | Semgrep | see CI workflow |
| Secrets | Gitleaks | see CI workflow |
| Dependencies | npm audit | `npm audit --omit=dev` in `backend` and `frontend` |
| DAST | OWASP ZAP baseline | see CI workflow |
| Penetration test | manual and scripted | `pentest-report.md` |

The CI workflow `.github/workflows/ci.yml` runs build, tests and scans on every push and weekly. A high-severity finding fails the pipeline.

## Environments and release

| Environment | Start | Address |
|---|---|---|
| Staging | `bash scripts/setup.sh .env.staging 9443 9080 9025` then `docker compose -p guardedparts-staging --env-file .env.staging up -d --build` | https://localhost:9443 |
| Production | `bash scripts/setup.sh` then `docker compose up -d --build` | https://localhost:8443 |

Release steps:

1. Merge a reviewed pull request.
2. Deploy to staging and run the end-to-end tests there.
3. `bash scripts/deploy.sh` for production: takes a backup, proves it restores, keeps the previous images, deploys, checks health.
4. Roll back with `bash scripts/rollback.sh` (automatic if the health check fails).

Reproducible builds: source in git, exact dependency versions in `package-lock.json`, `npm ci` inside the image builds, base images pinned by digest.
