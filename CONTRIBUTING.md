# Contributing to GuardedParts

Thank you for contributing to GuardedParts. Because this is a security-focused spare-parts and inventory control system, all code changes must preserve existing access controls, audit logging, input validation, and secret hygiene.

## Prerequisites

- **Node.js 22** (see `.nvmrc` and `package.json` `engines`)
- **Docker Desktop** with Docker Compose v2
- **Git Bash** (on Windows, required for `.sh` provisioning/deployment scripts)

## Local Setup

```bash
npm run setup        # Generates .env, local CA/mTLS certs, and random runtime keys
npm run up           # Builds and starts the 12-service stack (https://localhost:8443)
```

Install local dev toolchains in each package when running host checks:

```bash
cd backend && npm ci
cd ../frontend && npm ci
cd ../tests && npm ci
```

## Quality & Security Checks

Run before opening any Pull Request:

```bash
npm run lint         # ESLint across backend/ and frontend/
npm run typecheck    # Prisma client generation + tsc --noEmit across packages
npm test             # Backend Jest security unit suite
npm run build        # Backend TypeScript compilation + frontend production Vite build
npm run audit:sec    # Dependency vulnerability check (--omit=dev)
```

To verify the live stack locally against `https://localhost:8443`:

```powershell
powershell -ExecutionPolicy Bypass -File tests/audit/run_regression.ps1
```

## Security & Commit Rules

1. Never commit `.env`, `.env.*` (except `.env.example`), `certs/`, private keys, database dumps, or real personal data.
2. Never add test-only bypasses, weak fallbacks, or disabled security checks in production code paths.
3. Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `ci:`).
4. Complete the checklist in [`.github/pull_request_template.md`](.github/pull_request_template.md) and review [docs/secure-development.md](docs/secure-development.md).
