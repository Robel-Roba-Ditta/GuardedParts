# Static Analysis & Secret Scanning Results (Stage 2.5)

- **Command:** `bash tests/ops.sh --scans`
- **Repository:** `guardedparts` (`hardening` branch)
- **Raw logs:** `docs/test-results/semgrep.log`, `docs/test-results/gitleaks.log` (ignored by `.gitignore` due to `*.log`)

| Check | Requirement | Tool & Config | Scope Scanned | Outcome |
|---|---|---|---|---|
| Unit tests | `5.1-1` | Jest `test/security.spec.ts` | 20 unit tests | **PASS** (20/20 passed) |
| Dependency scan | `5.2-2` | `npm audit --omit=dev --audit-level=high` (`backend` & `frontend`) | Production dependencies | **PASS** (0 vulnerabilities) |
| SAST | `5.2-1` | `semgrep/semgrep:latest` (`--config p/default --config p/owasp-top-ten --error`) | 96 git-tracked files, 561 rules run | **PASS** (`0` findings) |
| Secret scan | `5.1-3` | `zricethezav/gitleaks:latest` (`git /repo --redact --no-banner -v`) | Full git history (~1.12 MB) | **PASS** (`no leaks found`) |
