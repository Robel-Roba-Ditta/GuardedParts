# Security Policy

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities, authentication flaws, or exposed credentials.

Report suspected security issues privately via **GitHub Private Vulnerability Reporting**:

- Open a draft advisory at `https://github.com/Robel-Roba-Ditta/GuardedParts/security/advisories/new`.
- Include steps to reproduce, affected components (`frontend/`, `backend/`, `deploy/`), impact assessment, and any proof-of-concept requests against a local or test instance only.

Expected handling timeline:
- **Acknowledgement:** within 72 hours.
- **Triage & fix plan:** within 7 days for confirmed High/Critical findings.
- **Coordinated disclosure:** after a patched commit and advisory summary are ready.

## Supported Versions

| Component / Branch | Supported | Notes |
|---|---|---|
| `main` (Docker Compose full stack) | Yes | Full defense-in-depth stack (L7 LB, mTLS, SeaweedFS offsite S3, Grafana Loki) |
| Hosted Demo (`Vercel` + `Render` + `Neon`) | Reduced demo | Public demonstration profile without local worker backups or SIEM |

## Related Documentation

- [Information Security & Acceptable Use Policy](docs/security-policy.md)
- [Incident Response Plan & Escalation](docs/incident-response.md)
- [Penetration & DAST Self-Assessment](docs/pentest-report.md)
- [Risk Register](docs/risk-register.md)
