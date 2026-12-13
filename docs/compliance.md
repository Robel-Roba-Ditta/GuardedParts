# Compliance and governance

## Applicable law

This is a student summary from secondary sources, not legal advice. Confirm article wording against the Negarit Gazette before relying on it.

| Law | What it asks of this system | How GuardedParts responds |
|---|---|---|
| Personal Data Protection Proclamation No. 1321/2024 (regulator: Ethiopian Communications Authority) | Lawful, minimal collection; security measures; limited retention; data subject rights; breach notification to the Authority (reported as within 72 hours) | Registration collects four fields; encryption, RBAC and MFA; retention schedule; users edit their profile and can ask for erasure; breach step in `incident-response.md` |
| Computer Crime Proclamation No. 958/2016 | Reasonable security of traffic data; traffic records kept at least one year by service providers; reporting of computer crime to the competent authorities | Encrypted, access-restricted logs kept 365 days; reporting step to INSA and police in `incident-response.md` |

Standards followed (voluntary): OWASP ASVS and OWASP Top 10.

## Policies

- Security policy and acceptable use: `security-policy.md`
- Access control: `access-control.md`
- Data classification and retention: `data-classification.md`

## Security reviews and audits

| Activity | How often | Owner | Evidence |
|---|---|---|---|
| Review open alerts | Daily | Auditor | Alerts page |
| Verify audit log integrity | Weekly | Auditor | `logs.verified` entry |
| Restore test (automatic) | Weekly | Administrator | Backups page |
| Dependency and static scans | Every change and weekly | Developer | CI run |
| Access review | Quarterly | Auditor | `access.*` entries |
| Disaster recovery drill | Twice a year | Administrator | Drill record in `backup-and-recovery.md` |
| Penetration test | Before each major release | Tester | `pentest-report.md` |
| Policy and risk register review | Yearly | Auditor and management | Signed minutes |

## Risk tracking

See `risk-register.md`. New findings from scans, incidents or audits are added within one week with an owner and due date.

## Change management for security-relevant changes

Security-relevant means authentication, authorisation, cryptography, logging, backups, network exposure, dependencies or deployment settings.

1. **Request:** open a pull request describing the change, risk and rollback.
2. **Review:** a second person completes the security checklist in the pull request template. The author cannot approve their own change.
3. **Test:** CI must pass; run the end-to-end tests on staging.
4. **Approve:** the Security Auditor approves.
5. **Release:** `scripts/deploy.sh` (verified backup, deploy, health check, automatic rollback).
6. **Record:** the commit history is the record. The application raises a *configuration-change* alert when security settings differ from the last start.

Emergency fixes may be released with one reviewer and must get the full review within two working days.
