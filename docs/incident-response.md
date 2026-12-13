# Incident response plan

## Roles and responsibilities

| Role | Held by | Responsibility |
|---|---|---|
| Incident lead | Security Auditor | Declares the incident, decides, keeps the timeline |
| Technical responder | System Administrator | Contains, eradicates, recovers |
| Business owner | Store Manager | Judges business impact, checks stock accuracy |
| Communications | Operations management | Staff, suppliers, authorities |
| Every user | All staff | Report immediately |

## Contacts (`REQUIRES HUMAN ACTION` — 6.1-3)

**Status:** Internal staff entries below are **DEMO PLACEHOLDERS ONLY** matching the seeded demonstration accounts (`@guardedparts.local`), and real phone numbers have **not** been collected. Before production use or course grading submission that requires a live roster, a human project owner must replace every internal placeholder with verified real contacts (**role, real full name, verified phone number, and real email**). Do **not** fabricate phone numbers or staff identities.

### Demo Accounts Reference (DO NOT USE FOR REAL INCIDENTS — DEMO PLACEHOLDERS)
| Role | Placeholder Name | Phone | Demo Account Email |
|---|---|---|---|
| Incident lead (Auditor) | Sara Mekonnen *(demo placeholder)* | `REQUIRES HUMAN ACTION` | `sara.auditor@guardedparts.local` |
| Backup incident lead (Auditor) | Rahel Tsegaye *(demo placeholder)* | `REQUIRES HUMAN ACTION` | `rahel.auditor@guardedparts.local` |
| Deputy incident lead (Store Manager) | Hana Bekele *(demo placeholder)* | `REQUIRES HUMAN ACTION` | `hana.manager@guardedparts.local` |
| System Administrator | Abel Tesfaye *(demo placeholder)* | `REQUIRES HUMAN ACTION` | `abel.admin@guardedparts.local` |

### Production Incident Response Roster (`REQUIRES HUMAN ACTION` — Fill Real Details)
| IR Role | Real Full Name | Primary Phone (24/7 / Mobile) | Real Email Address | Backup / Escalation Contact |
|---|---|---|---|---|
| Incident Lead (Security Auditor) | | | | |
| Deputy Incident Lead (Store Manager) | | | | |
| System / Infrastructure Administrator | | | | |
| Operations Management / Faculty Sponsor | | | | |
| On-Call Legal / Compliance Advisor | | | | |

### External Authorities & Escalation Portals
| Authority | Purpose | Phone | Website |
|---|---|---|---|
| Ethiopian Communications Authority (ECA) | Personal data breach notifications (`1321/2024`) | Confirm current hotline on official portal | https://eca.et |
| INSA / Ethio-CERT | Cyber incident coordination & reporting (`958/2016`) | Confirm current hotline on official portal | https://ethiocert.insa.gov.et / https://insa.gov.et |
| Ministry of Justice / Local Police | Computer crime formal reporting | Local station / emergency line | https://www.justice.gov.et |

## Severity and escalation

| Level | Examples | Respond within | Primary notification | Escalate to (unacknowledged timeout) |
|---|---|---|---|---|
| Critical | Log or ledger tampering, token theft, backup failure, data leak | 30 minutes | Auditors + Administrators (email) + primary & escalation webhooks (`ALERT_WEBHOOK_URL`, `ALERT_ESCALATION_WEBHOOK_URL`) | Administrators, Auditors, on-call `ALERT_ESCALATION_EMAIL`, & escalation webhook after `ALERT_ESCALATE_CRITICAL_MINUTES` (default 15m), then phone management |
| High | Account lockouts, privilege change, unusual access, config change | 4 hours | Security Auditors (email) + primary webhook (`ALERT_WEBHOOK_URL`) | Administrators, on-call `ALERT_ESCALATION_EMAIL`, & escalation webhook after `ALERT_ESCALATE_MINUTES` (default 30m) |
| Medium | MFA reset, single suspicious event | 1 working day | Security Auditors (email) + primary webhook (`ALERT_WEBHOOK_URL`, filtered by `ALERT_WEBHOOK_MIN_SEVERITY`) | Administrators, on-call `ALERT_ESCALATION_EMAIL`, & escalation webhook after `ALERT_ESCALATE_MINUTES` (default 30m) |

**Channels & signing:**
- **SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_REQUIRE_TLS`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`):** Defaults to internal `mail:1025` (Mailpit) in dev/staging; configure an enterprise TLS relay for production email delivery.
- **Outbound webhook (`ALERT_WEBHOOK_URL`, `ALERT_ESCALATION_WEBHOOK_URL`, `ALERT_WEBHOOK_SECRET`, `ALERT_WEBHOOK_CHAT_ID`):** Posts JSON containing `event` (`alert.created` / `alert.escalated`), `type`, `severity`, `message`, `escalated`, `timestamp`, and Slack/Discord/Telegram-compatible `text` / `content` (`chat_id` when set), signed with `X-GuardedParts-Signature: sha256=<hmac>` when `ALERT_WEBHOOK_SECRET` is configured.
- Every escalation is recorded in the append-only audit log as `security.alert.escalated`.

## Procedure

1. **Detect.** Alerts page, alert email, audit log, or a staff report. Open an incident record with time, reporter and what was seen.
2. **Contain.** Disable affected accounts (Users page; this ends their sessions). If the system is compromised, stop public access: `docker compose stop web`. Do not delete anything.
3. **Preserve evidence.** Run *Check integrity*. Export the database: `docker compose exec db pg_dump -U postgres guardedparts > evidence.sql`. Save `docker compose logs`.
4. **Eradicate.** Patch the cause. Rotate secrets: database passwords and `HMAC_KEY`/`DATA_KEY` need a planned re-encryption; replace certificates by removing `certs/` and re-running `scripts/setup.sh`.
5. **Recover.** Redeploy with `scripts/deploy.sh`. If data was changed, restore with `scripts/restore.sh`. Re-enable accounts after password and MFA reset. Watch alerts closely for a week.
6. **Notify.** If personal data was exposed, report to the Ethiopian Communications Authority within 72 hours of discovery and inform affected people. Report computer crimes to INSA and the police.
7. **Review** within 5 working days: what happened, what worked, what to change. Add actions to the risk register.

## Playbooks

| Signal | First actions |
|---|---|
| `failed-logins` | Contact the user; check source IP in the log; unlock only after confirming identity |
| `token-reuse` | Disable the account, reset password, check the device for malware |
| `privilege-escalation` | Confirm the approved request exists and is expected |
| `log-tampering` / `ledger-tampering` | Critical: contain, preserve, compare with last backup |
| `backup-failure` | Fix storage, run a full backup and a restore test the same day |
| Clicked phishing link | Reset password and MFA, end sessions, thank the person for reporting |

## Incident record template

| Field | Entry |
|---|---|
| Reference and date | |
| Detected by | |
| Severity | |
| Timeline | |
| Data and accounts affected | |
| Actions taken | |
| Authorities notified (when) | |
| Root cause | |
| Follow-up actions and owners | |
