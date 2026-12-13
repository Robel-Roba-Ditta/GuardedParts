# Access control

## Role definitions

Roles follow the job done in the maintenance store and its reporting line.

```
Operations management ── Store Manager ── Storekeeper
Maintenance team ─────── Technician
IT operations ────────── System Administrator
Internal audit ───────── Security Auditor   (independent of IT and the store)
```

| Role | Responsibility | Permissions |
|---|---|---|
| Technician | Repairs equipment | parts.read, requests.read (own), request.create |
| Storekeeper | Handles physical stock | parts.read, requests.read, adjustments.read, stock.move, adjustment.request, request.issue |
| Store Manager | Accountable for stock | parts.read, parts.write, requests.read, adjustments.read, request.decide, adjustment.decide, reports.read |
| System Administrator | Runs the system | users.read, users.manage, role.decide (non-privileged only), alerts.manage, backups.manage |
| Security Auditor | Oversight | users.read, role.decide, role.review, logs.read, alerts.manage |

The single source of truth is `backend/src/policy.ts`. The server checks it on every request; the web page only hides what a role cannot use.

## Role change workflow

1. A user asks for a role for themselves, or an Administrator files a change (including removal) for someone else. A reason of at least 10 characters is required, plus a fresh authenticator code.
2. Another person decides:
   - Changes to or from **Store Manager, Administrator or Auditor** (privileged): the Security Auditor only.
   - Technician and Storekeeper changes: Administrator or Auditor.
3. Nobody can decide a request they filed or that affects them.
4. On approval the role changes, the user's sessions end, and privileged grants raise an alert.
5. Request, decision, decider and reason are kept in the request table and the audit log.
6. One request per user can be waiting. It is refused if the user's role changed after it was filed, and an access review that revokes a role closes it.

Protection of oversight: an Administrator cannot disable a Security Auditor (another Auditor must remove the role first), and disabling any privileged account raises an alert. An erased username can never be registered again.

### Break-glass procedure when no Security Auditor is available

To prevent deadlock if one Auditor is unavailable or compromised, the system seeds two independent `AUDITOR` accounts (`sara.auditor` and `rahel.auditor`, each with its own generated credential in `.env` and separate MFA enrollment). One Auditor can review and revoke or reassign roles when the other is absent.

If **all** active Security Auditors are simultaneously unavailable (e.g., all lost MFA credentials and recovery access, or departed simultaneously), follow this controlled break-glass procedure:

1. **Out-of-band dual authorization:** The System Administrator and Operations / Store Manager (or course/department security owner) authorize the break-glass recovery and open an incident ticket before making any database change.
2. **Pre-change backup:** Run an immediate encrypted backup (`POST /api/backups` or `docker compose exec -T worker node dist/worker.js` / `pg_dump`) before modifying database state.
3. **Controlled promotion by infrastructure DBA:** Using superuser PostgreSQL access over TLS (`docker compose exec db psql -U postgres -d guardedparts`), promote a newly verified replacement user (not an existing Admin without separation-of-duties review, and never erasing audit history) or clear stale `totpEnabled` ONLY if recovery email is unreachable, then revoke all sessions for the affected user (`DELETE FROM "Session" WHERE "userId" = ...` or expire tokens via `revokedAt = NOW()` so fresh MFA login is enforced).
4. **Immediate post-break-glass verification:** The recovered/promoted Auditor immediately enrolls fresh MFA, runs `GET /api/logs/verify` to confirm audit-chain integrity, performs an access review (`POST /api/access-reviews/:id`) across all accounts, restores two-auditor coverage, and documents the event in an incident post-mortem.

## Periodic access review

- **When:** every 90 days (January, April, July, October). The Users page flags *Review due* after 90 days and *Stale* after 90 days without sign-in.
- **Who:** the Security Auditor.
- **How:** for each flagged account, *Confirm role* or *Revoke role* (returns it to Technician). Administrators disable accounts of people who have left, then erase personal data after the retention period.
- **Evidence:** `access.confirmed` and `access.revoked` log entries.

## Separation of duties in stock handling

| Action | Proposed by | Approved by |
|---|---|---|
| Issue a part | Technician requests | Store Manager approves, Storekeeper issues |
| Stock correction | Storekeeper | Store Manager (never the proposer) |
